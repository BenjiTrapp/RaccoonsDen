//! The PSK mesh envelope, and the live PSK rotation it carries.
//!
//! Every mesh message travels inside this envelope:
//!
//! ```text
//! version byte (1) || nonce (24) || secretbox(plaintext) with its 16-byte tag
//! ```
//!
//! sealed under `keyderiv::key32(psk, "envelope")` with NaCl's `secretbox`
//! construction (XSalsa20-Poly1305).
//!
//! # Why this is the layer with no symptom
//!
//! A peer that seals a byte differently is not on the mesh, and nothing can
//! report it: the error would have to travel inside the envelope that does not
//! work. It looks like a dead host. A rotation notice makes it worse — a peer
//! that cannot open one keeps talking under the old key until the grace window
//! closes and then goes quiet, which looks like a host that died later, for
//! some other reason.
//!
//! So the contract is pinned in BOTH directions by
//! `testdata/envelope-vectors.json`: this side reproduces Go's sealed bytes for
//! a given nonce, not merely opens them. Checked only on opening, a port could
//! put the tag first and still read everything Go sends while producing blobs
//! Go cannot read.
//!
//! # A wrong key and tampering are one answer
//!
//! [`OpenError`] has three values and two of them are decided before any key is
//! used: a blob under the minimum length, and an unsupported version byte.
//! Everything else — a wrong key, a flipped nonce, a flipped ciphertext byte, a
//! flipped tag — is [`OpenError::AuthenticationFailed`], because any
//! distinction tells a prober which half of the secret they got right. It is the
//! same rule `capmod`'s module envelope follows.

use crypto_secretbox::aead::{Aead, KeyInit};
use crypto_secretbox::{Nonce, XSalsa20Poly1305};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::keyderiv;

/// The first byte of every sealed blob.
pub const VERSION_BYTE: u8 = 1;

/// The nonce, carried after the version byte.
pub const NONCE_BYTES: usize = 24;

/// The Poly1305 tag, appended to the ciphertext.
pub const TAG_BYTES: usize = 16;

/// The label the envelope key is derived under, beside the pre-shared key.
pub const KEY_LABEL: &str = "envelope";

/// How much clock skew a rotation notice is allowed.
///
/// A receiver's clock is not the operator's, and a notice that arrives a few
/// seconds "late" by the receiver's reckoning is still the operator's
/// instruction.
pub const ROTATION_CLOCK_SKEW_SECS: i64 = 30;

/// The smallest blob that could possibly be one.
const MIN_BLOB: usize = 1 + NONCE_BYTES + TAG_BYTES;

/// Why a blob did not open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenError {
    /// Shorter than a blob can be. Decided from the LENGTH, before any key is
    /// used.
    TooShort,
    /// The version byte is not one this build speaks. Decided before the
    /// authentication, so a future format is refused rather than reported as
    /// tampering.
    UnsupportedVersion,
    /// A wrong key, or tampering anywhere. ONE answer: see the module docs.
    AuthenticationFailed,
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Go's wording, so two logs read alike.
        match self {
            OpenError::TooShort => write!(f, "envelope: too short"),
            OpenError::UnsupportedVersion => write!(f, "envelope: unsupported version"),
            OpenError::AuthenticationFailed => write!(f, "envelope: authentication failed"),
        }
    }
}

impl std::error::Error for OpenError {}

/// One key's worth of envelope.
pub struct Envelope {
    key: [u8; 32],
}

impl Drop for Envelope {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl Envelope {
    /// Derive an envelope from a pre-shared key.
    ///
    /// `None` for an empty key, which is the same refusal Go makes by returning
    /// a nil envelope: there is nothing to derive from, and sealing under the
    /// key of the empty string would use a key anybody can compute.
    pub fn new(psk: &str) -> Option<Envelope> {
        if psk.is_empty() {
            return None;
        }
        Some(Envelope {
            key: keyderiv::key32(psk, KEY_LABEL),
        })
    }

    /// Seal `plaintext` under a fresh random nonce.
    pub fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>, SealError> {
        let mut nonce = [0u8; NONCE_BYTES];
        getrandom::fill(&mut nonce).map_err(|_| SealError::NoEntropy)?;
        Ok(self.seal_with_nonce(plaintext, &nonce))
    }

    /// Seal `plaintext` under a nonce the caller chose.
    ///
    /// FOR CONFORMANCE VECTORS, and for nothing else. A nonce reused under one
    /// key is a secretbox break: the keystream repeats and the authenticator's
    /// key is recoverable from two messages. The only legitimate reason to pick
    /// one is to produce bytes another implementation can compare against,
    /// which is what `testdata/envelope-vectors.json` is for. Production seals
    /// go through [`Envelope::seal`].
    pub fn seal_with_nonce(&self, plaintext: &[u8], nonce: &[u8; NONCE_BYTES]) -> Vec<u8> {
        let cipher = XSalsa20Poly1305::new_from_slice(&self.key)
            .expect("a 32-byte key is always the right length for XSalsa20-Poly1305");
        let ct = cipher
            .encrypt(Nonce::from_slice(nonce), plaintext)
            .expect("sealing cannot fail for an in-memory plaintext");

        let mut out = Vec::with_capacity(1 + NONCE_BYTES + ct.len());
        out.push(VERSION_BYTE);
        out.extend_from_slice(nonce);
        out.extend_from_slice(&ct);
        out
    }

    /// Open a sealed blob.
    pub fn open(&self, blob: &[u8]) -> Result<Vec<u8>, OpenError> {
        // Length first, then version, then the key: each check is cheaper than
        // the next, and neither of the first two can leak anything about the
        // key because neither uses it.
        if blob.len() < MIN_BLOB {
            return Err(OpenError::TooShort);
        }
        if blob[0] != VERSION_BYTE {
            return Err(OpenError::UnsupportedVersion);
        }
        let cipher = XSalsa20Poly1305::new_from_slice(&self.key)
            .map_err(|_| OpenError::AuthenticationFailed)?;
        cipher
            .decrypt(
                Nonce::from_slice(&blob[1..1 + NONCE_BYTES]),
                &blob[1 + NONCE_BYTES..],
            )
            .map_err(|_| OpenError::AuthenticationFailed)
    }
}

/// Why a seal could not be made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealError {
    /// The operating system would not give us a nonce.
    ///
    /// Not recoverable and not worked around: a nonce from anything but the OS
    /// entropy source is how a nonce gets reused.
    NoEntropy,
}

impl std::fmt::Display for SealError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SealError::NoEntropy => write!(f, "envelope: no entropy for a nonce"),
        }
    }
}

impl std::error::Error for SealError {}

// ---------------------------------------------------------------------------
// The live PSK rotation
// ---------------------------------------------------------------------------

/// What an operator's rotation announces.
///
/// The field names are Go's three-letter abbreviations, which are the wire
/// contract: `npsk`, `iat`, `grace`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotationNotice {
    #[serde(rename = "npsk")]
    pub new_psk: String,
    #[serde(rename = "iat")]
    pub issued_at_unix: i64,
    #[serde(rename = "grace")]
    pub grace_seconds: i32,
}

/// Why a rotation notice was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RotationError {
    /// The envelope did not open under the key offered.
    Sealed(OpenError),
    /// It opened and is not a notice.
    Malformed,
    /// It names no new key, or no grace period.
    Incomplete,
    /// Its grace window has already elapsed.
    ///
    /// A notice replayed long after its window must not move a peer onto a key
    /// the fleet has left behind.
    Expired,
}

impl std::fmt::Display for RotationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RotationError::Sealed(e) => write!(f, "rotation: {e}"),
            RotationError::Malformed => write!(f, "rotation: not a rotation notice"),
            RotationError::Incomplete => write!(f, "rotation: notice missing new PSK or grace"),
            RotationError::Expired => write!(f, "rotation: notice grace window has elapsed"),
        }
    }
}

impl std::error::Error for RotationError {}

/// Recover a notice from `blob` using the CURRENT (old) key.
///
/// A notice is sealed under the old key because that is the only key every
/// receiver still has. Sealed under the new one it would reach exactly the peers
/// that do not need it.
///
/// `now_unix` is passed in rather than read from the clock, so the decision is
/// the caller's and the function is testable without waiting.
pub fn open_rotation_notice(
    old_psk: &str,
    blob: &[u8],
    now_unix: i64,
) -> Result<RotationNotice, RotationError> {
    let env =
        Envelope::new(old_psk).ok_or(RotationError::Sealed(OpenError::AuthenticationFailed))?;
    let raw = env.open(blob).map_err(RotationError::Sealed)?;
    let n: RotationNotice = serde_json::from_slice(&raw).map_err(|_| RotationError::Malformed)?;
    if n.new_psk.is_empty() || n.grace_seconds <= 0 {
        return Err(RotationError::Incomplete);
    }
    let deadline = n
        .issued_at_unix
        .saturating_add(n.grace_seconds as i64)
        .saturating_add(ROTATION_CLOCK_SKEW_SECS);
    if now_unix > deadline {
        return Err(RotationError::Expired);
    }
    Ok(n)
}

/// Try each candidate key in order, returning the first notice that
/// authenticates.
///
/// The receiver offers its current key and then the outgoing one: a notice may
/// have been sealed before this peer rotated, and refusing it would leave the
/// peer one key behind for good.
pub fn open_rotation_with_keys(
    keys: &[&str],
    blob: &[u8],
    now_unix: i64,
) -> Result<RotationNotice, RotationError> {
    let mut last = RotationError::Sealed(OpenError::AuthenticationFailed);
    for k in keys {
        if k.is_empty() {
            continue;
        }
        match open_rotation_notice(k, blob, now_unix) {
            Ok(n) => return Ok(n),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// An envelope that is rotating: it reads under either key during the grace
/// window, and always writes under the current one.
///
/// The asymmetry is the point. A peer that has not rotated yet is still
/// talking, and dropping it would split the fleet at the moment of rotation —
/// but anything this peer writes under the outgoing key would keep a retired
/// key alive on the wire.
pub struct RotatingEnvelope {
    current: Envelope,
    current_psk: String,
    previous: Option<Envelope>,
    /// The outgoing key's own STRING, not just its envelope.
    ///
    /// NEEDED BECAUSE A NOTICE IS OPENED BY KEY, NOT BY ENVELOPE:
    /// [`open_rotation_with_keys`] takes candidate PSKs, and the receiver has to
    /// offer the outgoing one — a notice may have been sealed before this peer
    /// rotated. Go keeps exactly this pair for exactly this reason
    /// (`p.currentPSK` / `p.previousPSK`, pkg/protocol/protocol.go:523).
    previous_psk: Option<String>,
    grace_until_unix: i64,
}

impl RotatingEnvelope {
    /// Start with `psk` as the sole key and no grace key.
    pub fn new(psk: &str) -> Option<RotatingEnvelope> {
        Some(RotatingEnvelope {
            current: Envelope::new(psk)?,
            current_psk: psk.to_string(),
            previous: None,
            previous_psk: None,
            grace_until_unix: 0,
        })
    }

    /// Seal under the current key, always.
    pub fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>, SealError> {
        self.current.seal(plaintext)
    }

    /// Open under the current key, or — only while `now_unix` is inside the
    /// grace window — the outgoing one.
    pub fn open(&self, blob: &[u8], now_unix: i64) -> Result<Vec<u8>, OpenError> {
        if let Ok(pt) = self.current.open(blob) {
            return Ok(pt);
        }
        if let Some(prev) = &self.previous {
            if now_unix <= self.grace_until_unix {
                if let Ok(pt) = prev.open(blob) {
                    return Ok(pt);
                }
            }
        }
        Err(OpenError::AuthenticationFailed)
    }

    /// Switch to `new_psk`, keeping the outgoing key readable until
    /// `issued_at_unix + grace_seconds`.
    ///
    /// REPORTS WHETHER IT HAPPENED, which it did not before: an empty or
    /// otherwise unusable `new_psk` made `Envelope::new` return `None` and this
    /// function do nothing at all, silently, leaving the caller believing it had
    /// rotated. `open_rotation_notice` refuses an empty `new_psk` upstream so
    /// nothing reaches it today — which is exactly the kind of "unreachable"
    /// that stops being unreachable when a second caller appears.
    #[must_use = "a rotation that did not happen leaves the caller on the old key"]
    pub fn rotate(&mut self, new_psk: &str, issued_at_unix: i64, grace_seconds: i64) -> bool {
        let Some(next) = Envelope::new(new_psk) else {
            return false;
        };
        let old = std::mem::replace(&mut self.current, next);
        self.previous = Some(old);
        self.previous_psk = Some(std::mem::replace(
            &mut self.current_psk,
            new_psk.to_string(),
        ));
        self.grace_until_unix = issued_at_unix.saturating_add(grace_seconds);
        true
    }

    /// Drop the outgoing key once its window has closed. Safe to call
    /// repeatedly, which is how a ticker calls it.
    pub fn expire_grace(&mut self, now_unix: i64) {
        if self.previous.is_some() && now_unix > self.grace_until_unix {
            self.previous = None;
            // Wiped rather than dropped: a String's bytes outlive the String
            // unless they are overwritten, which is the same reason `Drop`
            // below wipes `current_psk`.
            if let Some(mut p) = self.previous_psk.take() {
                p.zeroize();
            }
        }
    }

    /// Whether an outgoing key is still being accepted at `now_unix`.
    pub fn in_grace(&self, now_unix: i64) -> bool {
        self.previous.is_some() && now_unix <= self.grace_until_unix
    }

    /// Whether `psk` is the key already in use.
    ///
    /// The receiver's idempotence check under re-broadcast: without it, every
    /// repeat of a notice would push the current key into the previous slot and
    /// eventually retire the only key that works.
    pub fn is_current(&self, psk: &str) -> bool {
        self.current_psk == psk
    }

    /// The keys a rotation notice should be tried against, current first.
    ///
    /// THE ORDER IS THE CONTRACT, not a convenience: `open_rotation_with_keys`
    /// returns the first that authenticates, and Go passes
    /// `[]string{cur, prev}` (pkg/protocol/protocol.go:526). The outgoing key is
    /// offered at all because a notice may have been sealed before this peer
    /// rotated, and refusing it would leave the peer one key behind for good.
    pub fn notice_keys(&self) -> Vec<&str> {
        match &self.previous_psk {
            Some(prev) => vec![self.current_psk.as_str(), prev.as_str()],
            None => vec![self.current_psk.as_str()],
        }
    }
}

impl Drop for RotatingEnvelope {
    fn drop(&mut self) {
        // The envelopes wipe their own keys; the PSK strings are wiped here
        // because a String's bytes are otherwise left in the allocator.
        self.current_psk.zeroize();
        if let Some(p) = self.previous_psk.as_mut() {
            p.zeroize();
        }
    }
}
