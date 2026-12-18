//! Is this instruction authentic, is it fresh, and has it been seen before?
//!
//! This is the one thing that separates a mesh core from a beacon. A core that
//! forwards and answers but cannot tell an operator's instruction from anyone
//! else's is a relay for whoever speaks to it, and a core that checks the
//! signature but not the id accepts the same captured instruction forever. The
//! two halves therefore ship together, in [`verify`].
//!
//! The contract is the Go side's `Message.SignableContent`, `VerifySignature`,
//! `isExpiredAt` and `replayGuard` (`pkg/protocol`), checked against
//! `testdata/signed-vectors.json`, which Go emits. The file is normative; the Go
//! code is not read. What the file does NOT pin is the order of the three
//! checks, and that is the one place this module is deliberately not a port.
//!
//! # Verify first, record only what verified
//!
//! Go records a message id in its replay guard *before* it checks the signature.
//! An unauthenticated sender can then (a) send junk under an id it has seen in
//! flight, so the genuine instruction arrives second and is dropped as a
//! duplicate, and (b) send enough distinct ids to push a genuine, still-fresh id
//! out of the guard and replay it. [`verify`] checks the signature first and
//! records an id only after the message proved genuine, so only the operator can
//! occupy the guard. The cost is a signature check per refused message, which is
//! the right place for the cost to fall.
//!
//! # Coarse in anything that leaves the process
//!
//! A [`Refusal`] knows locally why it refused ([`Refusal::cause`]), because an
//! unsigned instruction, a wrongly signed one and a replayed one are different
//! facts for whoever runs the mesh. Its `Display` and `Debug` say the same thing
//! for all of them, so a log line or a wire response built from either cannot
//! tell an observer which check failed. This is the same rule `pkg/capmod`'s
//! `ErrSealOpen` and `pkg/command`'s cause tokens follow.
//!
//! # No `Default`
//!
//! [`OperatorKey`] has no `Default` and no way to be empty: a core with no
//! operator key must not exist, and a verifier that "works" without one would
//! accept everything or nothing silently.

use crate::corecfg::{decode_std_like_go, Config};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use std::collections::HashMap;
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

/// `maxMessageAge`: how far a timestamp may be from the clock, in EITHER direction.
pub const MAX_MESSAGE_AGE_SECS: i64 = 5 * 60;
/// How long the replay guard holds an id. It is the freshness window on purpose:
/// an id older than that is already refused as stale, and an id held for less
/// than that could be replayed while still fresh.
pub const DEDUP_TTL_SECS: i64 = MAX_MESSAGE_AGE_SECS;
/// `dedupCacheSize`: a memory cap for flood conditions only, not a normal bound.
pub const DEDUP_MAX_SIZE: usize = 4096;
/// How often the guard sweeps expired ids (lazily, on insert).
pub const PURGE_EVERY_SECS: i64 = 30;

const NANOS: i128 = 1_000_000_000;

/// The system clock reads before 1970.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockBeforeEpoch;

impl fmt::Display for ClockBeforeEpoch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the system clock reads before 1970")
    }
}

impl std::error::Error for ClockBeforeEpoch {}

/// A wall-clock instant as Go's `time.Time` is used here: whole seconds since
/// the epoch plus a sub-second part. The sub-second part matters. Expiry is
/// computed from whole seconds, but the freshness window and the purge interval
/// compare full-precision differences, and a port that truncates the clock moves
/// both boundaries. Passing the instant in (rather than reading a clock) is what
/// lets a fixed vector be replayed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnixInstant {
    secs: i64,
    nanos: u32,
}

impl UnixInstant {
    /// `None` when `nanos` is not a sub-second part.
    pub fn new(secs: i64, nanos: u32) -> Option<UnixInstant> {
        (nanos < 1_000_000_000).then_some(UnixInstant { secs, nanos })
    }

    /// The system clock, or an error if it reads before 1970.
    ///
    /// A clock before 1970 has lost its time and there is no instant to measure
    /// against. It used to read as the epoch itself, on the reasoning that every
    /// real timestamp is then "too far in the future"; that holds for one from
    /// this decade and fails for one dated within a window of 0, which is the
    /// message a holder of a key would mint. So it yields no instant at all, and
    /// a caller has to decide what to do without a clock rather than being handed
    /// one that is wrong in exactly the dangerous way.
    pub fn now() -> Result<UnixInstant, ClockBeforeEpoch> {
        UnixInstant::from_system_time(SystemTime::now())
    }

    /// An instant from a `SystemTime`, separate from [`UnixInstant::now`] so the
    /// refusal can be tried with a time before 1970, which no test can make the
    /// real clock say.
    pub fn from_system_time(t: SystemTime) -> Result<UnixInstant, ClockBeforeEpoch> {
        match t.duration_since(UNIX_EPOCH) {
            Ok(d) => Ok(UnixInstant {
                secs: i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
                nanos: d.subsec_nanos(),
            }),
            Err(_) => Err(ClockBeforeEpoch),
        }
    }

    /// The whole-second part, floored: Go's `Time.Unix()`.
    pub fn unix_secs(self) -> i64 {
        self.secs
    }

    pub(crate) fn total_nanos(self) -> i128 {
        i128::from(self.secs) * NANOS + i128::from(self.nanos)
    }
}

/// Whether `timestamp` is outside the freshness window around `now`.
///
/// The window is symmetric and closed: exactly [`MAX_MESSAGE_AGE_SECS`] either
/// way is still fresh. Too far in the future is refused as firmly as too far in
/// the past, otherwise a signed instruction could be pre-dated and held until it
/// is useful. Computed in 128 bits so no `i64` timestamp can wrap into the window.
pub fn is_expired(timestamp: i64, now: UnixInstant) -> bool {
    let age = now.total_nanos() - i128::from(timestamp) * NANOS;
    let window = i128::from(MAX_MESSAGE_AGE_SECS) * NANOS;
    age > window || age < -window
}

/// The ids already seen, for as long as they could still be replayed.
///
/// Eviction is by AGE: an id is held for exactly [`DEDUP_TTL_SECS`], so a flood
/// of distinct messages cannot push out an id young enough to be replayed. The
/// size cap is a memory guard for sustained floods only. When it is exceeded the
/// surplus is dropped and counted ([`SeenNonces::fresh_evictions`]), never
/// silently, because dropping a fresh id is the one residual replay risk.
///
/// Which fresh ids are dropped is not part of the contract (Go drops in
/// map-iteration order). This guard drops the ones that expire soonest, since
/// they are the ones that stop being replayable first, and breaks ties by id so
/// the choice is reproducible.
///
/// In memory only, as in Go: a restart empties it, and an instruction captured
/// within [`MAX_MESSAGE_AGE_SECS`] of a restart can be replayed once.
///
/// No `Default`: [`SeenNonces::new`] is the only way to start one, so there is
/// no `unwrap_or_default()` that quietly hands a caller an empty guard.
///
/// ```
/// # use core_rs::command_verify::SeenNonces;
/// assert!(SeenNonces::new().is_empty());
/// ```
///
/// ```compile_fail,E0599
/// # use core_rs::command_verify::SeenNonces;
/// let _ = SeenNonces::default();
/// ```
#[derive(Debug)]
pub struct SeenNonces {
    /// id -> unix second at which the entry stops counting (insert + ttl).
    seen: HashMap<Vec<u8>, i64>,
    last_purge: Option<i128>,
    fresh_evictions: u64,
}

impl SeenNonces {
    // Empty is the only state a guard starts in and there is nothing to load or
    // fail at, but see the type docs: no `Default`, so no `unwrap_or_default()`.
    #[allow(clippy::new_without_default)]
    pub fn new() -> SeenNonces {
        SeenNonces {
            seen: HashMap::new(),
            last_purge: None,
            fresh_evictions: 0,
        }
    }

    /// Records `id` and reports whether it was already held and still inside its
    /// ttl. A repeat does not extend the entry: a replayer cannot keep a dead id
    /// alive by repeating it.
    ///
    /// This is the Go guard exactly, which is what the vectors pin. [`verify`]
    /// does not call it directly; see [`SeenNonces::record`].
    pub fn seen_before(&mut self, id: &[u8], now: UnixInstant) -> bool {
        self.record(id, now, i64::MIN)
    }

    /// [`SeenNonces::seen_before`], holding the id until at least `hold_until`
    /// (a unix second) as well.
    ///
    /// Go holds an id for a ttl counted from RECEIPT, but a message stays fresh
    /// for a window counted from its TIMESTAMP, and the window is open on both
    /// sides. Whenever the operator's clock is ahead of this one, or a message is
    /// delayed in the other direction, the id is released while the message can
    /// still pass the freshness check, and a captured instruction can be replayed
    /// for as long as the two differ (the skew, up to the whole window; and for
    /// one second even with no skew, at exactly `timestamp + window`, where the
    /// guard has let go and the closed window has not). [`verify`] therefore holds
    /// an id until the message can no longer be fresh. For a message that arrives
    /// on time this is the same as the Go ttl, so the cost is memory only for
    /// future-dated messages, and at most twice the Go figure.
    fn record(&mut self, id: &[u8], now: UnixInstant, hold_until: i64) -> bool {
        if self.seen.get(id).is_some_and(|&exp| exp > now.secs) {
            return true;
        }

        let now_nanos = now.total_nanos();
        let due = match self.last_purge {
            None => true,
            Some(last) => now_nanos - last >= i128::from(PURGE_EVERY_SECS) * NANOS,
        };
        if due || self.seen.len() > DEDUP_MAX_SIZE {
            self.purge(now.secs);
            self.last_purge = Some(now_nanos);
        }

        let exp = now.secs.saturating_add(DEDUP_TTL_SECS).max(hold_until);
        self.seen.insert(id.to_vec(), exp);
        false
    }

    fn purge(&mut self, now_secs: i64) {
        self.seen.retain(|_, exp| *exp > now_secs);
        if self.seen.len() > DEDUP_MAX_SIZE {
            let over = self.seen.len() - DEDUP_MAX_SIZE;
            let mut by_expiry: Vec<(i64, Vec<u8>)> = self
                .seen
                .iter()
                .map(|(id, exp)| (*exp, id.clone()))
                .collect();
            by_expiry.sort_unstable();
            for (_, id) in by_expiry.into_iter().take(over) {
                self.seen.remove(&id);
            }
            self.fresh_evictions += over as u64;
        }
    }

    /// How many ids are held, expired-but-not-yet-swept ones included.
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    /// How many still-fresh ids the size cap has forced out. Non-zero means the
    /// replay window was widened by a flood, and a caller should say so.
    pub fn fresh_evictions(&self) -> u64 {
        self.fresh_evictions
    }
}

/// The operator's Ed25519 public key: the only trust root for instructions.
///
/// Go can hold several (comma-separated at build time); the Rust core's
/// configuration carries exactly one, and `Config` refuses anything else, so this
/// holds one.
///
/// No `Default`, so a failure to build the key cannot be turned into one:
///
/// ```
/// # use core_rs::command_verify::OperatorKey;
/// // What a caller is allowed to do with a bad key: handle it.
/// assert!(OperatorKey::from_b64("").is_err());
/// ```
///
/// ```compile_fail,E0599
/// # use core_rs::command_verify::OperatorKey;
/// // The same failure, turned into a key that verifies nothing. Must not compile.
/// let _ = OperatorKey::from_b64("").unwrap_or_default();
/// ```
#[derive(Debug, Clone)]
pub struct OperatorKey(VerifyingKey);

/// Why a key could not be built. A core must not start on any of these: each is
/// a key that would verify nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyError {
    NotBase64,
    WrongLength,
    NotAPublicKey,
}

impl fmt::Display for KeyError {
    // The value is never echoed: an operator who pasted a secret into the wrong
    // field does not want it in a log.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            KeyError::NotBase64 => "the operator public key is not valid base64",
            KeyError::WrongLength => "the operator public key is not 32 bytes",
            KeyError::NotAPublicKey => "the operator public key is not a valid Ed25519 point",
        })
    }
}

impl std::error::Error for KeyError {}

impl OperatorKey {
    /// From the base64 text Go bakes (`signing.AddOperatorKey`): surrounding
    /// whitespace trimmed, standard alphabet, padded.
    pub fn from_b64(text: &str) -> Result<OperatorKey, KeyError> {
        let raw = decode_std_like_go(text.trim().as_bytes()).map_err(|_| KeyError::NotBase64)?;
        let raw: [u8; 32] = raw.try_into().map_err(|_| KeyError::WrongLength)?;
        VerifyingKey::from_bytes(&raw)
            .map(OperatorKey)
            .map_err(|_| KeyError::NotAPublicKey)
    }

    /// From the key in the core's own configuration, which is where the trust
    /// root comes from at runtime.
    pub fn from_config(config: &Config) -> Result<OperatorKey, KeyError> {
        OperatorKey::from_b64(&config.public_key_b64)
    }

    /// Verify a base64 signature over ARBITRARY bytes, the way Go's
    /// `signing.Verify` does.
    ///
    /// Separate from [`signature_valid`], which covers a mesh message's signed
    /// FIELDS. This one is for a payload that is signed whole: a replacement
    /// binary (`morph`). No prefix, no domain separator, no hashing by the
    /// caller — Ed25519 directly over the bytes, because that is what the
    /// operator's tool signs.
    ///
    /// A signature that does not decode is the same answer as one that does not
    /// verify: distinguishing them would tell a prober which half failed.
    pub fn verify_bytes(&self, message: &[u8], signature_b64: &str) -> bool {
        let Ok(raw) = decode_std_like_go(signature_b64.as_bytes()) else {
            return false;
        };
        let Ok(sig) = Signature::from_slice(&raw) else {
            return false;
        };
        self.0.verify(message, &sig).is_ok()
    }
}

/// The parts of an inbound message this module reads.
///
/// `visited` is not here, and neither is the TTL: they change at every hop and
/// are not signed. Everything is bytes, as on the Go wire (`[]byte(m.Payload)`),
/// not text: the signature covers the bytes, and a port that insisted on UTF-8
/// would refuse a message Go accepts. `signature` is the base64 text exactly as
/// it travelled.
#[derive(Debug, Clone, Copy)]
pub struct Message<'a> {
    pub msg_type: &'a [u8],
    pub id: &'a [u8],
    pub cmd_id: &'a [u8],
    pub source: &'a [u8],
    pub target: &'a [u8],
    pub payload: &'a [u8],
    pub timestamp: i64,
    pub signature: &'a [u8],
}

/// `type|id|cmd_id|source|target|payload|timestamp`, the bytes that are signed.
///
/// `id` and `cmd_id` are covered on purpose: the receiver suppresses duplicates
/// by `id`, so an unsigned `id` would let a captured instruction be re-labelled
/// and pass as new. `visited` and `signature` are excluded because they change
/// legitimately in transit; signing them would invalidate every relayed message.
pub fn signable_bytes(msg: &Message<'_>) -> Vec<u8> {
    let ts = msg.timestamp.to_string();
    let parts: [&[u8]; 7] = [
        msg.msg_type,
        msg.id,
        msg.cmd_id,
        msg.source,
        msg.target,
        msg.payload,
        ts.as_bytes(),
    ];
    let mut out = Vec::with_capacity(parts.iter().map(|p| p.len() + 1).sum());
    for (i, part) in parts.iter().enumerate() {
        if i > 0 {
            out.push(b'|');
        }
        out.extend_from_slice(part);
    }
    out
}

/// Whether the signature is a valid Ed25519 signature by the operator key over
/// [`signable_bytes`]. An empty signature decodes to no bytes and fails the length
/// check, so it is `false` before any cryptography runs; [`verify`] additionally
/// tells it apart from a wrong one.
///
/// This is one of three checks, not an authorisation: it says nothing about
/// freshness or replay. Use [`verify`].
pub fn signature_valid(key: &OperatorKey, msg: &Message<'_>) -> bool {
    let Ok(raw) = decode_std_like_go(msg.signature) else {
        return false;
    };
    let Ok(sig) = Signature::from_slice(&raw) else {
        return false;
    };
    key.0.verify(&signable_bytes(msg), &sig).is_ok()
}

/// What a refusal was, for whoever runs the mesh. Never for anyone else: see
/// [`Refusal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cause {
    /// No signature at all.
    Unsigned,
    /// Timestamp outside the freshness window, in either direction.
    Stale,
    /// A signature that does not verify under the operator key.
    BadSignature,
    /// A genuine, fresh instruction whose id was already seen.
    Replayed,
}

/// An instruction was refused. Every cause reads the same here.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Refusal {
    cause: Cause,
}

impl Refusal {
    /// The reason, for a local, trusted decision only. Do not send it to a peer
    /// or write it anywhere a peer or an observer can read: telling a missing
    /// signature from a wrong one tells a prober which half it got right.
    pub fn cause(&self) -> Cause {
        self.cause
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("instruction refused")
    }
}

// Written by hand: the derived `Debug` prints the variant, which is the cause,
// and `unwrap_err()` or `{:?}` in a log line would carry it out of the process.
impl fmt::Debug for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Refusal")
    }
}

impl std::error::Error for Refusal {}

/// Accepts an instruction only if it is signed by the operator, fresh, and new.
///
/// Order: unsigned, stale, signature, replay. The first two are free and touch
/// nothing; the id is recorded only after the signature has verified, so a
/// forged message can neither burn a genuine id nor push one out of the guard.
/// Acceptance records the id, so the same bytes presented again are refused, for
/// as long as they could still pass the freshness check (see
/// [`SeenNonces::record`]).
pub fn verify(
    key: &OperatorKey,
    seen: &mut SeenNonces,
    msg: &Message<'_>,
    now: UnixInstant,
) -> Result<(), Refusal> {
    let refuse = |cause| Err(Refusal { cause });
    if msg.signature.is_empty() {
        return refuse(Cause::Unsigned);
    }
    if is_expired(msg.timestamp, now) {
        return refuse(Cause::Stale);
    }
    if !signature_valid(key, msg) {
        return refuse(Cause::BadSignature);
    }
    // The first whole second at which the message can no longer be fresh.
    let stale_from = msg.timestamp.saturating_add(MAX_MESSAGE_AGE_SECS + 1);
    if seen.record(msg.id, now, stale_from) {
        return refuse(Cause::Replayed);
    }
    Ok(())
}
