//! The per-stream ephemeral key agreement of `pkg/protocol/fs.go`: forward secrecy
//! for the direct stream.
//!
//! Both ends draw a fresh X25519 key for every stream, derive a ChaCha20-Poly1305
//! session key from the Diffie-Hellman secret, and throw the private keys away
//! with the stream. A later compromise of the PSK then cannot recover the secret
//! and so cannot read a recorded stream.
//!
//! The contract is `testdata/fs-vectors.json`, which Go emits. The file is
//! normative; the Go code and this prose are not. Both ephemeral private keys are
//! fixed in every transcript, because a key agreement is symmetric: two ends that
//! both swap the roles, both reverse the `info` order or both start the counter at
//! 1 agree with each other and with nothing else, so a round trip through this
//! module's own two halves proves nothing about the wire.
//!
//! # The frame
//!
//! ```text
//! [3]  magic = F5 'F' 'S'     0xF5 starts nothing else this mesh sends
//! [1]  version = 1
//! [1]  role: 0 initiator, 1 responder
//! [32] ephemeral X25519 public key
//! ```
//!
//! Parsing refuses, in this order: a frame shorter than 37 bytes, wrong magic, an
//! unsupported version, an all-zero public key (compared in constant time) -- and
//! then a frame LONGER than 37 bytes, which Go lets through (see below). Putting
//! that last keeps every refusal Go makes for Go's reason. The all-zero point is the cheap, universally
//! refused case and nothing more is attempted at parse: the other low-order points
//! pass it and are refused by the DH step, whose all-zero output is checked too
//! (Go's `curve25519.X25519` does the same). Only then is the role looked at.
//!
//! # TWO HKDF MODES IN ONE CRATE -- do not "fix" either into the other
//!
//! [`crate::keyderiv`] is HKDF **Expand only**: Go uses the argon2id output
//! directly as the pseudorandom key and `keyderiv` uses `Hkdf::from_prk`.
//!
//! The session key here is **full HKDF, Extract THEN Expand**
//! (`hkdf.New(sha256.New, dhSecret, salt, info)`): the DH secret is *input keying
//! material*, not uniform, so it goes through Extract under the salt, and
//! [`derive_session_key`] uses `Hkdf::new(Some(salt), secret)`. A port that carries
//! `keyderiv`'s habit across derives `expand_only_key_hex` in the vectors, a
//! plausible key that matches nothing; the reverse mistake in `keyderiv` is the
//! same failure the other way. The salt is `keyderiv::key32(psk, "fs-handshake")`,
//! so the PSK is mixed in as binding, not as authentication; `info` is
//! `"sync-mesh/fs-session/v1" || initiator_public || responder_public`, the
//! initiator FIRST on both sides.
//!
//! # What this does not authenticate, on purpose
//!
//! The exchange is unauthenticated by itself. The frames travel inside the PSK
//! envelope and the transport authenticates the peer; this module adds no
//! authentication step Go does not have, and a caller that sends the frames
//! outside the envelope has a handshake anyone can sit in the middle of. A
//! responder tells a legacy initiator by the ABSENCE of the magic ([`is_handshake`])
//! and treats the frame as an ordinary message; the reverse direction fails the
//! handshake and the caller falls back. Neither is this module's business.
//!
//! # The session
//!
//! The 12-byte nonce is never sent: `[direction][0 0 0][counter, 8 bytes,
//! big-endian]`, the initiator sealing under direction 0 and the responder under
//! 1, so the two directions cannot reuse a (key, nonce) pair. The counters start
//! at 0 and are strictly in order; a failed open does not advance the counter.
//!
//! # Where this is deliberately stricter than Go
//!
//! * A frame that is not exactly 37 bytes is refused. Go refuses only a shorter
//!   one and ignores trailing bytes, which are covered by nothing.
//! * A refused handshake emits nothing. Go's responder writes its own ephemeral
//!   public *before* computing the DH, so a low-order point makes it announce its
//!   key and then refuse; here a refusal is an `Err` that carries no frame.
//! * A counter that has reached 2^64 refuses to seal or open. Go's wraps and
//!   reuses message 0's nonce.
//!
//! The vectors' `frame_divergences`, `go_wrote_frame_hex` and `counter_divergence`
//! pin each.
//!
//! # Coarse in anything that leaves the process
//!
//! A [`Refusal`] knows locally why it refused ([`Refusal::cause`]) and says the
//! same thing in `Display` and `Debug` for every cause, as the knock does, so a
//! log line or a reply built from either cannot tell a prober which check it
//! passed.
//!
//! # No `Default`
//!
//! An ephemeral key or a session key that is "empty by default" is a key of zeros,
//! a silent fallback that anyone can reproduce. [`EphemeralSecret`], [`SessionKey`],
//! [`Initiating`] and [`FsSession`] have no `Default`, no `Clone` (a copied
//! ephemeral key outlives the stream it was meant to die with), and a `Debug` that
//! does not print the bytes.
//!
//! # What is wiped, and what that does and does not buy
//!
//! BEST EFFORT, NOT A GUARANTEE. The private key's own array
//! ([`EphemeralSecret`]) and the session key's own array ([`SessionKey`]) are
//! zeroed when they drop, and the AEAD wipes its copy of the key. A copy taken BY
//! VALUE is not: `x25519` takes the scalar as an array, so a stack copy of the
//! private key exists for the length of that call, and the DH secret, a moved
//! `SessionKey` and the PSK-derived salt held in [`Initiating`] are plain arrays
//! that Rust may copy or leave behind. The threat this narrows is a LATER key
//! compromise (the PSK, a long-term key) used against traffic that was recorded
//! earlier: the DH secret is not recoverable from what was on the wire. It does
//! not defend against someone who can already read this process's memory while
//! the stream is open or soon after, and nothing here claims to.
//!
//! ```compile_fail,E0599
//! # use core_rs::fs_handshake::EphemeralSecret;
//! let _ = EphemeralSecret::default();
//! ```
//!
//! ```compile_fail,E0599
//! # use core_rs::fs_handshake::SessionKey;
//! let _ = SessionKey::default();
//! ```
//!
//! ```compile_fail,E0599
//! # use core_rs::fs_handshake::FsSession;
//! let _ = FsSession::default();
//! ```
//!
//! ```compile_fail,E0599
//! # use core_rs::fs_handshake::EphemeralSecret;
//! let s = EphemeralSecret::from_bytes([1; 32]);
//! let _ = s.clone();
//! ```

use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use x25519_dalek::{x25519, X25519_BASEPOINT_BYTES};
use zeroize::Zeroize;

use crate::keyderiv::key32;

/// magic(3) | version(1) | role(1) | ephemeral public(32).
pub const HANDSHAKE_LEN: usize = 37;
pub const PUBLIC_KEY_LEN: usize = 32;
/// 0xF5 collides with nothing else this mesh sends, and the REASON is not the
/// one this line used to give.
///
/// It said "a wire Message starts with 0x01", which is true of the message and
/// false of what travels (review E-M3). With a PSK the shaper is on — always,
/// on every peer — so the first frame inside the envelope is the PADDED one,
/// and its byte 0 is the top byte of a four-byte big-endian length. MEASURED on
/// Hackepeter-2.local 2026-12-09: a bare marshalled Message begins `01`, a
/// shaped one begins `00`, and a 70 KB shaped one still begins `00` (the length
/// is 0x00011170). So the byte to be distinct from is `00`, not `01`.
///
/// THE CONCLUSION SURVIVES AND IS STRONGER FOR IT: 0xF5 differs from both, and
/// from every `type_to_byte` value, so a handshake frame cannot be mistaken for
/// either spelling of a message.
pub const MAGIC: [u8; 3] = [0xF5, b'F', b'S'];
pub const VERSION: u8 = 1;
pub const ROLE_INITIATOR: u8 = 0;
pub const ROLE_RESPONDER: u8 = 1;
/// The `keyderiv` label of the PSK-bound salt.
pub const SALT_LABEL: &str = "fs-handshake";
/// Binds the key to this protocol and version; the two publics follow it.
pub const INFO_LABEL: &str = "sync-mesh/fs-session/v1";
pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;

/// One stream's X25519 private key. There is no `Default` and no `Clone`, `Debug`
/// does not print it, and its own array is zeroed when it drops. Forward secrecy
/// rests on this key never being kept or reused, which is a property of the
/// callers; the zeroing is best effort (a copy taken by value, such as the one
/// `x25519` makes, is not wiped; see the module docs).
pub struct EphemeralSecret([u8; 32]);

impl EphemeralSecret {
    /// Draws 32 bytes from the OS entropy source. X25519 clamps the scalar.
    pub fn fresh() -> Result<EphemeralSecret, HandshakeError> {
        let mut b = [0u8; 32];
        getrandom::fill(&mut b).map_err(|_| HandshakeError::Entropy)?;
        Ok(EphemeralSecret(b))
    }

    /// From fixed bytes. This is how the vectors supply a key and it is not for
    /// production: a key that is chosen rather than drawn, or used for a second
    /// stream, is a stream that is not forward secret. [`initiate`] and
    /// [`respond`] draw their own. `tests/no_fixed_ephemeral.rs` scans `src/` and
    /// fails if production code calls this, `initiate_with` or `respond_with`.
    pub fn from_bytes(key: [u8; 32]) -> EphemeralSecret {
        EphemeralSecret(key)
    }

    fn public(&self) -> [u8; 32] {
        x25519(self.0, X25519_BASEPOINT_BYTES)
    }
}

impl Drop for EphemeralSecret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for EphemeralSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EphemeralSecret(..)")
    }
}

/// The per-stream ChaCha20-Poly1305 key. No `Default`, no `Clone`, no printing.
pub struct SessionKey([u8; KEY_LEN]);

impl SessionKey {
    /// The key bytes, for a vector to compare. Nothing else should want them.
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl Drop for SessionKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionKey(..)")
    }
}

/// Why a handshake frame was refused, for whoever runs the mesh. Never for anyone
/// else: see [`Refusal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusalCause {
    /// Not exactly [`HANDSHAKE_LEN`] bytes.
    Length,
    /// Does not start with [`MAGIC`].
    Magic,
    /// A version other than [`VERSION`].
    Version,
    /// An all-zero ephemeral public key.
    ZeroKey,
    /// A frame claiming the other side's role.
    Role,
    /// A public key whose Diffie-Hellman with ours is all zero.
    LowOrderPoint,
}

/// A handshake frame was refused. Every cause reads the same here.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Refusal {
    cause: RefusalCause,
}

impl Refusal {
    fn new(cause: RefusalCause) -> Refusal {
        Refusal { cause }
    }

    /// The reason, for a local, trusted decision only. Do not send it to a peer or
    /// write it where a peer or an observer can read it: telling a wrong version
    /// from a low-order key tells a prober which check it got past.
    pub fn cause(&self) -> RefusalCause {
        self.cause
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("forward-secrecy handshake refused")
    }
}

// By hand: the derived `Debug` prints the cause, and `unwrap_err()` or `{:?}` in
// a log line would carry it out of the process.
impl fmt::Debug for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Refusal")
    }
}

impl std::error::Error for Refusal {}

/// A handshake could not be made or completed.
#[derive(Debug)]
pub enum HandshakeError {
    /// The peer's frame was refused.
    Refused(Refusal),
    /// The OS entropy source failed. A key that was not drawn is not sent.
    Entropy,
}

impl From<Refusal> for HandshakeError {
    fn from(r: Refusal) -> Self {
        HandshakeError::Refused(r)
    }
}

impl fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HandshakeError::Refused(r) => r.fmt(f),
            HandshakeError::Entropy => f.write_str("no entropy for an ephemeral key"),
        }
    }
}

impl std::error::Error for HandshakeError {}

/// A session could not seal or open. Opaque on purpose: a bad tag, a wrong
/// counter and a wrong direction are the same refusal to anyone outside.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionError {
    /// The ciphertext did not open under the next expected nonce.
    Open,
    /// The counter has run out; the next nonce would repeat. Go wraps instead.
    Exhausted,
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SessionError::Open => "forward-secrecy frame did not open",
            SessionError::Exhausted => "forward-secrecy session counter exhausted",
        })
    }
}

impl std::error::Error for SessionError {}

/// `[direction][0 0 0][counter, big-endian]`. Direction is 0 for what the
/// initiator sends and 1 for what the responder sends.
pub fn nonce(direction: u8, counter: u64) -> [u8; NONCE_LEN] {
    let mut n = [0u8; NONCE_LEN];
    n[0] = direction;
    n[4..].copy_from_slice(&counter.to_be_bytes());
    n
}

/// A counter that knows when it has run out, rather than wrapping: a wrap reuses a
/// (key, nonce) pair, which ChaCha20-Poly1305 does not survive.
#[derive(Clone, Copy)]
struct Counter {
    next: u64,
    spent: bool,
}

impl Counter {
    fn new() -> Counter {
        Counter {
            next: 0,
            spent: false,
        }
    }

    fn current(&self) -> Result<u64, SessionError> {
        if self.spent {
            Err(SessionError::Exhausted)
        } else {
            Ok(self.next)
        }
    }

    fn advance(&mut self) {
        match self.next.checked_add(1) {
            Some(n) => self.next = n,
            None => self.spent = true,
        }
    }
}

/// The per-stream AEAD context. Sans-I/O: the caller frames the bytes.
pub struct FsSession {
    aead: ChaCha20Poly1305,
    send_dir: u8,
    recv_dir: u8,
    send: Counter,
    recv: Counter,
}

impl FsSession {
    fn new(key: &SessionKey, initiator: bool) -> FsSession {
        let (send_dir, recv_dir) = if initiator {
            (ROLE_INITIATOR, ROLE_RESPONDER)
        } else {
            (ROLE_RESPONDER, ROLE_INITIATOR)
        };
        FsSession {
            aead: ChaCha20Poly1305::new(Key::from_slice(&key.0)),
            send_dir,
            recv_dir,
            send: Counter::new(),
            recv: Counter::new(),
        }
    }

    /// Seals one outbound frame under this side's direction and the next counter.
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, SessionError> {
        let n = nonce(self.send_dir, self.send.current()?);
        let sealed = self
            .aead
            .encrypt(Nonce::from_slice(&n), plaintext)
            .map_err(|_| SessionError::Open)?;
        self.send.advance();
        Ok(sealed)
    }

    /// Opens one inbound frame under the PEER's direction and the next expected
    /// counter. A failure leaves the counter where it was, so one forged frame
    /// cannot desynchronise the stream.
    pub fn open(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, SessionError> {
        let n = nonce(self.recv_dir, self.recv.current()?);
        let plain = self
            .aead
            .decrypt(Nonce::from_slice(&n), ciphertext)
            .map_err(|_| SessionError::Open)?;
        self.recv.advance();
        Ok(plain)
    }
}

impl fmt::Debug for FsSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FsSession(..)")
    }
}

/// Whether an opened frame carries the handshake magic, i.e. whether the
/// responder should run [`respond`] on it or treat it as an ordinary message.
///
/// Only the prefix is looked at, as in Go: a frame that has the magic and is too
/// short is a failed handshake, not a legacy message, and falling back to the
/// message parser for it would let a truncated handshake be read as something
/// else.
pub fn is_handshake(data: &[u8]) -> bool {
    data.len() >= MAGIC.len() && data[..MAGIC.len()] == MAGIC
}

fn marshal(role: u8, public: &[u8; 32]) -> [u8; HANDSHAKE_LEN] {
    let mut f = [0u8; HANDSHAKE_LEN];
    f[..3].copy_from_slice(&MAGIC);
    f[3] = VERSION;
    f[4] = role;
    f[5..].copy_from_slice(public);
    f
}

/// Too short, magic, version, all-zero key, in that order, then too long (which
/// Go does not check); the role is the caller's.
fn parse(data: &[u8]) -> Result<(u8, [u8; 32]), Refusal> {
    if data.len() < HANDSHAKE_LEN {
        return Err(Refusal::new(RefusalCause::Length));
    }
    if !is_handshake(data) {
        return Err(Refusal::new(RefusalCause::Magic));
    }
    if data[3] != VERSION {
        return Err(Refusal::new(RefusalCause::Version));
    }
    let mut public = [0u8; 32];
    public.copy_from_slice(&data[5..HANDSHAKE_LEN]);
    if bool::from(public.ct_eq(&[0u8; 32])) {
        return Err(Refusal::new(RefusalCause::ZeroKey));
    }
    // Last, so that everything Go refuses is refused for Go's reason; this is the
    // one thing checked that Go does not.
    if data.len() > HANDSHAKE_LEN {
        return Err(Refusal::new(RefusalCause::Length));
    }
    Ok((data[4], public))
}

/// X25519, refusing the all-zero output a low-order peer key forces, as Go's
/// `curve25519.X25519` does. Without this a peer that sends `u = 1` fixes the
/// "secret" at a constant everybody knows.
fn diffie_hellman(own: &EphemeralSecret, peer: &[u8; 32]) -> Result<[u8; 32], Refusal> {
    let shared = x25519(own.0, *peer);
    if bool::from(shared.ct_eq(&[0u8; 32])) {
        return Err(Refusal::new(RefusalCause::LowOrderPoint));
    }
    Ok(shared)
}

/// The session key: `HKDF-SHA256(secret = dh_secret, salt = key32(psk,
/// "fs-handshake"), info = label || initiator_public || responder_public)`.
///
/// This is FULL HKDF, Extract then Expand. `keyderiv` is Expand only and
/// deliberately so; see the module docs before changing either.
pub fn derive_session_key(
    psk: &str,
    dh_secret: &[u8; 32],
    initiator_public: &[u8; 32],
    responder_public: &[u8; 32],
) -> SessionKey {
    derive_with_salt(
        &key32(psk, SALT_LABEL),
        dh_secret,
        initiator_public,
        responder_public,
    )
}

fn derive_with_salt(
    salt: &[u8; 32],
    dh_secret: &[u8; 32],
    initiator_public: &[u8; 32],
    responder_public: &[u8; 32],
) -> SessionKey {
    let mut info = Vec::with_capacity(INFO_LABEL.len() + 2 * PUBLIC_KEY_LEN);
    info.extend_from_slice(INFO_LABEL.as_bytes());
    info.extend_from_slice(initiator_public);
    info.extend_from_slice(responder_public);
    // Hkdf::new, NOT from_prk: this runs Extract, which keyderiv never does.
    let hk = Hkdf::<Sha256>::new(Some(salt), dh_secret);
    let mut key = SessionKey([0u8; KEY_LEN]);
    hk.expand(&info, &mut key.0)
        .expect("32 bytes is within HKDF's output limit");
    key
}

/// The initiator after it has sent its frame and before the answer has come.
/// Holds the private key, which dies when this is completed or dropped.
pub struct Initiating {
    secret: EphemeralSecret,
    public: [u8; 32],
    salt: [u8; 32],
}

impl fmt::Debug for Initiating {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Initiating(..)")
    }
}

impl Initiating {
    /// Finishes with the responder's answer: parse it, refuse the wrong role, do
    /// the DH and derive the key. The answer must be exactly one frame.
    pub fn complete(self, response: &[u8]) -> Result<FsSession, Refusal> {
        let (role, responder_public) = parse(response)?;
        if role != ROLE_RESPONDER {
            return Err(Refusal::new(RefusalCause::Role));
        }
        let mut shared = diffie_hellman(&self.secret, &responder_public)?;
        let key = derive_with_salt(&self.salt, &shared, &self.public, &responder_public);
        shared.zeroize();
        Ok(FsSession::new(&key, true))
    }
}

/// Starts a handshake as the initiator with a fresh ephemeral key. Returns the
/// state to complete with the answer and the frame to send (inside the PSK
/// envelope).
pub fn initiate(psk: &str) -> Result<(Initiating, [u8; HANDSHAKE_LEN]), HandshakeError> {
    Ok(initiate_with(psk, EphemeralSecret::fresh()?))
}

/// [`initiate`] with the ephemeral key supplied, for the vectors ONLY: production
/// code must not call it (`tests/no_fixed_ephemeral.rs` fails if it does).
pub fn initiate_with(psk: &str, secret: EphemeralSecret) -> (Initiating, [u8; HANDSHAKE_LEN]) {
    let public = secret.public();
    let frame = marshal(ROLE_INITIATOR, &public);
    let salt = key32(psk, SALT_LABEL);
    (
        Initiating {
            secret,
            public,
            salt,
        },
        frame,
    )
}

/// Answers an initiator's first frame, already opened from the PSK envelope, with
/// a fresh ephemeral key. Returns the session and the frame to send back. A frame
/// that is not a handshake is refused here (cause `Magic`); the caller routes by
/// [`is_handshake`] first and treats a non-handshake as an ordinary message.
///
/// The key is drawn only after the frame has parsed and its role been checked,
/// and a refusal returns no frame at all.
pub fn respond(
    psk: &str,
    first_frame: &[u8],
) -> Result<(FsSession, [u8; HANDSHAKE_LEN]), HandshakeError> {
    let initiator_public = checked_first_frame(first_frame)?;
    let secret = EphemeralSecret::fresh()?;
    Ok(finish_response(psk, &initiator_public, secret)?)
}

/// [`respond`] with the ephemeral key supplied, for the vectors ONLY: production
/// code must not call it (`tests/no_fixed_ephemeral.rs` fails if it does).
pub fn respond_with(
    psk: &str,
    first_frame: &[u8],
    secret: EphemeralSecret,
) -> Result<(FsSession, [u8; HANDSHAKE_LEN]), Refusal> {
    let initiator_public = checked_first_frame(first_frame)?;
    finish_response(psk, &initiator_public, secret)
}

fn checked_first_frame(first_frame: &[u8]) -> Result<[u8; 32], Refusal> {
    let (role, initiator_public) = parse(first_frame)?;
    if role != ROLE_INITIATOR {
        return Err(Refusal::new(RefusalCause::Role));
    }
    Ok(initiator_public)
}

fn finish_response(
    psk: &str,
    initiator_public: &[u8; 32],
    secret: EphemeralSecret,
) -> Result<(FsSession, [u8; HANDSHAKE_LEN]), Refusal> {
    let public = secret.public();
    let mut shared = diffie_hellman(&secret, initiator_public)?;
    let key = derive_session_key(psk, &shared, initiator_public, &public);
    shared.zeroize();
    Ok((
        FsSession::new(&key, false),
        marshal(ROLE_RESPONDER, &public),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (FsSession, FsSession) {
        let key = SessionKey([7u8; KEY_LEN]);
        (FsSession::new(&key, true), FsSession::new(&key, false))
    }

    /// Go's counter wraps at 2^64 and reuses message 0's nonce (the vectors'
    /// `counter_divergence`). This side seals the last counter, then refuses.
    #[test]
    fn a_spent_send_counter_refuses_instead_of_repeating_a_nonce() {
        let (mut init, mut resp) = pair();
        init.send.next = u64::MAX;
        resp.recv.next = u64::MAX;

        let last = init.seal(b"last").unwrap();
        assert_eq!(resp.open(&last).unwrap(), b"last");

        assert_eq!(init.seal(b"again"), Err(SessionError::Exhausted));
        assert_eq!(
            resp.open(&last),
            Err(SessionError::Exhausted),
            "a receiver at the end of its counter must not wrap to 0 and accept message 0"
        );
    }
}
