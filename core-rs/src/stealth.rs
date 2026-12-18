//! The two things a network profile can demand of a peer on the wire: the
//! 56-byte gate frame (`--gatekeeper`) and the AES-CTR stream (`--obfs`).
//!
//! A Rust peer without them cannot finish a connection on such a profile at all,
//! and it does not fail loudly: a gatekeeper listener hands a dialer that sent no
//! knock to its cover website, so the dial ends as a timeout with nothing naming
//! why. That is also why `pkg/buildreq` refuses to offer a Rust core for a profile
//! this module could not serve.
//!
//! The contract is the Go side's `pkg/stealth` (`knock.go`, `obfs.go`), checked
//! against `testdata/knock-vectors.json`, which Go emits. The file is normative;
//! the Go code is not read. In Go, both sit INSIDE the finished TLS session: the
//! knock is the first thing the client sends, and the obfs IV exchange follows it.
//! This module is sans-I/O and does not say so; the caller that owns the socket
//! must.
//!
//! # The gate frame
//!
//! ```text
//! [8]  timestamp, unix seconds, big-endian
//! [16] nonce, random, fresh per frame
//! [32] HMAC-SHA256(key = knock key, message = timestamp || nonce)
//! ```
//!
//! [`knock_frame`] builds one from a timestamp and nonce so the bytes can be
//! pinned; [`fresh_knock_frame`] reads the clock and the OS entropy source.
//! [`verify_knock`] is the other end: fresh, authentic, and not seen before.
//!
//! # Verify first, record only what verified
//!
//! The nonce is recorded only after the MAC has checked out, as Go does. A cache
//! that remembered a nonce first would let anyone who saw one in flight send junk
//! under it and make the genuine knock arrive second and be refused as a replay.
//!
//! # Where this deliberately holds a nonce longer than Go
//!
//! Go forgets a nonce two windows after RECEIPT. A frame stays fresh for a window
//! after its TIMESTAMP, and the window is open on both sides, so for a frame dated
//! ahead of the verifier's clock the cache lets go while the frame can still pass
//! the freshness check, and the same bytes are accepted a second time for up to a
//! second. [`verify_knock`] therefore also holds a nonce until the first second at
//! which its frame can no longer be fresh. [`KnockReplayCache::witness`] is the Go
//! cache exactly, because the vectors pin it; it is not what the verifier uses.
//! The file's `knock_divergences` section pins both sides of this.
//!
//! # Coarse in anything that leaves the process
//!
//! A [`KnockRefusal`] knows locally why it refused ([`KnockRefusal::cause`]), and
//! says the same thing in `Display` and `Debug` for every cause, so a log line or
//! a reply built from either cannot tell a prober which check it passed. What a
//! listener should DO with a refused connection (Go hands it to a cover website,
//! with the bytes already read put back in front, after a 50-200ms random delay)
//! is not ported: refusing by closing is distinguishable from a web server.
//!
//! # No `Default`
//!
//! A key or a replay cache that is "empty by default" is a silent fallback: a
//! verifier with no cache accepts every replay, and a key of zeros authenticates
//! whoever knows that. [`KnockKey`], [`ObfsKey`] and [`KnockReplayCache`] have no
//! `Default`, and Go's "a nil cache disables replay protection" is not ported.
//!
//! ```
//! # use core_rs::stealth::KnockReplayCache;
//! assert!(KnockReplayCache::new().is_empty());
//! ```
//!
//! ```compile_fail,E0599
//! # use core_rs::stealth::KnockReplayCache;
//! let _ = KnockReplayCache::default();
//! ```
//!
//! ```compile_fail,E0599
//! # use core_rs::stealth::KnockKey;
//! let _ = KnockKey::default();
//! ```
//!
//! ```compile_fail,E0599
//! # use core_rs::stealth::ObfsKey;
//! let _ = ObfsKey::default();
//! ```
//!
//! # The obfuscation stream
//!
//! AES-256-CTR with a 16-byte IV, ONE IV PER DIRECTION so the two keystreams never
//! collide. The client sends its IV first and then reads the server's. The client's
//! own IV keys what the client WRITES and the server's keys what it READS; the
//! server is the mirror image. Getting that backwards gives a connection that
//! encrypts without complaint and decrypts garbage, which a round trip that wraps
//! both ends with the same code cannot show, so [`obfs_stream`] takes the two IVs
//! by the roles Go names them and the vectors pin the bytes each side puts on the
//! wire.
//!
//! The server must not speak before the client's IV has arrived: a listener that
//! sends 16 random-looking bytes to anyone who connects is a different thing from
//! one that stays silent. That ordering is the caller's.
//!
//! The 128-bit big-endian counter starts at the IV and wraps at 2^128, as Go's
//! does; the vectors include an all-ones IV.
//!
//! # What this refuses that Go accepts
//!
//! A server IV equal to the client's puts both directions on one keystream, so
//! anyone recording the wire XORs the two streams and gets the XOR of the
//! plaintexts. Honest peers draw 128 random bits and never collide; a middle-box
//! that reflects the client's IV forces it. [`obfs_stream`] refuses.

use crate::command_verify::UnixInstant;
use crate::keyderiv::key32;
use aes::Aes256;
use ctr::cipher::{KeyIvInit, StreamCipher};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::collections::HashMap;
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

pub const KNOCK_TIMESTAMP_LEN: usize = 8;
pub const KNOCK_NONCE_LEN: usize = 16;
pub const KNOCK_MAC_LEN: usize = 32;
/// `KnockSize`.
pub const KNOCK_SIZE: usize = KNOCK_TIMESTAMP_LEN + KNOCK_NONCE_LEN + KNOCK_MAC_LEN;
/// `KnockWindow`: how far a timestamp may be from the clock, in EITHER direction.
pub const KNOCK_WINDOW_SECS: i64 = 30;
/// `KnockTimeout`: how long a listener waits for a knock after the TLS handshake.
/// Not enforced here (there is no I/O); listed so the caller has one number.
pub const KNOCK_TIMEOUT_SECS: u64 = 3;
/// A nonce is held for this many windows after receipt (and see
/// [`verify_knock`] for the further hold Go does not make).
pub const REPLAY_RETENTION_WINDOWS: i64 = 2;
/// `obfsIVSize`: the AES block size.
pub const OBFS_IV_SIZE: usize = 16;
/// `obfsTimeout`: not enforced here, listed for the caller.
pub const OBFS_HANDSHAKE_TIMEOUT_SECS: u64 = 5;

const NANOS: i128 = 1_000_000_000;

type HmacSha256 = Hmac<Sha256>;

/// The key the gate frame's MAC is made under: `keyderiv.Key32(psk, "knock")`.
///
/// Its `Debug` does not print the bytes, and there is no `Default` (see the
/// module docs).
#[derive(Clone)]
pub struct KnockKey([u8; 32]);

impl KnockKey {
    /// Derived from the PSK through the shared key schedule.
    pub fn from_psk(psk: &str) -> KnockKey {
        KnockKey(key32(psk, "knock"))
    }

    /// From an already-derived key. This is how the vectors supply one.
    pub fn from_bytes(key: [u8; 32]) -> KnockKey {
        KnockKey(key)
    }

    fn mac(&self) -> HmacSha256 {
        HmacSha256::new_from_slice(&self.0).expect("HMAC accepts a key of any length")
    }
}

impl fmt::Debug for KnockKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KnockKey(..)")
    }
}

/// Why a frame or an IV could not be made from the system. Both are reasons to
/// send nothing: a frame stamped with the epoch or with a predictable nonce is a
/// frame a gatekeeper refuses or an observer can replay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FreshError {
    /// The clock is before 1970.
    Clock,
    /// The OS had no randomness to give.
    Entropy,
}

impl fmt::Display for FreshError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            FreshError::Clock => "the system clock is before 1970",
            FreshError::Entropy => "the system has no entropy to give",
        })
    }
}

impl std::error::Error for FreshError {}

/// The 56 bytes for a given key, timestamp and nonce. Pure, so the bytes can be
/// pinned; see [`fresh_knock_frame`] for one that is sent.
pub fn knock_frame(
    key: &KnockKey,
    timestamp: u64,
    nonce: &[u8; KNOCK_NONCE_LEN],
) -> [u8; KNOCK_SIZE] {
    let mut frame = [0u8; KNOCK_SIZE];
    frame[..KNOCK_TIMESTAMP_LEN].copy_from_slice(&timestamp.to_be_bytes());
    frame[KNOCK_TIMESTAMP_LEN..KNOCK_TIMESTAMP_LEN + KNOCK_NONCE_LEN].copy_from_slice(nonce);
    let mut mac = key.mac();
    mac.update(&frame[..KNOCK_TIMESTAMP_LEN + KNOCK_NONCE_LEN]);
    frame[KNOCK_TIMESTAMP_LEN + KNOCK_NONCE_LEN..].copy_from_slice(&mac.finalize().into_bytes());
    frame
}

/// A frame for right now with a nonce nobody has used.
///
/// The nonce is what makes two knocks in one second differ and what the verifier
/// remembers, so it must come from the OS and be drawn per frame.
pub fn fresh_knock_frame(key: &KnockKey) -> Result<[u8; KNOCK_SIZE], FreshError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| FreshError::Clock)?;
    let mut nonce = [0u8; KNOCK_NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|_| FreshError::Entropy)?;
    Ok(knock_frame(key, now.as_secs(), &nonce))
}

/// The nonces already accepted, for as long as they could still be replayed.
///
/// Holds only nonces whose frame passed the MAC, so only a holder of the PSK can
/// add to it and its size is bounded by what the peers send in about two windows.
/// In memory only, as in Go: a restart empties it, and a frame captured within a
/// window of one can be replayed once.
///
/// No `Default`: see the module docs.
#[derive(Debug)]
pub struct KnockReplayCache {
    /// nonce -> (instant of receipt in nanoseconds, first unix second at which
    /// the entry may go regardless of age)
    seen: HashMap<Vec<u8>, (i128, i64)>,
}

impl KnockReplayCache {
    // There is nothing to load or fail, but see the module docs: no `Default`,
    // so no `unwrap_or_default()` quietly hands a caller an empty cache.
    #[allow(clippy::new_without_default)]
    pub fn new() -> KnockReplayCache {
        KnockReplayCache {
            seen: HashMap::new(),
        }
    }

    /// Go's `witness`, exactly: records `nonce` and reports whether it was held
    /// and younger than two windows. A repeat does not refresh the entry, so a
    /// replayer cannot keep a dead nonce alive by repeating it.
    ///
    /// The vectors pin this. [`verify_knock`] does not call it directly; see the
    /// module docs for the one place it holds longer.
    pub fn witness(&mut self, nonce: &[u8], now: UnixInstant) -> bool {
        self.record(nonce, now, i64::MIN)
    }

    /// [`KnockReplayCache::witness`], holding the nonce until at least
    /// `hold_until` (a unix second) as well.
    fn record(&mut self, nonce: &[u8], now: UnixInstant, hold_until: i64) -> bool {
        let now_nanos = now.total_nanos();
        let cutoff = now_nanos - i128::from(REPLAY_RETENTION_WINDOWS * KNOCK_WINDOW_SECS) * NANOS;
        let secs = now.unix_secs();
        // Go prunes strictly older than the cutoff: an entry exactly two windows
        // old is still held.
        self.seen
            .retain(|_, (received, hold)| *received >= cutoff || *hold > secs);
        if self.seen.contains_key(nonce) {
            return true;
        }
        self.seen.insert(nonce.to_vec(), (now_nanos, hold_until));
        false
    }

    /// How many nonces are held.
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

/// What a refusal was, for whoever runs the mesh. Never for anyone else: see
/// [`KnockRefusal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KnockCause {
    /// Not 56 bytes. Go reads exactly 56 from a stream, so a short read is the
    /// only way it sees one; a slice of any other length is refused here.
    Malformed,
    /// Timestamp outside the window, in either direction.
    Expired,
    /// The MAC does not verify under the knock key.
    BadMac,
    /// A genuine, fresh frame whose nonce was already accepted.
    Replayed,
}

/// A frame was refused. Every cause reads the same here.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct KnockRefusal {
    cause: KnockCause,
}

impl KnockRefusal {
    /// The reason, for a local, trusted decision only. Do not send it to a peer
    /// or write it anywhere a peer or an observer can read it: telling a stale
    /// frame from a forged one tells a prober which half it got right.
    pub fn cause(&self) -> KnockCause {
        self.cause
    }
}

impl fmt::Display for KnockRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("knock refused")
    }
}

// By hand: the derived `Debug` prints the variant, which is the cause, and
// `unwrap_err()` or `{:?}` in a log line would carry it out of the process.
impl fmt::Debug for KnockRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KnockRefusal")
    }
}

impl std::error::Error for KnockRefusal {}

/// Accepts a frame only if it is 56 bytes, fresh, authentic, and new.
///
/// Order: length, freshness, MAC, replay. A clock before 1970 is refused outright
/// rather than measured against, as Go does. The nonce is recorded only after the
/// MAC has verified, so a forged or stale frame leaves no trace in the cache, and
/// is held until the frame can no longer be fresh as well as for two windows (see
/// the module docs). Acceptance records the nonce, so the same bytes presented
/// again are refused at every later instant: by the cache while it holds the
/// nonce, and by the window once it no longer needs to.
pub fn verify_knock(
    key: &KnockKey,
    seen: &mut KnockReplayCache,
    frame: &[u8],
    now: UnixInstant,
) -> Result<(), KnockRefusal> {
    let refuse = |cause| Err(KnockRefusal { cause });
    if frame.len() != KNOCK_SIZE {
        return refuse(KnockCause::Malformed);
    }
    let (signed, mac) = frame.split_at(KNOCK_TIMESTAMP_LEN + KNOCK_NONCE_LEN);
    let (ts_bytes, nonce) = signed.split_at(KNOCK_TIMESTAMP_LEN);
    let timestamp = u64::from_be_bytes(ts_bytes.try_into().expect("split at 8"));

    // Whole seconds, floored, as Go's `Unix()`; in 128 bits so no timestamp, of
    // the full unsigned range, can wrap into the window.
    // A clock before 1970 is a clock that has lost its time, and Go refuses
    // every frame against it. The true skew would be small (a frame dated 0 is
    // ten seconds from a clock reading -10), so arithmetic alone would accept it.
    if now.unix_secs() < 0 {
        return refuse(KnockCause::Expired);
    }
    let delta = i128::from(now.unix_secs()) - i128::from(timestamp);
    if delta.abs() > i128::from(KNOCK_WINDOW_SECS) {
        return refuse(KnockCause::Expired);
    }

    let mut check = key.mac();
    check.update(signed);
    if check.verify_slice(mac).is_err() {
        return refuse(KnockCause::BadMac);
    }

    // The first whole second at which this frame can no longer be fresh.
    let stale_from = i64::try_from(i128::from(timestamp) + i128::from(KNOCK_WINDOW_SECS) + 1)
        .unwrap_or(i64::MAX);
    if seen.record(nonce, now, stale_from) {
        return refuse(KnockCause::Replayed);
    }
    Ok(())
}

/// The key the stream is encrypted under: `keyderiv.Key32(psk, "obfs")`. No
/// `Default`, and `Debug` does not print the bytes.
#[derive(Clone)]
pub struct ObfsKey([u8; 32]);

impl ObfsKey {
    pub fn from_psk(psk: &str) -> ObfsKey {
        ObfsKey(key32(psk, "obfs"))
    }

    pub fn from_bytes(key: [u8; 32]) -> ObfsKey {
        ObfsKey(key)
    }
}

impl fmt::Debug for ObfsKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ObfsKey(..)")
    }
}

/// Which end of the connection this is. It decides which IV keys which direction
/// and nothing else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Client,
    Server,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObfsError {
    /// The two IVs are equal, which would put both directions on one keystream.
    IdenticalIvs,
}

impl fmt::Display for ObfsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ObfsError::IdenticalIvs => {
                "the obfs IVs are identical: both directions would share one keystream"
            }
        })
    }
}

impl std::error::Error for ObfsError {}

type Ctr = ctr::Ctr128BE<Aes256>;

/// The two keystreams of one connection, positioned after the handshake.
///
/// Sans-I/O: the caller sends [`OBFS_IV_SIZE`] bytes of its own IV in the clear,
/// reads the peer's, builds the stream with [`obfs_stream`], and from then on
/// passes every outgoing byte through [`ObfsStream::encrypt_in_place`] and every
/// incoming byte through [`ObfsStream::decrypt_in_place`], in order. The stream is
/// continuous across calls: how the bytes are chunked does not matter.
pub struct ObfsStream {
    send: Ctr,
    recv: Ctr,
}

impl ObfsStream {
    /// Encrypts bytes this side is about to send.
    pub fn encrypt_in_place(&mut self, buf: &mut [u8]) {
        self.send.apply_keystream(buf);
    }

    /// Decrypts bytes this side has received.
    pub fn decrypt_in_place(&mut self, buf: &mut [u8]) {
        self.recv.apply_keystream(buf);
    }
}

impl fmt::Debug for ObfsStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ObfsStream(..)")
    }
}

/// Builds the stream once both IVs are known. The IVs are named for who drew
/// them, as Go names them, so neither end has to remember which is "mine": the
/// client writes under `client_iv` and reads under `server_iv`, and the server
/// the reverse.
///
/// Refuses equal IVs; see the module docs.
pub fn obfs_stream(
    key: &ObfsKey,
    role: Role,
    client_iv: &[u8; OBFS_IV_SIZE],
    server_iv: &[u8; OBFS_IV_SIZE],
) -> Result<ObfsStream, ObfsError> {
    if client_iv == server_iv {
        return Err(ObfsError::IdenticalIvs);
    }
    let (send_iv, recv_iv) = match role {
        Role::Client => (client_iv, server_iv),
        Role::Server => (server_iv, client_iv),
    };
    let make = |iv: &[u8; OBFS_IV_SIZE]| Ctr::new(&key.0.into(), iv.into());
    Ok(ObfsStream {
        send: make(send_iv),
        recv: make(recv_iv),
    })
}

/// An IV for this side of a new connection. Drawn per connection, never reused.
pub fn fresh_iv() -> Result<[u8; OBFS_IV_SIZE], FreshError> {
    let mut iv = [0u8; OBFS_IV_SIZE];
    getrandom::fill(&mut iv).map_err(|_| FreshError::Entropy)?;
    Ok(iv)
}
