//! The capability module plane: the frame codec, and the task and result it
//! carries.
//!
//! The contract is `pkg/capmod/testdata/vectors.json`, whose own Go test calls
//! it "a contract that a second implementation (the Rust core) must honour byte
//! for byte". The crate reads a copy at `testdata/capmod-vectors.json` and a Go
//! test byte-compares the two.
//!
//! # The transport, and why it is two byte streams
//!
//! A Class II module is a child process, and the whole conversation is frames on
//! its stdin (agent to module) and its stdout (module to agent):
//!
//! ```text
//! agent -> module:  task, then svc_response / dial_frame traffic
//! module -> agent:  svc_request / dial_frame traffic, then ONE result, last
//! ```
//!
//! Stderr is not protocol: it is free-form diagnostics an agent keeps only to
//! explain a failure. There is no third channel, because an extra file
//! descriptor does not exist on every platform the Go reference supports, and a
//! transport that is "a descriptor on Linux and something else elsewhere" is a
//! contract a second implementation has to learn twice.
//!
//! # The three read outcomes, which must never be collapsed
//!
//! - **End of stream**: the stream ended cleanly before a header. The peer is
//!   done; for a module's stdout, the process finished.
//! - **Short frame**: the stream ended inside a header or a body. What arrived
//!   is a FRAGMENT, and taking one for a whole message is how half a module gets
//!   treated as a module.
//! - **Too large**: the header declares more than [`MAX_FRAME`]. Decided from
//!   the header alone, before a body byte is read or a buffer is made.
//!
//! The length in a header is untrusted input. It is never turned into an
//! allocation: the body is accumulated as bytes actually arrive, so a peer that
//! sends nothing but headers claiming 2 MiB costs a few hundred bytes each
//! rather than 2 MiB each.

use std::io::{self, Read, Write};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use base64::Engine as _;

use crate::keyderiv;

/// The largest body a frame may carry.
///
/// The same 2 MiB as `pkg/protocol`'s `maxStreamMessage`, on purpose: a second
/// codec with its own cap would be a second number to keep in step, and a
/// module stream and a protocol stream must agree on what "too big" means.
pub const MAX_FRAME: usize = 2 << 20;

/// The environment variable that carries the pre-shared key to a module.
///
/// It is the ONLY way the key reaches one. An argument vector is readable by
/// every local user through `ps` or `/proc/<pid>/cmdline`; an environment is
/// readable by the owner and root.
pub const PSK_ENV: &str = "CAPMOD_PSK";

/// What went wrong reading or writing a frame.
#[derive(Debug)]
pub enum FrameError {
    /// The stream ended cleanly before a header: the peer is done.
    EndOfStream,
    /// The stream ended inside a header or a body. `declared` is what the header
    /// claimed and `got` how much arrived, so a log can show the gap; for a
    /// header cut off mid-way, `declared` is zero and `got` is the bytes of
    /// header that did arrive.
    ShortFrame { declared: usize, got: usize },
    /// The frame is over [`MAX_FRAME`]. On read this comes from the header
    /// alone; on write, from the body's length, before anything is written.
    TooLarge { declared: usize },
    /// The stream itself failed.
    Io(io::Error),
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FrameError::EndOfStream => write!(f, "capmod: end of stream"),
            FrameError::ShortFrame { declared, got } => write!(
                f,
                "capmod: short frame: header declared {declared} bytes, stream ended after {got}"
            ),
            FrameError::TooLarge { declared } => {
                write!(f, "capmod: frame exceeds the 2 MiB cap: {declared} bytes")
            }
            FrameError::Io(e) => write!(f, "capmod: {e}"),
        }
    }
}

impl std::error::Error for FrameError {}

/// Send `body` as a 4-byte big-endian length followed by the body.
///
/// An empty body is a VALID frame: the envelope layer accepts an
/// operator-signed empty payload, so the transport has to carry one rather than
/// treat it as an error.
///
/// The size is checked before the first byte is written. Refusing after the
/// header would leave the peer holding a length it will wait on forever.
pub fn write_frame<W: Write + ?Sized>(w: &mut W, body: &[u8]) -> Result<(), FrameError> {
    if body.len() > MAX_FRAME {
        return Err(FrameError::TooLarge {
            declared: body.len(),
        });
    }
    let hdr = (body.len() as u32).to_be_bytes();
    w.write_all(&hdr).map_err(FrameError::Io)?;
    if body.is_empty() {
        // SKIPPED BECAUSE THERE IS NOTHING TO WRITE, and that is the whole
        // reason. An earlier comment here said a zero-byte write "blocks on a
        // synchronous pipe until someone reads"; MEASURED 2026-12-08 against
        // std, `write_all(&[])` makes ZERO underlying `write(2)` calls — the
        // loop's condition is `!buf.is_empty()` — so the hazard it named cannot
        // occur and the branch could be deleted without changing behaviour.
        // It stays because it says plainly that an empty frame is a LEGAL one
        // (header, no body), which the next reader would otherwise have to
        // infer from the absence of a check. Review A-M1.
        return Ok(());
    }
    w.write_all(body).map_err(FrameError::Io)
}

/// Read one frame.
pub fn read_frame<R: Read + ?Sized>(r: &mut R) -> Result<Vec<u8>, FrameError> {
    let mut hdr = [0u8; 4];
    match read_exactly(r, &mut hdr)? {
        0 => return Err(FrameError::EndOfStream),
        n if n < 4 => {
            return Err(FrameError::ShortFrame {
                declared: 0,
                got: n,
            })
        }
        _ => {}
    }
    let declared = u32::from_be_bytes(hdr) as usize;
    if declared > MAX_FRAME {
        return Err(FrameError::TooLarge { declared });
    }
    if declared == 0 {
        return Ok(Vec::new());
    }
    // Accumulated as bytes arrive, never reserved from the header: see the
    // module docs on the untrusted length.
    let mut body = Vec::new();
    let got = io::copy(&mut r.take(declared as u64), &mut body).map_err(FrameError::Io)? as usize;
    if got < declared {
        return Err(FrameError::ShortFrame { declared, got });
    }
    Ok(body)
}

/// Fill `buf`, returning how much arrived. A short count is not an error here:
/// the caller decides whether zero means end-of-stream or a cut-off header.
fn read_exactly<R: Read + ?Sized>(r: &mut R, buf: &mut [u8]) -> Result<usize, FrameError> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(FrameError::Io(e)),
        }
    }
    Ok(n)
}

/// The agent's instruction to a module: the first frame on its stdin, exactly
/// one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Task {
    pub command: String,
    /// The RAW argument string, `""` when there are none — the key is still
    /// emitted. A port that splits it changes what the module is asked to do.
    #[serde(default)]
    pub args: String,
}

/// The module's answer: the last frame on its stdout, exactly one.
///
/// Named `Result_` because `Result` is the prelude's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Result_ {
    #[serde(default)]
    pub output: String,
    /// Set when the invocation failed. An empty err is OMITTED on the wire, and
    /// a result with err set is the module reporting a failed invocation — not a
    /// transport failure.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub err: String,
}

/// What went wrong reading a task.
#[derive(Debug)]
pub enum TaskError {
    /// The agent went away before sending one. NOT an empty task: a module that
    /// ran a default command because its stdin was closed would be acting on
    /// nobody's orders.
    NoTask,
    /// The frame arrived but is not a task.
    NotATask(String),
    /// The task names no command.
    NoCommand,
    Frame(FrameError),
}

impl std::fmt::Display for TaskError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TaskError::NoTask => {
                write!(f, "capmod: no task: stdin closed before the agent sent one")
            }
            TaskError::NotATask(why) => write!(f, "capmod: {why}"),
            TaskError::NoCommand => write!(f, "capmod: the task frame names no command"),
            TaskError::Frame(e) => write!(f, "capmod: reading the task: {e}"),
        }
    }
}

impl std::error::Error for TaskError {}

/// A module's first act: read the task the agent sent.
pub fn read_task<R: Read>(r: &mut R) -> Result<Task, TaskError> {
    let b = match read_frame(r) {
        Ok(b) => b,
        Err(FrameError::EndOfStream) => return Err(TaskError::NoTask),
        Err(e) => return Err(TaskError::Frame(e)),
    };
    let t: Task = serde_json::from_slice(&b)
        .map_err(|e| TaskError::NotATask(format!("the task frame is not a task: {e}")))?;
    if t.command.is_empty() {
        return Err(TaskError::NoCommand);
    }
    Ok(t)
}

/// A module's last act: send the one result, then exit.
///
/// A result over the frame cap is an error and writes NOTHING, so a module that
/// cannot fit its output must say so with an err instead. The agent never sees
/// a split result.
pub fn write_result<W: Write>(w: &mut W, res: &Result_) -> Result<(), FrameError> {
    let b = serde_json::to_vec(res).map_err(|e| {
        FrameError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("encoding the result: {e}"),
        ))
    })?;
    write_frame(w, &b)
}

// ---------------------------------------------------------------------------
// The module envelope
// ---------------------------------------------------------------------------

/// The magic that marks a module envelope.
///
/// A fixed, framework-attributing string, deliberately NOT derived from the
/// pre-shared key: it is what tells "this is one of ours, and the seal is
/// wrong" from "this is not a module at all", and a derived magic would collapse
/// the two.
pub const MODULE_MAGIC: &[u8] = b"RDCAPMOD1\n";

/// The label the seal key is derived under, beside the pre-shared key.
pub const SEAL_KEY_LABEL: &str = "capmod";

/// AES-GCM's nonce, carried as the blob's prefix.
pub const NONCE_BYTES: usize = 12;

/// AES-GCM's tag, appended to the ciphertext.
pub const TAG_BYTES: usize = 16;

/// A raw ed25519 signature: no prehash, no domain prefix, over the payload
/// alone.
pub const SIGNATURE_BYTES: usize = 64;

/// Why a module did not open.
///
/// THESE THREE ARE A PSK-CORRECTNESS ORACLE and must be collapsed before any of
/// it reaches a peer: a prober guessing the pre-shared key with a signing key of
/// their own gets [`SealOpen`](EnvelopeError::SealOpen) for a wrong guess and
/// [`BadSignature`](EnvelopeError::BadSignature) when the guess was right. They
/// are distinct INSIDE the process because they send an operator to three
/// different places.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvelopeError {
    /// The outer seal did not open. Wrong key, tamper, truncation and
    /// never-sealed-at-all are deliberately not told apart.
    SealOpen,
    /// It opened, and there is no magic: not a module envelope.
    NotEnveloped,
    /// A well-formed envelope whose signature does not verify against a trusted
    /// operator key — or magic with no usable signature behind it.
    BadSignature,
}

impl std::fmt::Display for EnvelopeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The Go reference's wording, so a log read beside a Go agent's reads
        // the same. None of these strings may travel to a peer.
        match self {
            EnvelopeError::SealOpen => write!(f, "capmod: module seal did not open"),
            EnvelopeError::NotEnveloped => write!(f, "capmod: not a module envelope"),
            EnvelopeError::BadSignature => {
                write!(f, "capmod: module signature does not verify")
            }
        }
    }
}

impl std::error::Error for EnvelopeError {}

/// The operator id a baked table's `signer_kid` names: the first eight bytes of
/// the SHA-256 of the public key, as sixteen lowercase hex characters.
///
/// A second core computing this differently could not match any baked table's
/// pin, and every deliverable group would refuse its module.
pub fn operator_kid(public_key: &[u8; 32]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(public_key);
    let sum = h.finalize();
    sum[..8].iter().map(|b| format!("{b:02x}")).collect()
}

/// Open `blob` and return the module payload ONLY if its signature verifies
/// against one of `trusted`.
///
/// The order is fixed: unseal, then verify. There is no path that returns a
/// payload without the verification having succeeded, and every error return
/// yields no bytes at all.
///
/// With `trusted` empty, every module is refused. A build that trusts nobody
/// must run nothing — "no key to check against" is not "nothing to check".
pub fn open_module(blob: &[u8], psk: &str, trusted: &[[u8; 32]]) -> Result<Vec<u8>, EnvelopeError> {
    open_inner(blob, psk, &|payload, sig| {
        trusted.iter().any(|k| verify_raw(k, payload, sig))
    })
}

/// [`open_module`] pinned to ONE operator: the signature must verify under the
/// trusted key whose [`operator_kid`] is `signer_kid`, and a signature from any
/// OTHER trusted key is [`EnvelopeError::BadSignature`].
///
/// [`open_module`] cannot express this — it accepts any trusted key, so on a
/// host that trusts two operators a module signed by either passes. The pin is
/// what stops one operator's key from delivering another's capability group.
///
/// An empty `signer_kid` fails closed and never means "no pin": a baked entry
/// that lost its `signer_kid` must not silently widen to any trusted key.
pub fn open_module_by(
    blob: &[u8],
    psk: &str,
    trusted: &[[u8; 32]],
    signer_kid: &str,
) -> Result<Vec<u8>, EnvelopeError> {
    if signer_kid.is_empty() {
        // Checked before anything is unsealed: there is no key this could mean.
        //
        // MEASURED: removing this early return does not change the outcome
        // today, because the filter below matches no key either (a KID is
        // always sixteen characters, so none equals ""). It stays as the
        // explicit statement of the rule — an empty pin is not "no pin" — and
        // as the lock that still holds if the filter is ever rewritten into
        // something that treats an empty pin as a wildcard.
        return Err(EnvelopeError::BadSignature);
    }
    open_inner(blob, psk, &|payload, sig| {
        trusted
            .iter()
            .filter(|k| operator_kid(k) == signer_kid)
            .any(|k| verify_raw(k, payload, sig))
    })
}

/// The one implementation behind both entry points, so the order (unseal, then
/// verify) and the no-payload-on-error rule cannot drift apart between the
/// pinned and unpinned forms. Only `verify` differs.
fn open_inner(
    blob: &[u8],
    psk: &str,
    verify: &dyn Fn(&[u8], &[u8]) -> bool,
) -> Result<Vec<u8>, EnvelopeError> {
    let unsealed: Vec<u8>;
    let inner: &[u8] = if psk.is_empty() {
        blob
    } else {
        if blob.len() < NONCE_BYTES + TAG_BYTES {
            // Too short to be a sealed blob at all. Reported as a seal failure
            // like every other reason, because the length is as much of an
            // oracle as the tag.
            return Err(EnvelopeError::SealOpen);
        }
        unsealed = unseal(blob, psk)?;
        &unsealed
    };

    if !inner.starts_with(MODULE_MAGIC) {
        return Err(EnvelopeError::NotEnveloped);
    }
    let body = &inner[MODULE_MAGIC.len()..];
    if body.len() < SIGNATURE_BYTES {
        // It claims to be an envelope and carries no usable signature.
        return Err(EnvelopeError::BadSignature);
    }
    let split = body.len() - SIGNATURE_BYTES;
    let (payload, sig) = (&body[..split], &body[split..]);
    if !verify(payload, sig) {
        return Err(EnvelopeError::BadSignature);
    }
    // Copied out: the unsealed buffer is wiped below, and with an empty psk this
    // keeps the result from borrowing the caller's blob.
    Ok(payload.to_vec())
}

fn unseal(blob: &[u8], psk: &str) -> Result<Vec<u8>, EnvelopeError> {
    use aes_gcm::aead::{Aead, KeyInit};
    use aes_gcm::{Aes256Gcm, Nonce};
    use zeroize::Zeroize;

    let mut key = keyderiv::key32(psk, SEAL_KEY_LABEL);
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| EnvelopeError::SealOpen)?;
    key.zeroize();

    let (nonce, ct) = blob.split_at(NONCE_BYTES);
    // No additional data, which is the Go side's choice too: everything the
    // seal protects is inside the ciphertext.
    cipher
        .decrypt(Nonce::from_slice(nonce), ct)
        .map_err(|_| EnvelopeError::SealOpen)
}

/// Verify a raw ed25519 signature over `payload`.
///
/// Raw: no prehash and no domain prefix, matching `signing.VerifyRaw`. A port
/// that added either would reject every module the operator signed.
fn verify_raw(public_key: &[u8; 32], payload: &[u8], sig: &[u8]) -> bool {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    let Ok(vk) = VerifyingKey::from_bytes(public_key) else {
        return false;
    };
    let Ok(sig) = <[u8; SIGNATURE_BYTES]>::try_from(sig) else {
        return false;
    };
    vk.verify(payload, &Signature::from_bytes(&sig)).is_ok()
}

// ---------------------------------------------------------------------------
// The baked table
// ---------------------------------------------------------------------------

/// What the builder decided about a capability group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The group can be delivered as a Class II capability module.
    Deliverable,
    /// The group needs the core's own session, handles or network identity and
    /// can never run as a child process.
    BakedOnly,
    /// The group IS the module plane: the loader is resident by a different
    /// argument than a thin wrapper's.
    ClassIPlane,
}

impl Verdict {
    /// Every verdict, in the order the contract lists them.
    pub const ALL: [Verdict; 3] = [
        Verdict::Deliverable,
        Verdict::BakedOnly,
        Verdict::ClassIPlane,
    ];

    pub fn token(self) -> &'static str {
        match self {
            Verdict::Deliverable => "deliverable",
            Verdict::BakedOnly => "baked-only",
            Verdict::ClassIPlane => "class-i-plane",
        }
    }

    fn from_token(s: &str) -> Option<Verdict> {
        Verdict::ALL.into_iter().find(|v| v.token() == s)
    }
}

/// How a group's code runs. The NUMBER is what a baked table carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    None,
    I,
    II,
}

impl Class {
    pub fn number(self) -> i64 {
        match self {
            Class::None => 0,
            Class::I => 1,
            Class::II => 2,
        }
    }

    fn from_number(n: i64) -> Option<Class> {
        match n {
            0 => Some(Class::None),
            1 => Some(Class::I),
            2 => Some(Class::II),
            _ => None,
        }
    }
}

/// One group's row of the baked table.
///
/// The builder's `commands` and `reason` are deliberately absent: they are
/// written for a human deciding what to deploy, and an implant that carried
/// them would hand that prose to whoever recovered the binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BakedEntry {
    pub group: String,
    pub verdict: Verdict,
    pub class: Class,
    /// Required when the verdict is [`Verdict::Deliverable`].
    pub module_id: String,
    /// The operator KID a delivered module must verify against.
    pub signer_kid: String,
}

/// Why a baked table was refused.
///
/// Each variant names the operator's mistake, because an operator reads this to
/// fix their profile and "unknown verdict" and "names no module" are different
/// mistakes.
#[derive(Debug)]
pub enum BakedError {
    MalformedJson(String),
    NoGroup,
    UnknownVerdict { group: String, verdict: String },
    NoModule { group: String },
    DuplicateGroup { group: String },
}

impl std::fmt::Display for BakedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BakedError::MalformedJson(e) => write!(f, "capmod: baked form: {e}"),
            BakedError::NoGroup => {
                write!(f, "capmod: baked form has an entry with no group name")
            }
            BakedError::UnknownVerdict { group, verdict } => write!(
                f,
                "capmod: baked form group {} has unknown verdict {verdict:?}",
                crate::go_quote::quote_str(group)
            ),
            BakedError::NoModule { group } => write!(
                f,
                "capmod: baked form group {} is deliverable but names no module",
                crate::go_quote::quote_str(group)
            ),
            BakedError::DuplicateGroup { group } => {
                write!(
                    f,
                    "capmod: baked form lists group {} twice",
                    crate::go_quote::quote_str(group)
                )
            }
        }
    }
}

impl std::error::Error for BakedError {}

/// The parsed table, by group name.
pub type BakedTable = std::collections::BTreeMap<String, BakedEntry>;

/// Read the table the builder stamped into this image.
///
/// STRICT, all or nothing. An implant acts on this table to decide what it may
/// fetch, so a malformed or ambiguous table is an error rather than a best
/// effort — and a table half-applied would leave an implant with a set of
/// capabilities neither the operator nor the builder chose.
///
/// Unknown fields are ignored and not kept.
pub fn parse_baked_table(b: &[u8]) -> Result<BakedTable, BakedError> {
    #[derive(Deserialize)]
    struct Raw {
        #[serde(default)]
        group: String,
        #[serde(default)]
        verdict: String,
        #[serde(default)]
        class: i64,
        #[serde(default)]
        module_id: String,
        #[serde(default)]
        signer_kid: String,
    }

    let entries: Vec<Raw> =
        serde_json::from_slice(b).map_err(|e| BakedError::MalformedJson(e.to_string()))?;

    let mut out = BakedTable::new();
    for e in entries {
        if e.group.is_empty() {
            return Err(BakedError::NoGroup);
        }
        let verdict =
            Verdict::from_token(&e.verdict).ok_or_else(|| BakedError::UnknownVerdict {
                group: e.group.clone(),
                verdict: e.verdict.clone(),
            })?;
        // A class outside the three is a malformed table, like a class that is
        // not a number: an implant must not run code it cannot classify.
        let class = Class::from_number(e.class).ok_or_else(|| {
            BakedError::MalformedJson(format!(
                "group {:?} has class {}, which is none of 0, 1, 2",
                e.group, e.class
            ))
        })?;
        if verdict == Verdict::Deliverable && e.module_id.is_empty() {
            return Err(BakedError::NoModule { group: e.group });
        }
        if out.contains_key(&e.group) {
            return Err(BakedError::DuplicateGroup { group: e.group });
        }
        out.insert(
            e.group.clone(),
            BakedEntry {
                group: e.group,
                verdict,
                class,
                module_id: e.module_id,
                signer_kid: e.signer_kid,
            },
        );
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// The host services
// ---------------------------------------------------------------------------

/// The four services, in the order the contract lists them.
///
/// Four and no more: a convenient fifth is a change to the module contract.
pub const SERVICES: [&str; 4] = ["scope.check", "loot.write", "mesh.dial", "progress"];

/// The longest `--via` chain `mesh.dial` accepts.
///
/// `pkg/via`'s own cap, written into the contract so that the bound on the
/// argument is not a property of one implementation.
pub const MAX_DIAL_HOPS: usize = 8;

/// How much of a dialled connection is read per frame. Well under
/// [`MAX_FRAME`] even after base64 and JSON overhead.
const DIAL_CHUNK: usize = 32 << 10;

/// The answer to an unknown service name. Protocol, not a log line.
const UNKNOWN_SERVICE_MSG: &str = "unknown host service";

/// The answer to a frame that is neither a request nor dial traffic.
const MALFORMED_REQUEST_MSG: &str = "malformed request";

/// A connection the host opened for a module, split into the two halves the
/// agent uses from two places.
///
/// WHY IT IS SPLIT. The peer's bytes are relayed to the module by a thread of
/// its own, while the main loop keeps answering the module and may write to the
/// peer at any time — the Go reference does the same with a `net.Conn`, which
/// allows a concurrent read and write. Handing back one object would need a
/// lock the reader holds while it blocks, which would stop the writer for as
/// long as the peer stays silent. The split puts that in the type instead.
pub struct Dial {
    /// Bytes the peer sends. Read by the relay thread until it ends.
    pub from_peer: Box<dyn Read + Send>,
    /// Bytes the module sends to the peer.
    pub to_peer: Box<dyn Write + Send>,
    /// Ends the connection.
    ///
    /// Called when the module closes the dial, when the conversation ends, and
    /// when the agent gives up. It MUST be safe to call more than once, and it
    /// must unblock a relay thread that is waiting in `from_peer.read` —
    /// otherwise that thread outlives the invocation.
    pub shutdown: Box<dyn Fn() + Send + Sync>,
}

/// What the agent does on behalf of a module.
///
/// Everything a module passes is UNTRUSTED input: a target, a loot kind, loot
/// bytes, a progress text. The progress text in particular may contain terminal
/// control sequences, and whatever shows it to an operator has to assume that.
pub trait Host {
    /// Whether `target` is in scope. A denial is a successful answer, not a
    /// failure: it comes back to the module as `ok:true` with `val:false`, so
    /// that a denial can never be mistaken for a transport failure or the
    /// reverse.
    fn scope_check(&mut self, target: &str) -> bool;

    /// Store collected bytes. An empty `data` is legitimate — "ran, collected
    /// nothing" — and is not the same as the module omitting the field.
    fn loot_write(&mut self, kind: &str, data: &[u8]) -> Result<(), String>;

    /// Connect to `addr` through `hops`, in order. `hops` is never empty, holds
    /// no empty string, and is at most [`MAX_DIAL_HOPS`] long: the agent checks
    /// all three before asking.
    fn mesh_dial(&mut self, hops: &[String], addr: &str) -> Result<Dial, String>;

    /// Report progress to whoever is watching.
    fn progress(&mut self, text: &str);
}

/// How a conversation ended.
#[derive(Debug)]
pub enum ServeEnd {
    /// A frame that is neither a service request nor dial traffic. The stream
    /// can no longer be trusted to be in step, so the conversation is over.
    MalformedRequest(String),
    /// The module was cut off mid-frame, or sent an oversize header.
    Frame(FrameError),
    /// Writing to the module failed.
    Io(io::Error),
}

impl std::fmt::Display for ServeEnd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ServeEnd::MalformedRequest(why) => write!(f, "capmod: malformed request: {why}"),
            ServeEnd::Frame(e) => write!(f, "capmod: {e}"),
            ServeEnd::Io(e) => write!(f, "capmod: writing to the module: {e}"),
        }
    }
}

impl std::error::Error for ServeEnd {}

/// Answer a module's requests until its stream ends or the conversation breaks.
///
/// `Ok(())` is the module disconnecting cleanly BETWEEN requests. Everything
/// else is a [`ServeEnd`], and the runner reports each by naming the module.
///
/// An unrecognised or invalid SERVICE CALL is none of those: it is answered
/// `ok:false` and the conversation continues. The module asked for something it
/// may not have, and it can ask for something else.
pub fn serve_host<R: Read, W: Write + Send + 'static>(
    r: &mut R,
    w: W,
    h: &mut dyn Host,
) -> Result<(), ServeEnd> {
    // The writer is OWNED and shared with the relay thread behind one lock:
    // responses and relay traffic interleave, and a frame must never be cut in
    // half by the other writer. Owning it is what keeps this module free of
    // `unsafe` — a borrowed writer would have to be smuggled across the thread
    // boundary by hand.
    let out = Arc::new(Mutex::new(w));
    let mut dial: Option<ActiveDial> = None;
    let mut next_id: u32 = 0;

    let end = loop {
        let frame = match read_frame(r) {
            Ok(b) => b,
            Err(FrameError::EndOfStream) => break Ok(()),
            Err(e) => break Err(ServeEnd::Frame(e)),
        };
        // One frame, served by the SAME code the invocation runner uses: the
        // runner differs only in sorting a result frame out first, and a second
        // copy of the discrimination rule here is how the two would come to
        // disagree about what a malformed frame is.
        if let Err(e) = serve_one(&frame, h, &mut dial, &mut next_id, &out) {
            break Err(invocation_to_serve_end(e));
        }
    };

    // Whatever ended it: let the peer go and stop the relay.
    if let Some(d) = dial.take() {
        d.close();
    }
    end
}

/// Serve ONE module-to-agent frame that is host-service traffic.
///
/// Shared by [`serve_host`] and the invocation runner so that the two cannot
/// drift: the runner differs only in sorting the result out first.
fn serve_one<W: Write + Send + 'static>(
    frame: &[u8],
    h: &mut dyn Host,
    dial: &mut Option<ActiveDial>,
    next_id: &mut u32,
    out: &Arc<Mutex<W>>,
) -> Result<(), InvocationEnd> {
    #[derive(Deserialize)]
    struct Probe {
        svc: Option<String>,
        dial: Option<u32>,
    }
    let probe: Probe = match serde_json::from_slice(frame) {
        Ok(p) => p,
        Err(e) => {
            send_malformed(out);
            return Err(InvocationEnd::UnrecognisedFrame(e.to_string()));
        }
    };
    if probe.svc.is_some() == probe.dial.is_some() {
        send_malformed(out);
        return Err(InvocationEnd::UnrecognisedFrame(
            "neither a service request nor dial traffic".into(),
        ));
    }

    if probe.dial.is_some() {
        return match serde_json::from_slice::<DialFrame>(frame) {
            Ok(f) => handle_dial(f, dial, out).map_err(serve_end_to_invocation),
            Err(e) => {
                send_malformed(out);
                Err(InvocationEnd::UnrecognisedFrame(format!(
                    "bad dial frame: {e}"
                )))
            }
        };
    }

    let req: SvcRequest = match serde_json::from_slice(frame) {
        Ok(r) => r,
        Err(e) => {
            send_malformed(out);
            return Err(InvocationEnd::UnrecognisedFrame(e.to_string()));
        }
    };
    let outcome = dispatch(&req, h, dial, next_id);
    let resp = match &outcome {
        Err(e) => SvcResponse {
            ok: false,
            err: e.clone(),
            val: None,
        },
        Ok(val) => SvcResponse {
            ok: true,
            err: String::new(),
            val: val.clone(),
        },
    };
    send_json(out, &resp).map_err(serve_end_to_invocation)?;
    // See serve_host: the relay starts only after the answer is on the wire.
    if outcome.is_ok() {
        if let Some(d) = dial.as_mut() {
            d.start_relay(out.clone());
        }
    }
    Ok(())
}

fn invocation_to_serve_end(e: InvocationEnd) -> ServeEnd {
    match e {
        InvocationEnd::UnrecognisedFrame(w) => ServeEnd::MalformedRequest(w),
        InvocationEnd::Frame(f) => ServeEnd::Frame(f),
        InvocationEnd::Io(i) => ServeEnd::Io(i),
        // serve_one never produces these: they are the runner's own outcomes,
        // decided from a result frame and an exit status, and serve_one sees
        // neither.
        other => ServeEnd::MalformedRequest(format!("unexpected invocation end: {other}")),
    }
}

fn serve_end_to_invocation(e: ServeEnd) -> InvocationEnd {
    match e {
        ServeEnd::MalformedRequest(w) => InvocationEnd::UnrecognisedFrame(w),
        ServeEnd::Frame(f) => InvocationEnd::Frame(f),
        ServeEnd::Io(i) => InvocationEnd::Io(i),
    }
}

#[derive(Deserialize)]
struct SvcRequest {
    svc: String,
    #[serde(default)]
    arg: serde_json::Value,
}

#[derive(Serialize)]
struct SvcResponse {
    /// False by absence on purpose: a response that lacks it is a refusal.
    ok: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    err: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    val: Option<serde_json::Value>,
}

#[derive(Serialize, Deserialize, Default)]
struct DialFrame {
    dial: u32,
    /// Standard padded base64 of the bytes, both ways.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    data: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    close: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    err: String,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// Run one request. Anything not positively recognised is an error: there is no
/// default-allow branch.
fn dispatch(
    req: &SvcRequest,
    h: &mut dyn Host,
    dial: &mut Option<ActiveDial>,
    next_id: &mut u32,
) -> Result<Option<serde_json::Value>, String> {
    match req.svc.as_str() {
        "scope.check" => {
            let target = req.arg.as_str().unwrap_or("");
            if target.is_empty() {
                return Err("scope.check: argument must be a non-empty string".into());
            }
            Ok(Some(serde_json::Value::Bool(h.scope_check(target))))
        }

        "loot.write" => {
            let obj = match req.arg.as_object() {
                Some(o) => o,
                None => return Err("loot.write: argument must be {kind, data}".into()),
            };
            let kind = obj.get("kind").and_then(|k| k.as_str()).unwrap_or("");
            if kind.is_empty() {
                return Err("loot.write: kind is required".into());
            }
            // An ABSENT or null data field is a module bug; an empty string is
            // "ran, collected nothing", which is legitimate.
            let data_field = match obj.get("data") {
                Some(d) if !d.is_null() => d,
                _ => return Err(
                    "loot.write: data is required (send an empty string for an empty collection)"
                        .into(),
                ),
            };
            let b64 = match data_field.as_str() {
                Some(s) => s,
                None => return Err("loot.write: argument must be {kind, data}".into()),
            };
            let data = base64::engine::general_purpose::STANDARD
                .decode(b64)
                .map_err(|_| "loot.write: data is not base64".to_string())?;
            h.loot_write(kind, &data)?;
            Ok(None)
        }

        "progress" => {
            let text = match req.arg.as_str() {
                Some(t) => t,
                None => return Err("progress: argument must be a string".into()),
            };
            h.progress(text);
            Ok(None)
        }

        "mesh.dial" => {
            let obj = match req.arg.as_object() {
                Some(o) => o,
                None => return Err("mesh.dial: argument must be {hops, addr}".into()),
            };
            // hops absent, null or not an array are the same refusal, and it is
            // NOT "dial addr directly": a direct connection is the module's own
            // to make, and an agent that dialled with no chain would be an open
            // connect-proxy for anything the module cared to name.
            let hops: Vec<String> = match obj.get("hops") {
                Some(serde_json::Value::Array(a)) => {
                    let mut out = Vec::with_capacity(a.len());
                    for h in a {
                        match h.as_str() {
                            Some(s) => out.push(s.to_string()),
                            None => return Err("mesh.dial: argument must be {hops, addr}".into()),
                        }
                    }
                    out
                }
                Some(serde_json::Value::Null) | None => return Err(no_hops_msg()),
                Some(_) => return Err("mesh.dial: argument must be {hops, addr}".into()),
            };
            if hops.is_empty() {
                return Err(no_hops_msg());
            }
            if hops.len() > MAX_DIAL_HOPS {
                return Err(format!(
                    "mesh.dial: too many hops ({}, the most allowed is {})",
                    hops.len(),
                    MAX_DIAL_HOPS
                ));
            }
            if hops.iter().any(|h| h.is_empty()) {
                return Err("mesh.dial: a hop is empty".into());
            }
            let addr = obj.get("addr").and_then(|a| a.as_str()).unwrap_or("");
            if addr.is_empty() {
                return Err("mesh.dial: argument must be {hops, addr}".into());
            }

            if dial.is_some() {
                return Err("mesh.dial: a dial is already open (one per invocation)".into());
            }
            let opened = h.mesh_dial(&hops, addr)?;
            // Ids count up and are never reused within a conversation: a module
            // recognises a frame from a dial that is over by an id lower than
            // the one it is waiting on.
            *next_id += 1;
            let id = *next_id;
            *dial = Some(ActiveDial::new(id, opened));
            Ok(Some(serde_json::Value::from(id)))
        }

        _ => Err(UNKNOWN_SERVICE_MSG.into()),
    }
}

fn no_hops_msg() -> String {
    "mesh.dial: hops must name at least one peer (a direct connection is the module's own to make)"
        .into()
}

/// The one outstanding dial of an invocation. One is all `--via` needs; a
/// general multiplexer is not built because nothing needs one.
struct ActiveDial {
    id: u32,
    to_peer: Box<dyn Write + Send>,
    from_peer: Option<Box<dyn Read + Send>>,
    shutdown: Arc<dyn Fn() + Send + Sync>,
    relay: Option<std::thread::JoinHandle<()>>,
    /// Whether this dial is still the open one, shared with the relay thread.
    ///
    /// It exists so that only ONE side announces the hang-up. If the module
    /// closed first it already knows, and a close frame coming back would be
    /// one more frame for a dial that is over — which the module is required to
    /// drop, so it is not fatal, but it is traffic the contract says the agent
    /// does not send. Go spells the same thing as `release()` returning whether
    /// the dial was still open; this is that, as a compare-and-swap.
    open: Arc<std::sync::atomic::AtomicBool>,
}

impl ActiveDial {
    fn new(id: u32, d: Dial) -> ActiveDial {
        ActiveDial {
            id,
            to_peer: d.to_peer,
            from_peer: Some(d.from_peer),
            shutdown: Arc::from(d.shutdown),
            relay: None,
            open: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        }
    }

    /// Claim the right to announce the end of this dial. Exactly one caller
    /// ever wins.
    fn claim_announcement(open: &std::sync::atomic::AtomicBool) -> bool {
        open.swap(false, std::sync::atomic::Ordering::SeqCst)
    }

    /// Copy the peer's bytes to the module as tagged frames, on a thread of its
    /// own, until the peer hangs up.
    fn start_relay<W: Write + Send + 'static>(&mut self, out: Arc<Mutex<W>>) {
        let Some(mut from_peer) = self.from_peer.take() else {
            return; // already relaying
        };
        let id = self.id;
        let open = self.open.clone();
        self.relay = Some(std::thread::spawn(move || {
            let mut buf = vec![0u8; DIAL_CHUNK];
            loop {
                let n = match from_peer.read(&mut buf) {
                    Ok(0) => {
                        // A clean hang-up: a close with no err — but only if the
                        // module has not already closed this dial itself.
                        if ActiveDial::claim_announcement(&open) {
                            let _ = send_json(
                                &out,
                                &DialFrame {
                                    dial: id,
                                    close: true,
                                    ..Default::default()
                                },
                            );
                        }
                        return;
                    }
                    Ok(n) => n,
                    Err(e) => {
                        // A failure rather than a clean hang-up, and the module
                        // is told which it was — again, only if it does not
                        // already know.
                        if ActiveDial::claim_announcement(&open) {
                            let _ = send_json(
                                &out,
                                &DialFrame {
                                    dial: id,
                                    close: true,
                                    err: e.to_string(),
                                    ..Default::default()
                                },
                            );
                        }
                        return;
                    }
                };
                let f = DialFrame {
                    dial: id,
                    data: Some(base64::engine::general_purpose::STANDARD.encode(&buf[..n])),
                    ..Default::default()
                };
                if send_json(&out, &f).is_err() {
                    return;
                }
            }
        }));
    }

    fn close(self) {
        (self.shutdown)();
        drop(self.to_peer);
        if let Some(h) = self.relay {
            let _ = h.join();
        }
    }
}

fn handle_dial<W: Write + Send + 'static>(
    f: DialFrame,
    dial: &mut Option<ActiveDial>,
    out: &Arc<Mutex<W>>,
) -> Result<(), ServeEnd> {
    let open = match dial.as_mut() {
        Some(d) if d.id == f.dial => d,
        // Answered, never dropped: dropped, the module would believe its bytes
        // were delivered to the peer.
        _ => {
            return send_json(
                out,
                &DialFrame {
                    dial: f.dial,
                    close: true,
                    err: "no such open dial".into(),
                    ..Default::default()
                },
            )
        }
    };

    if f.close {
        // The module closed first, so the agent sends nothing back: it already
        // knows. Claiming the announcement here is what keeps the relay thread
        // from sending one when the peer's side then ends.
        ActiveDial::claim_announcement(&open.open.clone());
        if let Some(d) = dial.take() {
            d.close();
        }
        return Ok(());
    }

    let Some(b64) = f.data else { return Ok(()) };
    if b64.is_empty() {
        return Ok(());
    }
    let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(&b64) else {
        // Not a protocol break: the module sent a dial frame it got wrong, and
        // it is told the dial is unusable rather than silently dropping bytes.
        let id = open.id;
        if let Some(d) = dial.take() {
            d.close();
        }
        return send_json(
            out,
            &DialFrame {
                dial: id,
                close: true,
                err: "dial data is not base64".into(),
                ..Default::default()
            },
        );
    };
    if let Err(e) = open.to_peer.write_all(&bytes) {
        let id = open.id;
        if let Some(d) = dial.take() {
            d.close();
        }
        return send_json(
            out,
            &DialFrame {
                dial: id,
                close: true,
                err: e.to_string(),
                ..Default::default()
            },
        );
    }
    Ok(())
}

fn send_json<W: Write + Send + 'static, T: Serialize>(
    out: &Arc<Mutex<W>>,
    v: &T,
) -> Result<(), ServeEnd> {
    let b = serde_json::to_vec(v)
        .map_err(|e| ServeEnd::Io(io::Error::new(io::ErrorKind::InvalidData, e.to_string())))?;
    // POISONING IS RECOVERED FROM, NOT ASSERTED AWAY. The earlier
    // `.expect("the write lock is never poisoned by a panic here")` was a claim
    // about the CALLER's `W`: a `Write` impl that panics mid-write poisons this
    // mutex, and nothing in this module can promise one does not. The bytes
    // under the lock are a frame header and a body, so a poisoned lock means at
    // worst a half-written frame — which the peer's own length check already
    // rejects — while a panic here takes the whole invocation down with a
    // message about a lock instead of about the module. Review A-M9.
    let mut w = out.lock().unwrap_or_else(|e| e.into_inner());
    write_frame(&mut *w, &b).map_err(|e| match e {
        FrameError::Io(e) => ServeEnd::Io(e),
        other => ServeEnd::Frame(other),
    })
}

fn send_malformed<W: Write + Send + 'static>(out: &Arc<Mutex<W>>) {
    // Best effort: the conversation is ending either way, and a module that has
    // already gone away cannot be told why.
    let _ = send_json(
        out,
        &SvcResponse {
            ok: false,
            err: MALFORMED_REQUEST_MSG.into(),
            val: None,
        },
    );
}

// ---------------------------------------------------------------------------
// Running an invocation
// ---------------------------------------------------------------------------

/// How long a module may take, measured from the first `wait` rather than from
/// process start.
///
/// AND A MODULE CAN CURRENTLY EXTEND IT, which these two sentences denied.
/// They read "from process start to exit" and "A module cannot extend it".
/// `run_invocation` calls `serve_invocation`, which loops on `read_frame` until
/// EOF, and only THEN calls `wait` — where this clock starts. `stdout()`
/// borrows the process mutably, so the sequence is structurally enforced:
/// there is no thread, no poll and no kill running while the stream read
/// blocks. A module that holds its stdout open and never exits blocks the
/// invocation forever, and the deadline never begins.
///
/// Go does it properly: `pkg/capmod/run.go` opens `context.WithTimeout` at
/// process START and reaps in a goroutine, and says so — the deadline kill
/// breaks the pipe and unblocks the demux.
///
/// WHY IT IS NOT FIXED HERE YET: the fix is a watchdog started before the read
/// that kills the child, which closes the pipe and unblocks `read_frame`. That
/// changes how this module owns the child process, and
/// `run_invocation`/`spawn_module` have NO PRODUCTION CALLER in this core
/// today — grep finds only `core-rs/tests/`. So the cost is zero now and the
/// defect becomes CRITICAL the day capmod is wired. Found by review
/// 2026-11-30; named here and in the ledger rather than described as working.
///
/// The contract names 120 seconds unless the agent is configured otherwise.
pub const DEFAULT_MODULE_DEADLINE: std::time::Duration = std::time::Duration::from_secs(120);

/// A module's process, as the runner needs it.
///
/// It is a trait rather than a concrete child so that every outcome the
/// contract names — including the ones that depend on an exit status, and the
/// deadline — can be driven in a test without spawning anything. [`spawn_module`]
/// is the production implementation.
pub trait ModuleProcess {
    /// The module's standard output: the only stream its frames arrive on.
    fn stdout(&mut self) -> Box<dyn Read + Send + '_>;
    /// The module's standard input: the only stream the agent's frames go on.
    fn stdin(&mut self) -> Box<dyn Write + Send>;
    /// The exit status, or `None` if the process is still running.
    fn wait(&mut self) -> io::Result<Option<i32>>;
    /// End the process. Called when it is still running at the deadline.
    fn kill(&mut self);
    /// Whatever the module wrote to stderr.
    ///
    /// NOT PROTOCOL: free-form diagnostics, never parsed, kept only to explain
    /// a failure to an operator.
    fn stderr_tail(&self) -> String;
}

/// How an invocation ended, when it did not end with a result.
///
/// Each of these is reported to the operator differently, and the distinctions
/// are the runner's whole job: "the module failed" and "the module said the
/// task failed" are not the same sentence — the second one is an `Ok` carrying
/// a result with its `err` set.
#[derive(Debug)]
pub enum InvocationEnd {
    /// The process ended without a result frame, whatever its exit status —
    /// including 0.
    NoResult { exit: Option<i32>, stderr: String },
    /// A result arrived and then the process exited non-zero.
    NonZeroExit { exit: i32, stderr: String },
    /// A frame arrived after the result. The result is the module's LAST frame.
    FrameAfterResult,
    /// A frame that is neither host-service traffic nor a result.
    UnrecognisedFrame(String),
    /// A frame cut off mid-body, or over the cap.
    Frame(FrameError),
    /// The agent could not talk to the process.
    Io(io::Error),
}

impl std::fmt::Display for InvocationEnd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            InvocationEnd::NoResult { exit, stderr } => write!(
                f,
                "capmod: the module ended without a result (exit {}){}",
                match exit {
                    Some(c) => c.to_string(),
                    None => "unknown".into(),
                },
                tail(stderr)
            ),
            InvocationEnd::NonZeroExit { exit, stderr } => write!(
                f,
                "capmod: the module sent a result and exited {exit}{}",
                tail(stderr)
            ),
            InvocationEnd::FrameAfterResult => {
                write!(f, "capmod: the module sent a frame after its result")
            }
            InvocationEnd::UnrecognisedFrame(w) => {
                write!(
                    f,
                    "capmod: the module sent a frame that is neither traffic nor a result: {w}"
                )
            }
            InvocationEnd::Frame(e) => write!(f, "capmod: {e}"),
            InvocationEnd::Io(e) => write!(f, "capmod: {e}"),
        }
    }
}

impl std::error::Error for InvocationEnd {}

fn tail(stderr: &str) -> String {
    if stderr.trim().is_empty() {
        String::new()
    } else {
        format!(": {}", stderr.trim())
    }
}

/// Run one invocation: send the task, serve the module, take the result.
///
/// Success is a result frame AND the process exiting with status 0. Everything
/// else is an [`InvocationEnd`], and the caller names the module in what it
/// reports.
pub fn run_invocation(
    p: &mut dyn ModuleProcess,
    task: &Task,
    h: &mut dyn Host,
) -> Result<Result_, InvocationEnd> {
    // The task FIRST, before any other frame. The agent sends nothing before
    // it, and a module reads it before it does anything else.
    let encoded = serde_json::to_vec(task)
        .map_err(|e| InvocationEnd::Io(io::Error::new(io::ErrorKind::InvalidData, e)))?;
    let mut stdin = p.stdin();
    write_frame(&mut stdin, &encoded).map_err(|e| match e {
        FrameError::Io(e) => InvocationEnd::Io(e),
        other => InvocationEnd::Frame(other),
    })?;

    let result = {
        let mut stdout = p.stdout();
        serve_invocation(&mut *stdout, stdin, h)
    };

    // Whatever happened on the streams, the process is settled here: a module
    // left running is a process nobody is waiting for.
    let exit = match p.wait() {
        Ok(Some(c)) => Some(c),
        Ok(None) => {
            p.kill();
            None
        }
        Err(e) => return Err(InvocationEnd::Io(e)),
    };

    match result {
        Err(e) => Err(e),
        Ok(None) => Err(InvocationEnd::NoResult {
            exit,
            stderr: p.stderr_tail(),
        }),
        Ok(Some(res)) => match exit {
            Some(0) => Ok(res),
            // A result and then a non-zero exit: the module said one thing and
            // its process said another, and the operator is told so rather
            // than handed the result as if nothing happened.
            Some(c) => Err(InvocationEnd::NonZeroExit {
                exit: c,
                stderr: p.stderr_tail(),
            }),
            None => Err(InvocationEnd::NoResult {
                exit: None,
                stderr: p.stderr_tail(),
            }),
        },
    }
}

/// Read the module's stream: host-service traffic until the result, then
/// nothing.
///
/// `Ok(None)` is a module that ended its stream without a result.
fn serve_invocation(
    stdout: &mut dyn Read,
    stdin: Box<dyn Write + Send>,
    h: &mut dyn Host,
) -> Result<Option<Result_>, InvocationEnd> {
    let out = Arc::new(Mutex::new(stdin));
    let mut dial: Option<ActiveDial> = None;
    let mut next_id: u32 = 0;
    let mut result: Option<Result_> = None;

    let ended = loop {
        let frame = match read_frame(stdout) {
            Ok(b) => b,
            Err(FrameError::EndOfStream) => break Ok(()),
            Err(e) => break Err(InvocationEnd::Frame(e)),
        };

        // The result is taken out BEFORE the host-service rule is applied: it
        // has neither a svc nor a dial key, and that rule would call it
        // malformed and lose it.
        match sort_frame(&frame) {
            Sorted::Result(res) => {
                if result.is_some() {
                    break Err(InvocationEnd::FrameAfterResult);
                }
                result = Some(res);
                continue;
            }
            Sorted::HostTraffic => {
                // A frame after the result is a failure whatever it is: the
                // result is the module's last frame.
                if result.is_some() {
                    break Err(InvocationEnd::FrameAfterResult);
                }
            }
            Sorted::Unrecognised(why) => break Err(InvocationEnd::UnrecognisedFrame(why)),
        }

        match serve_one(&frame, h, &mut dial, &mut next_id, &out) {
            Ok(()) => {}
            Err(e) => break Err(e),
        }
    };

    if let Some(d) = dial.take() {
        d.close();
    }
    match ended {
        Ok(()) => Ok(result),
        Err(e) => Err(e),
    }
}

enum Sorted {
    Result(Result_),
    HostTraffic,
    Unrecognised(String),
}

/// Sort one module-to-agent frame.
///
/// A JSON object with no `svc` key, no `dial` key, and an `output` or an `err`
/// key is the result. The test is on KEY PRESENCE, which is why `{"err":"boom"}`
/// alone is a result and `{}` is not.
///
/// An explicit JSON `null` counts as an ABSENT key, because the Go reference
/// probes with pointer fields and cannot tell the two apart. So
/// `{"output":null}` is not a result there, and an implementation that
/// distinguished them would disagree with it about whether an invocation
/// produced a result at all.
fn sort_frame(b: &[u8]) -> Sorted {
    let v: serde_json::Value = match serde_json::from_slice(b) {
        Ok(v) => v,
        // Not JSON at all: the host-service rule will refuse it and end the
        // conversation, which is where that refusal belongs.
        Err(e) => return Sorted::Unrecognised(format!("not JSON: {e}")),
    };
    let Some(obj) = v.as_object() else {
        return Sorted::Unrecognised("not a JSON object".into());
    };
    let present = |k: &str| obj.get(k).is_some_and(|x| !x.is_null());

    if present("svc") || present("dial") {
        return Sorted::HostTraffic;
    }
    if !present("output") && !present("err") {
        return Sorted::Unrecognised(format!(
            "a JSON object with none of svc, dial, output, err: {}",
            String::from_utf8_lossy(b)
        ));
    }
    match serde_json::from_slice::<Result_>(b) {
        Ok(res) => Sorted::Result(res),
        // Shaped like a result and would not decode as one: output is not a
        // string. A failure, not host traffic.
        Err(e) => Sorted::Unrecognised(format!("the result frame is unreadable: {e}")),
    }
}

/// Spawn a module as a child process.
///
/// Its own name is `argv[0]` and there are no further arguments: the task goes
/// in the task frame, never in the argument vector. The pre-shared key is in the
/// environment variable [`PSK_ENV`] — never in argv, where every local user
/// could read it from `ps` or `/proc/<pid>/cmdline` — and a stale value
/// inherited by the agent is replaced rather than left for the module to find.
pub fn spawn_module(exe: &str, args: &[&str], psk: &str) -> io::Result<impl ModuleProcess> {
    use std::process::{Command, Stdio};

    let mut cmd = Command::new(exe);
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_remove(PSK_ENV);
    if !psk.is_empty() {
        cmd.env(PSK_ENV, psk);
    }
    let child = cmd.spawn()?;
    Ok(ChildModule {
        child,
        deadline: DEFAULT_MODULE_DEADLINE,
        stderr: String::new(),
    })
}

struct ChildModule {
    child: std::process::Child,
    deadline: std::time::Duration,
    stderr: String,
}

impl ModuleProcess for ChildModule {
    fn stdout(&mut self) -> Box<dyn Read + Send + '_> {
        match self.child.stdout.as_mut() {
            Some(s) => Box::new(s),
            // Piped at spawn, so this is unreachable; an empty stream reads as
            // "ended without a result", which is the right answer anyway.
            None => Box::new(io::empty()),
        }
    }

    fn stdin(&mut self) -> Box<dyn Write + Send> {
        match self.child.stdin.take() {
            Some(s) => Box::new(s),
            None => Box::new(io::sink()),
        }
    }

    /// Wait for the process, up to the deadline.
    ///
    /// `None` means it is still running, and the runner then kills it. The
    /// wait is a poll rather than a blocking one so the agent decides when to
    /// give up rather than the child.
    ///
    /// IT SAID "the deadline is enforced by the agent and cannot be extended
    /// by the module", and that is not true of the caller: nothing reaches
    /// this function until `serve_invocation`'s `read_frame` loop has seen
    /// EOF, so a module that keeps its stdout open never gets here. The poll
    /// is correct; the claim about what it guarantees was not. See
    /// `DEFAULT_MODULE_DEADLINE`.
    fn wait(&mut self) -> io::Result<Option<i32>> {
        let start = std::time::Instant::now();
        loop {
            match self.child.try_wait()? {
                Some(status) => {
                    // The code, or 128 + the signal on a unix kill, which is the
                    // shell's convention and keeps "died on a signal" from
                    // looking like a clean exit.
                    let code = status.code().unwrap_or_else(|| signal_code(&status));
                    self.collect_stderr();
                    return Ok(Some(code));
                }
                None => {
                    if start.elapsed() >= self.deadline {
                        self.collect_stderr();
                        return Ok(None);
                    }
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
            }
        }
    }

    fn kill(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    fn stderr_tail(&self) -> String {
        self.stderr.clone()
    }
}

impl ChildModule {
    fn collect_stderr(&mut self) {
        if let Some(mut e) = self.child.stderr.take() {
            let mut s = String::new();
            // Best effort and bounded: diagnostics, never protocol. A module
            // that wrote megabytes to stderr must not cost the agent memory for
            // a message nobody parses.
            let mut buf = Vec::new();
            let _ = e.by_ref().take(8 << 10).read_to_end(&mut buf);
            s.push_str(&String::from_utf8_lossy(&buf));
            self.stderr = s;
        }
    }
}

#[cfg(unix)]
fn signal_code(status: &std::process::ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    status.signal().map(|s| 128 + s).unwrap_or(-1)
}

#[cfg(not(unix))]
fn signal_code(_status: &std::process::ExitStatus) -> i32 {
    -1
}
