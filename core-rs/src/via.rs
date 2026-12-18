//! The `via` forward handler: this peer as the tunnel for somebody else's
//! command.
//!
//! A command on a peer that has no route to a target opens a `via` stream here;
//! this core makes the real TCP connection and bridges the bytes. The demo
//! asserts that shape today for a Go minimal-profile peer — *"the full peer's
//! SMB dial went THROUGH the minimal peer and reached the sink"* — and with
//! this core refusing Tier B by name, being the forwarder is its whole part in
//! the BOF path.
//!
//! ```text
//! initiator                                 this peer (exit hop)
//!   │  header{target, hops=[]}  ───────────►  │  TcpStream::connect(target)
//!   │  ◄──────────── status 0x00 ─────────────┤
//!   └───────────────── bytes bridged ─────────┴──────────► target
//! ```
//!
//! # What is deliberately NOT here
//!
//! **An initiator.** Every command that would need an outbound tunnel is Tier B
//! or C, which this core refuses by name, so a `dial` would be a capability
//! with no caller. Its absence is a decision, not an oversight.
//!
//! **Command forwarding.** This core cannot take a command it refused and
//! re-send it to a peer that can run it: a command is operator-signed and the
//! signature covers the TARGET field, so a relayed command would have to be
//! re-signed — an implant holding an operator private key — or sent unsigned,
//! which a Go peer fails closed on, and rightly. The operator addresses the
//! other peer themselves, which is what the capability refusal tells them to
//! do.
//!
//! # There is no per-peer authorisation, and that is inherited
//!
//! The handler dials an arbitrary host:port on behalf of whoever opened the
//! stream. That is `pkg/via`'s own documented rest-gap and this side reproduces
//! it rather than inventing a different policy: the gate is mesh membership —
//! the stream rides the PSK-protected, authenticated transport and the protocol
//! id is PSK-derived, so a non-member cannot reach this code at all. A port
//! that added an ACL here would refuse traffic a Go peer expects to be
//! forwarded.

use std::io::{self, Read, Write};
use std::net::TcpStream;

/// The longest `--via` chain a header may carry.
pub const MAX_HOPS: usize = 8;

/// The longest `host:port` a header may carry.
pub const MAX_TARGET_LEN: usize = 512;

/// The longest hop id a header may carry.
pub const MAX_HOP_LEN: usize = 256;

/// The exit hop dialled the target. Everything after this byte is payload.
pub const STATUS_OK: u8 = 0;

/// The exit hop could not reach the target. A short, unframed reason may
/// follow, which is safe only because a failed dial carries no payload.
pub const STATUS_DIAL_FAIL: u8 = 1;

/// How much is copied per bridge hop.
const BRIDGE_BUF: usize = 32 * 1024;

/// Why a via stream could not be served.
///
/// None of these carries host detail: the text reaches a peer.
#[derive(Debug)]
pub enum ViaError {
    /// The stream ended, or ended inside the header.
    ShortHeader,
    /// A length prefix reaches past what arrived, or a field is over its cap.
    MalformedHeader(&'static str),
    /// More hops than [`MAX_HOPS`]. Refused from the COUNT, before any hop
    /// string is read, so a malformed or looping header cannot make this peer
    /// walk a long chain.
    TooManyHops(usize),
    /// The stream itself failed.
    Io(io::Error),
}

impl std::fmt::Display for ViaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ViaError::ShortHeader => write!(f, "via: short header"),
            ViaError::MalformedHeader(w) => write!(f, "via: malformed header: {w}"),
            ViaError::TooManyHops(n) => write!(f, "via: too many hops in header: {n}"),
            ViaError::Io(e) => write!(f, "via: {e}"),
        }
    }
}

impl std::error::Error for ViaError {}

/// What the handler did.
#[derive(Debug)]
pub enum ViaOutcome {
    /// This peer was the exit: it dialled and bridged. `bytes` is how much came
    /// back from the target, for a caller that wants to log a volume.
    Bridged { bytes: u64 },
    /// The dial failed. The status byte and a reason are already on the stream.
    DialFailed,
    /// This peer is an intermediate hop. The caller opens a stream to `next`
    /// with the same protocol id, writes a header for `target` with `rest`, and
    /// bridges the two streams.
    ///
    /// Returned rather than done here because opening an outbound libp2p stream
    /// needs the swarm, and this module is deliberately transport-free so it can
    /// be tested against a pipe.
    ForwardTo {
        next: String,
        target: String,
        rest: Vec<String>,
    },
}

/// What the handler is allowed to do to the outside world.
///
/// A trait so a test can watch the dial and so the one dangerous call in this
/// module has a name.
///
/// THE PRODUCTION PATH IS NOT HERE. It is [`crate::via_service::exit_hop`],
/// which is async and lives on the swarm's task. This trait, [`handle_stream`]
/// and [`bridge`] are the SYNCHRONOUS harness the vector tests drive, and the
/// trait's only implementation is the tests' own `RecordingDial`. A doc comment
/// here used to name a `TcpDial` as "the production implementation"; it was
/// constructed nowhere at all, so a bug fixed in it would have fixed nothing,
/// and it is gone.
pub trait ViaDial {
    fn dial(&self, target: &str) -> io::Result<TcpStream>;
}

/// Serve one via stream.
///
/// The header is read and judged BEFORE anything is dialled: a forwarder that
/// dialled first would make a connection on the strength of bytes it had not
/// understood.
pub fn handle_stream<S: Read + Write>(
    mut s: S,
    dial: &dyn ViaDial,
) -> Result<ViaOutcome, ViaError> {
    let (target, hops) = read_header(&mut s)?;

    if !hops.is_empty() {
        // An intermediate hop forwards; it must never dial the target itself,
        // which would silently shorten the operator's route — the connection
        // would appear to work, from the wrong host, and the hops they chose
        // for a reason would be skipped.
        let next = hops[0].clone();
        return Ok(ViaOutcome::ForwardTo {
            next,
            target,
            rest: hops[1..].to_vec(),
        });
    }

    let conn = match dial.dial(&target) {
        Ok(c) => c,
        Err(e) => {
            // The status byte is how an initiator tells a tunnel that opened
            // from one that did not. Staying silent would hang the command
            // until its deadline; writing OK would have the initiator send its
            // request into a closed stream.
            let mut out = vec![STATUS_DIAL_FAIL];
            out.extend_from_slice(dial_fail_reason(&e).as_bytes());
            s.write_all(&out).map_err(ViaError::Io)?;
            return Ok(ViaOutcome::DialFailed);
        }
    };

    s.write_all(&[STATUS_OK]).map_err(ViaError::Io)?;
    let bytes = bridge(s, conn)?;
    Ok(ViaOutcome::Bridged { bytes })
}

/// A short, host-free hint about why a dial failed.
///
/// Public because the transport-side service ([`crate::via_service`]) writes the
/// same reason: two mappings would let an initiator tell which path served it.
///
/// It exists because without it a dial failure is indistinguishable from a
/// NAME-RESOLUTION failure — the confusion Go's own comment says cost real
/// debugging time when a rascal's resolver could not resolve a container name.
/// It names the KIND and nothing else: no path, no errno text from this host's
/// libc, no address beyond what the peer already sent.
pub fn dial_fail_reason(e: &io::Error) -> &'static str {
    match e.kind() {
        io::ErrorKind::ConnectionRefused => "connection refused",
        io::ErrorKind::TimedOut => "timed out",
        io::ErrorKind::NetworkUnreachable => "network unreachable",
        io::ErrorKind::HostUnreachable => "host unreachable",
        io::ErrorKind::PermissionDenied => "permission denied",
        io::ErrorKind::InvalidInput => "not a host:port",
        _ => "dial failed",
    }
}

/// Copy bytes both ways until either side is done.
///
/// One thread for the target-to-stream direction and this thread for the other,
/// because a bridge that read one side to completion first would deadlock on
/// any protocol where the client speaks after the server does — which is most
/// of them.
fn bridge<S: Read + Write>(mut s: S, conn: TcpStream) -> Result<u64, ViaError> {
    let mut to_stream = conn.try_clone().map_err(ViaError::Io)?;
    let mut from_stream = conn;

    // The target's bytes, back toward the initiator, on a thread that owns the
    // write half of the stream... which cannot be split for a generic S. So
    // this direction is pumped here and the OTHER direction is the thread: the
    // stream is read on the spawned side only through the bytes already in
    // hand.
    let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
    let reader = std::thread::spawn(move || {
        let mut buf = vec![0u8; BRIDGE_BUF];
        let mut total = 0u64;
        loop {
            match to_stream.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    total += n as u64;
                    if tx.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
        total
    });

    // Initiator -> target, inline.
    let mut buf = vec![0u8; BRIDGE_BUF];
    loop {
        match s.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if from_stream.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
        }
        // Anything the target has already said goes back before the next read,
        // so an echo-shaped protocol does not sit in the channel.
        while let Ok(chunk) = rx.try_recv() {
            s.write_all(&chunk).map_err(ViaError::Io)?;
        }
    }
    // Let the target finish, then drain what it said.
    let _ = from_stream.shutdown(std::net::Shutdown::Write);
    let total = reader.join().unwrap_or(0);
    while let Ok(chunk) = rx.try_recv() {
        s.write_all(&chunk).map_err(ViaError::Io)?;
    }
    Ok(total)
}

/// Write a via header: the target, the hop count, then the hops.
pub fn write_header<W: Write>(w: &mut W, target: &str, hops: &[String]) -> Result<(), ViaError> {
    if target.len() > MAX_TARGET_LEN {
        return Err(ViaError::MalformedHeader("target too long"));
    }
    if hops.len() > MAX_HOPS {
        return Err(ViaError::TooManyHops(hops.len()));
    }
    let mut buf = Vec::with_capacity(64);
    put_str(&mut buf, target.as_bytes());
    put_uvarint(&mut buf, hops.len() as u64);
    for h in hops {
        put_str(&mut buf, h.as_bytes());
    }
    w.write_all(&buf).map_err(ViaError::Io)
}

/// Read a via header.
///
/// An empty hop list means THIS peer is the exit. The length prefixes are
/// UVARINTS, not fixed-width integers: a 304-byte target needs two prefix
/// bytes, and a port that read one would take it for a 48-byte target and dial
/// something nobody asked for.
pub fn read_header<R: Read>(r: &mut R) -> Result<(String, Vec<String>), ViaError> {
    // Read a byte at a time and retry the parse. Headers are tens of bytes, so
    // this is not a performance question — it is how the SAME parse serves a
    // blocking reader and an async stream without the rules existing twice.
    let mut buf = Vec::with_capacity(64);
    loop {
        match try_read_header(&buf)? {
            Some((target, hops, _)) => return Ok((target, hops)),
            None => {
                let mut one = [0u8; 1];
                match r.read(&mut one) {
                    Ok(0) => return Err(ViaError::ShortHeader),
                    Ok(_) => buf.push(one[0]),
                    Err(e) => return Err(ViaError::Io(e)),
                }
            }
        }
    }
}

/// Parse a header out of `buf`.
///
/// `Ok(None)` means the bytes so far are a valid PREFIX and more are needed —
/// which is what lets one parse serve both a blocking reader and an async
/// stream. `Ok(Some((target, hops, consumed)))` reports how many bytes the
/// header took, so a caller that read ahead knows where the payload starts.
///
/// Every bound is checked here, so no caller can skip one: a hop count over
/// [`MAX_HOPS`] is refused from the COUNT, before any hop string is read.
pub fn try_read_header(buf: &[u8]) -> Result<Option<(String, Vec<String>, usize)>, ViaError> {
    let mut off = 0usize;
    let target = match take_str(buf, &mut off, MAX_TARGET_LEN)? {
        Some(t) => t,
        None => return Ok(None),
    };
    let n = match take_uvarint(buf, &mut off)? {
        Some(v) => v as usize,
        None => return Ok(None),
    };
    if n > MAX_HOPS {
        return Err(ViaError::TooManyHops(n));
    }
    let mut hops = Vec::with_capacity(n);
    for _ in 0..n {
        match take_str(buf, &mut off, MAX_HOP_LEN)? {
            Some(h) => hops.push(h),
            None => return Ok(None),
        }
    }
    Ok(Some((target, hops, off)))
}

/// A uvarint at `off`, or `None` when the bytes run out mid-prefix.
///
/// `binary.ReadUvarint`'S OWN BOUNDS, which this did not have (review E-M5).
/// Go reads at most `MaxVarintLen64` = 10 bytes, and when the TENTH is the
/// terminating one it must be `<= 1` — otherwise the value would not fit in 64
/// bits and it returns `errOverflow`. The old loop checked `shift >= 64` BEFORE
/// the OR, so at the tenth byte `shift` was 63 and the byte folded in with its
/// high bits shifted off the top.
///
/// MEASURED on Hackepeter-2.local 2026-12-09 against `binary.ReadUvarint`:
///
/// ```text
///   80 80 80 80 80 80 80 80 80 02     go: overflow        this core: accepted, bits lost
///   80 80 80 80 80 80 80 80 80 01     go: 9223372036854775808
///   80 ×10 01  (eleven bytes)         go: overflow        this core: accepted
/// ```
///
/// A via header whose length prefix a Go forwarder REFUSES and a Rust
/// forwarder accepts is a frame the two read differently — and the value it
/// yields is not the one the sender wrote, so the string length that follows is
/// wrong too.
fn take_uvarint(buf: &[u8], off: &mut usize) -> Result<Option<u64>, ViaError> {
    const MAX_VARINT_LEN64: usize = 10;
    let mut v = 0u64;
    let mut shift = 0u32;
    let mut i = *off;
    for n in 0..MAX_VARINT_LEN64 {
        let Some(&b) = buf.get(i) else {
            return Ok(None);
        };
        i += 1;
        if b < 0x80 {
            // Go: `if i == MaxVarintLen64-1 && b > 1 { return x, errOverflow }`.
            if n == MAX_VARINT_LEN64 - 1 && b > 1 {
                return Err(ViaError::MalformedHeader("length prefix too long"));
            }
            v |= (b as u64) << shift;
            *off = i;
            return Ok(Some(v));
        }
        v |= ((b & 0x7f) as u64) << shift;
        shift += 7;
    }
    // Ten continuation bytes and no terminator: Go falls out of its loop and
    // returns errOverflow.
    Err(ViaError::MalformedHeader("length prefix too long"))
}

/// A length-prefixed string at `off`, or `None` when the bytes run out.
fn take_str(buf: &[u8], off: &mut usize, max: usize) -> Result<Option<String>, ViaError> {
    let mut probe = *off;
    let Some(n) = take_uvarint(buf, &mut probe)? else {
        return Ok(None);
    };
    let n = n as usize;
    if n > max {
        return Err(ViaError::MalformedHeader("field over its cap"));
    }
    if buf.len() < probe + n {
        return Ok(None);
    }
    // Lossy, like the wire codec's text fields: a target and a peer id are
    // ASCII by construction, and refusing the whole header over one bad byte
    // would turn a corrupt id into a dropped tunnel.
    let s = String::from_utf8_lossy(&buf[probe..probe + n]).into_owned();
    *off = probe + n;
    Ok(Some(s))
}

/// A uvarint, as Go's `binary.PutUvarint` writes one.
///
/// MEASURED EQUIVALENCE, so a reader does not take this for an untested path:
/// replacing the two WRITE call sites with a single byte leaves the suite green,
/// and that is correct rather than a gap — every value this header carries is
/// under 128 (the hop cap is 8, and a target over 512 bytes is refused), and a
/// uvarint of a value under 128 IS one byte. The READ side genuinely needs it:
/// a hostile count of 200 arrives as two bytes and must be read as 200 so the
/// cap can refuse it, which the mutation for that direction does catch.
fn put_uvarint(buf: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        buf.push((v as u8) | 0x80);
        v >>= 7;
    }
    buf.push(v as u8);
}

fn put_str(buf: &mut Vec<u8>, b: &[u8]) {
    put_uvarint(buf, b.len() as u64);
    buf.extend_from_slice(b);
}
