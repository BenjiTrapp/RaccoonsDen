//! Serving `via` streams on the swarm: the transport half of [`crate::via`].
//!
//! [`crate::via`] is deliberately transport-free, so it can be tested against a
//! pipe and checked against Go's vectors without a network. This module is the
//! other half: it takes the libp2p streams the swarm hands over, parses the
//! header with the SAME parse (`via::try_read_header`), and then does the one
//! thing that needs a transport — dial, or open a stream to the next hop, and
//! bridge.
//!
//! # Why the parse is shared and the bridge is not
//!
//! The header rules are a contract and live in one place; a second copy is how
//! two paths come to disagree about what a malformed header is. The BRIDGE
//! genuinely differs: a pipe is blocking and a libp2p stream is a future, so
//! this side copies with `futures::io::copy` and the sync handler copies with
//! `read`/`write`. The three lines that overlap — write the status byte, then
//! bridge — are written twice on purpose rather than abstracted into a trait
//! that would make both harder to read.
//!
//! # One task per stream
//!
//! A tunnel lives as long as its connection, and a forwarder that served them
//! one at a time would stall every other tunnel behind the first long-lived
//! one. The task owns the stream and ends when either side does.

/// ONE BUDGET FOR THE WHOLE VIA HANDSHAKE, as the reference has.
///
/// `pkg/via/via.go:56-58` names the same twenty seconds `handshakeTimeout` and
/// says what it covers: "bounds the header exchange + exit dial + status byte,
/// so a dead/black-holing hop fails fast instead of hanging the command". The
/// forwarder sets ONE stream deadline before reading the header (`:93`) and
/// clears it after the dial (`:155`), so the three phases share the budget.
///
/// THIS CONSTANT USED TO BOUND ONLY THE EXIT DIAL, and quoted that same Go line
/// while doing a third of what it describes. The header read looped on
/// `stream.read` with no deadline at all, and the intermediate hop's
/// `open_stream` likewise — so ANY MESH MEMBER COULD PARK HALF-OPEN VIA STREAMS
/// on a Rust forwarder, one task and one yamux stream each (capped at 512 per
/// connection), until the connection died. A Go forwarder resets them after
/// twenty seconds. Review E-I2, 2026-12-07.
///
/// The byte-count bound inside `read_header_async` does not help here and the
/// review said it "never trips because buf never grows" — it does grow, one byte
/// per iteration, and the bound does trip. What it guards against is a VERBOSE
/// peer; this guards against a SLOW one, and they are different attacks.
const VIA_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

/// The one error every phase of the handshake reports when the budget runs out.
fn handshake_timed_out() -> via::ViaError {
    via::ViaError::Io(std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        "the via handshake did not complete within 20s",
    ))
}

use futures::{AsyncReadExt, AsyncWriteExt, StreamExt};
use libp2p::{PeerId, Stream, StreamProtocol};
use libp2p_stream::{Control, IncomingStreams};
use tokio_util::compat::TokioAsyncReadCompatExt;

use crate::via;

/// Serve inbound `via` streams until the swarm stops handing them over.
///
/// `control` is needed because an intermediate hop has to OPEN a stream to the
/// next peer, which is the same capability inbound streams arrive through.
pub async fn serve(mut incoming: IncomingStreams, control: Control, protocol: StreamProtocol) {
    while let Some((peer, stream)) = incoming.next().await {
        let control = control.clone();
        let protocol = protocol.clone();
        tokio::spawn(async move {
            // A failure here is the tunnel's, not the node's: it is logged by
            // the caller's choice of nothing at all, because an implant that
            // narrated every refused dial would be writing a log of the
            // operator's reconnaissance.
            let _ = serve_one(peer, stream, control, protocol).await;
        });
    }
}

/// Serve one stream: read the header, then dial or forward.
async fn serve_one(
    _peer: PeerId,
    mut stream: Stream,
    mut control: Control,
    protocol: StreamProtocol,
) -> Result<(), via::ViaError> {
    // `consumed` is deliberately dropped and that is now SOUND rather than a
    // bug: `read_header_async` no longer reads past the header, so there is
    // nothing beyond it to carry. It used to read in 64-byte chunks into a local
    // buffer and return the byte count along with the header — and this caller
    // threw all three away, so any payload that arrived in the same read as the
    // header vanished in the middle of a tunnel.
    // THE BUDGET STARTS HERE, before the first byte is read, and every phase
    // below is bounded by the SAME instant rather than by its own fresh twenty
    // seconds. Three separate bounds would let a patient peer hold a forwarder
    // for sixty, which is not what the reference's single stream deadline does.
    let deadline = tokio::time::Instant::now() + VIA_HANDSHAKE_TIMEOUT;

    let (target, hops, _consumed) =
        match tokio::time::timeout_at(deadline, read_header_async(&mut stream)).await {
            Ok(r) => r?,
            Err(_) => return Err(handshake_timed_out()),
        };

    if hops.is_empty() {
        return exit_hop(stream, &target, deadline).await;
    }

    // An intermediate hop. The next peer's id is a string on the wire; a string
    // that is not a peer id is the initiator's mistake, and the stream is
    // dropped rather than answered — there is nothing true to say, because this
    // peer never reached anybody to get a status from.
    let Ok(next) = hops[0].parse::<PeerId>() else {
        return Err(via::ViaError::MalformedHeader("a hop is not a peer id"));
    };
    let mut out = match tokio::time::timeout_at(deadline, control.open_stream(next, protocol)).await
    {
        Ok(r) => r.map_err(|e| via::ViaError::Io(std::io::Error::other(e)))?,
        Err(_) => return Err(handshake_timed_out()),
    };

    // The header is replayed with the hops that remain, so the next peer sees
    // exactly what this one saw minus itself.
    let mut header = Vec::new();
    via::write_header(&mut header, &target, &hops[1..])?;
    out.write_all(&header).await.map_err(via::ViaError::Io)?;

    // Both directions, raw: the exit's status byte and all payload flow through
    // untouched, which is what makes a chain of any length work without each
    // hop understanding the protocol being tunnelled.
    let (mut in_r, mut in_w) = stream.split();
    let (mut out_r, mut out_w) = out.split();
    let a = futures::io::copy(&mut in_r, &mut out_w);
    let b = futures::io::copy(&mut out_r, &mut in_w);
    let _ = futures::future::join(a, b).await;
    Ok(())
}

/// This peer is the exit: make the real TCP connection, report, bridge.
async fn exit_hop(
    mut stream: Stream,
    target: &str,
    deadline: tokio::time::Instant,
) -> Result<(), via::ViaError> {
    // BOUNDED, as `pkg/via/via.go:109` bounds it with `net.DialTimeout(…,
    // handshakeTimeout)`: against a filtered port an unbounded connect holds
    // this task and its socket until the OS gives up, and never sends the
    // initiator the dial-failure reason it is blocked waiting for.
    let dial = tokio::time::timeout_at(deadline, tokio::net::TcpStream::connect(target)).await;
    let conn = match dial.unwrap_or(Err(std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        "dial timed out",
    ))) {
        Ok(c) => c,
        Err(e) => {
            // Status first, then a short host-free reason — the same two bytes
            // on the wire as the sync handler writes, and the same reason
            // mapping, so an initiator cannot tell which path served it.
            let mut out = vec![via::STATUS_DIAL_FAIL];
            out.extend_from_slice(via::dial_fail_reason(&e).as_bytes());
            stream.write_all(&out).await.map_err(via::ViaError::Io)?;
            let _ = stream.close().await;
            return Ok(());
        }
    };
    stream
        .write_all(&[via::STATUS_OK])
        .await
        .map_err(via::ViaError::Io)?;

    let (mut net_r, mut net_w) = conn.compat().split();
    let (mut s_r, mut s_w) = stream.split();
    let a = futures::io::copy(&mut s_r, &mut net_w);
    let b = futures::io::copy(&mut net_r, &mut s_w);
    let _ = futures::future::join(a, b).await;
    Ok(())
}

/// Read a header from an async stream, one chunk at a time, using the shared
/// parse.
///
/// It reads into a buffer and retries, so a header split across reads is
/// assembled rather than refused — and so the bounds are enforced by
/// `try_read_header` rather than by a second copy of them here.
/// Read the header, ONE BYTE AT A TIME, so nothing beyond it is consumed.
///
/// THIS USED TO READ IN 64-BYTE CHUNKS and the surplus was lost. The header is
/// followed immediately by tunnelled payload, and both of this function's
/// callers hand the stream straight to a raw copy afterwards — the exit hop to
/// its TCP socket, the forward hop to the next peer — so a byte read here and
/// not carried is a byte deleted from the middle of somebody's SMB or LDAP
/// session, with no error anywhere.
///
/// `file_service::read_line` already had this right and says so in as many
/// words: "Go gets away with `bufio` because it keeps reading the body from the
/// same reader; here the stream is handed to a copy afterwards, so nothing may
/// be read ahead." The reference has the same shape for the same reason —
/// `pkg/via/via.go:94,128` wraps the stream in a `bufio.Reader` and then carries
/// THAT READER into the bridge rather than the bare stream.
///
/// LATENT, NOT LIVE, when it was found: `pkg/via/via.go:185` writes the header
/// and then blocks on the status byte, so a Go initiator never has payload in
/// flight behind a header. It was one protocol change or one non-Go initiator
/// away from silent corruption.
///
/// THE COST IS ONE READ PER HEADER BYTE, bounded by the same limit the loop
/// already enforced — a few hundred at most, once per tunnel setup, which is
/// what `file_service` accepted for the identical reason.
async fn read_header_async(
    stream: &mut Stream,
) -> Result<(String, Vec<String>, usize), via::ViaError> {
    let mut buf = Vec::with_capacity(128);
    let mut one = [0u8; 1];
    loop {
        if let Some(found) = via::try_read_header(&buf)? {
            return Ok(found);
        }
        let n = stream.read(&mut one).await.map_err(via::ViaError::Io)?;
        if n == 0 {
            return Err(via::ViaError::ShortHeader);
        }
        buf.push(one[0]);
        // A header cannot be longer than its own bounds allow; a peer that
        // keeps sending without completing one is not going to.
        if buf.len() > via::MAX_TARGET_LEN + via::MAX_HOPS * (via::MAX_HOP_LEN + 4) + 8 {
            return Err(via::ViaError::MalformedHeader("header never completed"));
        }
    }
}
