//! Serving `download` and `upload` on the swarm: the transport half of
//! [`crate::file`].
//!
//! [`crate::file`] is transport-free so the framing can be checked against Go's
//! vectors without a network. This module is the other half: it opens the
//! stream, writes the header, and moves the bytes.
//!
//! # Why a channel and a hook
//!
//! `commands::dispatch` is synchronous and has no swarm handle — deliberately,
//! because a command's job is to produce an answer and not to know about
//! libp2p. Go has the same separation and solves it the same way: `pkg/command`
//! must not import `pkg/polling`, so `retime` reaches a hook the rascal
//! registers at startup. [`install`] is that hook.
//!
//! The command's thread then BLOCKS on a oneshot while this task does the work.
//! That is safe only because command execution already moved off the event loop
//! (see `main`): the swarm keeps being polled, so the stream can actually open.
//! Before that change this design would have deadlocked.
//!
//! # Reading the response line one byte at a time
//!
//! A `fetch` responder sends `OK <size>\n` and then the file. A buffered reader
//! would swallow the first bytes of the body along with the line, and Go gets
//! away with `bufio` only because it keeps reading from the same reader
//! afterwards. Here the line is read byte by byte, capped, so the body starts
//! exactly where it should.

use std::sync::OnceLock;

use futures::{AsyncReadExt, AsyncWriteExt};
use libp2p::{PeerId, StreamProtocol};
use libp2p_stream::Control;
use tokio::sync::{mpsc, oneshot};
use tokio_util::compat::{TokioAsyncReadCompatExt, TokioAsyncWriteCompatExt};

use crate::file;

/// How long the far side has to accept a file stream.
const OPEN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// The longest response line accepted before giving up.
///
/// A responder that never sends a newline would otherwise be read forever. The
/// real line is about twenty bytes; this is slack, not a budget.
const MAX_RESPONSE_LINE: usize = 1024;

/// A resolved transfer and somewhere to put its result.
pub struct Request {
    pub plan: file::Plan,
    pub reply: oneshot::Sender<Result<u64, String>>,
}

static TRANSPORT: OnceLock<mpsc::Sender<Request>> = OnceLock::new();

/// Register the channel commands reach the swarm through. Called once, at
/// startup.
///
/// A `OnceLock` and not a settable global: trust and transport are established
/// when the node starts, and nothing a peer sends may replace either. Go says
/// the same thing about `signing.AddOperatorKey` — "there is deliberately no
/// wire command path that calls this".
pub fn install(tx: mpsc::Sender<Request>) {
    let _ = TRANSPORT.set(tx);
}

/// Whether a transport is installed. False in a test binary and in any build
/// that has no node, which is why the commands check it rather than assuming.
pub fn available() -> bool {
    TRANSPORT.get().is_some()
}

/// What a build with no node answers. Not "failed": there is no transport at
/// all, and saying so is better than a transport error for a transport that was
/// never there.
pub const NO_TRANSPORT: &str = "no file transport is installed on this core";

/// Carry out a plan, and wait for it.
///
/// BLOCKS, and is called only from a command worker thread. The event loop is
/// what serves the request, so this is a hand-off and not a deadlock — but only
/// because execution lives off that loop.
pub fn run(plan: &file::Plan) -> Result<u64, String> {
    let Some(tx) = TRANSPORT.get() else {
        return Err(NO_TRANSPORT.to_string());
    };
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.blocking_send(Request {
        plan: plan.clone(),
        reply: reply_tx,
    })
    .map_err(|_| "the file transport is gone".to_string())?;
    reply_rx
        .blocking_recv()
        .map_err(|_| "the file transport dropped the request".to_string())?
}

/// Serve file requests until the channel closes.
pub async fn serve(mut rx: mpsc::Receiver<Request>, control: Control, protocol: StreamProtocol) {
    while let Some(req) = rx.recv().await {
        let mut control = control.clone();
        let protocol = protocol.clone();
        // ONE TASK PER TRANSFER. A multi-megabyte download would otherwise hold
        // up every other command's file work behind it, and the command threads
        // that asked are already blocked — serialising here would turn four
        // workers into one.
        tokio::spawn(async move {
            let Request { plan, reply } = req;
            let r = match plan.direction {
                file::Direction::Send => {
                    send_file(
                        &mut control,
                        protocol,
                        plan.to,
                        &plan.peer_path,
                        &plan.own_path,
                    )
                    .await
                }
                file::Direction::Receive => {
                    receive_file(
                        &mut control,
                        protocol,
                        plan.to,
                        &plan.peer_path,
                        &plan.own_path,
                    )
                    .await
                }
            };
            let _ = reply.send(r);
        });
    }
}

async fn open(
    control: &mut Control,
    protocol: StreamProtocol,
    to: PeerId,
    header: Vec<u8>,
) -> Result<libp2p::Stream, String> {
    let mut stream = tokio::time::timeout(OPEN_TIMEOUT, control.open_stream(to, protocol))
        .await
        .map_err(|_| "failed to open stream to operator: timed out".to_string())?
        .map_err(|e| format!("failed to open stream to operator: {e}"))?;
    stream
        .write_all(&header)
        .await
        .map_err(|e| format!("failed to open stream to operator: {e}"))?;
    Ok(stream)
}

/// `download`: our file goes out, the operator saves it.
async fn send_file(
    control: &mut Control,
    protocol: StreamProtocol,
    to: PeerId,
    peer_path: &str,
    own_path: &std::path::Path,
) -> Result<u64, String> {
    // OPENED BEFORE THE STREAM, as the reference does: a file we cannot read is
    // our own fault and should not cost the operator a stream.
    let f = tokio::fs::File::open(own_path)
        .await
        .map_err(|e| format!("failed to open file on target: {e}"))?;

    let mut stream = open(
        control,
        protocol,
        to,
        file::header(file::Direction::Send.header_cmd(), peer_path),
    )
    .await?;
    let copied = futures::io::copy(f.compat(), &mut stream)
        .await
        .map_err(|e| format!("failed during file transfer: {e}"))?;
    // CLOSED, not dropped: the operator reads until the stream ends, so a reset
    // instead of a clean close would truncate the file it just saved.
    stream
        .close()
        .await
        .map_err(|e| format!("failed during file transfer: {e}"))?;
    Ok(copied)
}

/// `upload`: the operator's file comes in, we save it.
async fn receive_file(
    control: &mut Control,
    protocol: StreamProtocol,
    to: PeerId,
    peer_path: &str,
    own_path: &std::path::Path,
) -> Result<u64, String> {
    let mut stream = open(
        control,
        protocol,
        to,
        file::header(file::Direction::Receive.header_cmd(), peer_path),
    )
    .await?;

    let line = read_line(&mut stream)
        .await
        .map_err(|e| format!("failed to read stream response: {e}"))?;
    let (ok, _advisory_size) = file::fetch_verdict(&line);
    if !ok {
        // The WHOLE far-side line, prefix included, as the reference quotes it.
        return Err(format!(
            "operator agent failed to open file: {}",
            line.trim()
        ));
    }

    let f = tokio::fs::File::create(own_path)
        .await
        .map_err(|e| format!("failed to create file on target: {e}"))?;
    let mut out = f.compat_write();
    let copied = futures::io::copy(&mut stream, &mut out)
        .await
        .map_err(|e| format!("failed during file transfer: {e}"))?;
    // FLUSHED, because a compat writer buffers: without this the last chunk of
    // every upload stays in memory and the file on disk is short.
    out.flush()
        .await
        .map_err(|e| format!("failed during file transfer: {e}"))?;
    Ok(copied)
}

/// Read up to and including the first newline, ONE BYTE AT A TIME.
///
/// A buffered reader would swallow the start of the body with the line. Go gets
/// away with `bufio` because it keeps reading the body from the same reader;
/// here the stream is handed to a copy afterwards, so nothing may be read ahead.
async fn read_line(stream: &mut libp2p::Stream) -> Result<String, String> {
    let mut out = Vec::new();
    let mut b = [0u8; 1];
    loop {
        match stream.read(&mut b).await {
            Ok(0) => {
                // The stream ended without a newline. Whatever arrived is the
                // answer; an empty one reads as success, which matches the
                // reference's "anything that is not ERROR".
                break;
            }
            Ok(_) => {
                if b[0] == b'\n' {
                    break;
                }
                out.push(b[0]);
                if out.len() > MAX_RESPONSE_LINE {
                    return Err(format!(
                        "the response line passed {MAX_RESPONSE_LINE} bytes without a newline"
                    ));
                }
            }
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}
