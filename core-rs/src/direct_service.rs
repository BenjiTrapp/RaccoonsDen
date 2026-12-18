//! Sending a message on a direct stream: the transport half of [`crate::direct`].
//!
//! # Why this exists, measured
//!
//! GossipSub is best-effort and its publish reports success either way. On the
//! live lab (2026-11-19) this core's commands arrived every time and its replies
//! arrived 2 of 5 times in one console session and 0 of 4 in separate ones: the
//! core logged every answer as published and the operator's protocol layer never
//! saw the frame. Go's `SendResponseWithCmdID` has always opened a direct stream
//! first and used the topic only as a fallback.
//!
//! # Why a task and a channel, rather than awaiting in the event loop
//!
//! Opening a stream needs the swarm to be POLLED while the open is pending, and
//! the event loop is what polls it. Awaiting `open_stream` inside that loop
//! deadlocks until the timeout: the future that would complete the open can only
//! make progress if the loop moves on. So replies go out through a channel to
//! this task, which holds its own `Control`, and anything it cannot deliver
//! comes back on `fallback` for the loop to publish.
//!
//! # One task per message
//!
//! A peer that accepts a stream and then stops reading would otherwise hold up
//! every other answer behind it for the write timeout. The timeouts bound each
//! attempt; the spawn keeps them from queueing.
//!
//! # Outbound only, deliberately
//!
//! This core does not ACCEPT direct streams on the mesh's `sync` protocol, and
//! that is a decision rather than an omission. Registering it would make the
//! operator's `Send` prefer a direct stream for COMMANDS — which currently
//! arrive reliably over the topic precisely because the attempt fails and Go
//! falls back. An inbound handler that got the forward-secrecy fall-through
//! wrong would break a working path: with the stream open, Go no longer falls
//! back. The inbound half belongs with a port of `fs_handshake`'s responder
//! side, which exists but is not wired here.

use std::time::Duration;

use futures::AsyncWriteExt;
use libp2p::{PeerId, StreamProtocol};
use libp2p_stream::Control;
use tokio::sync::mpsc;

use crate::direct;

/// Go's `sendDirect` gives the stream open a 5 s context.
const OPEN_TIMEOUT: Duration = Duration::from_secs(5);

/// …and the write a 10 s deadline (`streamRWDeadline`).
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// A sealed message and the peer it is for.
#[derive(Debug)]
pub struct Outgoing {
    pub to: PeerId,
    /// Already marshalled, padded and sealed. This half only frames it.
    pub blob: Vec<u8>,
}

/// Why a direct send did not happen. Carried so the caller's log can say which,
/// because "the reply did not arrive" has too many causes to guess between.
#[derive(Debug)]
pub enum SendError {
    /// The body is past the frame cap; see [`direct::frame`].
    TooLarge,
    /// No stream to the peer within [`OPEN_TIMEOUT`] — the ordinary case when a
    /// peer does not speak this protocol, and the one the fallback exists for.
    Open(String),
    /// The stream opened and the bytes did not get out.
    Write(String),
}

/// Deliver queued messages on direct streams, handing failures to `fallback`.
///
/// Returns when `rx` closes, which is when the node stops.
pub async fn run(
    mut rx: mpsc::Receiver<Outgoing>,
    control: Control,
    protocol: StreamProtocol,
    fallback: mpsc::Sender<Vec<u8>>,
) {
    while let Some(out) = rx.recv().await {
        let mut control = control.clone();
        let protocol = protocol.clone();
        let fallback = fallback.clone();
        tokio::spawn(async move {
            if let Err(_e) = send_one(&mut control, protocol, out.to, &out.blob).await {
                // NOT LOGGED HERE. A peer that does not speak this protocol
                // fails every time, which on a Go mesh without direct support
                // would be a line per answer; the fallback is the normal path
                // then, not an incident. The caller decides what to say.
                let _ = fallback.send(out.blob).await;
            }
        });
    }
}

/// Open a stream, write one frame, close it.
///
/// ONE MESSAGE PER STREAM and NOTHING IS READ BACK: the answer to this message,
/// if there is one, arrives on a new stream in the other direction. Waiting here
/// would wait forever against a peer that is behaving correctly.
pub async fn send_one(
    control: &mut Control,
    protocol: StreamProtocol,
    to: PeerId,
    blob: &[u8],
) -> Result<(), SendError> {
    let framed = direct::frame(blob).map_err(|_| SendError::TooLarge)?;

    let stream = tokio::time::timeout(OPEN_TIMEOUT, control.open_stream(to, protocol))
        .await
        .map_err(|_| SendError::Open("timed out".into()))?
        .map_err(|e| SendError::Open(e.to_string()))?;

    tokio::time::timeout(WRITE_TIMEOUT, async move {
        let mut stream = stream;
        stream.write_all(&framed).await?;
        // CLOSED, not just dropped: the reader is reading a length-prefixed
        // frame and a dropped stream can reach it as a reset before the bytes
        // are flushed, which looks to the far side like a truncated frame.
        stream.close().await
    })
    .await
    .map_err(|_| SendError::Write("timed out".into()))?
    .map_err(|e| SendError::Write(e.to_string()))?;

    Ok(())
}
