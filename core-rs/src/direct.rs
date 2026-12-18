//! The direct-stream frame codec: length-prefixed sealed messages.
//!
//! The contract is `core-rs/testdata/direct-vectors.json`, a byte-identical copy
//! of `pkg/protocol/testdata/direct-vectors.json`; a Go test compares the two.
//!
//! # Why this path exists at all, when GossipSub works
//!
//! It does not reliably. GossipSub is best-effort and its publish reports
//! success either way, so a core whose only send path is the topic answers when
//! the mesh happens to forward. MEASURED 2026-11-19 against the live lab: this
//! core's commands arrived every time and its REPLIES arrived 2 of 5 times in
//! one console session and 0 of 4 in separate ones — the core logged every
//! answer as published and the operator's protocol layer never saw the frame.
//! Go has always tried a direct stream first and treated the topic as the
//! fallback; that ordering is not an optimisation, it is what makes an answer
//! arrive.
//!
//! # The layer order, which is the whole file
//!
//! marshal → pad → seal → length-prefix. The length counts the SEALED bytes, so
//! it is neither the message's length nor the padded frame's. A port that
//! prefixed before sealing writes a header the reader sizes a buffer from, and
//! then either overruns or truncates it.
//!
//! # One message per stream
//!
//! The reader reads one frame and the stream closes. The answer is NOT written
//! back on it: it travels on a NEW stream in the other direction. An
//! implementation that waited for a response on the same stream would wait
//! forever against a peer that is behaving correctly.
//!
//! This module is deliberately transport-free, like [`crate::via`], so the
//! framing can be checked against Go's vectors without a network;
//! [`crate::direct_service`] is the half that needs a swarm.

/// The length prefix, in bytes, big-endian.
pub const LENGTH_PREFIX: usize = 4;

/// The largest body a reader accepts, matching `pkg/protocol`'s
/// `maxStreamMessage`.
pub const MAX_STREAM_MESSAGE: usize = 2 << 20;

/// Why a frame could not be read — or, for [`frame`], written.
#[derive(Debug, PartialEq, Eq)]
pub enum FrameError {
    /// Fewer bytes than the header, or than the header promised.
    ShortRead,
    /// The declared length is past [`MAX_STREAM_MESSAGE`].
    ///
    /// REFUSED FROM THE HEADER ALONE, before a buffer exists: any peer on the
    /// swarm can send four bytes, and a reader that allocated first would turn
    /// them into an allocation of whatever those four bytes said.
    TooLarge,
}

/// Length-prefix an already-sealed body for a direct stream.
///
/// DIVERGENCE FROM THE REFERENCE, deliberate and recorded in the vectors' note:
/// Go's `writeFramed` does not check the cap, so it will emit a frame its own
/// reader refuses, and the fault then surfaces on the far side as a stream that
/// closed for no stated reason. Refusing locally turns that into an error with a
/// cause. Nothing a peer sends can reach this path, so the stricter rule cannot
/// make this core refuse traffic Go would accept.
pub fn frame(body: &[u8]) -> Result<Vec<u8>, FrameError> {
    if body.len() > MAX_STREAM_MESSAGE {
        return Err(FrameError::TooLarge);
    }
    let mut out = Vec::with_capacity(LENGTH_PREFIX + body.len());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    Ok(out)
}

/// The body length a 4-byte header declares, checked against the cap.
///
/// Separate from [`read_frame`] because a stream reader has to decide whether to
/// allocate BEFORE it has the body — which is the entire point of the check.
pub fn declared_len(header: &[u8]) -> Result<usize, FrameError> {
    if header.len() < LENGTH_PREFIX {
        return Err(FrameError::ShortRead);
    }
    let n = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
    // `>` and not `>=`: the cap itself is legal, and the vectors carry
    // `length-at-the-cap-is-accepted` so a port cannot quietly make the limit
    // one byte smaller than the reference's.
    if n > MAX_STREAM_MESSAGE {
        return Err(FrameError::TooLarge);
    }
    Ok(n)
}

/// Read one frame out of a buffer that holds it whole.
///
/// For the vectors and for a caller that already has the bytes. A stream reader
/// uses [`declared_len`] and then fills a buffer of that size.
pub fn read_frame(buf: &[u8]) -> Result<&[u8], FrameError> {
    let n = declared_len(buf)?;
    let end = LENGTH_PREFIX.checked_add(n).ok_or(FrameError::ShortRead)?;
    if buf.len() < end {
        // A SHORT BODY IS NEVER HANDED UP. The envelope would refuse it and the
        // fault would then be recorded against the wrong layer: a truncated
        // stream would look like a key mismatch.
        return Err(FrameError::ShortRead);
    }
    Ok(&buf[LENGTH_PREFIX..end])
}
