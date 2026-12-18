//! The length-padding layer, between the wire codec and the PSK envelope.
//!
//! The contract is `core-rs/testdata/shaper-vectors.json`, a byte-identical copy
//! of `pkg/protocol/testdata/shaper-vectors.json`; a Go test compares the two.
//!
//! WHY THIS LAYER WAS MISSED, which is the only reason worth writing down. It is
//! invisible in Go's source unless you follow the publish path two calls deeper
//! than it looks: `Send` marshals a message, and `publishMessage` pads it
//! afterwards — but only when a traffic shaper is active, and the shaper is
//! active whenever a mesh key is set. On a real mesh that is always. So the
//! padding is unconditional in practice and conditional in the code, and a port
//! that read `Send` and the envelope and nothing in between is complete and
//! wrong. MEASURED 2026-11-19 against the live lab: this core connected, opened
//! every frame correctly, and then rejected all of them as "not a message".
//! The envelope was right; there was simply another layer inside it.
//!
//! THIS CORE DOES NOT SHAPE TRAFFIC. The Go shaper is a sender-side defence —
//! a heartbeat, a send interval, a queue and generated cover traffic, all of it
//! aimed at an observer counting packets. None of that is part of the FORMAT, so
//! none of it is needed to talk to the mesh, and this module implements only what
//! a participant must: the framing, and recognising the cover traffic others
//! send. The divergence is deliberate and recorded in the vectors' `note`.
//! CONSEQUENCE, AND IT IS NOT "A DIFFERENT PATTERN". This sentence said that a
//! peer counting packets "sees a different pattern than a Go rascal's", and that
//! understates the only half an operator can be hurt by.
//!
//! `pkg/protocol/protocol.go:113` builds the shaper whenever `psk != ""`, and
//! `shaper.go:89-101` runs `heartbeatLoop` for as long as it lives, emitting
//! generated cover traffic at a random interval between `HeartbeatMin` 15 s and
//! `HeartbeatMax` 45 s (`shaper.go:28-29`). On a real mesh every Go peer has a
//! PSK, so every Go peer is NEVER IDLE on the wire. An idle Rust core always is.
//!
//! So the signal is not a cadence that differs, it is THE ABSENCE OF A BASELINE
//! EVERY OTHER HOST ON THE MESH HAS — which is the same shape of tell that makes
//! `node.rs` refuse to start rather than announce a library default identify
//! string, and that one got a dedicated build-side guard while this got one
//! sentence. `docs/BUILD_PROFILES_BLUEPRINT.md`'s cover-traffic row already said
//! it correctly; this module said something weaker, so the two channels
//! disagreed about the same fact. Review E-I3, 2026-12-07.
//!
//! STILL A TRAFFIC-ANALYSIS GAP AND NOT AN INTEROP ONE: nothing here is needed to
//! talk to the mesh, which is why the divergence is deliberate. It is relevant
//! when deciding whether to put a Rust core on a monitored segment, and that is
//! the operator's call to make with the fact in hand.

/// Frames are padded up to a multiple of this.
pub const PAD_BLOCK_SIZE: usize = 128;

/// …but never past this, and when this is too small the cap loses. See [`pad`].
pub const MAX_PAD_SIZE: usize = 2048;

/// Byte 0 of a cover frame.
pub const COVER_FLAG: u8 = 0xFF;

/// The length prefix, and the cover marker's zero field, are both 4 bytes.
const PREFIX: usize = 4;

/// Why a frame could not be unpadded.
///
/// One variant, deliberately: every failure here is the same one — the prefix
/// promises more data than the frame holds — and a caller has nothing to do with
/// a finer distinction. The frame is dropped either way.
#[derive(Debug, PartialEq, Eq)]
pub struct ShortRead;

/// Pad `data` into a frame: a 4-byte big-endian length, the data, then random
/// bytes to the frame's length.
///
/// THE CAP LOSES WHEN IT IS TOO SMALL. The frame is the smallest multiple of
/// [`PAD_BLOCK_SIZE`] that holds the prefix and the data, capped at
/// [`MAX_PAD_SIZE`] — but if that cap cannot hold prefix+data, the frame is
/// exactly prefix+data and carries no padding at all. So a body over about 2 KiB
/// is not padded, which is most command OUTPUT. A port that clamped the buffer
/// to [`MAX_PAD_SIZE`] instead would truncate every long response, and every
/// test with a short payload would still pass: `pad_lengths` rows 2045 and 5000
/// in the vectors are there to catch exactly that.
///
/// Returns `None` when the OS has no entropy for the tail. Padding with zeros
/// instead would be worse than refusing: a frame whose tail is all zeros is
/// distinguishable from every other peer's on a mesh, which is the one thing
/// padding exists to prevent.
pub fn pad(data: &[u8]) -> Option<Vec<u8>> {
    let real = data.len();
    let need = real + PREFIX;

    let mut frame_len = need.div_ceil(PAD_BLOCK_SIZE) * PAD_BLOCK_SIZE;
    if frame_len > MAX_PAD_SIZE {
        frame_len = MAX_PAD_SIZE;
    }
    // The cap loses. Not an `else`: the clamp above may have cut below `need`.
    if frame_len < need {
        frame_len = need;
    }

    let mut buf = vec![0u8; frame_len];
    buf[..PREFIX].copy_from_slice(&(real as u32).to_be_bytes());
    buf[PREFIX..need].copy_from_slice(data);
    if frame_len > need {
        getrandom::fill(&mut buf[need..]).ok()?;
    }
    Some(buf)
}

/// Take the data back out of a padded frame.
///
/// The tail is never read. A reader that validated it would be validating the
/// sender's entropy, and the vectors use a fixed filler only so their hex is
/// stable in a diff.
pub fn unpad(frame: &[u8]) -> Result<&[u8], ShortRead> {
    if frame.len() < PREFIX {
        return Err(ShortRead);
    }
    let real = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    // `>` and not `>=`: a body that fills the frame exactly is legal, and is the
    // `body-fills-the-frame-exactly` vector. Note the subtraction is safe only
    // because of the check above.
    if real > frame.len() - PREFIX {
        return Err(ShortRead);
    }
    Ok(&frame[PREFIX..PREFIX + real])
}

/// Is this opened plaintext a cover frame, to be dropped rather than parsed?
///
/// CHECKED BEFORE UNPADDING, on the opened plaintext — that is the order Go
/// uses, and it matters: a cover frame has no data section, so unpadding one
/// first reads its random bytes as a length and either errors or hands up
/// garbage. On an idle mesh most traffic is cover traffic, so a core that got
/// this wrong would spend its life rejecting noise as malformed.
///
/// A legal padded frame can never collide with the marker. Byte 0 is the length
/// prefix's top byte, and `0xFF` there would mean a body of four gigabytes.
pub fn is_cover(frame: &[u8]) -> bool {
    if frame.len() < PREFIX + 1 {
        return false;
    }
    frame[0] == COVER_FLAG && u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]) == 0
}
