// The length-padding layer, against the Go reference's own vectors.
//
// The contract is `core-rs/testdata/shaper-vectors.json`, a byte-identical copy
// of `pkg/protocol/testdata/shaper-vectors.json`; a Go test compares the two.
//
// WHY THESE EXIST AT ALL, when this core already passed every envelope and wire
// vector: because the two were not enough. MEASURED 2026-11-19 against the live
// lab — this core joined mesh A, opened every GossipSub frame correctly, and
// rejected all of them as "not a message". The envelope was right and the codec
// was right; there was a layer between them that no file described, because in
// Go it is applied two calls below `Send` and only when a shaper is active,
// which on a real mesh is always. The gap was invisible from both sides' tests
// and obvious the moment a real peer spoke.
//
// SO THE VECTORS CHECK BOTH DIRECTIONS. A core that only unpadded correctly
// would read the mesh and answer it in a frame no Go peer can parse, which is
// the same silence with the blame reversed.

use std::fs;

use core_rs::shaper::{self, MAX_PAD_SIZE, PAD_BLOCK_SIZE};
use serde_json::Value;

fn vectors() -> Value {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/shaper-vectors.json");
    let raw = fs::read_to_string(p).unwrap_or_else(|e| {
        panic!(
            "reading {p}: {e}\nRefresh it with: cp pkg/protocol/testdata/shaper-vectors.json \
             core-rs/testdata/shaper-vectors.json"
        )
    });
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parsing {p}: {e}"))
}

fn hex_to_bytes(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digits"))
        .collect()
}

#[test]
fn the_constants_match_the_reference() {
    let v = vectors();
    let c = &v["constants"];
    assert_eq!(
        c["pad_block_size"].as_u64().unwrap() as usize,
        PAD_BLOCK_SIZE,
        "the block size differs from Go's: every frame this core sends is the wrong length"
    );
    assert_eq!(
        c["max_pad_size"].as_u64().unwrap() as usize,
        MAX_PAD_SIZE,
        "the cap differs from Go's"
    );
    assert_eq!(c["length_prefix_bytes"].as_u64().unwrap(), 4);
    assert_eq!(c["length_prefix_endian"].as_str().unwrap(), "big");
    assert_eq!(
        c["cover_flag_byte"].as_u64().unwrap() as u8,
        shaper::COVER_FLAG
    );
}

// THE ROW THAT MATTERS IS 2045. The frame is the next 128-byte block above
// len+4, capped at 2048 — and when the cap cannot hold len+4 the cap loses and
// the frame is exactly len+4. A port that clamped the buffer instead truncates
// every response over about 2 KiB, which is most command output, while every
// test with a short payload still passes.
#[test]
fn every_padded_length_matches_the_reference_table() {
    let v = vectors();
    let rows = v["pad_lengths"].as_array().expect("pad_lengths");
    assert_eq!(
        rows.len(),
        8,
        "the table has {} rows, expected 8",
        rows.len()
    );

    for row in rows {
        let n = row["input_len"].as_u64().unwrap() as usize;
        let want = row["padded_len"].as_u64().unwrap() as usize;
        let body = vec![0x41u8; n];
        let frame = shaper::pad(&body).expect("entropy for the tail");
        assert_eq!(
            frame.len(),
            want,
            "a {n}-byte body padded to {} bytes; Go produces {want}. Why this row exists: {}",
            frame.len(),
            row["why"].as_str().unwrap_or("")
        );
        assert_eq!(
            u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize,
            n,
            "the prefix of a {n}-byte body is wrong"
        );
        assert_eq!(
            shaper::unpad(&frame).expect("its own frame must unpad"),
            &body[..],
            "a {n}-byte body did not survive its own round trip"
        );
    }
}

#[test]
fn padding_leaves_no_recognisable_tail() {
    // The tail must be random, not zeros. A frame padded with zeros is
    // distinguishable from every other peer's on the mesh, which is the one
    // thing this layer exists to prevent — and a port that simply allocated a
    // zeroed buffer and forgot the fill passes every length and content test
    // above.
    let mut all_zero_tails = 0;
    for _ in 0..16 {
        let frame = shaper::pad(b"info").expect("entropy");
        if frame[8..].iter().all(|&b| b == 0) {
            all_zero_tails += 1;
        }
    }
    assert_eq!(
        all_zero_tails, 0,
        "the padding tail was all zeros every time: it is not being filled with entropy"
    );
}

#[test]
fn unpad_accepts_every_vector_and_returns_exactly_the_body() {
    let v = vectors();
    for vec in v["unpad_vectors"].as_array().expect("unpad_vectors") {
        let name = vec["name"].as_str().unwrap();
        let frame = hex_to_bytes(vec["padded_hex"].as_str().unwrap());
        let want = hex_to_bytes(vec["data_hex"].as_str().unwrap());
        let got = shaper::unpad(&frame)
            .unwrap_or_else(|e| panic!("{name}: unpad refused a legal frame: {e:?}"));
        assert_eq!(
            got,
            &want[..],
            "{name}: unpadded to the wrong bytes. {}",
            vec["why"].as_str().unwrap_or("")
        );
    }
}

#[test]
fn unpad_refuses_every_failure_vector() {
    let v = vectors();
    for vec in v["unpad_failures"].as_array().expect("unpad_failures") {
        let name = vec["name"].as_str().unwrap();
        let frame = hex_to_bytes(vec["padded_hex"].as_str().unwrap());
        assert!(
            shaper::unpad(&frame).is_err(),
            "{name}: unpad accepted a frame Go calls a {}. {}",
            vec["error"].as_str().unwrap_or("failure"),
            vec["why"].as_str().unwrap_or("")
        );
    }
}

#[test]
fn cover_traffic_is_recognised_exactly_as_the_reference_does() {
    let v = vectors();
    for vec in v["cover_vectors"].as_array().expect("cover_vectors") {
        let name = vec["name"].as_str().unwrap();
        let frame = hex_to_bytes(vec["frame_hex"].as_str().unwrap());
        let want = vec["is_cover"].as_bool().unwrap();
        assert_eq!(
            shaper::is_cover(&frame),
            want,
            "{name}: this core says {}, Go says {want}. {}",
            !want,
            vec["why"].as_str().unwrap_or("")
        );
    }
}

// The receive order, end to end, which is the thing that was actually wrong:
// open the envelope, DROP cover traffic, unpad, then parse. A core that unpadded
// before checking for cover reads a cover frame's random bytes as a length.
#[test]
fn the_receive_order_handles_both_kinds_of_frame() {
    let v = vectors();
    for vec in v["stacked"].as_array().expect("stacked") {
        let name = vec["name"].as_str().unwrap();
        let plain = hex_to_bytes(vec["opened_plaintext_hex"].as_str().unwrap());
        let is_cover = vec["is_cover"].as_bool().unwrap();

        assert_eq!(
            shaper::is_cover(&plain),
            is_cover,
            "stacked/{name}: the cover verdict differs from Go's"
        );
        if is_cover {
            continue;
        }
        let want = hex_to_bytes(vec["unpadded_hex"].as_str().unwrap());
        let got =
            shaper::unpad(&plain).unwrap_or_else(|e| panic!("stacked/{name}: unpad failed: {e:?}"));
        assert_eq!(got, &want[..], "stacked/{name}: wrong body");
    }
}

// Lengths the table does not name, because a table is a sample. Every one of
// them must round-trip, and the two sides of the cap must behave as the cap
// says: padded below it, exactly prefix+data above it.
#[test]
fn every_length_around_the_boundaries_round_trips() {
    for n in [
        0usize, 1, 2, 123, 124, 125, 126, 255, 256, 2040, 2043, 2044, 2045, 2046, 4096, 9999,
    ] {
        let body: Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();
        let frame = shaper::pad(&body).expect("entropy");
        assert_eq!(
            shaper::unpad(&frame).expect("round trip"),
            &body[..],
            "a {n}-byte body did not survive"
        );
        if n + 4 <= MAX_PAD_SIZE {
            assert_eq!(
                frame.len() % PAD_BLOCK_SIZE,
                0,
                "a {n}-byte body fits under the cap, so its frame must be a whole number of blocks"
            );
        } else {
            assert_eq!(
                frame.len(),
                n + 4,
                "a {n}-byte body is past the cap, so its frame carries no padding at all"
            );
        }
        assert!(
            !shaper::is_cover(&frame),
            "a {n}-byte real frame was mistaken for cover traffic"
        );
    }
}
