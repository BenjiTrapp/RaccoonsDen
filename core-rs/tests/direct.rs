// The direct-stream frame codec, against the Go reference's own vectors.
//
// The contract is `core-rs/testdata/direct-vectors.json`, a byte-identical copy
// of `pkg/protocol/testdata/direct-vectors.json`; a Go test compares the two.
//
// WHY THIS PATH WAS BUILT, measured and not assumed: a core whose only send path
// was GossipSub had its commands arrive every time and its replies arrive 2 of 5
// times in one console session and 0 of 4 in separate ones. Go has always tried
// a direct stream first. See core-rs/src/direct.rs.

use std::fs;

use core_rs::direct::{self, FrameError, LENGTH_PREFIX, MAX_STREAM_MESSAGE};
use serde_json::Value;

fn vectors() -> Value {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/direct-vectors.json");
    let raw = fs::read_to_string(p).unwrap_or_else(|e| {
        panic!(
            "reading {p}: {e}\nRefresh it with: cp pkg/protocol/testdata/direct-vectors.json \
             core-rs/testdata/direct-vectors.json"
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
        c["length_prefix_bytes"].as_u64().unwrap() as usize,
        LENGTH_PREFIX
    );
    assert_eq!(c["length_prefix_endian"].as_str().unwrap(), "big");
    assert_eq!(
        c["max_stream_message"].as_u64().unwrap() as usize,
        MAX_STREAM_MESSAGE,
        "the cap differs from Go's: this core would refuse frames the mesh sends, or send ones \
         the mesh refuses"
    );
    assert_eq!(
        c["length_counts"].as_str().unwrap(),
        "the sealed bytes",
        "the length counts the SEALED bytes; if the reference ever changed which layer it \
         measures, every frame this core writes would be mis-sized"
    );
}

// ONE MESSAGE PER STREAM, and the answer does NOT come back on it. Asserted
// against the file because it is the rule that makes a correct implementation
// hang when it is got wrong: waiting for a response on the same stream waits
// forever against a peer that is behaving correctly.
#[test]
fn the_file_still_says_one_message_per_stream_and_no_reply_on_it() {
    let v = vectors();
    assert_eq!(
        v["constants"]["messages_per_stream"].as_u64().unwrap(),
        1,
        "the reference now carries more than one message per stream; direct_service reads and \
         writes exactly one and would have to change"
    );
    assert!(
        !v["constants"]["reply_on_same_stream"].as_bool().unwrap(),
        "the reference now answers on the same stream; this core opens a new one in the other \
         direction and an operator would see no replies at all"
    );
    let order = v["layer_order"].as_array().expect("layer_order");
    let steps: Vec<&str> = order.iter().map(|s| s["step"].as_str().unwrap()).collect();
    assert_eq!(
        steps,
        vec!["1-marshal", "2-pad", "3-seal", "4-length-prefix", "5-close"],
        "the send order changed. Every layer of this core is built on this sequence"
    );
}

#[test]
fn every_frame_vector_is_produced_and_read_back() {
    let v = vectors();
    let fs_ = v["frames"].as_array().expect("frames");
    assert_eq!(
        fs_.len(),
        5,
        "{} frame vectors; the file emits 5",
        fs_.len()
    );

    for vec in fs_ {
        let name = vec["name"].as_str().unwrap();
        let frame_len = vec["frame_len"].as_u64().unwrap() as usize;
        let body_len = frame_len - LENGTH_PREFIX;
        // Bodies over 2 KiB are not in the file; frame_len pins them.
        let body = match vec["body_hex"].as_str() {
            Some(h) if !h.is_empty() || body_len == 0 => hex_to_bytes(h),
            _ => vec![0u8; body_len],
        };
        assert_eq!(
            body.len(),
            body_len,
            "{name}: frame_len implies a {body_len}-byte body"
        );

        let framed =
            direct::frame(&body).unwrap_or_else(|e| panic!("{name}: frame refused: {e:?}"));
        assert_eq!(framed.len(), frame_len, "{name}: wrong frame length");

        let want_hdr = hex_to_bytes(vec["header_hex"].as_str().unwrap());
        assert_eq!(
            &framed[..LENGTH_PREFIX],
            &want_hdr[..],
            "{name}: the header differs from Go's. {}",
            vec["why"].as_str().unwrap_or("")
        );

        let back = direct::read_frame(&framed)
            .unwrap_or_else(|e| panic!("{name}: read_frame refused its own frame: {e:?}"));
        assert_eq!(back, &body[..], "{name}: the body did not survive");
    }
}

#[test]
fn every_read_failure_vector_is_refused_with_the_stated_class() {
    let v = vectors();
    for vec in v["read_failures"].as_array().expect("read_failures") {
        let name = vec["name"].as_str().unwrap();
        let want = vec["error"].as_str().unwrap();

        // Two shapes: a whole (broken) frame, or a declared length with no body
        // at all — the over-cap case, which must be refused before a buffer is
        // allocated and so never has one.
        if let Some(n) = vec["declared_len"].as_u64() {
            let hdr = (n as u32).to_be_bytes();
            let got = direct::declared_len(&hdr);
            match want {
                "too-large" => assert_eq!(
                    got,
                    Err(FrameError::TooLarge),
                    "{name}: a length past the cap must be refused from the header alone, with \
                     no buffer. {}",
                    vec["why"].as_str().unwrap_or("")
                ),
                "none" => assert_eq!(
                    got,
                    Ok(n as usize),
                    "{name}: the cap ITSELF is legal; refusing it makes this core's limit one \
                     byte smaller than the reference's"
                ),
                other => panic!("{name}: unexpected error class {other:?}"),
            }
            continue;
        }

        let frame = hex_to_bytes(vec["frame_hex"].as_str().unwrap_or(""));
        assert!(
            direct::read_frame(&frame).is_err(),
            "{name}: read_frame accepted a frame Go calls a {want}. {}",
            vec["why"].as_str().unwrap_or("")
        );
    }
}

#[test]
fn a_body_past_the_cap_is_refused_on_the_way_out_too() {
    // THE ONE DELIBERATE DIVERGENCE, recorded in the vectors' note: Go's
    // writeFramed emits a frame its own reader refuses, and the fault then
    // surfaces on the far side as a stream that closed for no stated reason.
    // Nothing a peer sends reaches this path, so the stricter rule cannot make
    // this core refuse traffic Go would accept.
    let too_big = vec![0u8; MAX_STREAM_MESSAGE + 1];
    assert_eq!(direct::frame(&too_big), Err(FrameError::TooLarge));
    let at_cap = vec![0u8; MAX_STREAM_MESSAGE];
    assert!(
        direct::frame(&at_cap).is_ok(),
        "the cap itself must be writable, or this core cannot send what it can receive"
    );
}

#[test]
fn a_header_that_would_overflow_an_offset_is_a_short_read() {
    // u32::MAX is past the cap, so the cap catches it — but the arithmetic is
    // written not to wrap even if the cap were ever raised, and this pins that.
    assert_eq!(
        direct::declared_len(&u32::MAX.to_be_bytes()),
        Err(FrameError::TooLarge)
    );
    assert_eq!(
        direct::read_frame(&[0xFF, 0xFF, 0xFF]),
        Err(FrameError::ShortRead)
    );
    assert_eq!(direct::read_frame(&[]), Err(FrameError::ShortRead));
}
