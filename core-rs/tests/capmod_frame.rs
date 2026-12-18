// The module plane's frame codec, and the task and result it carries.
//
// The contract is `core-rs/testdata/capmod-vectors.json`, a byte-identical copy
// of `pkg/capmod/testdata/vectors.json` — the file whose own Go test calls it
// "a contract that a second implementation (the Rust core) must honour byte for
// byte". A Go test compares the two copies.
//
// WHAT THE THREE READ OUTCOMES MEAN, AND WHY THEY MUST STAY APART. A stream
// that ends cleanly before a header is end-of-stream: the peer is done, and for
// a module's stdout that is a process that finished. A stream that ends inside a
// header or a body is a SHORT frame: what arrived is a fragment, and mistaking
// one for a whole message is how half a module gets treated as a module. A
// header over the cap is refused from the header ALONE, before a body byte is
// read or a buffer is made, because the length is untrusted input.

use std::fs;
use std::io::Cursor;

use core_rs::capmod::{self, FrameError, Result_, Task, MAX_FRAME};
use serde_json::Value;

fn vectors() -> Value {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/capmod-vectors.json");
    let raw = fs::read_to_string(p).unwrap_or_else(|e| {
        panic!(
            "reading {p}: {e}\nRefresh it with: cp pkg/capmod/testdata/vectors.json \
             core-rs/testdata/capmod-vectors.json"
        )
    });
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parsing {p}: {e}"))
}

fn hex_to_bytes(s: &str) -> Vec<u8> {
    assert!(
        s.len().is_multiple_of(2),
        "a hex string has an even number of digits: {s:?}"
    );
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digits"))
        .collect()
}

#[test]
fn the_constants_in_the_file_are_the_ones_this_crate_uses() {
    let vf = vectors();
    let c = &vf["constants"];
    assert_eq!(
        c["max_frame"].as_u64(),
        Some(MAX_FRAME as u64),
        "the frame cap is shared with pkg/protocol's maxStreamMessage on purpose: a second codec \
         with its own cap is a second number to keep in step, and a module stream and a protocol \
         stream must agree on what \"too big\" means"
    );
    // The header's shape is the first thing a second implementation gets wrong,
    // so the file spells it out in words. The three claims it makes are checked
    // one by one against what this codec does, rather than compared as a
    // sentence: a sentence match proves only that the file was read.
    let header = c["frame_header"].as_str().expect("frame_header");
    assert!(
        header.contains("4-byte") && header.contains("big-endian"),
        "the file now describes the header as {header:?}, which this codec does not implement"
    );
    assert!(
        header.contains("length 0 is a valid frame"),
        "the file no longer says an empty body is a valid frame; this codec writes and reads one"
    );
    let mut empty = Vec::new();
    capmod::write_frame(&mut empty, &[]).expect("an empty body is a valid frame");
    assert_eq!(
        empty,
        vec![0, 0, 0, 0],
        "an empty frame is its header alone"
    );
    assert_eq!(
        c["psk_env"].as_str(),
        Some(capmod::PSK_ENV),
        "the pre-shared key reaches a module through this environment variable and no other: an \
         argument vector is readable by every local user"
    );
}

#[test]
fn every_frame_vector_is_reproduced_on_the_wire_and_read_back() {
    let vf = vectors();
    let fs_ = vf["frames"].as_array().expect("frames is an array");
    assert_eq!(
        fs_.len(),
        13,
        "the file carries {} frame vectors; Go emits 13",
        fs_.len()
    );

    let mut seen_ops = std::collections::BTreeSet::new();
    for v in fs_ {
        let name = v["name"].as_str().expect("name");
        let op = v["op"].as_str().expect("op");
        seen_ops.insert(op.to_string());

        match op {
            // A body written and read back, with the exact bytes on the wire
            // pinned: the header's byte ORDER is only visible here.
            "roundtrip" => {
                let body = hex_to_bytes(v["body_hex"].as_str().unwrap_or(""));
                let wire = hex_to_bytes(v["wire_hex"].as_str().expect("wire_hex"));
                let mut out = Vec::new();
                capmod::write_frame(&mut out, &body)
                    .unwrap_or_else(|e| panic!("{name}: writing: {e:?}"));
                assert_eq!(
                    out, wire,
                    "{name}: the bytes on the wire differ from Go's. A header written in the \
                     other byte order reads as a wildly different length"
                );
                let mut r = Cursor::new(&wire);
                let got = capmod::read_frame(&mut r)
                    .unwrap_or_else(|e| panic!("{name}: reading back: {e:?}"));
                assert_eq!(got, body, "{name}: the body did not survive the round trip");
            }
            // Several frames back to back on one stream: a reader that consumes
            // more than its own frame breaks the next one.
            "stream" => {
                let wire = hex_to_bytes(v["wire_hex"].as_str().expect("wire_hex"));
                let want: Vec<Vec<u8>> = v["bodies_hex"]
                    .as_array()
                    .expect("bodies_hex")
                    .iter()
                    .map(|b| hex_to_bytes(b.as_str().expect("hex")))
                    .collect();
                let mut r = Cursor::new(&wire);
                for (i, w) in want.iter().enumerate() {
                    let got = capmod::read_frame(&mut r)
                        .unwrap_or_else(|e| panic!("{name}: frame {i}: {e:?}"));
                    assert_eq!(&got, w, "{name}: frame {i} differs");
                }
                assert!(
                    matches!(capmod::read_frame(&mut r), Err(FrameError::EndOfStream)),
                    "{name}: after the last frame the stream is at a clean end"
                );
            }
            // The three failure outcomes, each named by the file.
            "read-fail" => {
                let wire = hex_to_bytes(v["wire_hex"].as_str().unwrap_or(""));
                let want = v["error"].as_str().expect("error");
                let mut r = Cursor::new(&wire);
                let got = capmod::read_frame(&mut r);
                let got_token = match &got {
                    Err(FrameError::EndOfStream) => "eof",
                    Err(FrameError::ShortFrame { .. }) => "short-frame",
                    Err(FrameError::TooLarge { .. }) => "frame-too-large",
                    Err(FrameError::Io(e)) => panic!("{name}: unexpected io error {e}"),
                    Ok(b) => panic!(
                        "{name}: the file says this read fails with {want:?} and it returned {} \
                         bytes. A fragment accepted as a whole message is the dangerous direction",
                        b.len()
                    ),
                };
                assert_eq!(
                    got_token, want,
                    "{name}: the read failed, but as the wrong KIND of failure. \
                     eof means the peer is done; short-frame means it was cut off; \
                     these lead to different decisions in the runner"
                );
            }
            // A body the writer must refuse, from the length alone, writing
            // nothing: refusing after the header leaves the peer waiting on a
            // length forever.
            "write-fail" => {
                let n = v["body_len"].as_u64().expect("body_len") as usize;
                let body = vec![0u8; n];
                let mut out = Vec::new();
                match capmod::write_frame(&mut out, &body) {
                    Err(FrameError::TooLarge { .. }) => {}
                    other => panic!("{name}: writing {n} bytes gave {other:?}, not a refusal"),
                }
                assert!(
                    out.is_empty(),
                    "{name}: the writer emitted {} bytes before refusing; a peer that read that \
                     header waits on a body that will never come",
                    out.len()
                );
            }
            // A body at the cap exactly, which must go through.
            "at-cap-ok" => {
                let n = v["body_len"].as_u64().expect("body_len") as usize;
                let body = vec![0x41u8; n];
                let mut out = Vec::new();
                capmod::write_frame(&mut out, &body).unwrap_or_else(|e| {
                    panic!("{name}: a body AT the cap must be writable: {e:?}")
                });
                assert_eq!(out.len(), 4 + n, "{name}: header plus body");
                let want_hdr =
                    hex_to_bytes(v["wire_header_hex"].as_str().expect("wire_header_hex"));
                assert_eq!(
                    &out[..4],
                    &want_hdr[..],
                    "{name}: the header for a body at the cap"
                );
                let mut r = Cursor::new(&out);
                let got = capmod::read_frame(&mut r)
                    .unwrap_or_else(|e| panic!("{name}: reading a body at the cap: {e:?}"));
                assert_eq!(got.len(), n, "{name}: the body at the cap did not survive");
            }
            other => panic!("the file carries frame op {other:?}, which this test cannot run"),
        }
    }
    // EXACT, AND DRIFTED BY ONE WHOLE KIND: the floor asked for 4 where the
    // file exercises FIVE frame ops — at-cap-ok, read-fail, roundtrip, stream,
    // write-fail. So an op could have stopped being exercised with this test
    // green, which is the one thing the assertion exists to prevent.
    //
    // Exact is safe here even though the set is DERIVED rather than read off
    // the file: a NEW op kind hits the `other => panic!` arm above before it
    // ever reaches this count, so growth is already loud.
    assert_eq!(
        seen_ops.len(),
        5,
        "{} kinds of frame vector were exercised, and the file carries five ({seen_ops:?}); a read that is never tried \
         is a line of the contract nobody checks",
        seen_ops.len()
    );
}

#[test]
fn a_header_at_the_cap_whose_body_never_arrives_is_a_short_frame_not_a_cap_refusal() {
    // The distinction the file spends a vector on: the header is legal, so the
    // reader must not refuse it as too large, and the body is absent, so it
    // must not return an empty frame either.
    let mut wire = (MAX_FRAME as u32).to_be_bytes().to_vec();
    wire.extend_from_slice(b"only a few bytes");
    let mut r = Cursor::new(&wire);
    match capmod::read_frame(&mut r) {
        Err(FrameError::ShortFrame { declared, got }) => {
            assert_eq!(
                declared, MAX_FRAME,
                "the declared length is reported as declared"
            );
            assert_eq!(
                got, 16,
                "and how much actually arrived, so a log can show the gap"
            );
        }
        other => panic!("a header at the cap with no body gave {other:?}"),
    }
}

#[test]
fn a_header_claiming_the_cap_does_not_allocate_the_cap() {
    // The reason the body is accumulated as bytes arrive rather than reserved
    // from the header: a peer that sends nothing but headers claiming 2 MiB
    // must cost a few hundred bytes each, not 2 MiB each. A thousand of them in
    // a row would be 2 GiB if the reader trusted the number.
    for _ in 0..1000 {
        let wire = (MAX_FRAME as u32).to_be_bytes();
        let mut r = Cursor::new(&wire[..]);
        assert!(matches!(
            capmod::read_frame(&mut r),
            Err(FrameError::ShortFrame { .. })
        ));
    }
}

#[test]
fn every_task_and_result_vector_decodes_and_re_encodes() {
    let vf = vectors();
    let ts = vf["tasks"].as_array().expect("tasks is an array");
    assert_eq!(
        ts.len(),
        10,
        "the file carries {} task vectors; Go emits 10",
        ts.len()
    );

    let mut tasks = 0;
    let mut results = 0;
    for v in ts {
        let name = v["name"].as_str().expect("name");
        let json = v["json"].as_str().expect("json");

        if let Some(want) = v.get("task") {
            let got: Task = serde_json::from_str(json)
                .unwrap_or_else(|e| panic!("{name}: decoding the task: {e}"));
            assert_eq!(
                got.command,
                want["command"].as_str().expect("command"),
                "{name}: the command differs"
            );
            assert_eq!(
                got.args,
                want["args"].as_str().expect("args"),
                "{name}: the args differ. They are a RAW string, not a parsed list: a port that \
                 splits them changes what the module is asked to do"
            );
            // The file says a producer need only emit JSON that decodes to the
            // same value, but that a vector not marked decode_only carries the
            // exact text Go emits. Where it does, match it: the module on the
            // other side may be the Go one.
            if v.get("decode_only").is_none() && v.get("raw").is_none() {
                assert_eq!(
                    serde_json::to_string(&got).expect("re-encoding"),
                    json,
                    "{name}: this side re-encodes the task differently from Go. Both decode the \
                     same, but a byte difference in the task frame is a difference a signature \
                     or a log would show"
                );
            }
            tasks += 1;
        }

        if let Some(want) = v.get("result") {
            let got: Result_ = serde_json::from_str(json)
                .unwrap_or_else(|e| panic!("{name}: decoding the result: {e}"));
            assert_eq!(
                got.output,
                want["output"].as_str().unwrap_or(""),
                "{name}: the output differs"
            );
            assert_eq!(
                got.err,
                want["err"].as_str().unwrap_or(""),
                "{name}: the err differs. A result with err set is the module reporting a failed \
                 invocation, not a transport failure"
            );
            if v.get("decode_only").is_none() && v.get("raw").is_none() {
                assert_eq!(
                    serde_json::to_string(&got).expect("re-encoding"),
                    json,
                    "{name}: this side re-encodes the result differently from Go. An empty err is \
                     OMITTED, not emitted as \"\""
                );
            }
            results += 1;
        }
    }
    assert!(
        tasks >= 6 && results >= 4,
        "exercised {tasks} task and {results} result vectors; both halves of the pair must be \
         covered or one of them is unchecked"
    );
}

#[test]
fn a_task_frame_that_names_no_command_is_refused_rather_than_defaulted() {
    // A module whose stdin closed, or which was handed an empty object, must not
    // run a default command: that would be doing something nobody asked for.
    for json in ["{}", r#"{"command":"","args":"x"}"#, r#"{"args":"x"}"#] {
        let mut wire = Vec::new();
        capmod::write_frame(&mut wire, json.as_bytes()).expect("framing");
        let mut r = Cursor::new(&wire);
        match capmod::read_task(&mut r) {
            Err(e) => {
                let s = format!("{e:?}");
                assert!(
                    s.contains("Command") || s.to_lowercase().contains("command"),
                    "a task naming no command must say so; got {s}"
                );
            }
            Ok(t) => panic!(
                "a task frame {json:?} was accepted as command {:?}",
                t.command
            ),
        }
    }
}

#[test]
fn a_closed_stdin_is_no_task_rather_than_an_empty_one() {
    let mut r = Cursor::new(Vec::new());
    match capmod::read_task(&mut r) {
        Err(capmod::TaskError::NoTask) => {}
        other => panic!(
            "an agent that went away before sending a task gave {other:?}. A module that ran a \
             default command because its stdin was closed would be acting on nobody's orders"
        ),
    }
}

#[test]
fn a_result_too_large_for_one_frame_is_refused_and_nothing_is_written() {
    // The module must fail instead: the agent never sees a split result, so a
    // writer that emitted a header and then gave up would hang the agent.
    let mut out = Vec::new();
    let huge = Result_ {
        output: "A".repeat(MAX_FRAME + 1),
        err: String::new(),
    };
    match capmod::write_result(&mut out, &huge) {
        Err(_) => assert!(
            out.is_empty(),
            "the writer emitted {} bytes of an oversized result before refusing",
            out.len()
        ),
        Ok(()) => {
            panic!("a result over the frame cap was written; the agent would read a fragment")
        }
    }
}
