// The binary wire encoding: what a mesh message looks like inside the
// envelope.
//
// The contract is `core-rs/testdata/wire-vectors.json`, a byte-identical copy of
// `pkg/protocol/testdata/wire-vectors.json`.
//
// THE FAILURE MODE IS SILENT, AGAIN. A peer that opens the envelope and reads
// these bytes differently does not error: it reads a command for the wrong
// target, or a response nobody correlates. The two traps the vectors are built
// around are the field widths — the payload's length is FOUR bytes and every
// other field's is two, so a port that used two everywhere works until a
// payload passes 64 KiB, which is a file transfer — and the flag bits, whose
// absence shifts every following field.

use std::fs;

use core_rs::wire::{self, Message, WireError};
use serde_json::Value;

fn vectors() -> Value {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/wire-vectors.json");
    let raw = fs::read_to_string(p).unwrap_or_else(|e| {
        panic!(
            "reading {p}: {e}\nRefresh it with: cp pkg/protocol/testdata/wire-vectors.json \
             core-rs/testdata/wire-vectors.json"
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

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn sha256_hex(b: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b);
    to_hex(&h.finalize())
}

fn message_from(v: &Value) -> Message {
    Message {
        msg_type: v["type"].as_str().expect("type").to_string(),
        id: v["id"].as_str().unwrap_or("").to_string(),
        cmd_id: v["cmd_id"].as_str().unwrap_or("").to_string(),
        source: v["source"].as_str().unwrap_or("").to_string(),
        target: v["target"].as_str().unwrap_or("").to_string(),
        payload: v["payload"].as_str().unwrap_or("").as_bytes().to_vec(),
        timestamp: v["timestamp"].as_i64().unwrap_or(0),
        ttl: v["ttl"].as_u64().unwrap_or(0) as u8,
        visited: v["visited"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|x| x.as_str().expect("a visited entry").to_string())
                    .collect()
            })
            .unwrap_or_default(),
        signature: v["signature"].as_str().unwrap_or("").to_string(),
    }
}

#[test]
fn the_constants_in_the_file_are_the_ones_this_crate_uses() {
    let vf = vectors();
    let c = &vf["constants"];
    assert_eq!(c["version_byte"].as_u64(), Some(wire::VERSION_BYTE as u64));
    assert_eq!(
        c["fixed_header_bytes"].as_u64(),
        Some(wire::FIXED_HEADER_BYTES as u64)
    );
    assert_eq!(
        c["flag_signature"].as_u64(),
        Some(wire::FLAG_SIGNATURE as u64)
    );
    assert_eq!(c["flag_cmd_id"].as_u64(), Some(wire::FLAG_CMD_ID as u64));
    // The two widths, side by side, because confusing them is the trap.
    assert_eq!(c["field_length_bytes"].as_u64(), Some(2));
    assert_eq!(c["payload_length_bytes"].as_u64(), Some(4));
}

#[test]
fn the_type_byte_is_a_number_and_matches_gos_mapping() {
    // "c" and "r" never appear on the wire. A port that wrote the letter would
    // produce a type byte of 0x63, which Go's wireToMsgType reads as... a
    // command, silently.
    let vf = vectors();
    for ty in vf["type_bytes"].as_array().expect("type_bytes") {
        let name = ty["type"].as_str().expect("type");
        let want = ty["byte"].as_u64().expect("byte") as u8;
        assert_eq!(
            wire::type_to_byte(name),
            want,
            "the type {name:?} is byte {} here and {want} in Go",
            wire::type_to_byte(name)
        );
        assert_eq!(
            wire::byte_to_type(want),
            name,
            "byte {want} decodes to {:?} here and {name:?} in Go",
            wire::byte_to_type(want)
        );
    }
}

#[test]
fn an_unknown_type_byte_decodes_as_a_command_exactly_as_go_does() {
    // Recorded in the file rather than smoothed over, and checked here, because
    // the two implementations have to agree even about a message neither
    // understands. Go's wireToMsgType has `default: return MsgTypeCommand`.
    let vf = vectors();
    let want = vf["constants"]["unknown_type_decodes_as"]
        .as_str()
        .expect("unknown_type_decodes_as");
    for b in [7u8, 42, 0x63, 0xff] {
        assert_eq!(
            wire::byte_to_type(b),
            want,
            "byte {b} decodes to {:?}; Go reads every unknown type as {want:?}",
            wire::byte_to_type(b)
        );
    }
}

#[test]
fn every_vector_is_encoded_byte_for_byte_and_decodes_back() {
    let vf = vectors();
    let vs = vf["vectors"].as_array().expect("vectors is an array");
    assert_eq!(
        vs.len(),
        6,
        "the file carries {} vectors; Go emits 6",
        vs.len()
    );

    for v in vs {
        let name = v["name"].as_str().expect("name");
        let msg = message_from(v);

        let bytes = wire::marshal(&msg).unwrap_or_else(|e| panic!("{name}: marshalling: {e:?}"));
        assert_eq!(
            bytes.len(),
            v["wire_len"].as_u64().expect("wire_len") as usize,
            "{name}: this side emits {} bytes, the file says {}",
            bytes.len(),
            v["wire_len"]
        );
        assert_eq!(
            sha256_hex(&bytes),
            v["wire_sha256"].as_str().expect("wire_sha256"),
            "{name}: the bytes differ from Go's"
        );
        // The hex is inline for everything small enough to read in a diff.
        if let Some(want_hex) = v["wire_hex"].as_str() {
            assert_eq!(
                to_hex(&bytes),
                want_hex,
                "{name}: the bytes differ from Go's"
            );
        }

        let back = wire::unmarshal(&bytes).unwrap_or_else(|e| panic!("{name}: decoding: {e:?}"));
        assert_eq!(back, msg, "{name}: a round trip changed the message");
    }
}

#[test]
fn a_payload_over_64_kib_survives_whole() {
    // The vector exists because a port using a 2-byte payload length truncates
    // this to seven bytes and every test with a short payload still passes. It
    // is checked again here as a property, with the sizes named, so the reason
    // is not only in a vector's `why`.
    let vf = vectors();
    let v = vf["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"].as_str() == Some("payload-just-over-64k"))
        .expect("the large-payload vector");
    let msg = message_from(v);
    assert_eq!(
        msg.payload.len(),
        65536 + 7,
        "the fixture is just over 64 KiB"
    );

    let bytes = wire::marshal(&msg).expect("marshalling");
    let back = wire::unmarshal(&bytes).expect("decoding");
    assert_eq!(
        back.payload.len(),
        msg.payload.len(),
        "the payload came back {} bytes instead of {}: a 16-bit length truncated it, and a file \
         transfer would arrive corrupt with nothing reporting an error",
        back.payload.len(),
        msg.payload.len()
    );
    assert_eq!(back.payload, msg.payload);
}

#[test]
fn the_payload_is_bytes_rather_than_text() {
    // A command's output is bytes: it can carry a NUL, a tab, invalid UTF-8
    // from a host's `ps`, or the middle of a file. A port that round-tripped it
    // through a string type would corrupt exactly the cases an operator notices
    // last.
    let msg = Message {
        msg_type: "r".into(),
        id: "bin".into(),
        cmd_id: "c1".into(),
        source: "a".into(),
        target: "b".into(),
        payload: vec![0x00, 0xff, 0xfe, 0x80, b'\n', 0x7f],
        timestamp: 1_763_000_000,
        ttl: 10,
        visited: vec!["a".into()],
        signature: String::new(),
    };
    let back = wire::unmarshal(&wire::marshal(&msg).expect("marshalling")).expect("decoding");
    assert_eq!(
        back.payload, msg.payload,
        "invalid UTF-8 in the payload did not survive the codec"
    );
}

#[test]
fn every_decode_failure_is_the_class_the_file_names() {
    let vf = vectors();
    let fs_ = vf["decode_failures"].as_array().expect("decode_failures");
    assert_eq!(
        fs_.len(),
        5,
        "the file carries {} failures; Go emits 5",
        fs_.len()
    );

    let mut classes = std::collections::BTreeSet::new();
    for f in fs_ {
        let name = f["name"].as_str().expect("name");
        let want = f["error"].as_str().expect("error");
        let bytes = hex_to_bytes(f["wire_hex"].as_str().unwrap_or(""));

        let token = match wire::unmarshal(&bytes) {
            Err(WireError::ShortRead) => "short-read",
            Err(WireError::UnsupportedVersion(_)) => "unsupported-version",
            // Not reachable on a DECODE: the count is one byte, so a decoder
            // can never see more than 255 entries. Named rather than wildcarded,
            // so a new error variant makes this test fail instead of silently
            // falling into someone else's class.
            Err(WireError::TooManyVisited(n)) => panic!("{name}: decoding reported {n} visited"),
            Ok(m) => panic!(
                "{name}: the file says this fails with {want:?} and it decoded to a {:?} message. \
                 A truncated frame accepted as whole is a message with fields nobody sent",
                m.msg_type
            ),
        };
        assert_eq!(token, want, "{name}: refused as the wrong class");
        classes.insert(token);
    }
    assert_eq!(
        classes.len(),
        2,
        "both failure classes must be exercised: {classes:?}"
    );
}

#[test]
fn a_length_that_reaches_past_the_buffer_is_refused_rather_than_clamped() {
    // The property behind `truncated-mid-field`, stated on its own: a declared
    // length is untrusted input. Clamping it to what is left would hand the
    // caller a field the sender never sent — a truncated peer id, or a payload
    // missing its tail — and nothing would say so.
    let mut bytes = Vec::new();
    bytes.push(wire::VERSION_BYTE);
    bytes.push(0); // command
    bytes.push(0); // no flags
    bytes.extend_from_slice(&0i64.to_be_bytes());
    bytes.push(10); // ttl
    bytes.extend_from_slice(&[0xff, 0xff]); // source claims 65535 bytes
    bytes.extend_from_slice(b"short");

    match wire::unmarshal(&bytes) {
        Err(WireError::ShortRead) => {}
        other => panic!("a field claiming 65535 bytes in a 24-byte buffer gave {other:?}"),
    }
}

#[test]
fn more_visited_entries_than_the_count_can_hold_is_refused_on_the_way_out() {
    // The count is ONE byte, so 256 entries cannot be written. Go returns an
    // error rather than truncating the list, because a visited list missing
    // entries is a routing loop waiting to happen.
    let msg = Message {
        msg_type: "c".into(),
        id: "x".into(),
        cmd_id: String::new(),
        source: "a".into(),
        target: "b".into(),
        payload: b"info".to_vec(),
        timestamp: 1,
        ttl: 1,
        visited: (0..256).map(|i| format!("peer{i}")).collect(),
        signature: String::new(),
    };
    match wire::marshal(&msg) {
        Err(WireError::TooManyVisited(n)) => assert_eq!(n, 256),
        other => panic!("256 visited entries gave {other:?} rather than a refusal"),
    }
}

#[test]
fn an_unrecognised_type_is_encoded_as_0xff_and_never_as_a_command() {
    // FOUND BY MUTATION: changing type_to_byte's default from 0xFF to 0 left
    // the suite green, and that difference matters more than it looks. Byte 0
    // IS a command, so an unknown type written as 0 would arrive at a Go peer
    // as a command carrying this message's payload — something to be executed
    // rather than ignored. Go returns 0xFF, which decodes back to a command
    // too, but the asymmetry is deliberate on its side and reproduced here
    // rather than quietly improved.
    assert_eq!(
        wire::type_to_byte("z"),
        0xFF,
        "an unrecognised message type must be written as 0xFF"
    );
    assert_eq!(wire::type_to_byte(""), 0xFF);

    let msg = Message {
        msg_type: "z".into(),
        id: "x".into(),
        cmd_id: String::new(),
        source: "a".into(),
        target: "b".into(),
        payload: b"rm -rf /".to_vec(),
        timestamp: 1,
        ttl: 1,
        visited: vec![],
        signature: String::new(),
    };
    let bytes = wire::marshal(&msg).expect("marshalling");
    assert_eq!(
        bytes[1], 0xFF,
        "the type byte on the wire is {:#04x}; as 0x00 this payload would reach a Go peer as a \
         COMMAND",
        bytes[1]
    );
}

#[test]
fn a_clamped_field_cannot_produce_a_successful_decode() {
    // FOUND BY MUTATION, and the first version of this check was too weak:
    // replacing read_field16's bounds check with a clamp left the suite green,
    // because the over-long field was followed by another field whose own read
    // then failed. The refusal happened for the wrong reason.
    //
    // So the over-long field is the LAST thing in the buffer here. With a clamp
    // the decode would SUCCEED and hand the caller a truncated peer id — a
    // visited entry that is a prefix of a real peer's name, which a router
    // would then compare against the real one and not match.
    let mut bytes = Vec::new();
    bytes.push(wire::VERSION_BYTE);
    bytes.push(0); // command
    bytes.push(0); // no flags
    bytes.extend_from_slice(&1i64.to_be_bytes());
    bytes.push(1); // ttl
    for field in [b"src".as_slice(), b"tgt".as_slice(), b"id".as_slice()] {
        bytes.extend_from_slice(&(field.len() as u16).to_be_bytes());
        bytes.extend_from_slice(field);
    }
    bytes.extend_from_slice(&4u32.to_be_bytes());
    bytes.extend_from_slice(b"info");
    bytes.push(1); // one visited entry
    bytes.extend_from_slice(&100u16.to_be_bytes()); // which claims 100 bytes
    bytes.extend_from_slice(b"12D"); // and has three

    match wire::unmarshal(&bytes) {
        Err(WireError::ShortRead) => {}
        Ok(m) => panic!(
            "a visited entry claiming 100 bytes with 3 present decoded successfully, as {:?} — a \
             truncated peer id that no router will match against the real one",
            m.visited
        ),
        other => panic!("unexpected: {other:?}"),
    }
}
