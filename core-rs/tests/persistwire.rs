// The persistence wire protocol, against the Go reference's own vectors.
//
// The contract is `core-rs/testdata/persistwire-vectors.json`, a byte-identical
// copy of `pkg/persistwire/testdata/persistwire-vectors.json`; a Go test
// compares the two.
//
// EVERYTHING HERE IS PURE, so every row is checkable on every platform — this
// is the one part of `persist` that needs no host and no live run to be
// completely verified, and it is also the part where being wrong is quietest: a
// descriptor that encodes to the wrong bytes still looks like a descriptor.

use std::fs;

use core_rs::persistwire::{self as pw, Artefact, Kind, ProbeLine, ScanHit, Verdict};
use serde_json::Value;

fn vectors() -> Value {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/persistwire-vectors.json"
    );
    let raw = fs::read_to_string(p).unwrap_or_else(|e| {
        panic!(
            "reading {p}: {e}\nRefresh it with: \
             cp pkg/persistwire/testdata/persistwire-vectors.json \
             core-rs/testdata/persistwire-vectors.json"
        )
    });
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parsing {p}: {e}"))
}

fn items(v: &Value) -> Vec<Artefact> {
    v.as_array()
        .map(|a| {
            a.iter()
                .map(|i| Artefact {
                    kind: match i["kind"].as_str().unwrap() {
                        "discrete" => Kind::Discrete,
                        "slot" => Kind::Slot,
                        other => panic!("the vectors carry an unknown kind {other:?}"),
                    },
                    locator: i["locator"].as_str().unwrap_or("").to_string(),
                    previous: i["previous"].as_str().unwrap_or("").to_string(),
                    previous_existed: i["previous_existed"].as_bool().unwrap_or(false),
                })
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn the_constants_match_the_reference() {
    let v = vectors();
    let c = &v["constants"];
    assert_eq!(
        c["artefact_line_prefix"].as_str().unwrap(),
        pw::ARTEFACT_LINE_PREFIX
    );
    assert_eq!(
        c["probe_line_prefix"].as_str().unwrap(),
        pw::PROBE_LINE_PREFIX
    );
    assert_eq!(
        c["probe_platform_prefix"].as_str().unwrap(),
        pw::PROBE_PLATFORM_PREFIX
    );
    assert_eq!(
        c["scan_line_prefix"].as_str().unwrap(),
        pw::SCAN_LINE_PREFIX
    );
    assert_eq!(
        c["scan_marker_separator"].as_str().unwrap(),
        pw::SCAN_MARKER_SEPARATOR
    );
    assert_eq!(
        c["scan_empty_marker"].as_str().unwrap(),
        pw::SCAN_EMPTY_MARKER
    );
    assert_eq!(
        c["proxy_marker_section"].as_str().unwrap(),
        pw::PROXY_MARKER_SECTION
    );
    assert_eq!(
        c["darwin_forward_prefix"].as_str().unwrap(),
        pw::DARWIN_FORWARD_PREFIX
    );
    // The dialect, as facts about the contract: if any of these flips, the
    // descriptors this core writes stop being readable by a Go console.
    assert!(!c["base64_padding"].as_bool().unwrap());
    assert!(c["base64_strict"].as_bool().unwrap());
    assert!(c["double_encoded"].as_bool().unwrap());
    assert!(!c["decoder_allows_unknown"].as_bool().unwrap());
    assert!(!c["decoder_allows_trailing"].as_bool().unwrap());
}

// THE OUTER WIRE AND THE INNER JSON ARE CHECKED SEPARATELY, so a port that got
// the JSON right with the wrong base64 dialect — or the reverse — fails on the
// half it got wrong rather than on an opaque string comparison.
#[test]
fn every_descriptor_encodes_to_the_references_bytes() {
    let v = vectors();
    let rows = v["artefacts"].as_array().expect("artefacts");
    assert_eq!(
        rows.len(),
        6,
        "{} artefact vectors; the file emits 6",
        rows.len()
    );
    for row in rows {
        let name = row["name"].as_str().unwrap();
        let arts = items(&row["items"]);
        let got = pw::encode_artefacts(&arts);
        assert_eq!(
            got,
            row["wire"].as_str().unwrap(),
            "artefacts/{name}: the outer encoding differs. {}",
            row["why"].as_str().unwrap_or("")
        );
        // And the inner JSON, recovered the same way the vectors recovered it.
        let inner = pw::decode_artefacts(&got);
        assert!(
            inner.is_ok(),
            "artefacts/{name}: own output does not decode"
        );
        assert_eq!(
            inner.unwrap(),
            arts,
            "artefacts/{name}: the round trip changed the artefacts"
        );
    }
}

// THE INNER JSON, compared as text, because that is where the two omissions
// live: an empty `previous` and a false `previous_existed` must be ABSENT, not
// present-and-empty.
#[test]
fn the_inner_json_omits_what_the_reference_omits() {
    let v = vectors();
    for row in v["artefacts"].as_array().expect("artefacts") {
        let name = row["name"].as_str().unwrap();
        let want = row["inner_json"].as_str().unwrap();
        // Decode the outer layer of this core's own output and compare the text.
        let wire = pw::encode_artefacts(&items(&row["items"]));
        let inner = base64_decode_url_nopad(&wire);
        let got = String::from_utf8(inner).expect("the inner layer is JSON text");
        assert_eq!(
            got, want,
            "artefacts/{name} inner JSON:\n  got  {got}\n  want {want}"
        );
    }
    // Stated on its own: the shape a port that always emitted both fields
    // would produce.
    let discrete = pw::encode_artefacts(&[Artefact {
        kind: Kind::Discrete,
        locator: "/x".into(),
        previous: String::new(),
        previous_existed: false,
    }]);
    let inner = String::from_utf8(base64_decode_url_nopad(&discrete)).unwrap();
    assert!(
        !inner.contains("previous"),
        "a discrete artefact's JSON mentions `previous`, which carries omitempty: {inner}"
    );
}

fn base64_decode_url_nopad(s: &str) -> Vec<u8> {
    // A local decoder rather than the module's, so this test is not checking a
    // function against itself.
    const AL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut acc: u32 = 0;
    let mut bits = 0;
    let mut out = Vec::new();
    for c in s.bytes() {
        let idx = AL
            .iter()
            .position(|a| *a == c)
            .unwrap_or_else(|| panic!("byte {c:?} is not in the URL-safe alphabet"));
        acc = (acc << 6) | idx as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    out
}

// THE DIALECT, asserted directly. These are the characters that tell a
// standard-base64 port from a URL-safe one, and padding tells raw from padded.
#[test]
fn the_encoding_is_url_safe_raw_and_strict() {
    // A payload chosen so standard base64 would produce both `+` and `/`.
    let locator =
        String::from_utf8(vec![0xff, 0xef, 0xbe, 0xfb, 0xef, 0xbe]).unwrap_or_else(|_| {
            // Not valid UTF-8, so use bytes that are and still exercise the alphabet.
            "\u{ffff}\u{fffe}??".to_string()
        });
    let wire = pw::encode_artefacts(&[Artefact {
        kind: Kind::Discrete,
        locator,
        previous: String::new(),
        previous_existed: false,
    }]);
    assert!(
        !wire.contains('+') && !wire.contains('/'),
        "the descriptor {wire:?} carries a standard-base64 character; the alphabet is URL-safe"
    );
    assert!(
        !wire.contains('='),
        "the descriptor {wire:?} is padded; the encoding is RAW"
    );
    // STRICT: a trailing-bits violation is refused. "QQ" decodes 'A' cleanly;
    // "QR" has non-zero trailing bits and a lenient decoder accepts it.
    assert!(
        pw::decode_artefacts("QR").is_err(),
        "a descriptor with non-zero trailing bits was accepted; Go's .Strict() refuses it"
    );
}

#[test]
fn every_refusal_is_refused() {
    let v = vectors();
    let rows = v["artefact_decode_refusals"]
        .as_array()
        .expect("artefact_decode_refusals");
    assert_eq!(
        rows.len(),
        12,
        "{} artefact-decode refusal vectors; the file emits 12",
        rows.len()
    );
    for row in rows {
        let name = row["name"].as_str().unwrap();
        let wire = row["wire"].as_str().unwrap();
        assert!(
            pw::decode_artefacts(wire).is_err(),
            "artefact_decode_refusals/{name} was ACCEPTED. {}",
            row["why"].as_str().unwrap_or("")
        );
    }
}

#[test]
fn every_artefact_line_is_found_where_the_reference_finds_one() {
    let v = vectors();
    let rows = v["artefact_lines"].as_array().expect("artefact_lines");
    assert_eq!(
        rows.len(),
        7,
        "{} artefact-line vectors; the file emits 7",
        rows.len()
    );
    for row in rows {
        let name = row["name"].as_str().unwrap();
        let found = pw::parse_artefact_line(row["text"].as_str().unwrap()).is_some();
        assert_eq!(
            found,
            row["found"].as_bool().unwrap(),
            "artefact_lines/{name}: {}",
            row["why"].as_str().unwrap_or("")
        );
    }
}

#[test]
fn every_verdict_is_read_the_way_the_reference_reads_it() {
    let v = vectors();
    for row in v["verdicts"].as_array().expect("verdicts") {
        let text = row["text"].as_str().unwrap();
        let want_ok = row["ok"].as_bool().unwrap();
        match pw::parse_verdict_reply(text) {
            Some(got) => {
                assert!(
                    want_ok,
                    "verdicts/{text:?}: accepted as {got:?}, the reference refuses it. {}",
                    row["why"].as_str().unwrap_or("")
                );
                assert_eq!(
                    got.as_str(),
                    row["verdict"].as_str().unwrap(),
                    "verdicts/{text:?}: wrong verdict"
                );
            }
            None => assert!(
                !want_ok,
                "verdicts/{text:?}: refused, the reference accepts it. {}",
                row["why"].as_str().unwrap_or("")
            ),
        }
    }
    // And the round trip for all three, including UNKNOWN — which is a real
    // answer and not an error.
    for v in [Verdict::Present, Verdict::Absent, Verdict::Unknown] {
        assert_eq!(
            pw::parse_verdict_reply(&pw::encode_verdict_reply(v)),
            Some(v)
        );
    }
}

#[test]
fn every_locate_reply_matches_and_round_trips() {
    let v = vectors();
    let rows = v["locate_replies"].as_array().expect("locate_replies");
    assert_eq!(
        rows.len(),
        5,
        "{} locate-reply vectors; the file emits 5",
        rows.len()
    );
    for row in rows {
        let name = row["name"].as_str().unwrap();
        let feasible = row["feasible"].as_bool().unwrap();
        let occupied = row["occupied"].as_bool().unwrap();
        let reason = row["reason"].as_str().unwrap();
        let got = pw::encode_locate_reply(feasible, occupied, reason);
        assert_eq!(
            got,
            row["wire"].as_str().unwrap(),
            "locate_replies/{name}: {}",
            row["why"].as_str().unwrap_or("")
        );
        assert_eq!(
            pw::parse_locate_reply(&got),
            Some((feasible, occupied, reason.to_string())),
            "locate_replies/{name}: the round trip lost something"
        );
    }
}

// GO'S ParseBool IS LOOSER THAN RUST'S, and only the reading side cares — the
// encoder always writes true/false. A port using `"true".parse()` would refuse
// a reply a Go console accepts.
#[test]
fn the_boolean_parse_accepts_everything_gos_does() {
    for (text, want) in [
        ("feasible=1 occupied=0 reason=r", (true, false)),
        ("feasible=t occupied=f reason=r", (true, false)),
        ("feasible=TRUE occupied=FALSE reason=r", (true, false)),
        ("feasible=True occupied=False reason=r", (true, false)),
    ] {
        let got = pw::parse_locate_reply(text);
        assert_eq!(
            got.map(|(f, o, _)| (f, o)),
            Some(want),
            "{text:?} must parse the way Go's strconv.ParseBool does"
        );
    }
    assert_eq!(
        pw::parse_locate_reply("feasible=yes occupied=no reason=r"),
        None,
        "`yes` is NOT one Go accepts, so accepting it would be the opposite error"
    );
}

#[test]
fn every_reverted_reply_matches() {
    let v = vectors();
    for row in v["reverted_replies"].as_array().expect("reverted_replies") {
        let key = row["key"].as_str().unwrap();
        let got = pw::encode_reverted_reply(key);
        assert_eq!(got, row["wire"].as_str().unwrap());
        assert_eq!(pw::parse_reverted_reply(&got), Some(key));
    }
    assert_eq!(
        pw::parse_reverted_reply("reverted "),
        None,
        "an empty key is not a reverted reply"
    );
}

#[test]
fn every_probe_reply_matches_the_reference() {
    let v = vectors();
    let rows = v["probe_replies"].as_array().expect("probe_replies");
    assert_eq!(
        rows.len(),
        4,
        "{} probe-reply vectors; the file emits 4",
        rows.len()
    );
    for row in rows {
        let name = row["name"].as_str().unwrap();
        let lines: Vec<ProbeLine> = row["lines"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|l| ProbeLine {
                        name: l["name"].as_str().unwrap().to_string(),
                        feasible: l["feasible"].as_bool().unwrap(),
                        reason: l["reason"].as_str().unwrap().to_string(),
                        risk: l["risk"].as_str().unwrap().to_string(),
                    })
                    .collect()
            })
            .unwrap_or_default();
        let got = pw::encode_probe_reply(row["platform"].as_str().unwrap(), &lines);
        assert_eq!(
            got,
            row["wire"].as_str().unwrap(),
            "probe_replies/{name}: {}",
            row["why"].as_str().unwrap_or("")
        );
    }
}

// THE TRAP, as its own claim: the wire order is name, feasible, RISK, reason,
// and ProbeLine declares reason BEFORE risk. Both are free text, so following
// the declaration produces a line that still parses and means something else.
#[test]
fn the_probe_wire_order_is_not_the_struct_order() {
    let line = pw::encode_probe_reply(
        "",
        &[ProbeLine {
            name: "n".into(),
            feasible: true,
            reason: "REASON".into(),
            risk: "RISK".into(),
        }],
    );
    let fields: Vec<&str> = line
        .strip_prefix(pw::PROBE_LINE_PREFIX)
        .expect("the prefix")
        .split('\t')
        .collect();
    assert_eq!(fields.len(), 4, "a probe line has four fields: {line:?}");
    assert_eq!(
        (fields[2], fields[3]),
        ("RISK", "REASON"),
        "the wire order must be name, feasible, RISK, reason — an operator reading a risk \
         level where the reason belongs would not notice, because both are free text"
    );
}

#[test]
fn every_scan_encoding_matches_and_parses_back_the_same_way() {
    let v = vectors();
    let rows = v["scan_lines"].as_array().expect("scan_lines");
    assert_eq!(
        rows.len(),
        3,
        "{} scan-line vectors; the file emits 3",
        rows.len()
    );
    for row in rows {
        let name = row["name"].as_str().unwrap();
        let hits: Vec<ScanHit> = row["hits"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|h| ScanHit {
                        locator: h["locator"].as_str().unwrap().to_string(),
                        marker: h["marker"].as_str().unwrap_or("").to_string(),
                    })
                    .collect()
            })
            .unwrap_or_default();
        let got = pw::encode_scan_lines(&hits);
        assert_eq!(
            got,
            row["wire"].as_str().unwrap(),
            "scan_lines/{name}: {}",
            row["why"].as_str().unwrap_or("")
        );

        let back = pw::parse_scan_lines(&got);
        assert_eq!(
            back.is_some(),
            row["parsed_ok"].as_bool().unwrap(),
            "scan_lines/{name}: parsed_ok differs. {}",
            row["why"].as_str().unwrap_or("")
        );
        let want_back: Vec<ScanHit> = row["parsed_back"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|h| ScanHit {
                        locator: h["locator"].as_str().unwrap().to_string(),
                        marker: h["marker"].as_str().unwrap_or("").to_string(),
                    })
                    .collect()
            })
            .unwrap_or_default();
        assert_eq!(
            back.unwrap_or_default(),
            want_back,
            "scan_lines/{name}: what parsed back differs. {}",
            row["why"].as_str().unwrap_or("")
        );
    }
}

// AN EMPTY MARKER TRAVELS AS `-`, stated on its own because the failure mode is
// silent: sending the empty string produces `marker=` with nothing after it,
// which the parser SKIPS — so a third party's unmarked artefact would vanish
// from the report rather than being listed as not ours.
#[test]
fn an_absent_marker_travels_as_a_dash_and_comes_back_empty() {
    let wire = pw::encode_scan_lines(&[ScanHit {
        locator: "/x".into(),
        marker: String::new(),
    }]);
    assert_eq!(wire, "locator=/x marker=-");
    let back = pw::parse_scan_lines(&wire).expect("one hit");
    assert_eq!(back[0].marker, "", "the dash must decode back to empty");

    // And the shape a port that sent the empty string would produce is dropped
    // by the reference's own parser — which is why the dash exists.
    assert!(
        pw::parse_scan_lines("locator=/x marker=").is_none(),
        "an empty marker field must be skipped, as the reference skips it"
    );
}

#[test]
fn the_no_locators_reply_names_the_family_and_is_not_a_scan_line() {
    let v = vectors();
    for row in v["no_locators_replies"]
        .as_array()
        .expect("no_locators_replies")
    {
        let family = row["family"].as_str().unwrap();
        let got = pw::no_locators_found_reply(family);
        assert_eq!(got, row["wire"].as_str().unwrap());
        assert!(
            got.contains(family),
            "the reply does not name the family: {got}"
        );
        // It must never be mistaken for a scan body, or "nothing found" would
        // read as one unnamed hit.
        assert!(
            pw::parse_scan_lines(&got).is_none(),
            "the no-locators reply parses as a scan line: {got}"
        );
    }
}

// THE COMMAND AND THE PROTOCOL SHARE ONE FACTS ENCODER. Two copies of a format
// string whose fields are read POSITIONALLY is how the two come to disagree
// about which field is which.
#[test]
fn the_facts_encoder_is_the_same_one_the_command_uses() {
    assert_eq!(
        core_rs::persist::facts_reply("m", "h", "linux/amd64", "aa:bb"),
        pw::encode_facts_reply("m", "h", "linux/amd64", "aa:bb")
    );
}

/// A LOCATOR THAT IS NOT VALID UTF-8 IS REFUSED, not mangled.
///
/// THE DEFECT THIS PINS: `decode_artefacts` built the locator with
/// `String::from_utf8_lossy`, which replaces an invalid byte with U+FFFD and
/// says nothing. The locator IS THE PATH REVERT DELETES, and every family's
/// revert tolerates `NotFound` — correctly, matching Go — so a mangled path
/// produced NotFound, was ignored, and `revert` answered "reverted <key>" with
/// the artefact still on disk.
///
/// THE FIELDS ARE BASE64 FOR EXACTLY THIS REASON. `wireArtefact`'s own doc
/// (pkg/persistwire/artefact.go:83) says it: "a lossy encoding would have revert
/// restore a mangled value and report success."
///
/// NO VECTOR COVERED IT: `non-ascii-locator` and `locator-with-awkward-bytes`
/// are both valid UTF-8, so the decode side was unexercised for this case.
#[test]
fn a_locator_that_is_not_utf8_is_refused_rather_than_mangled() {
    // 0xFF is never a legal UTF-8 byte in any position.
    let bad = base64_encode_url_nopad(&[b'/', b't', b'm', b'p', b'/', 0xFF, 0xFE]);
    let json = format!(
        r#"[{{"kind":"discrete","locator":"{bad}","previous":"","previous_existed":false}}]"#
    );
    // The descriptor itself is base64url too — one encoding around the JSON,
    // another around each field.
    let wire = base64_encode_url_nopad(json.as_bytes());

    let out = pw::decode_artefacts(&wire);
    let e = out.expect_err(
        "a locator whose bytes are not UTF-8 must be refused: accepting it means revert \
         deletes a path with U+FFFD in it, finds nothing, and reports success",
    );
    assert!(
        e.contains("not valid UTF-8"),
        "the refusal must name the reason, so an operator is not left guessing: {e}"
    );
}

fn base64_encode_url_nopad(b: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}
