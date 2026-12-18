// `retime` and `reident` against the Go reference's own vectors.
//
// The contract is `core-rs/testdata/beacon-vectors.json`, a byte-identical copy
// of `pkg/command/testdata/beacon-vectors.json`; a Go test compares the two.
//
// WHY ALMOST EVERY VECTOR IS AN ERROR: both commands reach a hook a rascal
// registers at startup, and there is no hook in this core — in any profile. So
// every path ends either in an argument complaint or in the "unavailable"
// sentence, and WHICH ONE is the whole contract: the arguments are validated
// BEFORE the beacon is consulted, so a mistyped flag must not come back as a
// missing beacon.

use std::fs;

use core_rs::beacon;
use serde_json::Value;

fn vectors() -> Value {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/beacon-vectors.json");
    let raw = fs::read_to_string(p).unwrap_or_else(|e| {
        panic!(
            "reading {p}: {e}\nRefresh it with: cp pkg/command/testdata/beacon-vectors.json \
             core-rs/testdata/beacon-vectors.json"
        )
    });
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parsing {p}: {e}"))
}

#[test]
fn every_vector_produces_the_reference_text() {
    let v = vectors();
    let rows = v["vectors"].as_array().expect("vectors");
    assert_eq!(
        rows.len(),
        43,
        "the file carries {} vectors; the emitter produces 42, so this test is reading a \
         stale copy",
        rows.len()
    );

    for row in rows {
        let name = row["name"].as_str().unwrap();
        let args = row["args"].as_str().unwrap_or("");
        let want = row["err_text"].as_str().unwrap();

        let got = match row["command"].as_str().unwrap() {
            "retime" => beacon::retime(args),
            "reident" => beacon::reident(args),
            other => panic!("{name}: the file names an unknown command {other:?}"),
        };
        match got {
            Ok(out) => panic!(
                "{name}: this side succeeded with {out:?} and the reference answers {want:?}. \
                 Every path on a beaconless core is an answer the operator must be able to act on"
            ),
            Err(e) => assert_eq!(
                e,
                want,
                "{name}: the operator reads this string, so a different wording is a different \
                 command as far as they can tell. {}",
                row["why"].as_str().unwrap_or("")
            ),
        }
    }
}

#[test]
fn the_tokeniser_matches_the_reference() {
    let v = vectors();
    let rows = v["split_args"].as_array().expect("split_args");
    assert_eq!(
        rows.len(),
        11,
        "{} split_args vectors; the file emits 11",
        rows.len()
    );

    for row in rows {
        let name = row["name"].as_str().unwrap();
        let raw = row["raw"].as_str().unwrap_or("");
        let want_err = row["error"].as_str().unwrap_or("");

        match beacon::split_args(raw) {
            Err(e) => {
                assert!(
                    !want_err.is_empty(),
                    "split_args/{name}: refused {raw:?} with {e:?} and the file expects tokens"
                );
                assert_eq!(e, want_err, "split_args/{name}: wrong message");
            }
            Ok(toks) => {
                assert!(
                    want_err.is_empty(),
                    "split_args/{name}: accepted {raw:?} and the file says {want_err:?}"
                );
                let want: Vec<String> = row["tokens"]
                    .as_array()
                    .map(|a| a.iter().map(|t| t.as_str().unwrap().to_string()).collect())
                    .unwrap_or_default();
                assert_eq!(
                    toks,
                    want,
                    "split_args/{name}: {}",
                    row["why"].as_str().unwrap_or("")
                );
            }
        }
    }
}

#[test]
fn the_constants_match_the_reference() {
    let v = vectors();
    let c = &v["constants"];
    // Compared as WHOLE strings. The live demo greps the unavailable sentence
    // for parts of itself, and a near-miss passes several of those patterns
    // while being a different answer.
    for (key, got) in [
        ("retime_unavailable", beacon::retime("")),
        ("reident_unavailable", beacon::reident("")),
    ] {
        let want = c[key].as_str().unwrap();
        assert_eq!(
            got.expect_err("a beaconless core always refuses"),
            want,
            "{key} differs from the reference's"
        );
    }
    for (key, args) in [("retime_usage", "--nope"), ("reident_usage", "--nope")] {
        let want = c[key].as_str().unwrap();
        let got = if key.starts_with("retime") {
            beacon::retime(args)
        } else {
            beacon::reident(args)
        };
        assert_eq!(
            got.expect_err("an unknown flag is refused"),
            want,
            "{key} differs from the reference's"
        );
    }
}

// THE ORDERING, asserted on its own rather than only through the table: on a
// beaconless core the beacon check always fails, so testing it first is the
// obvious shortcut — and then a mistyped flag answers "unavailable" and sends
// the operator looking for a beacon instead of their own typo.
#[test]
fn a_bad_argument_is_reported_before_the_missing_beacon() {
    for (what, err) in [
        (
            "--jitter-burst maybe",
            beacon::retime("--jitter-burst maybe"),
        ),
        ("--work-hours 9", beacon::retime("--work-hours 9")),
        ("--work-hours 9-25", beacon::retime("--work-hours 9-25")),
    ] {
        let e = err.expect_err("a bad argument is an error");
        assert!(
            !e.contains("unavailable"),
            "{what}: answered with the beacon's absence ({e:?}) instead of the argument's fault"
        );
    }
    for (what, err) in [
        (
            "--tls-hello netscape",
            beacon::reident("--tls-hello netscape"),
        ),
        ("--header XFoo", beacon::reident("--header XFoo")),
    ] {
        let e = err.expect_err("a bad argument is an error");
        assert!(
            !e.contains("unavailable"),
            "{what}: answered with the beacon's absence ({e:?}) instead of the argument's fault"
        );
    }
}

// The two commands must NOT be answered as capability refusals. The distinction
// is the operator's next step: launch with a beacon, versus rebuild a wider
// profile — and no profile of this core has a beacon, so the stub would send
// them somewhere that cannot help.
#[test]
fn the_answer_is_not_a_capability_refusal() {
    for e in [
        beacon::retime("").expect_err("always refuses"),
        beacon::reident("").expect_err("always refuses"),
    ] {
        assert!(
            !e.contains("capability-unavailable"),
            "the answer {e:?} is the capability stub, which tells the operator to rebuild a \
             wider profile — and no profile of this core carries a beacon"
        );
        assert!(
            e.contains("-poll-url"),
            "the answer {e:?} does not name the flag that would give this rascal a beacon"
        );
    }
}

/// `strconv.ParseInt(s, 0, 64)`'s accept set, against Go's own answers.
///
/// Review E-M6: this parser refused an underscore immediately after a base
/// prefix, which Go accepts — `underscoreOK` allows one between digits OR after
/// the prefix, and a bare leading `0` is a prefix. The value is discarded here,
/// so the cost of refusing one was the USAGE LINE where a Go peer answers
/// `retime unavailable: this rascal has no HTTPS-polling beacon` — a different
/// reply to the same argument on two peers.
///
/// EVERY ROW IS A MEASUREMENT taken from `strconv.ParseInt` on
/// Hackepeter-2.local 2026-12-09, not a reading of Go's source.
#[test]
fn the_int_accept_set_is_the_references_accept_set() {
    for (s, ok, why) in [
        (
            "0x_FF",
            true,
            "an underscore right after a base prefix: Go gives 255",
        ),
        (
            "0_600",
            true,
            "a bare leading 0 is an octal prefix: Go gives 384",
        ),
        ("0b_1010", true, "Go gives 10"),
        ("0o_17", true, "Go gives 15"),
        ("1_000", true, "between digits, which already worked"),
        ("_1", false, "leading, with NO prefix before it"),
        ("0x_", false, "a prefix and an underscore and no digits"),
        ("1__0", false, "doubled"),
        ("1_", false, "trailing"),
        ("0x1p-2", false, "a hex FLOAT is not an int"),
        ("0", true, "zero"),
        (
            "-0x_FF",
            true,
            "the sign is stripped before the prefix is read",
        ),
        ("", false, "empty"),
    ] {
        let got = core_rs::beacon::parse_go_int_accepts(s);
        assert_eq!(
            got, ok,
            "parse_go_int({s:?}) says {got} and strconv.ParseInt(s, 0, 64) says {ok}. {why}"
        );
    }
}
