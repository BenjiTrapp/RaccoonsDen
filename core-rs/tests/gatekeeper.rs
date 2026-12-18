// `gatekeeper` against the Go reference's own vectors.
//
// The contract is `core-rs/testdata/gatekeeper-vectors.json`, a byte-identical
// copy of `pkg/command/testdata/gatekeeper-vectors.json`; a Go test compares the
// two.
//
// WHY THE SENTENCES ARE COMPARED WHOLE: this command reads ONE extended
// attribute and says so, repeatedly, because "no quarantine" is not "Apple
// trusts this". An operator who read a paraphrase would draw the wrong
// conclusion about a payload, so a shortened string is a wrong answer and not a
// style difference.

use std::fs;

use core_rs::gatekeeper::{self, Report};
use serde_json::Value;

fn vectors() -> Value {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/gatekeeper-vectors.json"
    );
    let raw = fs::read_to_string(p).unwrap_or_else(|e| {
        panic!(
            "reading {p}: {e}\nRefresh it with: cp pkg/command/testdata/gatekeeper-vectors.json \
             core-rs/testdata/gatekeeper-vectors.json"
        )
    });
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parsing {p}: {e}"))
}

fn report_from(row: &Value) -> Report {
    Report {
        path: row["path"].as_str().unwrap_or("").to_string(),
        supported: row["supported"].as_bool().unwrap_or(false),
        quarantine_present: row["quarantine_present"].as_bool().unwrap_or(false),
        quarantine_value: row["quarantine_value"].as_str().unwrap_or("").to_string(),
        cleared: row["cleared"].as_bool().unwrap_or(false),
        assessment: row["assessment"].as_str().unwrap_or("").to_string(),
        notes: row["notes"]
            .as_array()
            .map(|a| a.iter().map(|n| n.as_str().unwrap().to_string()).collect())
            .unwrap_or_default(),
        err: row["err"].as_str().unwrap_or("").to_string(),
    }
}

#[test]
fn the_constants_match_the_reference() {
    let v = vectors();
    let c = &v["constants"];
    assert_eq!(
        c["quarantine_attr"].as_str().unwrap(),
        gatekeeper::QUARANTINE_ATTR
    );
    assert_eq!(c["usage"].as_str().unwrap(), gatekeeper::USAGE);
    // The two things this command does NOT do, asserted as facts about the
    // contract: if either ever becomes true, these strings are wrong.
    assert!(!c["checks_signature"].as_bool().unwrap());
    assert!(!c["checks_notarization"].as_bool().unwrap());
    assert!(!c["missing_is_error"].as_bool().unwrap());
    assert!(c["clear_idempotent"].as_bool().unwrap());
}

#[test]
fn every_flag_token_matches_the_way_the_reference_matches_it() {
    let v = vectors();
    let rows = v["flags"].as_array().expect("flags");
    assert_eq!(
        rows.len(),
        10,
        "{} flag vectors; the file emits 10",
        rows.len()
    );
    for row in rows {
        let tok = row["token"].as_str().unwrap();
        let name = row["name"].as_str().unwrap();
        let want = row["matches"].as_bool().unwrap();
        // Exercised through `parse`, because `flag_is` is private: a token that
        // matches sets its flag, and one that does not becomes the path.
        let args = format!("/tmp/x {tok}");
        let (path, clear, as_json) = gatekeeper::parse(&args).expect("a path is present");
        let got = match name {
            "clear" => clear,
            "json" => as_json,
            other => panic!("unknown flag {other}"),
        };
        assert_eq!(
            got,
            want,
            "token {tok:?} for flag {name}: {}",
            row["why"].as_str().unwrap_or("")
        );
        if !want {
            // And the consequence: an unmatched token is NOT ignored, it is a
            // candidate path — here the second one, so it is dropped.
            assert_eq!(path, "/tmp/x", "the first path must still win");
        }
    }
}

#[test]
fn every_argument_line_resolves_the_way_the_reference_resolves_it() {
    let v = vectors();
    let rows = v["args"].as_array().expect("args");
    assert_eq!(
        rows.len(),
        9,
        "{} args vectors; the file emits 9",
        rows.len()
    );
    for row in rows {
        let args = row["args"].as_str().unwrap();
        let why = row["why"].as_str().unwrap_or("");
        let want_err = row["error"].as_str().unwrap_or("");
        match gatekeeper::parse(args) {
            Err(e) => {
                assert!(
                    !want_err.is_empty(),
                    "args {args:?}: refused with {e:?}. {why}"
                );
                assert_eq!(e, want_err, "args {args:?}: wrong message. {why}");
            }
            Ok((path, clear, as_json)) => {
                assert!(
                    want_err.is_empty(),
                    "args {args:?}: accepted, the reference says {want_err:?}. {why}"
                );
                assert_eq!(
                    path,
                    row["path"].as_str().unwrap(),
                    "args {args:?}: path. {why}"
                );
                assert_eq!(
                    clear,
                    row["clear"].as_bool().unwrap(),
                    "args {args:?}: clear. {why}"
                );
                assert_eq!(
                    as_json,
                    row["json"].as_bool().unwrap(),
                    "args {args:?}: json. {why}"
                );
            }
        }
    }
}

#[test]
fn every_report_renders_byte_for_byte_in_both_forms() {
    let v = vectors();
    let rows = v["reports"].as_array().expect("reports");
    assert_eq!(
        rows.len(),
        6,
        "{} report vectors; the file emits 6",
        rows.len()
    );
    for row in rows {
        let name = row["name"].as_str().unwrap();
        let rep = report_from(row);
        let why = row["why"].as_str().unwrap_or("");
        assert_eq!(
            gatekeeper::render(&rep, false),
            row["text"].as_str().unwrap(),
            "reports/{name} text. {why}"
        );
        assert_eq!(
            gatekeeper::render(&rep, true),
            row["json"].as_str().unwrap(),
            "reports/{name} json. {why}"
        );
    }
}

// THE ROW THAT MATTERS MOST, asserted on its own. This core's usual home is
// Linux, so the wrong answer here would be the common one.
#[cfg(not(target_os = "macos"))]
#[test]
fn off_darwin_it_reports_no_result_rather_than_a_clean_one() {
    let out = gatekeeper::gatekeeper("/tmp/anything").expect("a report, not an error");
    assert!(
        out.contains("macOS-only attribute"),
        "off darwin the command said {out:?}, which does not explain that no verdict is possible"
    );
    assert!(
        !out.contains("NOT quarantined"),
        "off darwin the command claimed {out:?} — telling an operator their payload launches \
         unassessed on a Mac it has never touched"
    );
    // And the machine-readable form must say it too, not only the prose.
    let json: Value =
        serde_json::from_str(&gatekeeper::gatekeeper("/tmp/anything json").expect("json"))
            .expect("the json form parses");
    assert_eq!(
        json["supported"].as_bool(),
        Some(false),
        "the JSON form must carry supported:false"
    );
}

// ── On a Mac, against real extended attributes ───────────────────────────────

#[cfg(target_os = "macos")]
#[test]
fn a_clean_file_reports_not_quarantined_and_still_says_what_it_did_not_check() {
    let dir = tempfile::tempdir().expect("a scratch directory");
    let f = dir.path().join("clean.bin");
    fs::write(&f, b"x").expect("write");

    let out = gatekeeper::gatekeeper(&f.to_string_lossy()).expect("a report");
    assert!(out.contains("NOT quarantined"), "{out}");
    assert!(
        out.contains("not code signature/notarization"),
        "the verdict dropped the note that makes it honest: {out}"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn a_quarantined_file_is_reported_with_its_raw_value() {
    let dir = tempfile::tempdir().expect("a scratch directory");
    let f = dir.path().join("downloaded.bin");
    fs::write(&f, b"x").expect("write");
    let value = "0083;68f0a1b2;Safari;";
    gatekeeper::set_quarantine(&f.to_string_lossy(), value).expect("set the attribute");

    let out = gatekeeper::gatekeeper(&f.to_string_lossy()).expect("a report");
    assert!(out.contains("QUARANTINED"), "{out}");
    assert!(
        out.contains(value),
        "the raw value is missing from {out}; it names the app that set it, which is what an \
         operator wants to know"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn clear_strips_the_attribute_and_is_idempotent() {
    let dir = tempfile::tempdir().expect("a scratch directory");
    let f = dir.path().join("downloaded.bin");
    let p = f.to_string_lossy().to_string();
    fs::write(&f, b"x").expect("write");
    gatekeeper::set_quarantine(&p, "0083;68f0a1b2;Safari;").expect("set");

    let first = gatekeeper::gatekeeper(&format!("{p} clear")).expect("a report");
    assert!(first.contains("STRIPPED"), "{first}");
    assert!(
        first.contains("would re-acquire the attribute"),
        "the second note is missing from {first}; it is the one an operator forgets"
    );
    assert_eq!(
        gatekeeper::read_quarantine(&p).expect("readable"),
        (false, String::new()),
        "the attribute is still there after a clear"
    );

    // IDEMPOTENT, and it must not claim it stripped something.
    let second = gatekeeper::gatekeeper(&format!("{p} clear")).expect("a report");
    assert!(second.contains("nothing to clear"), "{second}");
    assert!(
        !second.contains("STRIPPED"),
        "the second clear claimed to strip something that was not there: {second}"
    );
    let json: Value =
        serde_json::from_str(&gatekeeper::gatekeeper(&format!("{p} clear json")).expect("json"))
            .expect("parses");
    assert!(
        json.get("cleared").is_none(),
        "`cleared` must be OMITTED when nothing was cleared, not reported false-but-present: {json}"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn a_missing_attribute_is_not_an_error() {
    // ENOATTR is the ordinary "Gatekeeper will not gate this" state.
    let dir = tempfile::tempdir().expect("a scratch directory");
    let f = dir.path().join("clean.bin");
    fs::write(&f, b"x").expect("write");
    assert_eq!(
        gatekeeper::read_quarantine(&f.to_string_lossy()).expect("not an error"),
        (false, String::new())
    );
}

#[cfg(target_os = "macos")]
#[test]
fn a_path_that_does_not_exist_is_an_error_and_not_a_clean_verdict() {
    // The difference matters: "I could not look" must never render as "clean".
    let e = gatekeeper::gatekeeper("/tmp/rd-gk-definitely-not-here")
        .expect_err("a missing path is an error");
    assert!(
        !e.contains("NOT quarantined"),
        "a missing path produced a clean verdict: {e}"
    );
    assert!(
        e.contains("error:"),
        "the report does not carry the error: {e}"
    );
}
