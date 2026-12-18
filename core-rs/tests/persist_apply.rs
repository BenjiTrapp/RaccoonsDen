// The shared `persist apply` layer, against the Go reference's own vectors.
//
// The contract is `core-rs/testdata/persist-apply-vectors.json`, a
// byte-identical copy of `pkg/command/testdata/persist-apply-vectors.json`; a
// Go test compares the two.
//
// THE FILE IS BUILT AROUND ONE CLAIM: the two injection refusal sets differ on
// purpose, in both directions. A port that shared one constant between them
// would either refuse harmless characters in a profile line or allow a real
// injection in a unit field — and `$` alone is enough for the second.

use std::collections::BTreeMap;
use std::fs;

use core_rs::persist_apply as pa;
use serde_json::Value;

fn vectors() -> Value {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/persist-apply-vectors.json"
    );
    let raw = fs::read_to_string(p).unwrap_or_else(|e| {
        panic!(
            "reading {p}: {e}\nRefresh it with: \
             cp pkg/command/testdata/persist-apply-vectors.json \
             core-rs/testdata/persist-apply-vectors.json"
        )
    });
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parsing {p}: {e}"))
}

fn map_of(v: &Value) -> BTreeMap<String, String> {
    v.as_object()
        .map(|o| {
            o.iter()
                .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string()))
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn the_constants_match_the_reference() {
    let v = vectors();
    let c = &v["constants"];
    assert_eq!(
        c["unit_field_refused"].as_str().unwrap(),
        pa::UNIT_FIELD_REFUSED
    );
    assert_eq!(
        c["profile_line_refused"].as_str().unwrap(),
        pa::PROFILE_LINE_REFUSED
    );
    assert_eq!(
        c["unit_default_description"].as_str().unwrap(),
        pa::UNIT_DEFAULT_DESCRIPTION
    );
    assert_eq!(c["unit_system_dir"].as_str().unwrap(), pa::UNIT_SYSTEM_DIR);
    assert_eq!(
        c["unit_user_dir_under_home"].as_str().unwrap(),
        pa::UNIT_USER_DIR_UNDER_HOME
    );
    assert_eq!(c["unit_suffix"].as_str().unwrap(), pa::UNIT_SUFFIX);
    assert!(
        c["payload_quoted_unconditionally"].as_bool().unwrap(),
        "the unconditional quoting is a contract, not an implementation choice"
    );
    assert!(
        c["marker_separator_is_ascii_only"].as_bool().unwrap(),
        "Go's \\s is the ASCII set; a Unicode-aware port would extract markers Go does not"
    );
}

// ── The claim the whole file is built around ────────────────────────────────

#[test]
fn every_unit_field_character_gets_the_references_verdict() {
    let v = vectors();
    let rows = v["unit_field_refusals"]
        .as_array()
        .expect("unit_field_refusals");
    // EXACT, AND EVERY FLOOR IN THE PERSIST FAMILY WAS ALREADY THE RIGHT
    // NUMBER — twenty-two of them across five files, none drifted, measured
    // against the vectors files on 2026-12-03. The loader family's nineteen had
    // seven that had slipped. So drift is not the default and the floors here
    // were not sloppy, they were exact checks written in the weaker form; the
    // conversion is for the `-update` that silently drops a row, not a repair.
    assert_eq!(
        rows.len(),
        20,
        "{} unit-field refusal vectors; the file emits 20",
        rows.len()
    );
    for row in rows {
        let c = row["char"].as_str().unwrap();
        let want = row["refused"].as_bool().unwrap();
        let got = pa::refuse_unit_field_injection("payload", c).is_err();
        assert_eq!(
            got,
            want,
            "unit_field_refusals/{c:?}: {}",
            row["why"].as_str().unwrap_or("")
        );
    }
}

#[test]
fn every_profile_line_character_gets_the_references_verdict() {
    let v = vectors();
    let rows = v["profile_line_refusals"]
        .as_array()
        .expect("profile_line_refusals");
    assert_eq!(
        rows.len(),
        16,
        "{} profile-line refusal vectors; the file emits 16",
        rows.len()
    );
    for row in rows {
        let c = row["char"].as_str().unwrap();
        let want = row["refused"].as_bool().unwrap();
        let got = pa::refuse_shell_profile_line_injection("payload", c).is_err();
        assert_eq!(
            got,
            want,
            "profile_line_refusals/{c:?}: {}",
            row["why"].as_str().unwrap_or("")
        );
    }
}

// STATED SO IT CANNOT BE LOST IN THE ROWS: there is at least one character each
// set treats differently, in BOTH directions, and at least one both refuse — so
// this cannot pass by the two being unrelated.
#[test]
fn the_two_refusal_sets_are_not_the_same_set() {
    for c in ["$", "\"", "\\", "%"] {
        assert!(
            pa::refuse_unit_field_injection("p", c).is_err(),
            "a unit field accepts {c:?}; ExecStart='s double quotes still expand and escape"
        );
        assert!(
            pa::refuse_shell_profile_line_injection("p", c).is_ok(),
            "a profile line refuses {c:?}; inside single quotes it cannot do anything, and \
             refusing it rejects a payload that is fine"
        );
    }
    assert!(
        pa::refuse_shell_profile_line_injection("p", "'").is_err(),
        "a profile line accepts a single quote, which CLOSES its own quoting"
    );
    assert!(
        pa::refuse_unit_field_injection("p", "'").is_ok(),
        "a unit field refuses a single quote, which is ordinary inside double quotes"
    );
    for c in ["\n", "\u{2028}", "\u{2029}", "\0"] {
        assert!(
            pa::refuse_unit_field_injection("p", c).is_err()
                && pa::refuse_shell_profile_line_injection("p", c).is_err(),
            "{c:?} must be refused by BOTH: it injects a directive in a unit and splits one \
             managed line into two in a profile"
        );
    }
}

#[test]
fn a_refused_character_is_refused_anywhere_in_a_value() {
    // A refusal that only worked when the character is the whole value would
    // pass every row above and nothing real.
    for c in pa::UNIT_FIELD_REFUSED.chars() {
        assert!(
            pa::refuse_unit_field_injection("p", &format!("/opt/x{c}agent")).is_err(),
            "a unit field accepts {c:?} in the middle of a path"
        );
    }
    for c in pa::PROFILE_LINE_REFUSED.chars() {
        assert!(
            pa::refuse_shell_profile_line_injection("p", &format!("/opt/x{c}agent")).is_err(),
            "a profile line accepts {c:?} in the middle of a path"
        );
    }
}

// ── Parsing ─────────────────────────────────────────────────────────────────

#[test]
fn every_flag_line_parses_the_way_the_reference_parses_it() {
    let v = vectors();
    let rows = v["kv_flags"].as_array().expect("kv_flags");
    assert_eq!(
        rows.len(),
        11,
        "{} kv-flag vectors; the file emits 11",
        rows.len()
    );
    for row in rows {
        let name = row["name"].as_str().unwrap();
        let raw = row["raw"].as_str().unwrap();
        let want_err = row["error"].as_str().unwrap_or("");
        match pa::parse_kv_flags(raw) {
            Err(e) => {
                assert!(
                    !want_err.is_empty(),
                    "kv_flags/{name}: refused with {e:?}. {}",
                    row["why"].as_str().unwrap_or("")
                );
                assert_eq!(e, want_err, "kv_flags/{name}: wrong message");
            }
            Ok(got) => {
                assert!(
                    want_err.is_empty(),
                    "kv_flags/{name}: accepted, the reference says {want_err:?}"
                );
                assert_eq!(
                    got,
                    map_of(&row["flags"]),
                    "kv_flags/{name}: {}",
                    row["why"].as_str().unwrap_or("")
                );
            }
        }
    }
}

#[test]
fn every_require_case_matches_the_reference() {
    let v = vectors();
    for row in v["require_exec_artefact"]
        .as_array()
        .expect("require_exec_artefact")
    {
        let flags = map_of(&row["flags"]);
        let want_err = row["error"].as_str().unwrap_or("");
        match pa::require_exec_and_artefact(&flags) {
            Err(e) => {
                assert!(!want_err.is_empty(), "{flags:?}: refused with {e:?}");
                assert_eq!(e, want_err, "{flags:?}: wrong message");
            }
            Ok((k, a)) => {
                assert!(want_err.is_empty(), "{flags:?}: accepted ({k},{a})");
                assert_eq!(k, row["key"].as_str().unwrap());
                assert_eq!(a, row["artefact"].as_str().unwrap());
            }
        }
    }
}

#[test]
fn every_verb_refuses_with_the_references_own_text() {
    let v = vectors();
    let rows = v["verb_errors"].as_array().expect("verb_errors");
    assert_eq!(
        rows.len(),
        13,
        "{} verb-error vectors; the file emits 13",
        rows.len()
    );
    for row in rows {
        let verb = row["verb"].as_str().unwrap();
        let raw = row["raw"].as_str().unwrap();
        let want = row["error"].as_str().unwrap();
        let got = match verb {
            "apply" => pa::apply_verb(raw),
            "revert" => pa::revert_verb(raw),
            "verify" => pa::verify_verb(raw),
            "probe-locator" => pa::probe_locator_verb(raw),
            "scan" => pa::scan_verb(raw),
            other => panic!("unknown verb {other}"),
        };
        let e = got.expect_err(&format!("verb_errors/{verb} {raw:?} was accepted"));
        assert_eq!(
            e,
            want,
            "verb_errors/{verb} {raw:?}: {}",
            row["why"].as_str().unwrap_or("")
        );
    }
}

// WHICH KEYS ARE REGISTERED, so a future registration cannot quietly change
// what the verb rows above test — they exercise the no-such-executor path
// through "nope", which is not a family at all and never will be.
//
// The per-platform expectation lives in tests/persist_registry.rs; this states
// only what this file's own rows depend on.
#[test]
fn an_unregistered_key_is_still_the_no_such_executor_path() {
    assert_eq!(
        pa::apply_verb("--exec=definitely-not-a-family").expect_err("not a family"),
        "persist apply: no such executor \"definitely-not-a-family\""
    );
    assert_eq!(
        pa::family_artefact_kind("definitely-not-a-family"),
        None,
        "an unregistered key must report NO kind — never one of the two real answers a real \
         family gave"
    );
    // And `shell-profile` is Linux-only, which is the one family where
    // `no such executor` is the honest answer everywhere else.
    let registered: Vec<&str> = pa::families().into_iter().map(|(k, _)| k).collect();
    assert_eq!(
        registered.contains(&"shell-profile"),
        core_rs::persist::goos() == "linux",
        "shell-profile must be registered ONLY on Linux: its two catalogue techniques are \
         Linux-only, so there is no platform on which an operator can be sent to it"
    );
}

// ── systemd unit ─────────────────────────────��──────────────────────────────

#[test]
fn every_unit_path_matches_the_reference() {
    let v = vectors();
    let rows = v["unit_paths"].as_array().expect("unit_paths");
    assert_eq!(
        rows.len(),
        10,
        "{} unit-path vectors; the file emits 10",
        rows.len()
    );
    for row in rows {
        let scope = row["scope"].as_str().unwrap();
        let name = row["name"].as_str().unwrap();
        let home = row["home"].as_str().unwrap_or("");
        let want_err = row["error"].as_str().unwrap_or("");
        match pa::systemd_unit_path(scope, name, home) {
            Err(e) => {
                assert!(
                    !want_err.is_empty(),
                    "unit_paths {scope}/{name:?}: refused with {e:?}. {}",
                    row["why"].as_str().unwrap_or("")
                );
                assert_eq!(e, want_err, "unit_paths {scope}/{name:?}: wrong message");
            }
            Ok(p) => {
                assert!(
                    want_err.is_empty(),
                    "unit_paths {scope}/{name:?}: accepted {p:?}, the reference says {want_err:?}"
                );
                assert_eq!(
                    p,
                    row["path"].as_str().unwrap(),
                    "unit_paths {scope}/{name:?}: {}",
                    row["why"].as_str().unwrap_or("")
                );
            }
        }
    }
}

#[test]
fn every_marker_is_tagged_and_read_back_the_way_the_reference_does() {
    let v = vectors();
    let rows = v["markers"].as_array().expect("markers");
    assert_eq!(
        rows.len(),
        14,
        "{} marker vectors; the file emits 14",
        rows.len()
    );
    for row in rows {
        let desc = row["description"].as_str().unwrap();
        let marker = row["marker"].as_str().unwrap();
        let tagged = pa::with_marker_tag(desc, marker);
        assert_eq!(
            tagged,
            row["tagged"].as_str().unwrap(),
            "markers {desc:?}+{marker:?}: {}",
            row["why"].as_str().unwrap_or("")
        );
        assert_eq!(
            pa::extract_marker(&tagged),
            row["extracted_back"].as_str().unwrap(),
            "markers {tagged:?} read back: {}",
            row["why"].as_str().unwrap_or("")
        );
    }
}

// THE REASON THE PATTERNS ARE HAND-ROLLED, asserted directly: Go's `\s` is the
// ASCII set and excludes the vertical tab, the non-breaking space and the
// ideographic space. A port using Rust's `regex` crate, whose `\s` is Unicode,
// would extract a marker in all three cases where Go extracts none.
#[test]
fn the_marker_separator_is_gos_ascii_whitespace_and_not_unicodes() {
    let tok = "0123456789abcdef";
    for ws in ['\t', '\n', '\u{000c}', '\r', ' '] {
        assert_eq!(
            pa::extract_marker(&format!("x{ws}{tok}")),
            tok,
            "{ws:?} is one of Go's five whitespace characters and must separate"
        );
    }
    for ws in ['\u{000b}', '\u{00a0}', '\u{3000}', '\u{2009}'] {
        assert_eq!(
            pa::extract_marker(&format!("x{ws}{tok}")),
            "",
            "{ws:?} is Unicode whitespace but NOT one of Go's five, so it must not separate — \
             a regex port with a Unicode \\s would find a marker here"
        );
    }
    assert_eq!(
        pa::extract_marker(&format!("x{tok}")),
        "",
        "with no separator at all an ordinary word ending in 16 hex characters is not a marker"
    );
    assert_eq!(
        pa::extract_marker("x 0123456789ABCDEF"),
        "",
        "uppercase hex is not recovered: the shape is [0-9a-f] only"
    );
}

#[test]
fn every_unit_body_renders_byte_for_byte() {
    let v = vectors();
    for row in v["unit_bodies"].as_array().expect("unit_bodies") {
        let name = row["name"].as_str().unwrap();
        let got = pa::systemd_unit_content(
            row["payload"].as_str().unwrap(),
            row["description"].as_str().unwrap(),
            row["marker"].as_str().unwrap(),
        );
        assert_eq!(
            got,
            row["text"].as_str().unwrap(),
            "unit_bodies/{name}: {}",
            row["why"].as_str().unwrap_or("")
        );
        assert_eq!(
            pa::unit_description(&got),
            row["description_read_back"].as_str().unwrap(),
            "unit_bodies/{name}: the Description= read back differs"
        );
    }
}

// THE UNCONDITIONAL QUOTING, stated on its own. systemd reads a LEADING `-` as
// "ignore this unit's exit status", and the validator does not constrain one in
// a path — so the quote is what makes it a literal path byte.
#[test]
fn the_payload_is_quoted_even_when_validation_would_have_allowed_it_bare() {
    for payload in ["-/opt/x", "@/opt/x", "+/opt/x", "!/opt/x", ":/opt/x"] {
        // Not refused by the validator…
        assert!(
            pa::refuse_unit_field_injection("payload", payload).is_ok(),
            "{payload:?} is refused by the validator, so the quoting claim is untested"
        );
        // …and still quoted.
        let body = pa::systemd_unit_content(payload, "x", "");
        assert!(
            body.contains(&format!("ExecStart=\"{payload}\"")),
            "the payload {payload:?} reached ExecStart unquoted, so systemd would read its \
             first byte as a PREFIX character rather than part of the path:\n{body}"
        );
    }
}

#[test]
fn every_unit_locator_inverse_matches_the_reference() {
    let v = vectors();
    for row in v["unit_path_inverses"]
        .as_array()
        .expect("unit_path_inverses")
    {
        let locator = row["locator"].as_str().unwrap();
        let home = row["home"].as_str().unwrap_or("");
        let want_err = row["error"].as_str().unwrap_or("");
        match pa::scope_and_name_from_unit_path(locator, home) {
            Err(e) => {
                assert!(
                    !want_err.is_empty(),
                    "unit_path_inverses/{locator}: refused with {e:?}. {}",
                    row["why"].as_str().unwrap_or("")
                );
                assert!(
                    e.starts_with(want_err),
                    "unit_path_inverses/{locator}:\n  got  {e}\n  want it to start with {want_err}\n  {}",
                    row["why"].as_str().unwrap_or("")
                );
            }
            Ok((scope, name)) => {
                assert!(
                    want_err.is_empty(),
                    "unit_path_inverses/{locator}: accepted"
                );
                assert_eq!(scope, row["scope"].as_str().unwrap());
                assert_eq!(name, row["name"].as_str().unwrap());
            }
        }
    }
}

// THE DIRECTORY COMPARISON IS EXACT, stated on its own because a prefix check
// would pass every row above that is nested and fail only the ones that merely
// share leading characters — and a `revert` acting on a nested path deletes
// something this family never created.
#[test]
fn a_path_nested_below_a_known_directory_is_refused() {
    for locator in [
        "/etc/systemd/system/sub/x.service",
        "/etc/systemd/system2/x.service",
        "/etc/systemd/systemx.service",
        "/home/op/.config/systemd/user/sub/x.service",
    ] {
        assert!(
            pa::scope_and_name_from_unit_path(locator, "/home/op").is_err(),
            "{locator} was accepted; the comparison must be the locator's DIRECTORY against \
             two exact strings, never a prefix"
        );
    }
}

#[test]
fn the_occupied_reason_names_what_is_in_the_way() {
    let v = vectors();
    for row in v["occupied_reasons"].as_array().expect("occupied_reasons") {
        let got = pa::with_occupied_locator(
            row["occupied"].as_bool().unwrap(),
            row["locator"].as_str().unwrap(),
            row["reason"].as_str().unwrap(),
        );
        assert_eq!(
            got,
            row["text"].as_str().unwrap(),
            "{}",
            row["why"].as_str().unwrap_or("")
        );
    }
}

// ── shell profile ───────────────────────────────────────────────────────────

#[test]
fn every_profile_path_matches_the_reference() {
    let v = vectors();
    for row in v["profile_paths"].as_array().expect("profile_paths") {
        let profile = row["profile"].as_str().unwrap();
        let home = row["home"].as_str().unwrap_or("");
        let want_err = row["error"].as_str().unwrap_or("");
        match pa::shell_profile_path(profile, home) {
            Err(e) => {
                assert!(
                    !want_err.is_empty(),
                    "profile_paths/{profile}: refused {e:?}"
                );
                assert_eq!(e, want_err, "profile_paths/{profile}: wrong message");
            }
            Ok(p) => {
                assert!(want_err.is_empty(), "profile_paths/{profile}: accepted {p}");
                assert_eq!(
                    p,
                    row["path"].as_str().unwrap(),
                    "profile_paths/{profile}: {}",
                    row["why"].as_str().unwrap_or("")
                );
            }
        }
    }
}

#[test]
fn every_profile_locator_inverse_matches_the_reference() {
    let v = vectors();
    for row in v["profile_path_inverses"]
        .as_array()
        .expect("profile_path_inverses")
    {
        let locator = row["locator"].as_str().unwrap();
        let home = row["home"].as_str().unwrap_or("");
        let want_err = row["error"].as_str().unwrap_or("");
        match pa::shell_profile_from_path(locator, home) {
            Err(e) => {
                assert!(
                    !want_err.is_empty(),
                    "profile_path_inverses/{locator}: refused {e:?}"
                );
                assert!(
                    e.starts_with(want_err),
                    "profile_path_inverses/{locator}:\n  got  {e}\n  want start {want_err}\n  {}",
                    row["why"].as_str().unwrap_or("")
                );
            }
            Ok(p) => {
                assert!(
                    want_err.is_empty(),
                    "profile_path_inverses/{locator}: accepted {p}"
                );
                assert_eq!(p, row["profile"].as_str().unwrap());
            }
        }
    }
}

// THE WHOLE-PATH COMPARISON, stated on its own. A profile has no sub-structure,
// so "exactly" means the entire path byte for byte — and the two inverses are
// deliberately different strictnesses.
#[test]
fn a_path_that_merely_looks_like_a_profile_is_refused() {
    for locator in [
        "/home/op/.bashrc2",
        "/home/op/.bashrc/evil",
        "/home/op/.bashr",
        "/home/other/.bashrc",
        "/home/op/.bashrc ",
    ] {
        assert!(
            pa::shell_profile_from_path(locator, "/home/op").is_err(),
            "{locator:?} was accepted; the comparison must be the WHOLE path byte for byte"
        );
    }
}

#[test]
fn every_profile_line_renders_and_reads_back() {
    let v = vectors();
    for row in v["profile_lines"].as_array().expect("profile_lines") {
        let name = row["name"].as_str().unwrap();
        let got = pa::shell_profile_line(
            row["payload"].as_str().unwrap(),
            row["marker"].as_str().unwrap(),
        );
        assert_eq!(
            got,
            row["line"].as_str().unwrap(),
            "profile_lines/{name}: {}",
            row["why"].as_str().unwrap_or("")
        );
        assert_eq!(
            pa::extract_shell_profile_marker(&got),
            row["marker_read_back"].as_str().unwrap(),
            "profile_lines/{name}: the marker read back differs"
        );
    }
}

#[test]
fn every_bookkeeping_case_appends_and_strips_the_way_the_reference_does() {
    let v = vectors();
    for row in v["profile_bookkeeping"]
        .as_array()
        .expect("profile_bookkeeping")
    {
        let name = row["name"].as_str().unwrap();
        let original = row["original"].as_str().unwrap().as_bytes();
        let line = row["line"].as_str().unwrap();
        let got = pa::append_shell_profile_line(original, line);
        assert_eq!(
            String::from_utf8_lossy(&got),
            row["appended"].as_str().unwrap(),
            "profile_bookkeeping/{name}: {}",
            row["why"].as_str().unwrap_or("")
        );
        assert_eq!(
            pa::contains_shell_profile_line(&got, line),
            row["contains_after_append"].as_bool().unwrap(),
            "profile_bookkeeping/{name}: contains differs"
        );
        let back = pa::strip_shell_profile_line(&got, line);
        assert_eq!(
            back.is_some(),
            row["strip_ok"].as_bool().unwrap(),
            "profile_bookkeeping/{name}: strip_ok differs"
        );
        assert_eq!(
            String::from_utf8_lossy(&back.unwrap_or_default()),
            row["stripped_back"].as_str().unwrap(),
            "profile_bookkeeping/{name}: what stripped back differs"
        );
    }
}

// APPEND AND STRIP ARE EXACT INVERSES for every original, including the empty
// one — which is the case the unconditional separator exists for.
#[test]
fn the_append_is_invertible_for_every_shape_of_original() {
    let line = pa::shell_profile_line("/opt/x", "0123456789abcdef");
    for original in [
        &b""[..],
        &b"\n"[..],
        &b"x"[..],
        &b"x\n"[..],
        &b"x\n\n"[..],
        &b"a\nb\nc\n"[..],
    ] {
        let appended = pa::append_shell_profile_line(original, &line);
        assert!(
            pa::contains_shell_profile_line(&appended, &line),
            "the line is not present after appending to {original:?}"
        );
        let back = pa::strip_shell_profile_line(&appended, &line)
            .unwrap_or_else(|| panic!("strip failed for {original:?}"));
        assert_eq!(
            back,
            original,
            "the round trip changed a {}-byte original",
            original.len()
        );
    }
}

// AND IT REFUSES RATHER THAN GUESSING when the file does not have the shape the
// append would have produced. "Cannot safely tell what changed" is never licence
// to guess, because guessing here rewrites somebody's own file.
#[test]
fn a_file_that_was_not_produced_by_the_append_is_refused() {
    let line = pa::shell_profile_line("/opt/x", "0123456789abcdef");
    for current in [
        format!("{line}\n"),          // no separator before it
        format!("x\n{line}"),         // no trailing newline
        format!("x\n{line}\nmore\n"), // not at the end
        format!("x\n{line} \n"),      // altered by a trailing space
        String::new(),
    ] {
        assert!(
            pa::strip_shell_profile_line(current.as_bytes(), &line).is_none(),
            "{current:?} was accepted; it is not what the append produces for any original"
        );
    }
}

#[test]
fn every_previous_value_encodes_and_decodes_the_way_the_reference_does() {
    let v = vectors();
    for row in v["profile_previous"].as_array().expect("profile_previous") {
        let name = row["name"].as_str().unwrap();
        let p = pa::ShellProfilePrevious {
            existed: row["existed"].as_bool().unwrap(),
            hash: row["hash"].as_str().unwrap().to_string(),
            line: row["line"].as_str().unwrap().to_string(),
        };
        assert_eq!(
            p.encode(),
            row["encoded"].as_str().unwrap(),
            "profile_previous/{name}: {}",
            row["why"].as_str().unwrap_or("")
        );
        assert_eq!(
            pa::ShellProfilePrevious::decode(&p.encode()),
            Ok(p.clone()),
            "profile_previous/{name}: the round trip lost something"
        );
    }
    // STRICT ABOUT SHAPE: a half-understood previous value must never be acted
    // on, because acting on it rewrites somebody's own file.
    assert!(pa::ShellProfilePrevious::decode("1").is_err());
    assert!(pa::ShellProfilePrevious::decode("1\u{0}abc").is_err());
}

// THE HASH, NEVER THE CONTENT — and `existed` kept separate from it, because
// sha256 of nothing is identical for a file that was absent and one that was
// present-but-empty, while revert's two outcomes for those differ.
#[test]
fn an_absent_file_is_distinguishable_from_an_empty_one() {
    let absent = pa::ShellProfilePrevious {
        existed: false,
        hash: pa::shell_profile_content_hash(b""),
        line: "l".into(),
    };
    let empty = pa::ShellProfilePrevious {
        existed: true,
        hash: pa::shell_profile_content_hash(b""),
        line: "l".into(),
    };
    assert_eq!(
        absent.hash, empty.hash,
        "the two hashes are identical, which is the whole reason `existed` exists"
    );
    assert_ne!(
        absent.encode(),
        empty.encode(),
        "the two encode the same, so revert could not tell whether to delete the file or write \
         back an empty one"
    );
}

#[test]
fn the_content_hash_is_sha256_hex() {
    // The empty string's sha256, so the algorithm is pinned rather than
    // described.
    assert_eq!(
        pa::shell_profile_content_hash(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        pa::shell_profile_content_hash(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

/// `persist apply` IS REACHABLE FROM THE MESH, which this module's own doc used
/// to deny.
///
/// THE DEFECT THIS PINS is a stale reason, not a stale fact. `persist_apply.rs`
/// carried "`persist` is not wired into the dispatch at all, so none of this is
/// reachable from the mesh" — true at `e760c86e` (2026-11-20), false three days
/// and twenty-one commits later at `537293c3`, which wired it. Nobody updated
/// the sentence, so every understated answer below it kept an excuse it no
/// longer had: `no such executor "vscode-extension"` reads very differently
/// when an operator can actually type it.
///
/// THE WHOLE CHAIN, not the table alone: `carried()` is what the controller
/// reads to decide the command exists, `dispatch` routes the name, and the verb
/// switch routes `apply`. A test for only the first would pass with the match
/// arm deleted.
#[test]
fn persist_apply_is_reachable_from_the_dispatch() {
    assert!(
        core_rs::commands::carried().contains(&"persist"),
        "the controller is told this core does not carry `persist` at all"
    );

    let cfg = core_rs::corecfg::Config {
        profile: "minimal".into(),
        caps: "core".into(),
        build_id: "a1b2c3d4e5f6".into(),
        canary_tokens_b64: String::new(),
        module_table_b64: String::new(),
        module_source: String::new(),
        deployment_salt: String::new(),
        public_key_b64: String::new(),
        argv0: String::new(),
        identify_agent: String::new(),
        variant_index: 0,
        variant_checksum: String::new(),
    };

    // A KEY THE REGISTRY HAS, so the answer proves the verb ran rather than
    // that the name was rejected somewhere on the way.
    let reply = core_rs::commands::dispatch(&cfg, "12D3KooWTestPeer", "persist", "apply");
    match reply {
        core_rs::commands::Reply::NotMine => panic!(
            "`persist` reached the dispatch and came back NotMine, so the match arm is gone \
             while `carried()` still advertises it — the controller would offer a command \
             this core refuses to recognise"
        ),
        core_rs::commands::Reply::OkThenShutdown(s, _) => {
            panic!("`persist apply` answered {s:?} AND asked the process to end, on a usage error")
        }
        core_rs::commands::Reply::Ok(s) | core_rs::commands::Reply::Err(s) => {
            // `apply` with no flags is a usage error FROM apply_verb. Any other
            // answer means the verb switch did not route it.
            assert!(
                s.contains("persist apply"),
                "`persist apply` answered {s:?}, which does not come from apply_verb — the \
                 verb switch is routing it elsewhere"
            );
        }
    }
}

/// OPERATOR-FACING REFUSALS QUOTE THEIR REJECTED VALUE GO'S WAY.
///
/// THE DEFECT: nine refusals rendered a rejected string through Rust's `{:?}`
/// where the reference uses `%q`, in a crate that ships `go_quote` for exactly
/// this and already calls it elsewhere in the same files. Measured by review
/// 2026-11-30, four of five inputs disagree: `\x7f` → Go `"\x7f"` vs Rust
/// `"\u{7f}"`; U+00A0 → `"\u00a0"` vs `"\u{a0}"`; U+200B → `"\u200b"` vs
/// `"\u{200b}"`; `bare\x01` → `"bare\x01"` vs `"bare\u{1}"`.
///
/// WHO CONTROLS THOSE VALUES: `payload` and `backup-suffix` are typed by the
/// operator; a `--flag=value` token is typed by the operator; and a re-export
/// or forwarder name comes from a library they STAGE, so a corrupt or
/// adversarial file controls it. Every `kv_flags` and `verb_errors` row is
/// ASCII, which is why the vectors could not see it — a guard that cannot fail
/// over the input class that matters.
///
/// WHAT THIS ASSERTS, and its limit: that the refusals go through `go_quote`,
/// by giving them a value where the two renderings differ. It does NOT
/// re-verify `go_quote` itself against Go — `tests/go_quote.rs` does that over
/// all 1,112,064 scalar values, and duplicating it here would be slower and no
/// stronger.
#[test]
fn a_rejected_value_is_quoted_the_way_the_reference_quotes_it() {
    // U+200B: printable to Rust's Debug as an escape, and rendered by Go's `%q`
    // as `\u200b`. The zero-width space is the case `go_quote`'s own module doc
    // calls "the one thing a refusal message exists to prevent".
    let zwsp = "ze\u{200b}ro";
    let want = core_rs::go_quote::quote_str(zwsp);
    assert!(
        want.contains("\\u200b"),
        "the premise: go_quote must render U+200B as Go does, got {want}"
    );
    assert!(
        !want.contains("u{200b}"),
        "go_quote is producing Rust's Debug escape, so this test cannot tell the two apart"
    );

    // A `--flag=value` token with no `=`: the parser rejects it and names it.
    let err =
        core_rs::persist_apply::parse_kv_flags(zwsp).expect_err("a token with no = is rejected");
    assert!(
        err.contains(&want),
        "the refusal rendered the token as {err:?}; a Go peer renders it {want}. An operator \
         comparing two peers' answers to the same typo must not see two spellings — and a \
         zero-width character shown unescaped is a refusal that hides the fault it names"
    );
    assert!(
        !err.contains("u{200b}"),
        "the refusal still uses Rust's Debug escape: {err:?}"
    );
}
