// The Linux families' pure decisions, against the Go reference's own vectors.
//
// The contract is `core-rs/testdata/persist-linuxfam-vectors.json`, a
// byte-identical copy of `pkg/command/testdata/persist-linuxfam-vectors.json`;
// a Go test compares the two.
//
// THESE ARE THE DECISIONS A PORT GETS WRONG INVISIBLY. Each takes a handful of
// booleans and strings and returns one of a few answers, every one of which is
// plausible — nothing crashes when it is wrong, an operator simply reads a
// verdict that is not true. The I/O around them is the families' own; this is
// what the I/O feeds.

use std::fs;

use core_rs::persist_apply as pa;
use core_rs::persist_linux as pl;
use core_rs::persistwire as pw;
use serde_json::Value;

fn vectors() -> Value {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/persist-linuxfam-vectors.json"
    );
    let raw = fs::read_to_string(p).unwrap_or_else(|e| {
        panic!(
            "reading {p}: {e}\nRefresh it with: \
             cp pkg/command/testdata/persist-linuxfam-vectors.json \
             core-rs/testdata/persist-linuxfam-vectors.json"
        )
    });
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parsing {p}: {e}"))
}

#[test]
fn the_constants_match_the_reference() {
    let v = vectors();
    let c = &v["constants"];
    assert_eq!(
        c["systemd_scope_default"].as_str().unwrap(),
        pa::SYSTEMD_SCOPE_DEFAULT,
        "the scope default must be `user`: a bare invocation should install something that \
         works rather than something that fails on privilege"
    );
    assert_eq!(c["profile_default"].as_str().unwrap(), pa::PROFILE_DEFAULT);
    assert_eq!(
        c["payload_default"].as_str().unwrap(),
        core_rs::persist::linux_target_binary(),
        "the payload default is the implant copying ITSELF in, rather than refusing outright"
    );
    assert_eq!(
        c["name_default"].as_str().unwrap(),
        core_rs::persist::LINUX_SERVICE_NAME
    );
    assert_eq!(
        c["failed_probe_reports"].as_str().unwrap(),
        "occupied",
        "a probe that could not look must report OCCUPIED, not free"
    );
    assert!(c["sentinel_is_anchored"].as_bool().unwrap());
    assert!(c["stderr_whitespace_collapsed"].as_bool().unwrap());
    assert_eq!(
        c["empty_descriptor_verdict"].as_str().unwrap(),
        pw::Verdict::Unknown.as_str()
    );
    // The sentinel's SHAPE, with the name substituted — so a port that dropped
    // the trailing full stop or the `.service` fails here rather than in a
    // branch nobody reaches.
    assert_eq!(
        c["no_such_unit_sentinel"].as_str().unwrap(),
        pa::systemctl_no_such_unit("<name>")
    );

    // THE THREE FILE MODES, WHICH NOTHING ON EITHER SIDE READ (review A-I7,
    // 2026-11-30). They were a string literal in the Go emitter, a bare octal
    // in Go's persist_apply_linux.go, and a THIRD literal in
    // tests/persist_linux_families.rs — so changing one left both suites green
    // while the two cores wrote different modes on a file in
    // /etc/systemd/system. The Go emitter now renders its own constants, and
    // these three lines are the Rust half of the tie: a change in Go makes the
    // vectors file stale, and a regenerated file fails HERE.
    //
    // THE VECTORS CARRY THEM AS `0644`-STYLE STRINGS, because that is how an
    // operator and a `ls -l` write a mode; parsed as base 8 rather than
    // compared as text, so a Go side that rendered `644` or `0o644` would fail
    // on the VALUE instead of passing a string comparison it should not.
    for (key, want, what) in [
        (
            "unit_file_mode",
            pl::UNIT_FILE_MODE,
            "the systemd unit file",
        ),
        (
            "unit_dir_mode",
            pl::UNIT_DIR_MODE,
            "the systemd unit directory",
        ),
        (
            "profile_file_mode",
            pl::PROFILE_FILE_MODE,
            "a created shell profile",
        ),
    ] {
        let text = c[key]
            .as_str()
            .unwrap_or_else(|| panic!("{key} is missing from the vectors' constants"));
        let have = u32::from_str_radix(text.trim_start_matches("0o"), 8)
            .unwrap_or_else(|e| panic!("{key} is {text:?}, which is not an octal mode: {e}"));
        assert_eq!(
            have, want,
            "{what} is written {want:04o} by this core and {have:04o} by the reference \
             ({key}={text:?}). Two cores persisting on the same host must leave the same \
             permission bits: the operator's cleanup, their detection footprint and — for the \
             unit DIRECTORY — whether anyone on the box can replace the unit that runs our \
             payload all depend on it"
        );
    }
}

#[test]
fn every_scope_maps_to_the_references_systemctl_flag() {
    let v = vectors();
    for row in v["systemctl_scope_args"]
        .as_array()
        .expect("systemctl_scope_args")
    {
        let scope = row["scope"].as_str().unwrap();
        let want: Vec<&str> = row["args"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a.as_str().unwrap())
            .collect();
        assert_eq!(
            pa::systemctl_args_for_scope(scope),
            &want[..],
            "systemctl_scope_args/{scope:?}: {}",
            row["why"].as_str().unwrap_or("")
        );
    }
}

#[test]
fn every_verdict_pair_folds_the_way_the_reference_folds_it() {
    let v = vectors();
    let rows = v["combined_verdicts"]
        .as_array()
        .expect("combined_verdicts");
    assert_eq!(
        rows.len(),
        4,
        "{} combined-verdict vectors; the file emits 4",
        rows.len()
    );
    for row in rows {
        let p = row["saw_present"].as_bool().unwrap();
        let a = row["saw_absent"].as_bool().unwrap();
        assert_eq!(
            pa::combine_verdicts(p, a).as_str(),
            row["verdict"].as_str().unwrap(),
            "combined_verdicts/{p},{a}: {}",
            row["why"].as_str().unwrap_or("")
        );
    }
}

// PARTIALLY THERE IS UNKNOWN, stated on its own because it is the one a port
// "simplifies". Either single verdict would tell the operator a cleanup
// finished or never started.
#[test]
fn present_and_absent_together_is_unknown() {
    assert_eq!(pa::combine_verdicts(true, true), pw::Verdict::Unknown);
    assert_eq!(pa::combine_verdicts(true, false), pw::Verdict::Present);
    assert_eq!(pa::combine_verdicts(false, true), pw::Verdict::Absent);
    assert_eq!(pa::combine_verdicts(false, false), pw::Verdict::Absent);
}

#[test]
fn every_occupancy_outcome_matches_the_reference() {
    let v = vectors();
    let rows = v["occupancy_from_systemctl_cat"]
        .as_array()
        .expect("occupancy_from_systemctl_cat");
    assert_eq!(
        rows.len(),
        8,
        "{} occupancy vectors; the file emits 8",
        rows.len()
    );
    for (i, row) in rows.iter().enumerate() {
        let (occupied, detail) = pa::occupancy_from_systemctl_cat(
            row["systemctl_ok"].as_bool().unwrap(),
            row["stdout"].as_str().unwrap_or(""),
            row["stderr"].as_str().unwrap_or(""),
            row["err_text"].as_str().unwrap_or(""),
            row["name"].as_str().unwrap(),
            row["fallback_path"].as_str().unwrap_or(""),
            || row["fallback_exists"].as_bool().unwrap_or(false),
        );
        assert_eq!(
            occupied,
            row["occupied"].as_bool().unwrap(),
            "occupancy[{i}]: wrong verdict. {}",
            row["why"].as_str().unwrap_or("")
        );
        assert_eq!(
            detail,
            row["detail"].as_str().unwrap_or(""),
            "occupancy[{i}]: wrong detail. {}",
            row["why"].as_str().unwrap_or("")
        );
    }
}

// THE SAFETY DIRECTION, as its own claim: every way the probe can fail EXCEPT
// systemd's own sentence for THIS name must come back occupied, with a reason.
#[test]
fn a_failed_probe_always_reports_occupied_and_says_why() {
    for stderr in [
        "Failed to connect to bus: No such file or directory",
        "Unknown operation cat.",
        // The phrase, but about a different unit — the anchor's whole point.
        "No files found for a-different-unit.service.",
        // The phrase for the right unit, but WITHOUT the trailing full stop.
        "No files found for x.service",
        "",
    ] {
        let (occupied, detail) = pa::occupancy_from_systemctl_cat(
            false,
            "",
            stderr,
            "exit status 1",
            "x",
            "/tmp/n",
            || false,
        );
        assert!(
            occupied,
            "stderr {stderr:?} was read as FREE. The broad search did not run, so nobody may \
             say the name is free — and a false \"free\" means installing over somebody else's \
             unit and then deleting it during cleanup"
        );
        assert!(
            !detail.is_empty(),
            "stderr {stderr:?} produced an occupied verdict with NO reason, which greys out the \
             row and tells the operator nothing"
        );
    }
    // And the one sentence that does mean free.
    assert_eq!(
        pa::occupancy_from_systemctl_cat(
            false,
            "",
            "No files found for x.service.",
            "exit status 1",
            "x",
            "/tmp/n",
            || false
        ),
        (false, String::new()),
        "systemd's own sentence for THIS name must mean free"
    );
    // …unless a file is already sitting where this family would write, which
    // systemd cannot see because the unit was never loaded.
    assert_eq!(
        pa::occupancy_from_systemctl_cat(
            false,
            "",
            "No files found for x.service.",
            "exit status 1",
            "x",
            "/tmp/n",
            || true
        ),
        (true, "occupied by /tmp/n".to_string())
    );
}

// THE MEASURED DOUBLE PRINT. systemd retries once internally, so its bus
// failure arrives twice with a newline between the copies — and a locate reply
// is one line.
#[test]
fn the_collapsed_stderr_never_carries_a_newline() {
    let doubled = "Failed to connect to bus: No such file or directory\n\
                   Failed to connect to bus: No such file or directory\n";
    let (_, detail) = pa::occupancy_from_systemctl_cat(
        false,
        "",
        doubled,
        "exit status 1",
        "x",
        "/tmp/n",
        || false,
    );
    assert!(
        !detail.contains('\n'),
        "the detail carries a newline: {detail:?}"
    );
    assert!(
        detail.contains("No such file or directory"),
        "the detail lost systemd's own words: {detail:?}"
    );
    // Collapsed, not merely trimmed: the two copies become one run of words.
    assert_eq!(
        detail.matches("Failed to connect").count(),
        2,
        "both copies must survive as text — only the whitespace between them is collapsed, \
         because dropping one would hide that systemd retried: {detail:?}"
    );
}

#[test]
fn the_first_comment_line_is_what_names_the_occupying_file() {
    // systemctl prints the path as a `# ` header above the unit body, so that
    // is where the operator's answer comes from.
    let (occupied, detail) = pa::occupancy_from_systemctl_cat(
        true,
        "# /etc/systemd/system/x.service\n[Unit]\nDescription=y\n",
        "",
        "",
        "x",
        "/tmp/n",
        || false,
    );
    assert!(occupied);
    assert_eq!(detail, "occupied by /etc/systemd/system/x.service");

    // With no header it is still occupied — systemctl found SOMETHING — just
    // without a path this reader can parse out of its own output.
    let (occupied, detail) =
        pa::occupancy_from_systemctl_cat(true, "[Unit]\nDescription=y\n", "", "", "x", "", || {
            false
        });
    assert!(occupied);
    assert_eq!(detail, "occupied by x.service");
}

#[test]
fn every_detail_join_matches_the_reference() {
    let v = vectors();
    for row in v["occupancy_details"]
        .as_array()
        .expect("occupancy_details")
    {
        assert_eq!(
            pa::append_occupancy_detail(
                row["reason"].as_str().unwrap(),
                row["detail"].as_str().unwrap()
            ),
            row["text"].as_str().unwrap(),
            "{}",
            row["why"].as_str().unwrap_or("")
        );
    }
}

// THE JOIN IS NOT with_occupied_locator, stated on its own: that generic form
// would assert a collision AT the fallback path even when nothing established
// one.
#[test]
fn the_could_not_ask_detail_does_not_claim_a_collision_at_a_path() {
    let reason = "scope=system needs root";
    let could_not_ask =
        "could not determine occupancy, refusing conservatively (systemctl cat: bus failure)";
    let joined = pa::append_occupancy_detail(reason, could_not_ask);
    assert_eq!(joined, format!("{reason}; {could_not_ask}"));
    assert!(
        !joined.contains("occupied by"),
        "the could-not-ask reason claims a collision at a path: {joined}"
    );
    // Whereas with_occupied_locator WOULD, which is why it is not used here.
    let wrong = pa::with_occupied_locator(true, "/etc/systemd/system/x.service", reason);
    assert!(
        wrong.contains("occupied by /etc/systemd/system/x.service"),
        "with_occupied_locator must still name the path for the case it IS for: {wrong}"
    );
}

#[test]
fn every_parameter_default_matches_the_reference() {
    let v = vectors();
    for row in v["parameter_defaults"]
        .as_array()
        .expect("parameter_defaults")
    {
        let family = row["family"].as_str().unwrap();
        let param = row["param"].as_str().unwrap();
        let want = row["default"].as_str().unwrap();
        let got = match (family, param) {
            ("systemd-unit", "payload") | ("shell-profile", "payload") => {
                core_rs::persist::linux_target_binary()
            }
            ("systemd-unit", "name") => core_rs::persist::LINUX_SERVICE_NAME.to_string(),
            ("systemd-unit", "scope") => pa::SYSTEMD_SCOPE_DEFAULT.to_string(),
            ("shell-profile", "profile") => pa::PROFILE_DEFAULT.to_string(),
            // description and marker default to empty, and the renderer
            // substitutes its own sentence for a missing description — so the
            // default for THAT one lives in the renderer, not here.
            (_, "description") | (_, "marker") => String::new(),
            other => panic!("the reference carries a default this test does not know: {other:?}"),
        };
        assert_eq!(
            got,
            want,
            "parameter_defaults/{family}/{param}: {}",
            row["why"].as_str().unwrap_or("")
        );
    }
}

// non_empty IS THE SHAPE EVERY FALLBACK TAKES, and an empty value must behave
// as absent rather than as a value — otherwise `--scope=` would install a unit
// into a scope the path builder refuses.
#[test]
fn an_empty_parameter_takes_the_default() {
    assert_eq!(pa::non_empty("", "user"), "user");
    assert_eq!(pa::non_empty("system", "user"), "system");
    // And the renderer's own default is reached the same way, which is what
    // keeps an empty description from producing `Description=`.
    assert!(
        pa::with_marker_tag("", "").contains(pa::UNIT_DEFAULT_DESCRIPTION),
        "an empty description must reach the renderer's plausible sentence"
    );
}

/// THE FALLBACK STAT IS NOT MADE WHEN systemctl HAS ALREADY ANSWERED.
///
/// A stat on `/etc/systemd/system/<name>.service` is an OBSERVABLE ARTEFACT —
/// that directory is what an auditd watch is pointed at — and only one of the
/// four outcomes needs it. `fallback_exists` was a `bool`, so the caller
/// performed the stat on every occupancy check, including the three where
/// systemctl's own answer was definitive. One extra filesystem access per check,
/// on the one path a detection rule is watching.
///
/// COUNTED RATHER THAN ASSERTED IN A COMMENT: the parameter is `impl FnOnce() ->
/// bool` now, so the test can simply see whether it was called. Go's side takes
/// the same shape and carries the same test.
#[test]
fn the_fallback_stat_is_only_made_when_systemctl_did_not_answer() {
    use std::cell::Cell;

    const NAME: &str = "testsvc";
    const FALLBACK: &str = "/etc/systemd/system/testsvc.service";

    let cases: [(&str, bool, &str, &str, &str, u32); 4] = [
        (
            "systemctl printed the unit: it is occupied and the path is irrelevant",
            true,
            "# /etc/systemd/system/testsvc.service\n[Unit]\n",
            "",
            "",
            0,
        ),
        (
            "systemctl could not be asked at all: the middle outcome reports occupancy \
             without needing the path",
            false,
            "",
            "Failed to connect to bus: No such file or directory",
            "exit status 1",
            0,
        ),
        (
            "no stderr at all is also a could-not-ask",
            false,
            "",
            "",
            "exec: \"systemctl\": executable file not found in $PATH",
            0,
        ),
        (
            "AND THE ONE CASE THAT NEEDS IT: systemd said this name is free, so a leftover \
             file at exactly that path is the only remaining collision",
            false,
            "",
            "No files found for testsvc.service.",
            "exit status 1",
            1,
        ),
    ];

    for (why, ok, stdout, stderr, err_text, want) in cases {
        let calls = Cell::new(0u32);
        let _ =
            pa::occupancy_from_systemctl_cat(ok, stdout, stderr, err_text, NAME, FALLBACK, || {
                calls.set(calls.get() + 1);
                false
            });
        assert_eq!(
            calls.get(),
            want,
            "the fallback was stat'ed {} time(s), want {want} — {why}",
            calls.get()
        );
    }
}
