// `persist`'s verb surface and probe catalogue, against the Go reference's own
// vectors.
//
// The contract is `core-rs/testdata/persist-vectors.json`, a byte-identical copy
// of `pkg/command/testdata/persist-vectors.json`; a Go test compares the two.
//
// `persist` IS CARRIED AND IS DISPATCHED, and this comment said the opposite.
//
// THIS COMMENT CLAIMED THE OPPOSITE until 2026-11-30, and
// pretend otherwise … Until every piece is in, the core gives the not-carried
// refusal." `commands.rs` lists it and routes it to `persist::persist`;
// `tests/persist_apply.rs` has a test named
// `persist_apply_is_reachable_from_the_dispatch`; and `tests/refusal.rs` now
// FORBIDS a not-carried vector for a carried command, so the last clause
// described behaviour a guard rejects. It also carried a line count that is
// wrong by 3,376 lines. Found by review 2026-11-30.
//
// What these tests do is hold the ported pieces to the vectors, which is true
// whether or not the command is reachable — and it is.

use std::fs;

use core_rs::persist::{self, ProbeResult};
use serde_json::Value;

fn vectors() -> Value {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/persist-vectors.json");
    let raw = fs::read_to_string(p).unwrap_or_else(|e| {
        panic!(
            "reading {p}: {e}\nRefresh it with: cp pkg/command/testdata/persist-vectors.json \
             core-rs/testdata/persist-vectors.json"
        )
    });
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parsing {p}: {e}"))
}

fn results_from(v: &Value) -> Vec<ProbeResult> {
    v.as_array()
        .expect("an array of results")
        .iter()
        .map(|r| ProbeResult {
            name: r["name"].as_str().unwrap().to_string(),
            feasible: r["feasible"].as_bool().unwrap(),
            reason: r["reason"].as_str().unwrap_or("").to_string(),
            risk_level: r["risk_level"].as_str().unwrap().to_string(),
            detection: r["detection"].as_str().unwrap_or("").to_string(),
        })
        .collect()
}

#[test]
fn the_usage_line_and_the_verb_set_match_the_reference() {
    let v = vectors();
    assert_eq!(v["constants"]["usage"].as_str().unwrap(), persist::USAGE);

    let want: Vec<&str> = v["constants"]["known_verbs"]
        .as_array()
        .expect("known_verbs")
        .iter()
        .map(|s| s.as_str().unwrap())
        .collect();
    let mut got: Vec<&str> = persist::KNOWN_VERBS.to_vec();
    got.sort_unstable();
    assert_eq!(
        got, want,
        "the verb set differs from the reference's. Each verb is a surface the console drives, \
         and one missing is a command an operator cannot reach"
    );
    // The three facts the reference states about the surface.
    assert!(v["constants"]["verbs_case_sensitive"].as_bool().unwrap());
    assert!(v["constants"]["unknown_verb_is_usage"].as_bool().unwrap());
    assert!(v["constants"]["no_verb_is_usage"].as_bool().unwrap());
}

#[test]
fn every_argument_line_splits_the_way_the_reference_splits_it() {
    let v = vectors();
    let rows = v["split_subcommand"].as_array().expect("split_subcommand");
    assert_eq!(
        rows.len(),
        7,
        "{} split-subcommand vectors; the file emits 7",
        rows.len()
    );
    for row in rows {
        let args = row["args"].as_str().unwrap();
        let (sub, rest) = persist::split_subcommand(args);
        assert_eq!(
            (sub, rest),
            (row["sub"].as_str().unwrap(), row["rest"].as_str().unwrap()),
            "split_subcommand({args:?}): {}",
            row["why"].as_str().unwrap_or("")
        );
    }
}

#[test]
fn every_verb_is_known_or_not_exactly_as_the_reference_says() {
    let v = vectors();
    let rows = v["verbs"].as_array().expect("verbs");
    assert_eq!(
        rows.len(),
        15,
        "{} verb vectors; the file emits 15",
        rows.len()
    );
    for row in rows {
        let args = row["args"].as_str().unwrap();
        let (verb, rest) = persist::split_subcommand(args);
        assert_eq!(
            verb,
            row["verb"].as_str().unwrap(),
            "verbs/{args:?}: wrong verb"
        );
        assert_eq!(
            rest,
            row["rest"].as_str().unwrap(),
            "verbs/{args:?}: wrong rest"
        );
        assert_eq!(
            persist::is_known_verb(verb),
            row["known"].as_bool().unwrap(),
            "verbs/{args:?}: {}",
            row["why"].as_str().unwrap_or("")
        );
    }
}

// THE CATALOGUE IS THE CONTRACT: the names are what an operator chooses by, and
// the risk levels and detection hints are what a detection engineer builds
// from. The reference's table was extracted from its source by parsing it, so
// all four platforms can be compared from any host — including Windows's, which
// nothing here can run.
#[test]
fn this_platforms_probe_catalogue_matches_the_reference() {
    let v = vectors();
    let goos = persist::goos();
    let want = v["probe_catalogue"][goos]
        .as_array()
        .unwrap_or_else(|| panic!("the reference has no catalogue for {goos}"));

    let got = persist::probe_all();
    assert_eq!(
        got.len(),
        want.len(),
        "{goos}: this core probes {} techniques and the reference has {}. The names are what \
         an operator chooses by, so one missing is a technique they cannot pick",
        got.len(),
        want.len()
    );
    for (i, w) in want.iter().enumerate() {
        assert_eq!(
            got[i].name,
            w["name"].as_str().unwrap(),
            "{goos}: technique {i} is named differently — AND THE ORDER MATTERS, because \
             `recommend` returns the FIRST feasible one"
        );
        assert_eq!(
            got[i].risk_level,
            w["risk_level"].as_str().unwrap(),
            "{goos}/{}: wrong risk level. `recommend` only ever prefers \"low\", so a wrong \
             one is silently never preferred",
            got[i].name
        );
        assert_eq!(
            got[i].detection,
            w["detection"].as_str().unwrap(),
            "{goos}/{}: wrong detection hint — this is what a detection engineer builds from",
            got[i].name
        );
    }
}

#[test]
fn every_recommendation_matches_the_reference() {
    let v = vectors();
    let rows = v["recommend"].as_array().expect("recommend");
    assert_eq!(
        rows.len(),
        4,
        "{} recommend vectors; the file emits 4",
        rows.len()
    );
    for row in rows {
        let name = row["name"].as_str().unwrap();
        let got = persist::recommend(&results_from(&row["results"]));
        assert_eq!(
            got,
            row["want"].as_str().unwrap(),
            "recommend/{name}: {}",
            row["why"].as_str().unwrap_or("")
        );
    }
}

// EVERY PLATFORM'S RENDERING, from any host. `render_probes_for` takes the
// platform as a parameter, so a Linux or Windows rendering is checkable here —
// before that split the vectors carried only the generating host's and this
// test's own "compared nothing" guard fired on Linux, which is how the gap was
// found.
#[test]
fn every_render_matches_the_reference_for_every_platform() {
    let v = vectors();
    let rows = v["probe_renders"].as_array().expect("probe_renders");
    assert_eq!(
        rows.len(),
        12,
        "{} probe-render vectors; the file emits 12",
        rows.len()
    );

    let mut seen: std::collections::BTreeSet<&str> = Default::default();
    for row in rows {
        let goos = row["goos"].as_str().unwrap();
        let name = row["name"].as_str().unwrap();
        seen.insert(goos);
        assert_eq!(
            persist::render_probes_for(goos, &results_from(&row["results"])),
            row["text"].as_str().unwrap(),
            "probe_renders/{goos}/{name}: {}",
            row["why"].as_str().unwrap_or("")
        );
    }
    assert_eq!(
        seen.into_iter().collect::<Vec<_>>(),
        vec!["darwin", "linux", "windows"],
        "the reference must carry a rendering for every platform, or one of them is checked \
         nowhere"
    );
    // And the no-argument form still reads the build's own platform, which is
    // what the command uses.
    assert!(
        persist::render_probes(&[]).starts_with(&format!("persist probe ({})", persist::goos())),
        "render_probes must still name THIS platform"
    );
}

// GO SAYS `darwin` WHERE RUST SAYS `macos`, and the probe output carries the
// string in its first line. A port using Rust's spelling produces
// `persist probe (macos)` where every Go rascal produces `persist probe
// (darwin)` — a one-word difference in a line an operator greps.
#[test]
fn the_platform_name_is_gos_spelling_and_not_rusts() {
    let goos = persist::goos();
    assert_ne!(
        goos, "macos",
        "the platform name is Rust's `macos`; Go's runtime.GOOS says `darwin` and the probe's \
         first line carries it"
    );
    assert!(
        matches!(
            goos,
            "darwin" | "linux" | "windows" | "freebsd" | "netbsd" | "openbsd"
        ),
        "the platform name {goos:?} is not one Go would produce"
    );
    assert!(
        persist::render_probes(&[]).starts_with(&format!("persist probe ({goos})")),
        "the first line does not carry the platform"
    );
}

#[test]
fn an_empty_result_set_renders_a_header_and_no_recommendation() {
    // Not reachable from probe_all — every platform returns at least one row —
    // but the render must not panic on the width calculation or invent a
    // recommendation an operator could read as a technique.
    let out = persist::render_probes(&[]);
    assert_eq!(out, format!("persist probe ({})", persist::goos()));
    assert!(!out.contains("Recommended"));
}

// EVERY PROBE IS READ-ONLY. The whole verb's promise is that it answers "would
// install succeed here?" without leaving artefacts, so this runs the real
// probes and checks the paths they ask about are untouched.
#[test]
fn probing_leaves_nothing_behind() {
    let home = tempfile::tempdir().expect("a scratch home");
    let before: Vec<_> = fs::read_dir(home.path())
        .expect("readable")
        .map(|e| e.unwrap().file_name())
        .collect();

    // The probes read $HOME, so pointing it at an empty directory makes any
    // write visible. Restored afterwards because other tests share the process.
    let old = std::env::var_os("HOME");
    std::env::set_var("HOME", home.path());
    let results = persist::probe_all();
    match old {
        Some(v) => std::env::set_var("HOME", v),
        None => std::env::remove_var("HOME"),
    }

    assert!(
        !results.is_empty(),
        "a platform must report at least one technique"
    );
    let after: Vec<_> = fs::read_dir(home.path())
        .expect("readable")
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(
        before, after,
        "probing created something in $HOME: {after:?}. The verb's promise is that it answers \
         without leaving artefacts, and an artefact is exactly what the operator was avoiding"
    );
}

/// THE ROWS THIS PROBE CANNOT JUDGE SAY SO IN THE EXACT WORDS THE REFERENCE PINS.
///
/// `probe_all` takes no arguments, so two families cannot be judged by it at
/// all: the proxies need a dllhunt/dylibscan finding, and `vscode-extension`
/// needs a publisher/name/version triple to derive a locator from. Both report
/// `false` WITH A REASON, because a greyed-out row with no reason is worse than
/// either answer — it may still be the best technique on the host and the
/// operator is told nothing.
///
/// READ FROM THE FILE, NOT FROM THE CONSTANT, which is the half that was
/// missing. This test used to assert `r.reason == persist::PROXY_UNPROBEABLE` —
/// true of any sentence, as long as the arms and the constant agreed with each
/// other. The Go side held its own rows to its own constant the same way, and
/// nothing compared the two: a character's drift in either would have changed
/// what an operator reads, with every test on both sides still green. The
/// reasons are emitted into the vectors now, so both sides are held to the same
/// bytes — and the constants are checked against them as well, because a probe
/// arm that stopped using the constant would otherwise still pass here.
#[test]
fn the_rows_that_cannot_be_judged_say_why_in_the_references_words() {
    let v = vectors();
    let c = &v["constants"];
    let proxy = c["proxy_unprobeable_reason"]
        .as_str()
        .expect("the reference pins proxy_unprobeable_reason");
    let vscode = c["vscode_ext_unprobeable_reason"]
        .as_str()
        .expect("the reference pins vscode_ext_unprobeable_reason");

    assert_eq!(
        persist::PROXY_UNPROBEABLE,
        proxy,
        "PROXY_UNPROBEABLE has drifted from the reference's sentence"
    );
    assert_eq!(
        persist::VSCODE_EXT_UNPROBEABLE,
        vscode,
        "VSCODE_EXT_UNPROBEABLE has drifted from the reference's sentence"
    );

    let mut seen = (0usize, 0usize);
    for r in persist::probe_all() {
        let want = if r.name.contains("vscode-extension") {
            seen.1 += 1;
            vscode
        } else if r.name.contains("proxy") {
            seen.0 += 1;
            proxy
        } else {
            continue;
        };
        assert!(
            !r.feasible,
            "{}: this parameterless probe has no basis for a yes — the locator is what can \
             answer it",
            r.name
        );
        assert_eq!(
            r.reason, want,
            "{}: the row is greyed out with the wrong explanation. An operator reads this to \
             decide whether to pursue the technique anyway.",
            r.name
        );
    }

    // AND THE ROWS WERE ACTUALLY REACHED, as many as the reference has for THIS
    // platform — otherwise the loop above is a test that cannot fail.
    //
    // COUNTED FROM THE FILE, NOT WRITTEN. This read `assert_eq!(seen, (2, 1))`,
    // which is true on darwin and windows and FALSE ON LINUX: linux has no
    // proxy technique at all — its catalogue is crontab, two shell rc files,
    // two systemd scopes, xdg-autostart, rc-local and ssh-authorized. The
    // literal was green on the host that wrote it and failed the moment the
    // linux test binary was run in a container, which is the only reason it was
    // caught before it shipped.
    let want = {
        let rows = v["probe_catalogue"][persist::goos()]
            .as_array()
            .unwrap_or_else(|| panic!("the reference has no catalogue for {}", persist::goos()));
        let names: Vec<&str> = rows.iter().filter_map(|r| r["name"].as_str()).collect();
        (
            names.iter().filter(|n| n.contains("proxy")).count(),
            names
                .iter()
                .filter(|n| n.contains("vscode-extension"))
                .count(),
        )
    };
    assert_eq!(
        seen,
        want,
        "{}: {} proxy rows and {} vscode-extension rows reached, the reference has {} and {}. \
         A row the reference carries and this probe does not emit is a technique an operator \
         cannot pick; with none of either, the reason check above passes vacuously.",
        persist::goos(),
        seen.0,
        seen.1,
        want.0,
        want.1
    );
}

// ALL THREE CATALOGUES, FROM ANY HOST. The tables are data compiled on every
// platform and only the feasibility checks are platform code — so this Mac can
// verify the Windows rows, which is the quarter of `persist` nothing here can
// run. Without this the Linux and Windows names, risks and hints would be
// checked only on Linux and Windows, i.e. never on this branch.
#[test]
fn every_platforms_catalogue_matches_the_reference_from_any_host() {
    let v = vectors();
    for (goos, got) in [
        ("linux", persist::LINUX_CATALOGUE),
        ("darwin", persist::DARWIN_CATALOGUE),
        ("windows", persist::WINDOWS_CATALOGUE),
    ] {
        let want = v["probe_catalogue"][goos]
            .as_array()
            .unwrap_or_else(|| panic!("the reference has no catalogue for {goos}"));
        assert_eq!(
            got.len(),
            want.len(),
            "{goos}: this core carries {} techniques and the reference has {}",
            got.len(),
            want.len()
        );
        for (i, w) in want.iter().enumerate() {
            let (name, risk, detection) = got[i];
            assert_eq!(
                name,
                w["name"].as_str().unwrap(),
                "{goos}: technique {i} is named differently — and THE ORDER MATTERS, because \
                 `recommend` returns the FIRST feasible one"
            );
            assert_eq!(
                risk,
                w["risk_level"].as_str().unwrap(),
                "{goos}/{name}: wrong risk. `recommend` only ever prefers \"low\", so any other \
                 spelling is silently never preferred"
            );
            assert_eq!(
                detection,
                w["detection"].as_str().unwrap(),
                "{goos}/{name}: wrong detection hint — this is what a detection engineer builds \
                 from, and it was transcribed wrong once already"
            );
        }
    }
}

#[test]
fn every_probed_technique_is_in_its_catalogue() {
    // `probe` looks its risk and hint up BY NAME and panics on a miss, so a
    // technique added to the checks and not the table would be a crash rather
    // than a silently blank row. This runs the real probes to prove the lookup
    // holds on this platform.
    let got = persist::probe_all();
    let catalogue = match persist::goos() {
        "linux" => persist::LINUX_CATALOGUE,
        "darwin" => persist::DARWIN_CATALOGUE,
        "windows" => persist::WINDOWS_CATALOGUE,
        _ => return, // the stub platform has no catalogue
    };
    for r in &got {
        assert!(
            catalogue.iter().any(|(n, _, _)| *n == r.name),
            "{} is probed but is not in this platform's catalogue",
            r.name
        );
    }
}

/// The padding rule the probe renderer relies on, checked rather than stated.
///
/// Go's `%-*s` pads to a BYTE count and Rust's `{:<width$}` pads to a CHAR
/// count, so the two agree only while every name is ASCII. `persist.rs` said so
/// in a comment and nothing held it (review A-M5): one technique renamed with a
/// U+2011 non-breaking hyphen — the character a copy-paste out of a document
/// produces — would misalign every row after it on one side and not the other,
/// in the reply an operator reads to choose a technique.
///
/// ALL THREE CATALOGUES, because the Windows one is the least likely to be read
/// on the host that renders it and the most likely to be edited from a document.
#[test]
fn every_catalogue_name_is_ascii_so_the_two_padding_rules_agree() {
    let mut n = 0;
    for (which, cat) in [
        ("LINUX", core_rs::persist::LINUX_CATALOGUE),
        ("DARWIN", core_rs::persist::DARWIN_CATALOGUE),
        ("WINDOWS", core_rs::persist::WINDOWS_CATALOGUE),
    ] {
        for (name, _, _) in cat {
            assert!(
                name.is_ascii(),
                "{which}_CATALOGUE carries {name:?}, which is not ASCII. The probe renderer pads \
                 with `{{:<width$}}` (a CHAR count) where Go pads with `%-*s` (a BYTE count), so \
                 the two implementations would align this row differently — and the reply is \
                 what an operator reads to pick a technique"
            );
            n += 1;
        }
    }
    // AND THE LOOP SAW THE WHOLE SET. An empty catalogue would make the
    // assertion above vacuous, which is the one way this guard could pass while
    // checking nothing.
    assert!(
        n >= 20,
        "only {n} catalogue entries were checked across three platforms; the three carry more \
         than that, so this loop is not seeing them"
    );
}
