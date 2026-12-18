// The dll-proxy family's PE reading and decisions, against the Go reference's
// own vectors.
//
// The contract is `core-rs/testdata/persist-dll-vectors.json`, a byte-identical
// copy of `pkg/command/testdata/persist-dll-vectors.json`; a Go test compares
// the two.
//
// WHY THIS FILE CARRIES MORE WEIGHT THAN ITS DARWIN SIBLING. There is NO WINDOWS
// HOST for this work, so a `#[cfg(windows)]` declaration could be compiled and
// never run. Everything here needs no Windows API, and the fixtures are PEs the
// Go side built byte by byte and proved its own reader can read — so this is two
// independent PE readers on identical bytes, `pegraph` and `object`, rather than
// one reader compared against a description of itself.

use std::fs;

use core_rs::dll_proxy as dp;
use serde_json::Value;

fn vectors() -> Value {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/persist-dll-vectors.json"
    );
    let raw = fs::read_to_string(p).unwrap_or_else(|e| {
        panic!(
            "reading {p}: {e}\nRefresh it with: \
             cp pkg/command/testdata/persist-dll-vectors.json \
             core-rs/testdata/persist-dll-vectors.json"
        )
    });
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parsing {p}: {e}"))
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| a.iter().map(|s| s.as_str().unwrap().to_string()).collect())
        .unwrap_or_default()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn forwards_of(row: &Value) -> Vec<dp::Forward> {
    let names = strings(&row["forward_names"]);
    strings(&row["forward_targets"])
        .into_iter()
        .enumerate()
        .map(|(i, target)| dp::Forward {
            name: names.get(i).cloned().unwrap_or_default(),
            target,
        })
        .collect()
}

#[test]
fn the_constants_match_the_reference() {
    let v = vectors();
    let c = &v["constants"];
    for flag in [
        "paths_case_insensitive",
        "modules_case_insensitive",
        "forward_has_no_path_prefix",
        "forward_target_is_base_name",
        "module_by_suffix_removal",
        "ordinal_uses_last_separator",
        "unreadable_exports_is_its_own_answer",
        "undecomposable_forward_is_unreadable",
        "empty_payload_checks_nothing",
        "fixture_forwards_sorted_by_target",
        // THE PATH RULES ARE WINDOWS' ON EVERY HOST, which is the finding this
        // port's first run produced: the reference used `path/filepath`, which
        // is GOOS-dependent, so the vectors recorded non-Windows answers while
        // their own `why` fields described the Windows ones.
        "path_rules_are_windows_on_every_host",
        "both_separators_accepted",
        "volume_is_part_of_the_comparison",
    ] {
        assert!(
            c[flag].as_bool().unwrap(),
            "the reference records {flag} as true"
        );
    }
    assert!(
        !c["reader_forward_order_is_contractual"].as_bool().unwrap(),
        "the order a reader returns forwarders in is NOT part of the contract: `pegraph` walks \
         the name table and `object` the address table, so they disagree — which is why the \
         fixture arrays are sorted"
    );
    assert_eq!(c["ordinal_separator"].as_str().unwrap(), ".#");
    assert_eq!(c["machine_comparison"].as_str().unwrap(), "exact equality");
    assert_eq!(
        c["marker_section"].as_str().unwrap(),
        core_rs::persistwire::PROXY_MARKER_SECTION
    );
}

// EVERY PATH THROUGH ALL FOUR RULES, from the reference's own table — which
// exists because a mutation survived without it: `dir` splits before it cleans,
// and flipping the split by one character changed no answer in the rows that
// were there, because `clean` collapses a trailing separator anyway. The
// distinguishing case is a path whose PARENT IS THE VOLUME ROOT.
#[test]
fn every_path_goes_through_the_four_rules_the_way_the_reference_does() {
    let v = vectors();
    let rows = v["path_rules"].as_array().expect("path_rules");
    // EXACT, AND DRIFTED BY ELEVEN — the second-worst found in this sweep,
    // after the signature table's twelve. 15 asked, 26 emitted, and these are
    // the rows that decide which proxy paths are accepted at all.
    assert_eq!(
        rows.len(),
        26,
        "{} path-rule vectors; the file emits 26",
        rows.len()
    );
    for row in rows {
        let input = row["in"].as_str().unwrap();
        let why = row["why"].as_str().unwrap_or("");
        assert_eq!(
            dp::clean(input),
            row["clean"].as_str().unwrap(),
            "clean({input:?}): {why}"
        );
        assert_eq!(
            dp::dir_of(input),
            row["dir"].as_str().unwrap(),
            "dir_of({input:?}): {why}"
        );
        assert_eq!(
            dp::base_of(input),
            row["base"].as_str().unwrap(),
            "base_of({input:?}): {why}"
        );
        assert_eq!(
            dp::volume_of(input),
            row["volume"].as_str().unwrap(),
            "volume_of({input:?}): {why}"
        );
    }
    // THE ROW THE MUTATION NEEDED, named so a future edit cannot drop it
    // without noticing.
    let root = rows.iter().find(|r| r["in"] == r"C:\x").expect(
        "the table must carry a path whose PARENT IS THE VOLUME ROOT, or the dir split \
                 is only tested by rows that answer the same either way",
    );
    assert_eq!(root["dir"].as_str().unwrap(), r"C:\");
}

// THE CASE RULE IS NOT COSMETIC: an operator types one spelling and the registry
// holds another, and a port comparing exactly would refuse an install that IS a
// replacement.
#[test]
fn every_path_comparison_matches_the_reference() {
    let v = vectors();
    let rows = v["path_comparisons"].as_array().expect("path_comparisons");
    // Drifted by five: 7 asked, 12 emitted.
    assert_eq!(
        rows.len(),
        12,
        "{} path-comparison vectors; the file emits 12",
        rows.len()
    );
    for row in rows {
        let a = row["a"].as_str().unwrap();
        let b = row["b"].as_str().unwrap();
        let why = row["why"].as_str().unwrap_or("");
        assert_eq!(
            dp::same_path(a, b),
            row["same_path"].as_bool().unwrap(),
            "same_path({a:?}, {b:?}): {why}"
        );
        assert_eq!(
            dp::same_dir(a, b),
            row["same_dir"].as_bool().unwrap(),
            "same_dir({a:?}, {b:?}): {why}"
        );
    }
}

#[test]
fn the_case_rule_holds_and_does_not_become_name_blindness() {
    assert!(dp::same_path(
        r"C:\Program Files\App\version.dll",
        r"c:\program files\app\VERSION.DLL"
    ));
    assert!(dp::same_dir(
        r"C:\Program Files\App\version.dll",
        r"c:\program files\app\VERSION.DLL"
    ));
    assert!(
        !dp::same_path(
            r"C:\Program Files\App\version.dll",
            r"C:\Program Files\App\other.dll"
        ),
        "case-insensitive must not mean name-insensitive"
    );
}

// THE MODULE IS TAKEN BY REMOVING THE KNOWN SUFFIX, never by splitting on the
// first dot — and this is where `object`'s own decomposition would have been
// wrong, measured before any of this was built.
#[test]
fn every_forward_module_decomposes_the_way_the_reference_decomposes_it() {
    let v = vectors();
    let rows = v["forward_modules"].as_array().expect("forward_modules");
    assert_eq!(
        rows.len(),
        8,
        "{} forward vectors; the file emits 8",
        rows.len()
    );
    for row in rows {
        let f = dp::Forward {
            name: row["export_name"].as_str().unwrap().to_string(),
            target: row["target"].as_str().unwrap().to_string(),
        };
        let why = row["why"].as_str().unwrap_or("");
        let got = dp::forward_module(&f);
        if row["decomposed"].as_bool().unwrap() {
            assert_eq!(
                got.as_deref(),
                Some(row["module"].as_str().unwrap()),
                "forward_modules/{:?} -> {:?}: {why}",
                f.name,
                f.target
            );
        } else {
            assert_eq!(
                got, None,
                "forward_modules/{:?} -> {:?} must NOT decompose: {why}",
                f.name, f.target
            );
        }
    }
}

// AN API-SET NAME IS FULL OF DOTS, which is the reason for the suffix rule and
// the reason `object`'s split is unusable here.
#[test]
fn an_api_set_module_name_survives_whole() {
    let f = dp::Forward {
        name: "CreateFileW".into(),
        target: "api-ms-win-core-file-l1-2-0.CreateFileW".into(),
    };
    assert_eq!(
        dp::forward_module(&f).as_deref(),
        Some("api-ms-win-core-file-l1-2-0"),
        "splitting on the first dot would truncate this to `api-ms-win-core-file-l1-2-0`'s own \
         first component — which is what object's ExportTarget does, and why the raw forwarder \
         string is read instead"
    );
    // AND THE ORDINAL FORM USES THE LAST `.#`, so a module that contained one
    // is still read whole.
    let ord = dp::Forward {
        name: String::new(),
        target: "a.dll.#1.#2".into(),
    };
    assert_eq!(dp::forward_module(&ord).as_deref(), Some("a.dll.#1"));
}

// ── The library inspection ─────────────────────────────────────────────────

#[test]
fn every_library_problem_matches_the_reference() {
    let v = vectors();
    let rows = v["library_problems"].as_array().expect("library_problems");
    assert_eq!(
        rows.len(),
        15,
        "{} library-problem vectors; the file emits 15",
        rows.len()
    );
    for row in rows {
        let name = row["name"].as_str().unwrap();
        let why = row["why"].as_str().unwrap_or("");
        let facts = dp::LibraryFacts {
            library: row["library"].as_str().unwrap().to_string(),
            host_binary: row["host_binary"].as_str().unwrap().to_string(),
            export_table_note: row["export_table_note"].as_str().unwrap().to_string(),
            lib_machine: row["lib_machine"].as_str().unwrap().to_string(),
            host_machine: row["host_machine"].as_str().unwrap().to_string(),
            forwards: forwards_of(row),
            payload: row["payload"].as_str().unwrap().to_string(),
            payload_in_bytes: row["payload_in_bytes"].as_bool().unwrap(),
            backup: row["backup"].as_str().unwrap().to_string(),
        };
        let (problem, readable) = dp::library_problem_from(&facts);
        assert_eq!(
            problem,
            row["problem"].as_str().unwrap(),
            "library_problems/{name}: {why}"
        );
        assert_eq!(
            readable,
            row["readable"].as_bool().unwrap(),
            "library_problems/{name} readable: {why}"
        );
    }
    // At least one row must be CLEAN and at least one a REFUSAL, so this cannot
    // pass by refusing or accepting everything.
    let clean = rows
        .iter()
        .filter(|r| r["problem"].as_str().unwrap().is_empty())
        .count();
    assert!(
        clean >= 3 && clean < rows.len(),
        "{clean} of {} rows are clean; the file must carry both kinds",
        rows.len()
    );
}

// AN UNREADABLE EXPORT TABLE IS NOT "FORWARDS NOTHING". The two look identical
// to anything that only counts forwarders and mean opposite things.
#[test]
fn an_unreadable_export_table_is_not_forwarding_nothing() {
    let base = dp::LibraryFacts {
        library: r"C:\stage\proxy.dll".into(),
        host_binary: r"C:\App\App.exe".into(),
        lib_machine: "amd64".into(),
        host_machine: "amd64".into(),
        backup: r"C:\App\version.dll.rd-00".into(),
        ..Default::default()
    };
    let mut unreadable = base.clone();
    unreadable.export_table_note = "export table: directory extends past the file".into();
    let (p1, r1) = dp::library_problem_from(&unreadable);
    let (p2, r2) = dp::library_problem_from(&base);

    assert_ne!(
        p1, p2,
        "an unreadable export table and a library that forwards nothing produced the SAME \
         refusal; they mean opposite things"
    );
    assert!(!r1, "an unreadable export table must be readable=false");
    assert!(
        r2,
        "a library that genuinely forwards nothing WAS read, so readable=true"
    );
    assert!(
        p1.contains("not the same fact as forwarding nothing"),
        "the refusal does not say what it is NOT: {p1}"
    );
}

// AN UNDECOMPOSABLE FORWARDER IS UNREADABLE RATHER THAN WRONG, which is the
// distinction `readable` exists for.
#[test]
fn an_undecomposable_forwarder_is_unreadable_rather_than_wrong() {
    let base = dp::LibraryFacts {
        library: r"C:\stage\proxy.dll".into(),
        host_binary: r"C:\App\App.exe".into(),
        lib_machine: "amd64".into(),
        host_machine: "amd64".into(),
        backup: r"C:\App\version.dll.rd-00".into(),
        ..Default::default()
    };
    let mut undecomposable = base.clone();
    undecomposable.forwards = vec![dp::Forward {
        name: "Fn0".into(),
        target: "nonsense".into(),
    }];
    let (problem, readable) = dp::library_problem_from(&undecomposable);
    assert!(!problem.is_empty());
    assert!(
        !readable,
        "it must be readable=FALSE: whether it names the backup could not be DETERMINED, which \
         is not the same as it naming something else"
    );

    let mut wrong = base.clone();
    wrong.forwards = vec![dp::Forward {
        name: "Fn0".into(),
        target: "other.dll.Fn0".into(),
    }];
    let (problem, readable) = dp::library_problem_from(&wrong);
    assert!(!problem.is_empty());
    assert!(
        readable,
        "a forwarder that WAS decomposed and names the wrong module must be readable=TRUE: the \
         library was read and found wrong"
    );
}

// THE TWO KEYS' FORWARDING RULES ARE OPPOSITE, here as on darwin.
#[test]
fn the_two_keys_forwarding_rules_are_opposite() {
    let base = dp::LibraryFacts {
        library: r"C:\stage\proxy.dll".into(),
        host_binary: r"C:\App\App.exe".into(),
        lib_machine: "amd64".into(),
        host_machine: "amd64".into(),
        ..Default::default()
    };
    let backup = r"C:\App\version.dll.rd-00";
    let right = dp::Forward {
        name: "Fn0".into(),
        target: format!("{}.Fn0", dp::base_of(backup)),
    };

    // DISCRETE: no forwarder is right, a forwarder is wrong.
    assert_eq!(dp::library_problem_from(&base).0, "");
    let mut discrete_fwd = base.clone();
    discrete_fwd.forwards = vec![right.clone()];
    let (p, readable) = dp::library_problem_from(&discrete_fwd);
    assert!(
        p.contains("build this one with --mode stub"),
        "a discrete proxy that FORWARDS must be refused: there is no renamed-aside original, so \
         the loader would fail every forwarder. Got {p:?}"
    );
    assert!(readable);

    // SLOT: a forwarder to the right module is right, none is wrong.
    let mut slot_fwd = base.clone();
    slot_fwd.backup = backup.into();
    slot_fwd.forwards = vec![right];
    assert_eq!(dp::library_problem_from(&slot_fwd).0, "");
    let mut slot_bare = base.clone();
    slot_bare.backup = backup.into();
    assert!(
        dp::library_problem_from(&slot_bare)
            .0
            .contains("zero-forwarder shape"),
        "a slot proxy that forwards NOTHING must be refused"
    );
}

// FORWARDING TO THE ORIGINAL NAME IS WRONG, which is the mistake most likely to
// look right: the genuine library is being RENAMED.
#[test]
fn forwarding_to_the_original_name_is_refused() {
    let backup = r"C:\App\version.dll.rd-00";
    let base = dp::LibraryFacts {
        library: r"C:\stage\proxy.dll".into(),
        host_binary: r"C:\App\App.exe".into(),
        lib_machine: "amd64".into(),
        host_machine: "amd64".into(),
        backup: backup.into(),
        ..Default::default()
    };
    for bad in [
        "version.dll.Fn0",               // the original name
        r"C:\App\version.dll.rd-00.Fn0", // the full path
    ] {
        let mut f = base.clone();
        f.forwards = vec![dp::Forward {
            name: "Fn0".into(),
            target: bad.into(),
        }];
        assert!(
            !dp::library_problem_from(&f).0.is_empty(),
            "{bad:?} must be refused: a PE forwarder names a MODULE, and this one names \
             something nothing will ever create"
        );
    }
    // AND THE CASE DOES NOT MATTER, because the loader resolves module names
    // case-insensitively and so does the filesystem.
    let mut upper = base.clone();
    upper.forwards = vec![dp::Forward {
        name: "Fn0".into(),
        target: "VERSION.DLL.RD-00.Fn0".into(),
    }];
    assert_eq!(
        dp::library_problem_from(&upper).0,
        "",
        "an upper-case module name must be accepted"
    );
}

#[test]
fn every_forwarder_must_name_the_backup_not_just_one() {
    let backup = r"C:\App\version.dll.rd-00";
    let f = dp::LibraryFacts {
        library: r"C:\stage\proxy.dll".into(),
        host_binary: r"C:\App\App.exe".into(),
        lib_machine: "amd64".into(),
        host_machine: "amd64".into(),
        backup: backup.into(),
        forwards: vec![
            dp::Forward {
                name: "Fn0".into(),
                target: format!("{}.Fn0", dp::base_of(backup)),
            },
            dp::Forward {
                name: "Fn1".into(),
                target: "other.dll.Fn1".into(),
            },
        ],
        ..Default::default()
    };
    assert!(
        !dp::library_problem_from(&f).0.is_empty(),
        "a SECOND forwarder to a module nothing creates fails the load just as surely as a first"
    );
}

// THE MACHINE COMPARISON IS EXACT EQUALITY, unlike darwin's "any slice matches":
// a PE carries ONE machine type.
#[test]
fn the_machine_comparison_is_exact_and_an_unknown_one_is_not_a_mismatch() {
    let base = dp::LibraryFacts {
        library: r"C:\stage\proxy.dll".into(),
        host_binary: r"C:\App\App.exe".into(),
        ..Default::default()
    };
    let mut same = base.clone();
    same.lib_machine = "amd64".into();
    same.host_machine = "amd64".into();
    assert_eq!(dp::library_problem_from(&same).0, "");

    let mut differ = base.clone();
    differ.lib_machine = "386".into();
    differ.host_machine = "amd64".into();
    let (p, readable) = dp::library_problem_from(&differ);
    assert!(p.contains("is 386 but host-binary"), "{p}");
    assert!(readable, "the library was read and found wrong");

    // EITHER SIDE UNKNOWN IS `could not be determined`, which is weaker than a
    // mismatch — conflating them would tell an operator to rebuild when the
    // real problem is that this family cannot read the file.
    for (l, h) in [("", "amd64"), ("amd64", "")] {
        let mut f = base.clone();
        f.lib_machine = l.into();
        f.host_machine = h.into();
        let (p, readable) = dp::library_problem_from(&f);
        assert!(p.contains("could not be determined"), "{p}");
        assert!(
            !readable,
            "an unknown machine type must be readable=false: nothing was established"
        );
    }
}

#[test]
fn an_empty_payload_claim_is_not_a_mismatch() {
    let f = dp::LibraryFacts {
        library: r"C:\stage\proxy.dll".into(),
        host_binary: r"C:\App\App.exe".into(),
        lib_machine: "amd64".into(),
        host_machine: "amd64".into(),
        payload: String::new(),
        payload_in_bytes: false,
        ..Default::default()
    };
    assert_eq!(dp::library_problem_from(&f).0, "");

    let mut claimed = f.clone();
    claimed.payload = r"C:\ProgramData\helper.exe".into();
    assert!(
        dp::library_problem_from(&claimed)
            .0
            .contains("compiled INTO the library on the console"),
        "a payload absent from the bytes must be refused, with the reason the param cannot fix it"
    );
}

// ── The hand-built PE fixtures ─────────────────────────────────────────────

#[test]
fn every_pe_fixture_reads_the_way_the_references_own_reader_read_it() {
    let v = vectors();
    let rows = v["pe_fixtures"].as_array().expect("pe_fixtures");
    assert_eq!(
        rows.len(),
        7,
        "{} PE fixtures; the file emits 7",
        rows.len()
    );
    let mut compared = 0;
    for row in rows {
        let name = row["name"].as_str().unwrap();
        let why = row["why"].as_str().unwrap_or("");
        let data = unhex(row["hex"].as_str().unwrap());
        let parse_err = row["parse_error"].as_str().unwrap_or("");

        let facts = match dp::pe_facts(&data) {
            Ok(f) => f,
            Err(e) => {
                assert!(
                    !parse_err.is_empty(),
                    "pe_fixtures/{name}: refused with {e:?}, the reference reads it. {why}"
                );
                compared += 1;
                continue;
            }
        };
        assert!(
            parse_err.is_empty(),
            "pe_fixtures/{name}: accepted, the reference refuses it. {why}"
        );
        assert_eq!(
            facts.machine,
            row["machine"].as_str().unwrap(),
            "pe_fixtures/{name} machine: {why}"
        );
        assert_eq!(
            facts.export_table_note, "",
            "pe_fixtures/{name}: this fixture should read cleanly, and the export-table note \
             says it did not"
        );

        // SORTED, because the order a reader returns forwarders in is NOT part
        // of the contract: `pegraph` walks the name table and `object` the
        // address table, so they disagree. Measured.
        let mut got: Vec<(String, String)> = facts
            .forwards
            .iter()
            .map(|f| (f.target.clone(), f.name.clone()))
            .collect();
        got.sort();
        let want: Vec<(String, String)> = strings(&row["forward_targets"])
            .into_iter()
            .zip(strings(&row["forward_names"]))
            .collect();
        assert_eq!(got, want, "pe_fixtures/{name} forwards: {why}");

        assert_eq!(
            dp::marker_from_bytes(&data).unwrap_or_default(),
            row["marker"].as_str().unwrap(),
            "pe_fixtures/{name} marker: {why}"
        );
        compared += 1;
    }
    assert_eq!(
        compared,
        rows.len(),
        "not every fixture was compared, so this test checked less than it looks like"
    );
}

// THE RAW FORWARDER STRING IS WHAT IS READ, not `object`'s own split — measured
// before this was built, and the single most consequential finding of this port.
//
// `object`'s `ExportTarget::ForwardByName` divides on the FIRST dot, so
// `genuine.dll.Fn0` arrives as `("genuine", "dll.Fn0")`. A port that used it
// would compare the module `genuine` against a backup named
// `version.dll.rd-…` and refuse every correct proxy — and would report the
// ordinal form `genuine.dll.#42` as a name forward for the same reason.
#[test]
fn the_raw_forwarder_string_is_read_and_not_objects_own_split() {
    let v = vectors();
    let row = v["pe_fixtures"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "amd64-named-and-ordinal-forwards")
        .expect("the two-forwarder fixture");
    let data = unhex(row["hex"].as_str().unwrap());
    let facts = dp::pe_facts(&data).expect("readable");

    let targets: Vec<&str> = facts.forwards.iter().map(|f| f.target.as_str()).collect();
    for want in ["genuine.dll.Fn0", "genuine.dll.#42"] {
        assert!(
            targets.contains(&want),
            "the RAW forwarder string {want:?} is not among {targets:?}; object's own split \
             would have given `dll.Fn0` and `dll.#42` with the module truncated to `genuine`"
        );
    }
    // AND THE DECOMPOSITION ON THEM GIVES THE WHOLE MODULE.
    for f in &facts.forwards {
        assert_eq!(
            dp::forward_module(f).as_deref(),
            Some("genuine.dll"),
            "the module of {:?} must be the whole `genuine.dll`",
            f.target
        );
    }
    // The ordinal-only export carries no name, which is the branch that needs
    // the `.#` rule.
    assert!(
        facts.forwards.iter().any(|f| f.name.is_empty()),
        "one of the two forwarders must be ordinal-only, or the `.#` branch is untested here"
    );
    assert!(
        facts.forwards.iter().any(|f| f.name == "Fn0"),
        "and one must be named, or the suffix branch is untested here"
    );
}

// A LIBRARY THAT FORWARDS NOTHING IS NOT A LIBRARY WHOSE EXPORTS COULD NOT BE
// READ: the no-export fixture must produce an EMPTY forward list and NO note.
#[test]
fn a_library_with_no_exports_forwards_nothing_without_a_note() {
    let v = vectors();
    let row = v["pe_fixtures"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "no-forwarders")
        .expect("the no-export fixture");
    let facts = dp::pe_facts(&unhex(row["hex"].as_str().unwrap())).expect("readable");
    assert!(facts.forwards.is_empty());
    assert_eq!(
        facts.export_table_note, "",
        "an ABSENT export directory is not an unreadable one — reporting a note here would turn \
         the discrete key's only acceptable shape into a refusal"
    );
    // And it is therefore accepted by the discrete key and refused by the slot.
    let base = dp::LibraryFacts {
        library: "x".into(),
        host_binary: "y".into(),
        lib_machine: facts.machine.clone(),
        host_machine: facts.machine.clone(),
        export_table_note: facts.export_table_note.clone(),
        forwards: facts.forwards.clone(),
        ..Default::default()
    };
    assert_eq!(dp::library_problem_from(&base).0, "");
    let mut slot = base.clone();
    slot.backup = r"C:\App\version.dll.rd-00".into();
    assert!(!dp::library_problem_from(&slot).0.is_empty());
}

// A MARKER'S TRAILING NULs ARE TRIMMED, because a PE section's raw size is
// rounded up to the file alignment.
#[test]
fn a_padded_marker_section_is_trimmed_to_its_token() {
    let v = vectors();
    let rows = v["pe_fixtures"].as_array().unwrap();
    let plain = rows.iter().find(|r| r["name"] == "marked").unwrap();
    let padded = rows
        .iter()
        .find(|r| r["name"] == "marked-and-padded")
        .unwrap();

    let a = dp::marker_from_bytes(&unhex(plain["hex"].as_str().unwrap())).expect("readable");
    let b = dp::marker_from_bytes(&unhex(padded["hex"].as_str().unwrap())).expect("readable");
    assert_eq!(a, b, "the padded section must read as the same marker");
    assert_eq!(a.len(), 16, "the marker is a 16-character token: {a:?}");
    assert!(!b.contains('\0'), "the padding reached the marker: {b:?}");
    assert_ne!(
        plain["hex"].as_str().unwrap(),
        padded["hex"].as_str().unwrap(),
        "the two fixtures are the same bytes, so the trimming was never exercised"
    );
}

// AN ABSENT SECTION IS THE EMPTY STRING, NOT AN ERROR — which is what lets a
// scan pass over the libraries that are not ours.
#[test]
fn a_library_with_no_marker_section_reads_as_empty_rather_than_failing() {
    let v = vectors();
    let row = v["pe_fixtures"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "no-forwarders")
        .expect("a fixture with no marker section");
    assert_eq!(
        dp::marker_from_bytes(&unhex(row["hex"].as_str().unwrap())),
        Ok(String::new())
    );
    // And something that is not a PE at all is an ERROR, not an empty marker.
    assert!(dp::marker_from_bytes(b"#!/bin/sh\n").is_err());
}

#[test]
fn a_backup_suffix_with_a_separator_is_refused_in_either_spelling() {
    // BOTH SEPARATORS, because a Windows path may use either and the backup
    // predicate that guards revert assumes neither can appear in a suffix.
    for bad in [r"\..\..\evil", "/../../evil", r"a\b", "a/b"] {
        assert!(
            dp::safe_backup_suffix(bad).is_err(),
            "{bad:?} must be refused"
        );
    }
    for ok in [".orig", ".rd-0123456789abcdef", ".bak"] {
        dp::safe_backup_suffix(ok).unwrap_or_else(|e| panic!("{ok:?} must be accepted: {e}"));
    }
}

// THE PRESENT SIGNAL A SLOT VERIFY LOOKS FOR, driven through the real fixture.
#[test]
fn forwards_to_module_finds_the_backup_case_insensitively() {
    let v = vectors();
    let row = v["pe_fixtures"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "amd64-named-and-ordinal-forwards")
        .unwrap();
    let facts = dp::pe_facts(&unhex(row["hex"].as_str().unwrap())).expect("readable");

    assert!(
        dp::forwards_to_module(&facts, r"C:\App\genuine.dll"),
        "the fixture forwards to module `genuine.dll`, so a backup at that base name must read \
         as forwarded-to"
    );
    assert!(
        dp::forwards_to_module(&facts, r"C:\App\GENUINE.DLL"),
        "and case must not matter"
    );
    assert!(
        !dp::forwards_to_module(&facts, r"C:\App\other.dll"),
        "an unrelated backup must not"
    );

    // AN UNREADABLE EXPORT TABLE IS FALSE HERE, so the verify table folds it to
    // Unknown rather than to Absent.
    let mut blind = facts.clone();
    blind.export_table_note = "export table: unreadable".into();
    assert!(
        !dp::forwards_to_module(&blind, r"C:\App\genuine.dll"),
        "a file whose exports could not be read has not been SHOWN to forward anywhere"
    );
}

// THE VOLUME IS PART OF THE COMPARISON, which is the row a port that stripped it
// would fail: two drives, and two shares of one server, are two different
// places.
#[test]
fn the_volume_is_part_of_the_comparison() {
    assert!(!dp::same_path(r"C:\App\x.dll", r"D:\App\x.dll"));
    assert!(!dp::same_dir(r"C:\App\x.dll", r"D:\App\x.dll"));
    assert!(!dp::same_path(
        r"\\server\share\App\x.dll",
        r"\\server\other\App\x.dll"
    ));
    assert_eq!(dp::volume_of(r"C:\App"), "C:");
    assert_eq!(dp::volume_of(r"\\server\share\App"), r"\\server\share");
    assert_eq!(
        dp::volume_of(r"\App\x"),
        "",
        "a rooted path with no drive has no volume"
    );
    assert_eq!(
        dp::volume_of(r"\\server"),
        r"\\server",
        "AN INCOMPLETE UNC IS A VOLUME IN ITS ENTIRETY. This assertion said `\"\"` and \
         carried the reason \"a UNC path needs BOTH a host and a share; without the share \
         there is no volume\" — which is not what filepath does: uncLen returns the whole \
         length when fewer than two separators follow the prefix. Measured 2026-11-24 \
         against Go's own rules executed on darwin. The old answer let a malformed UNC \
         collapse into a path on the CURRENT DRIVE and pass the same-directory guard"
    );
    assert_eq!(
        dp::volume_of(r"\\server\..\x"),
        "",
        "but a volume containing `..` is NO volume: valid_volume_name_len rejects it, \
         which is the one divergence class a well-formed UNC path can reach"
    );
    assert_eq!(
        dp::volume_of(r"\\?\C:\App\x.dll"),
        r"\\?\C:",
        "and the device-prefix branch is handled, not a recorded difference"
    );
    assert_eq!(
        dp::volume_of(r"1:\App"),
        "1:",
        "any byte before the colon is a drive letter, as filepath says in a comment"
    );
}

// BOTH SEPARATORS, and the cleaning emits the Windows one — so a path typed with
// forward slashes compares equal to the same path typed with backslashes.
#[test]
fn both_separators_are_accepted_and_the_output_is_the_windows_one() {
    assert!(dp::same_path(r"C:/App/x.dll", r"C:\App\x.dll"));
    assert_eq!(dp::clean(r"C:/App/./sub/../x.dll"), r"C:\App\x.dll");
    assert_eq!(dp::dir_of(r"C:/App/x.dll"), r"C:\App");
    assert_eq!(dp::base_of(r"C:/App/x.dll"), "x.dll");
}

// THE ROWS THAT USED TO CONTRADICT THEMSELVES, as their own test — because the
// defect was not a wrong value but a value recorded beside an explanation of the
// opposite behaviour, and this tree's own notes call that the worst form of it.
#[test]
fn the_rules_agree_with_what_the_vectors_say_they_do() {
    assert!(
        dp::same_path(r"C:\App\x.dll", r"C:\App\.\x.dll"),
        "a `.` component drops — recorded as FALSE in the vectors' first generation, beside a \
         `why` that said it drops"
    );
    assert!(
        !dp::same_dir(r"C:\App\x.dll", r"C:\Other\x.dll"),
        "same name, different directory — recorded as same_dir=TRUE, beside a `why` saying the \
         directories differ"
    );
    assert!(
        !dp::same_dir(r"C:\App\x.dll", r"C:\App\sub\x.dll"),
        "a subdirectory is NOT the same directory — recorded as same_dir=TRUE, beside a `why` \
         saying it is not"
    );
    // AND THE CONSEQUENCE THAT MADE IT WORTH FIXING: the backup's base name is
    // the FILE name, so a forwarder naming the full path is refused and a
    // forwarder naming the file is not. On the first generation both were the
    // same string.
    assert_eq!(
        dp::base_of(r"C:\Program Files\App\version.dll.rd-0123456789abcdef"),
        "version.dll.rd-0123456789abcdef"
    );
}

// DIR SPLITS BEFORE IT CLEANS, here as on darwin — and the Windows version has
// the extra wrinkle of a volume.
#[test]
fn dir_splits_before_it_cleans_and_a_bare_volume_is_not_the_root() {
    assert_eq!(
        dp::dir_of(r"C:\App\"),
        r"C:\App",
        "a trailing separator makes the whole path its own directory"
    );
    assert_eq!(dp::dir_of(r"C:\App\x.dll"), r"C:\App");
    assert_eq!(
        dp::clean("C:"),
        "C:.",
        "A BARE VOLUME IS `the current directory on C`, not `C:\\`: Windows keeps a per-drive \
         working directory, so the two are different places"
    );
    assert_eq!(
        dp::base_of("C:"),
        "\\",
        "the volume is thrown away BEFORE the last element is sought, so a bare volume has no \
         base at all"
    );
}
