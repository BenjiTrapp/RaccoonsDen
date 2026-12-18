// The dylib-proxy family's Mach-O reading and pure helpers, against the Go
// reference's own vectors.
//
// The contract is `core-rs/testdata/persist-dylib-vectors.json`, a
// byte-identical copy of `pkg/command/testdata/persist-dylib-vectors.json`; a
// Go test compares the two.
//
// THE FIXTURES ARE HAND-BUILT MACH-O FILES, committed as hex, and the Go side
// proves its own `debug/macho` can read them before recording what they say. So
// this is two independent Mach-O readers on identical bytes — `debug/macho` and
// the `object` crate — rather than one reader compared against a description of
// itself. Pointing at `/bin/ls` instead would have recorded whatever this
// machine's libc happens to carry.
//
// AND IT RUNS ON EVERY PLATFORM: `object` parses bytes, so a Mach-O read on
// Linux reads identically. That is what lets the lab check this too.

use std::fs;

use core_rs::dylib_proxy as dp;
use serde_json::Value;

fn vectors() -> Value {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/persist-dylib-vectors.json"
    );
    let raw = fs::read_to_string(p).unwrap_or_else(|e| {
        panic!(
            "reading {p}: {e}\nRefresh it with: \
             cp pkg/command/testdata/persist-dylib-vectors.json \
             core-rs/testdata/persist-dylib-vectors.json"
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

#[test]
fn the_constants_match_the_reference() {
    let v = vectors();
    let c = &v["constants"];
    assert_eq!(
        c["lc_reexport_dylib"].as_u64().unwrap() as u32,
        dp::LC_REEXPORT_DYLIB,
        "the high bit is LC_REQ_DYLD and is PART of the value, not a flag to mask off"
    );
    assert_eq!(c["previous_parts"].as_u64().unwrap(), 2);
    assert!(c["clean_is_lexical"].as_bool().unwrap());
    assert!(c["search_dirs_sorted"].as_bool().unwrap());
    assert_eq!(
        strings(&c["recognised_cpus"]),
        vec!["amd64", "arm64"],
        "the names are GO's, not Rust's x86_64 and aarch64"
    );
    assert_eq!(
        c["forward_prefix"].as_str().unwrap(),
        core_rs::persistwire::DARWIN_FORWARD_PREFIX
    );
}

// filepath.Clean IS LEXICAL, which is the whole reason it is hand-rolled:
// Rust's `canonicalize` resolves symlinks and FAILS on a path that does not
// exist, and `locate` asks about exactly such a path.
#[test]
fn every_path_cleans_the_way_gos_filepath_does() {
    let v = vectors();
    let rows = v["clean_paths"].as_array().expect("clean_paths");
    // EXACT, AND DRIFTED BY NINE: the floor asked for 12 where
    // `persist-dylib-vectors.json` emits 21, so nine path-cleaning rows could
    // have vanished under `-update` with the suite green. Measured 2026-12-03.
    assert_eq!(
        rows.len(),
        21,
        "{} clean-path vectors; the file emits 21",
        rows.len()
    );
    for row in rows {
        let input = row["in"].as_str().unwrap();
        assert_eq!(
            dp::clean(input),
            row["clean"].as_str().unwrap(),
            "clean({input:?}): {}",
            row["why"].as_str().unwrap_or("")
        );
        assert_eq!(
            dp::dir_of(input),
            row["dir"].as_str().unwrap(),
            "dir_of({input:?})"
        );
        assert_eq!(
            dp::base_of(input),
            row["base"].as_str().unwrap(),
            "base_of({input:?})"
        );
    }
}

#[test]
fn the_rooted_and_relative_leading_dotdot_differ() {
    // Stated on its own because it is the asymmetry a port collapses: `/..` is
    // `/`, and `../x` keeps its `..` because there is nothing above it to
    // resolve against.
    assert_eq!(dp::clean("/../x"), "/x");
    assert_eq!(dp::clean("../x"), "../x");
    assert_eq!(dp::clean("x/../.."), "..");
    assert_eq!(
        dp::clean(""),
        ".",
        "the empty path is `.`, not the empty string"
    );
}

// THE CHECK THAT STOPS A FORGED DESCRIPTOR MOVING AN ARBITRARY FILE over the
// library: revert renames the backup ONTO the locator.
#[test]
fn every_backup_check_matches_the_reference() {
    let v = vectors();
    let rows = v["backup_checks"].as_array().expect("backup_checks");
    assert_eq!(
        rows.len(),
        8,
        "{} backup vectors; the file emits 8",
        rows.len()
    );
    for row in rows {
        let backup = row["backup"].as_str().unwrap();
        let locator = row["locator"].as_str().unwrap();
        assert_eq!(
            dp::backup_is_locator_with_suffix(backup, locator),
            row["accepted"].as_bool().unwrap(),
            "backup_checks/{backup:?}: {}",
            row["why"].as_str().unwrap_or("")
        );
    }
}

#[test]
fn a_backup_outside_the_locator_is_refused_by_slot_backup_too() {
    // Through the function the family actually calls, not only the predicate —
    // because that is where a forged `previous` arrives.
    let loc = "/Applications/App.app/Contents/Frameworks/libFoo.dylib";
    let forged = dp::encode_previous("/etc/passwd", "deadbeef");
    let e = dp::slot_backup(loc, &forged).expect_err("a foreign backup must be refused");
    assert!(
        e.contains("is not this library's own backup"),
        "the refusal does not name the reason: {e}"
    );
    // And a traversal hidden in what looks like a suffix.
    let traversal = dp::encode_previous(&format!("{loc}/../../../etc/passwd"), "deadbeef");
    assert!(
        dp::slot_backup(loc, &traversal).is_err(),
        "a traversal inside the suffix was accepted"
    );
    // The real shape still passes.
    let real = dp::encode_previous(&format!("{loc}.orig"), "deadbeef");
    let (backup, sha) = dp::slot_backup(loc, &real).expect("the install's own shape");
    assert_eq!(backup, format!("{loc}.orig"));
    assert_eq!(sha, "deadbeef");
}

#[test]
fn every_previous_value_round_trips() {
    let v = vectors();
    for row in v["previous_values"].as_array().expect("previous_values") {
        let backup = row["backup"].as_str().unwrap();
        let sha = row["sha"].as_str().unwrap();
        let encoded = dp::encode_previous(backup, sha);
        assert_eq!(
            encoded,
            row["encoded"].as_str().unwrap(),
            "{}",
            row["why"].as_str().unwrap_or("")
        );
        assert_eq!(
            dp::decode_previous(&encoded),
            Ok((backup.to_string(), sha.to_string()))
        );
    }
    // Strict about shape, because acting on a half-understood value here MOVES
    // A FILE BACK over another.
    assert!(dp::decode_previous("no-separator").is_err());
}

#[test]
fn every_cpu_type_is_named_the_way_go_names_it() {
    let v = vectors();
    for row in v["cpu_names"].as_array().expect("cpu_names") {
        let cputype = row["cputype"].as_u64().unwrap() as u32;
        assert_eq!(
            dp::cpu_name(cputype),
            row["name"].as_str().unwrap(),
            "cpu_names/0x{cputype:x}: {}",
            row["why"].as_str().unwrap_or("")
        );
    }
    // THE TWO SPELLINGS, EACH TO ITS OWN TYPE. This loop used to accept either
    // name for either cputype (review C-M7), so a port that SWAPPED the two
    // arms — reporting an x86_64 host as arm64 and the reverse — passed it.
    // That is the one mistake the mapping can make, and the harm is a refusal
    // telling an operator their proxy is built for the wrong architecture when
    // it is the right one, or the reverse.
    for (t, want) in [
        (0x0100_0007u32, "amd64"),
        (0x0100_000cu32, "arm64"),
        // AND THE 32-BIT PAIR IS NAMED BY NOTHING, which is the reference's own
        // answer and is checked here so a port cannot invent `386`/`arm`: the
        // vectors carry `0x7` and `0xc` with an EMPTY name, and an empty name
        // is what makes host_machines refuse the binary rather than compare an
        // architecture it cannot name.
        (0x0000_0007u32, ""),
        (0x0000_000cu32, ""),
    ] {
        assert_eq!(
            dp::cpu_name(t),
            want,
            "0x{t:x} is {want:?} in Go's vocabulary, and a mapping that swapped two of these \
             would tell an operator their proxy is built for the wrong architecture"
        );
    }
}

// A RELATIVE RPATH IS SKIPPED, NOT GUESSED AT, and the skipped ones are
// RETURNED so a refusal can say how much it could not see.
#[test]
fn every_search_dir_case_resolves_the_way_the_reference_resolves_it() {
    let v = vectors();
    let rows = v["search_dirs"].as_array().expect("search_dirs");
    // Drifted by one: 9 asked, 10 emitted.
    assert_eq!(
        rows.len(),
        10,
        "{} search-dir vectors; the file emits 10",
        rows.len()
    );
    for row in rows {
        let name = row["name"].as_str().unwrap();
        let host_dir = row["host_dir"].as_str().unwrap();
        let rpaths = strings(&row["rpaths"]);
        let (dirs, skipped) = dp::search_dirs_from(host_dir, &rpaths);
        assert_eq!(
            dirs,
            strings(&row["dirs"]),
            "search_dirs/{name} dirs: {}",
            row["why"].as_str().unwrap_or("")
        );
        assert_eq!(
            skipped,
            strings(&row["skipped"]),
            "search_dirs/{name} skipped: {}",
            row["why"].as_str().unwrap_or("")
        );
    }
}

#[test]
fn the_host_directory_is_always_searchable_and_the_list_is_sorted() {
    let (dirs, skipped) = dp::search_dirs_from("/A/MacOS", &[]);
    assert_eq!(
        dirs,
        vec!["/A/MacOS"],
        "the host's own directory always works"
    );
    assert!(skipped.is_empty());

    let rpaths: Vec<String> = ["/z", "/a", "/m"].iter().map(|s| s.to_string()).collect();
    let (dirs, _) = dp::search_dirs_from("/A/MacOS", &rpaths);
    let mut sorted = dirs.clone();
    sorted.sort();
    assert_eq!(
        dirs, sorted,
        "the list must be sorted: it is reported to an operator, and a stable order is one \
         they can compare between hosts"
    );
}

// ── The hand-built Mach-O fixtures ──────────────────────────────────────────

#[test]
fn every_fixture_reads_the_way_gos_own_reader_read_it() {
    let v = vectors();
    let rows = v["macho_fixtures"].as_array().expect("macho_fixtures");
    assert_eq!(
        rows.len(),
        4,
        "{} Mach-O fixtures; the file emits 4",
        rows.len()
    );

    let dir = tempfile::tempdir().expect("a scratch directory");
    let mut compared = 0;
    for row in rows {
        let name = row["name"].as_str().unwrap();
        let data = unhex(row["hex"].as_str().unwrap());
        let path = dir.path().join(name);
        fs::write(&path, &data).expect("write the fixture");
        let why = row["why"].as_str().unwrap_or("");
        let parse_err = row["parse_error"].as_str().unwrap_or("");

        if !parse_err.is_empty() {
            // A malformed file must be REFUSED, not read. Either the machines
            // or the load commands has to fail — the reference's own test makes
            // the same allowance, because a bad re-export offset is only found
            // when the commands are read.
            let machines = dp::host_machines(&path.to_string_lossy());
            let facts = dp::facts_from_bytes(&data);
            assert!(
                machines.is_err() || facts.is_err(),
                "macho_fixtures/{name} was read without error; the reference refuses it with \
                 {parse_err:?}. {why}"
            );
            compared += 1;
            continue;
        }

        assert_eq!(
            dp::host_machines(&path.to_string_lossy()).expect("readable"),
            strings(&row["machines"]),
            "macho_fixtures/{name} machines: {why}"
        );
        let facts =
            dp::facts_from_bytes(&data).unwrap_or_else(|e| panic!("macho_fixtures/{name}: {e}"));
        assert_eq!(
            facts.rpaths,
            strings(&row["rpaths"]),
            "macho_fixtures/{name} rpaths: {why}"
        );
        assert_eq!(
            facts.reexports,
            strings(&row["reexports"]),
            "macho_fixtures/{name} reexports: {why}"
        );
        compared += 1;
    }
    assert_eq!(
        compared,
        rows.len(),
        "not every fixture was compared, so this test checked less than it looks like"
    );
}

// A UNIVERSAL BINARY'S HEADER WIDTH IS NOT ITS SLICES' WIDTH, stated on its own:
// /bin/ls on an Apple Silicon Mac is a 32-bit fat header carrying a 64-bit arm64
// slice, and a port that read the header width as the architecture would report
// every universal binary as 32-bit.
#[test]
fn a_universal_binarys_slices_are_read_at_their_own_width() {
    let v = vectors();
    let row = v["macho_fixtures"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "universal-two-slices")
        .expect("the universal fixture");
    let data = unhex(row["hex"].as_str().unwrap());

    // The fat header is 32-bit: its magic is 0xcafebabe, big-endian.
    assert_eq!(&data[..4], &[0xca, 0xfe, 0xba, 0xbe]);
    // And both slices are 64-bit Mach-O.
    let facts = dp::facts_from_bytes(&data).expect("readable");
    assert_eq!(
        facts.rpaths.len(),
        2,
        "EVERY SLICE's load commands must be collected: a universal binary's rpaths can differ \
         per architecture, and a position only one slice can load from is one the family must \
         know about. Got {:?}",
        facts.rpaths
    );
}

#[test]
fn a_reexport_name_offset_past_its_own_command_is_refused() {
    let v = vectors();
    let row = v["macho_fixtures"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "reexport-name-offset-past-the-command")
        .expect("the malformed fixture");
    let data = unhex(row["hex"].as_str().unwrap());
    let e = dp::facts_from_bytes(&data).expect_err("must be refused");
    assert!(
        e.contains("falls outside the command itself"),
        "the refusal does not name the reason: {e}. The offset is a field INSIDE the command, \
         so one pointing past its own bytes would otherwise read whatever followed in the file"
    );
}

#[test]
fn the_forwarding_check_accepts_the_shapes_the_generator_writes() {
    let v = vectors();
    let row = v["macho_fixtures"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "thin-arm64")
        .expect("the thin fixture");
    let data = unhex(row["hex"].as_str().unwrap());

    // The fixture re-exports "@loader_path/libFoo.dylib.orig", which is the
    // form the generator writes.
    assert!(
        dp::library_forwards_to(&data, "/x/y/libFoo.dylib.orig"),
        "a proxy that re-exports @loader_path/<base> must count as forwarding to the backup: \
         that is the form the generator writes"
    );
    assert!(
        !dp::library_forwards_to(&data, "/x/y/libSomethingElse.dylib"),
        "it must not count as forwarding to an unrelated library"
    );
    // WHAT MAKES A PROXY A PROXY: a library with no re-export at all forwards
    // to nothing, and the host would load it and find none of the symbols it
    // wanted — a crash, on a host the operator is trying not to disturb.
    let bare = unhex(
        v["macho_fixtures"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["name"] == "not-macho-at-all")
            .unwrap()["hex"]
            .as_str()
            .unwrap(),
    );
    assert!(
        !dp::library_forwards_to(&bare, "/x/y/libFoo.dylib.orig"),
        "something that is not Mach-O at all must not read as forwarding"
    );

    // AND EXACTLY ONE FORM COUNTS, which this test did not establish.
    //
    // THE DEFECT: `library_forwards_to` accepted the prefixed form, the bare
    // base name AND the full path, under a doc comment stating the widening as
    // the REFERENCE's rule. The reference accepts one:
    // `want := persistwire.DarwinForwardPrefix + filepath.Base(backup)`.
    //
    // WORSE, THIS FAMILY'S INSTALL SIDE ALREADY DISAGREED WITH ITS VERIFY.
    // `library_problem_from` requires every re-export to equal the prefixed
    // form, and `a_bare_base_name_reexport_is_refused` below asserts the bare
    // name "must be refused too". So `apply` refused what `verify` called ours,
    // and on one host state a Rust peer answered `Present` where a Go peer
    // answered `Unknown` — `slot_verify_outcome`'s own comment names the harm:
    // "PRESENT would tell an operator a third party's file is our proxy."
    //
    // A VERIFY MORE PERMISSIVE THAN ITS OWN INSTALL can bless a file the family
    // would never have written. Found by review 2026-11-30; this test passed
    // throughout, because it asserted only the ACCEPTED form and one unrelated
    // library.
    //
    // The fixture re-exports `@loader_path/libFoo.dylib.orig`, so a `backup`
    // whose base is `libFoo.dylib.orig` is the only thing that may match.
    // WHAT THIS CANNOT DRIVE, said rather than faked. The widening was on the
    // RE-EXPORT side — `library_forwards_to` compared the re-export against the
    // bare base name and the full path as well as the prefixed form — and
    // varying the re-export needs a Mach-O fixture that carries the bare name,
    // which `macho_fixtures` does not have. Driving it from the `backup` side is
    // impossible by construction: `base_of` reduces `libFoo.dylib.orig`,
    // `@rpath/libFoo.dylib.orig` and `/a/b/libFoo.dylib.orig` to the same base,
    // so all three legitimately produce the same `want`. My first version of
    // this loop asserted two of those as rejections and failed, correctly.
    //
    // So what is pinned here is that the BASE is what matches and the prefix is
    // required; the re-export side is held by `library_problem_from`'s tests,
    // which already refuse the bare name — and that disagreement between the
    // two halves of one family is what the review found.
    for rejected in [
        // A different base entirely: the prefix alone must not be what matches.
        "/x/y/libOther.dylib.orig",
        // And an empty backup, whose base is empty: the prefix with nothing
        // after it must not match a real re-export.
        "",
    ] {
        assert!(
            !dp::library_forwards_to(&data, rejected),
            "{rejected:?} read as forwarding to the backup. The reference accepts only \
             DarwinForwardPrefix + filepath.Base(backup), and this family's own install side \
             refuses everything else — a verify that accepts what apply refuses can report a \
             third party's library as our proxy"
        );
    }
}

// ── The reason strings ──────────────────────────────────────────────────────

#[test]
fn every_loadable_reason_matches_the_reference() {
    let v = vectors();
    let rows = v["loadable_reasons"].as_array().expect("loadable_reasons");
    assert_eq!(
        rows.len(),
        4,
        "{} reason vectors; the file emits 4",
        rows.len()
    );
    for row in rows {
        let name = row["name"].as_str().unwrap();
        let position = row["position"].as_str().unwrap();
        let host_dir = row["host_dir"].as_str().unwrap();
        let rpaths = strings(&row["rpaths"]);
        let got = dp::loadable_reason_from(position, "/A/MacOS/host", host_dir, &rpaths);
        assert_eq!(
            got,
            row["reason"].as_str().unwrap(),
            "loadable_reasons/{name}: {}",
            row["why"].as_str().unwrap_or("")
        );
    }
}

// THE EMPTY STRING IS HOW THIS SAYS YES, which is worth stating because an
// empty reason reads like a missing one.
#[test]
fn an_empty_reason_means_the_position_is_loadable() {
    assert_eq!(
        dp::loadable_reason_from("/A/MacOS/libFoo.dylib", "/A/MacOS/host", "/A/MacOS", &[]),
        "",
        "the host's own directory always works"
    );
    let reason = dp::loadable_reason_from("/tmp/libFoo.dylib", "/A/MacOS/host", "/A/MacOS", &[]);
    assert!(!reason.is_empty());
    assert!(
        reason.contains("/A/MacOS"),
        "the refusal must LIST the directories the host does search, so the operator can pick \
         one instead of guessing: {reason}"
    );
}

// AN UNANSWERABLE QUESTION IS REFUSED RATHER THAN READ AS YES — the whole
// family's safety rests on this one.
#[test]
fn a_host_binary_that_cannot_be_read_is_a_refusal_not_a_yes() {
    let dir = tempfile::tempdir().expect("scratch");
    let not_macho = dir.path().join("script.sh");
    fs::write(&not_macho, b"#!/bin/sh\necho hi\n").expect("write");

    let reason = dp::require_position_is_loadable(
        &dir.path().join("libFoo.dylib").to_string_lossy(),
        &not_macho.to_string_lossy(),
    );
    assert!(
        !reason.is_empty(),
        "a host binary whose load commands cannot be read must produce a REFUSAL. Returning the \
         empty string would say the position is loadable, which nothing established"
    );
    assert!(
        reason.contains("an unanswerable question is refused rather than read as yes"),
        "the refusal does not say why it is refusing: {reason}"
    );

    // And a path that does not exist at all, which is the same class.
    let missing = dp::require_position_is_loadable("/tmp/x.dylib", "/tmp/definitely-not-here");
    assert!(
        !missing.is_empty() && missing.contains("could not read host-binary"),
        "a missing host binary must refuse too: {missing}"
    );
}

#[test]
fn a_stat_that_could_not_look_is_its_own_outcome() {
    let dir = tempfile::tempdir().expect("scratch");
    let present = dir.path().join("here");
    fs::write(&present, b"x").expect("write");
    assert_eq!(
        dp::stat_path_outcome(&present.to_string_lossy()).0,
        dp::StatOutcome::Present
    );
    assert_eq!(
        dp::stat_path_outcome(&dir.path().join("gone").to_string_lossy()).0,
        dp::StatOutcome::Absent
    );
    // THREE STATES, NOT TWO: a permission error must not read as absent, which
    // would tell an operator a cleanup finished.
    //
    // IT WAS `assert_ne!(Absent, Unknown, "the two must be distinguishable")`,
    // and two distinct variants of a `PartialEq` enum are unequal BY
    // CONSTRUCTION — no change to `stat_path_outcome` could make it fail, and
    // nothing short of deleting a variant (which would not compile) could.
    // `StatOutcome::Unknown` appeared in exactly one place in the whole crate's
    // tests: that line. The comment claimed a property about a permission error
    // that the assertion did not touch. Found by review 2026-11-30.
    //
    // WHAT A COLLAPSED `Err(_) => Absent` WOULD DO, uncaught: `verify` reports
    // `Absent` where it should report `Unknown`, so the ledger drops a row that
    // still needs a revert; and `revert_slot` takes the Absent branch and says
    // "backup is gone; stranding" instead of "could not confirm backup is
    // present, refusing conservatively" — the wrong reason for the right
    // refusal. Both are the exact harms the three-state rule exists to prevent.
    //
    // AND IT IS DRIVABLE HERE, unprivileged: a parent directory at mode 000
    // makes `metadata` on a path inside it fail with EACCES rather than
    // ENOENT. Measured on darwin/arm64 2026-11-30.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let locked = dir.path().join("locked");
        std::fs::create_dir(&locked).expect("the locked parent");
        let inside = locked.join("child");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000))
            .expect("mode 000");
        // Restored before the tempdir is dropped, or the cleanup itself fails.
        struct Unlock(std::path::PathBuf);
        impl Drop for Unlock {
            fn drop(&mut self) {
                let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o755));
            }
        }
        let _unlock = Unlock(locked.clone());

        let (outcome, why) = dp::stat_path_outcome(&inside.to_string_lossy());
        // Root ignores the mode, and CI sometimes runs as root, so the premise
        // is asserted rather than assumed: if the stat succeeded or said
        // not-found, this host cannot drive the case and saying so beats a
        // false pass.
        if outcome == dp::StatOutcome::Unknown {
            assert!(
                why.is_some(),
                "an UNKNOWN outcome carries no reason, so an operator is told the answer is \
                 unavailable and not why"
            );
        } else {
            assert_eq!(
                outcome,
                dp::StatOutcome::Present,
                "a path under a mode-000 directory answered {outcome:?}. ABSENT is the one \
                 answer it must never be: it would tell an operator a cleanup finished. \
                 (PRESENT means this process is root and the mode was ignored, which this \
                 host cannot help.)"
            );
        }
    }
}

#[test]
fn a_rename_refuses_rather_than_overwriting() {
    let dir = tempfile::tempdir().expect("scratch");
    let from = dir.path().join("genuine");
    let onto = dir.path().join("backup");
    fs::write(&from, b"genuine").expect("write");
    fs::write(&onto, b"somebody else's").expect("write");

    let e = dp::rename_without_overwrite(&from.to_string_lossy(), &onto.to_string_lossy())
        .expect_err("must refuse");
    assert!(
        e.contains("refusing to move"),
        "the refusal does not say what it refused: {e}"
    );
    assert_eq!(
        fs::read(&onto).expect("read"),
        b"somebody else's",
        "std::fs::rename OVERWRITES silently, which here would destroy the file the install is \
         trying to preserve"
    );
    assert!(from.exists(), "the source was moved despite the refusal");

    // And it works when the destination is free.
    fs::remove_file(&onto).expect("remove");
    dp::rename_without_overwrite(&from.to_string_lossy(), &onto.to_string_lossy())
        .expect("a free destination");
    assert!(!from.exists() && onto.exists());
    assert_eq!(fs::read(&onto).expect("read"), b"genuine");
}

#[test]
fn an_exclusive_copy_refuses_rather_than_truncating() {
    let dir = tempfile::tempdir().expect("scratch");
    let src = dir.path().join("src");
    let dst = dir.path().join("dst");
    fs::write(&src, b"new").expect("write");
    fs::write(&dst, b"existing").expect("write");

    assert!(
        dp::copy_file_contents(&src.to_string_lossy(), &dst.to_string_lossy(), true).is_err(),
        "an exclusive copy over an existing file must refuse: writing a proxy over a file that \
         appeared between the check and the write would destroy it with no backup"
    );
    assert_eq!(fs::read(&dst).expect("read"), b"existing");

    // Non-exclusive overwrites, and reports whether it created the file.
    let created = dp::copy_file_contents(&src.to_string_lossy(), &dst.to_string_lossy(), false)
        .expect("copy");
    assert!(!created, "the file already existed");
    assert_eq!(fs::read(&dst).expect("read"), b"new");
}

// ── The entitlement that decides whether the technique works at all ─────────
//
// With Library Validation enforced — the default for any signed app that does
// not opt out — dyld refuses a library not signed by Apple or by the app's own
// team, WHATEVER THE DIRECTORY PERMISSIONS SAY. So this read, not the
// permissions and not the rpaths, is what decides.

fn ent_vectors() -> Value {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/persist-entitlement-vectors.json"
    );
    let raw = fs::read_to_string(p).unwrap_or_else(|e| {
        panic!(
            "reading {p}: {e}\nRefresh it with: \
             cp pkg/command/testdata/persist-entitlement-vectors.json \
             core-rs/testdata/persist-entitlement-vectors.json"
        )
    });
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parsing {p}: {e}"))
}

#[test]
fn the_entitlement_key_matches_the_reference() {
    let v = ent_vectors();
    assert_eq!(
        v["constants"]["entitlement_key"].as_str().unwrap(),
        dp::DISABLE_LIBRARY_VALIDATION
    );
    for flag in [
        "non_boolean_is_an_error",
        "missing_value_is_an_error",
        "unparseable_is_an_error",
        "absent_is_a_definite_no",
        "present_false_distinct",
        "reader_is_xml_only",
    ] {
        assert!(
            v["constants"][flag].as_bool().unwrap(),
            "the reference records {flag} as true"
        );
    }
    assert!(
        !v["constants"]["reader_tracks_nesting"].as_bool().unwrap(),
        "the reader walks every start element rather than tracking nesting, which the vectors \
         record as a known looseness — a port must not tighten it unilaterally"
    );
}

#[test]
fn every_plist_reads_the_way_the_reference_reads_it() {
    let v = ent_vectors();
    let rows = v["plists"].as_array().expect("plists");
    assert_eq!(
        rows.len(),
        11,
        "{} entitlement plist vectors; the file emits 11",
        rows.len()
    );
    for row in rows {
        let name = row["name"].as_str().unwrap();
        let xml = row["xml"].as_str().unwrap();
        let why = row["why"].as_str().unwrap_or("");
        let want_err = row["error"].as_str().unwrap_or("");
        match dp::entitlement_bool(xml.as_bytes(), dp::DISABLE_LIBRARY_VALIDATION) {
            Err(e) => {
                assert!(
                    !want_err.is_empty(),
                    "plists/{name}: refused with {e:?}, the reference reads it. {why}"
                );
                // The reference's parse errors carry Go's own XML wording, so
                // the PREFIX is the contract and the rest is not.
                let head = want_err.split(':').next().unwrap_or(want_err);
                assert!(
                    e.starts_with(head) || e.starts_with(want_err),
                    "plists/{name}:\n  got  {e}\n  want it to start with {want_err}\n  {why}"
                );
            }
            Ok(got) => {
                assert!(
                    want_err.is_empty(),
                    "plists/{name}: accepted {got:?}, the reference refuses it with \
                     {want_err:?}. {why}"
                );
                let want = if row["present"].as_bool().unwrap() {
                    Some(row["value"].as_bool().unwrap())
                } else {
                    None
                };
                assert_eq!(got, want, "plists/{name}: {why}");
            }
        }
    }
}

// THE SAFETY DIRECTION, as its own claim. A false here would report a position
// dyld refuses as feasible, after which an operator installs a proxy that never
// loads — leaving an artefact behind for nothing.
#[test]
fn everything_unreadable_is_an_error_and_not_a_false() {
    let key = dp::DISABLE_LIBRARY_VALIDATION;
    let wrap = |body: &str| {
        format!(
            "<?xml version=\"1.0\"?>\n<plist version=\"1.0\">\n<dict>\n{body}</dict>\n</plist>\n"
        )
    };
    for body in [
        format!("\t<key>{key}</key>\n\t<string>true</string>\n"),
        format!("\t<key>{key}</key>\n\t<integer>1</integer>\n"),
        format!("\t<key>{key}</key>\n\t<array><true/></array>\n"),
        format!("\t<key>{key}</key>\n\t<data>AQ==</data>\n"),
        format!("\t<key>{key}</key>\n"),
    ] {
        assert!(
            dp::entitlement_bool(wrap(&body).as_bytes(), key).is_err(),
            "{body:?} was accepted; anything this reader cannot read must be refused exactly \
             like Library Validation being enforced"
        );
    }
    // And the two it CAN read, so this cannot pass by refusing everything.
    assert_eq!(
        dp::entitlement_bool(
            wrap(&format!("\t<key>{key}</key>\n\t<true/>\n")).as_bytes(),
            key
        ),
        Ok(Some(true))
    );
    assert_eq!(
        dp::entitlement_bool(
            wrap(&format!("\t<key>{key}</key>\n\t<false/>\n")).as_bytes(),
            key
        ),
        Ok(Some(false))
    );
    // ABSENT IS A DEFINITE ANSWER, not an error: an app that never opted out.
    assert_eq!(
        dp::entitlement_bool(wrap("\t<key>other</key>\n\t<true/>\n").as_bytes(), key),
        Ok(None)
    );
}

// A BINARY PLIST IS REFUSED RATHER THAN MISPARSED. `codesign -d --entitlements
// :-` emits one on some macOS versions, and this reader is an XML one — so the
// caller reports "could not determine" rather than "not opted out". Go reaches
// the same refusal through its XML decoder rejecting the NUL bytes; the check is
// explicit here because a hand-rolled scanner would walk straight past them.
#[test]
fn a_binary_plist_is_refused_rather_than_read_as_absent() {
    let mut data = b"bplist00".to_vec();
    data.extend_from_slice(&[0x00, 0x01, 0x02]);
    data.extend_from_slice(b"not xml");
    let e = dp::entitlement_bool(&data, dp::DISABLE_LIBRARY_VALIDATION)
        .expect_err("a binary plist must be refused");
    assert!(
        e.starts_with("parsing entitlements plist"),
        "the refusal does not name the parse as the problem: {e}"
    );
    // The tab, newline and carriage return ARE legal, so a plist indented with
    // them is not refused by the same check.
    let ok = "<?xml version=\"1.0\"?>\r\n<plist>\n\t<dict>\n\t</dict>\n</plist>\n";
    assert_eq!(
        dp::entitlement_bool(ok.as_bytes(), dp::DISABLE_LIBRARY_VALIDATION),
        Ok(None),
        "an ordinary indented plist must still read"
    );
}

#[test]
fn both_reasons_match_the_reference() {
    let v = ent_vectors();
    for row in v["reasons"].as_array().expect("reasons") {
        let host = row["host_binary"].as_str().unwrap();
        let allowed = row["allowed"].as_bool().unwrap();
        assert_eq!(
            dp::library_validation_reason(host, allowed),
            row["text"].as_str().unwrap(),
            "reasons/allowed={allowed}: {}",
            row["why"].as_str().unwrap_or("")
        );
    }
}

// THE REFUSAL CLOSES THE OBVIOUS NEXT THOUGHT, which is the content guard: a
// writable Frameworks directory is exactly what would make an operator try
// anyway.
#[test]
fn the_refusal_says_that_permissions_do_not_help() {
    let reason = dp::library_validation_reason("/A/App", false);
    for phrase in [
        dp::DISABLE_LIBRARY_VALIDATION,
        "whatever the directory permissions say",
        "dyld will refuse",
    ] {
        assert!(
            reason.contains(phrase),
            "the refusal no longer says {phrase:?}:\n{reason}"
        );
    }
    let allowed = dp::library_validation_reason("/A/App", true);
    assert!(
        allowed.contains("can still load"),
        "the permitted reason must say what it permits: {allowed}"
    );
    assert_ne!(reason, allowed, "the two answers must read differently");
}

// ── Against this host, where codesign is real ───────────────────────────────

#[cfg(target_os = "macos")]
#[test]
fn this_hosts_own_binaries_answer_the_entitlement_question() {
    // A system binary is signed by Apple and does not carry the opt-out, which
    // is the ordinary answer and the one that makes the technique unavailable.
    let (allowed, reason) = dp::host_allows_foreign_libraries("/bin/ls")
        .expect("codesign can read a system binary's entitlements");
    assert!(
        !allowed,
        "/bin/ls reported the opt-out, which would be surprising: {reason}"
    );
    assert!(
        reason.contains("does not carry"),
        "the reason does not say what is missing: {reason}"
    );

    // And a path that is not signed at all is an ERROR, not a false — the
    // caller turns it into a refusal.
    let dir = tempfile::tempdir().expect("scratch");
    let unsigned = dir.path().join("unsigned.bin");
    fs::write(&unsigned, b"not a binary").expect("write");
    assert!(
        dp::host_allows_foreign_libraries(&unsigned.to_string_lossy()).is_err(),
        "a file codesign cannot read must be an error, so the caller refuses rather than \
         reporting a position dyld would reject"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn a_signed_system_binary_passes_the_signature_check_and_a_scratch_file_does_not() {
    dp::require_code_signature("/bin/ls").expect("a system binary is signed");

    let dir = tempfile::tempdir().expect("scratch");
    let unsigned = dir.path().join("unsigned.dylib");
    fs::write(&unsigned, b"not a mach-o").expect("write");
    let e = dp::require_code_signature(&unsigned.to_string_lossy())
        .expect_err("an unsigned file must be refused");
    assert!(
        e.contains("no usable code signature"),
        "the refusal does not name the reason: {e}"
    );
    assert!(
        e.contains("will not load on a modern macOS"),
        "the refusal does not say what the consequence is, which is what tells the operator \
         not to bother: {e}"
    );
}

// ONLY Some(true) ALLOWS IT. Absent and present-and-false both mean the
// technique is unavailable and both produce the same sentence, but they are
// different FACTS — and a port testing `is_some()` would read an explicit
// opt-out-switched-off as an opt-out.
//
// THIS TEST EXISTS BECAUSE A MUTATION SURVIVED WITHOUT IT. The decision used to
// be an expression inside host_allows_foreign_libraries, which needs a real
// codesign run — and no binary on this host carries the entitlement set to
// false, so the case was unreachable.
#[test]
fn only_an_explicit_true_allows_a_foreign_library() {
    assert!(dp::allowed_from(Some(true)), "the opt-out, set to true");
    assert!(
        !dp::allowed_from(Some(false)),
        "an EXPLICIT opt-out switched back off must not count as opted out"
    );
    assert!(
        !dp::allowed_from(None),
        "an app that never opted out must not count as opted out"
    );
    // And the two unavailable answers read the same to an operator, which is
    // why the distinction has to live in the value rather than the sentence.
    assert_eq!(
        dp::library_validation_reason("/A/App", dp::allowed_from(Some(false))),
        dp::library_validation_reason("/A/App", dp::allowed_from(None))
    );
}

// ── The launchd plist scan ──────────────────────────────────────────────────
//
// TWO PHASES, AND THE SECOND IS THE POINT: a dylib proxy sits next to a binary
// somebody else launches, so finding proxies means finding the binaries launchd
// starts and then looking in THEIR directories.
//
// AN UNMARKED DYLIB IS NOT A HIT HERE, which is the OPPOSITE of the
// systemd-unit and shell-profile families. A directory beside a launchd program
// holds dozens of legitimate libraries, so listing them all would drown the
// report — and unlike a unit file or a profile, a dylib's mere presence is not a
// place this family would install.

fn launchd_vectors() -> Value {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/persist-launchd-vectors.json"
    );
    let raw = fs::read_to_string(p).unwrap_or_else(|e| {
        panic!(
            "reading {p}: {e}\nRefresh it with: \
             cp pkg/command/testdata/persist-launchd-vectors.json \
             core-rs/testdata/persist-launchd-vectors.json"
        )
    });
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parsing {p}: {e}"))
}

/// What the scan does with one plist, as the reference's own word — so the two
/// implementations agree about more than the extracted string.
fn verdict(data: &[u8]) -> String {
    if dp::is_binary_plist(data) {
        return "problem: binary plist".into();
    }
    match dp::plist_program_path(data) {
        Some(p) if !p.is_empty() && p.starts_with('/') => {
            format!("target dir: {}", dp::dir_of(&p))
        }
        Some(_) => "problem: not an absolute path".into(),
        None if dp::mentions_a_program_key(data) => "problem: unrecognised Program shape".into(),
        None => "ignored".into(),
    }
}

#[test]
fn the_launchd_constants_match_the_reference() {
    let v = launchd_vectors();
    let c = &v["constants"];
    assert_eq!(
        c["marker_section"].as_str().unwrap(),
        core_rs::persistwire::PROXY_MARKER_SECTION
    );
    assert_eq!(
        c["binary_plist_magic"].as_str().unwrap().as_bytes(),
        dp::BINARY_PLIST_MAGIC
    );
    assert!(!c["binary_plist_is_parsed"].as_bool().unwrap());
    assert!(c["program_wins_over_args"].as_bool().unwrap());
    assert!(
        !c["unmarked_dylib_is_a_hit"].as_bool().unwrap(),
        "the OPPOSITE of the other two families, and deliberately: a directory beside a launchd \
         program holds dozens of legitimate libraries"
    );
}

#[test]
fn every_launchd_directory_set_matches_the_reference() {
    let v = launchd_vectors();
    for row in v["plist_dirs"].as_array().expect("plist_dirs") {
        let home = row["home"].as_str().unwrap();
        assert_eq!(
            dp::launchd_plist_dirs(home),
            strings(&row["dirs"]),
            "plist_dirs for home {home:?}: {}",
            row["why"].as_str().unwrap_or("")
        );
    }
}

#[test]
fn every_plist_reads_to_the_same_program_and_the_same_verdict() {
    let v = launchd_vectors();
    let rows = v["plists"].as_array().expect("plists");
    // Drifted by one, AND NOT THE SAME ARRAY as the `plists` floor in the
    // entitlement test above: that one reads
    // `persist-entitlement-vectors.json` (11 rows), this one
    // `persist-launchd-vectors.json` (10). Two floors on a field of the same
    // name in two different files, with two different numbers, is what made
    // the drift easy to miss from a grep alone.
    assert_eq!(
        rows.len(),
        10,
        "{} launchd plist vectors; the file emits 10",
        rows.len()
    );
    for row in rows {
        let name = row["name"].as_str().unwrap();
        let data = row["xml"].as_str().unwrap().as_bytes();
        let why = row["why"].as_str().unwrap_or("");

        let got = dp::plist_program_path(data);
        let want = if row["found"].as_bool().unwrap() {
            Some(row["program"].as_str().unwrap().to_string())
        } else {
            None
        };
        assert_eq!(got, want, "plists/{name} program: {why}");
        assert_eq!(
            dp::is_binary_plist(data),
            row["binary_plist"].as_bool().unwrap(),
            "plists/{name} binary"
        );
        assert_eq!(
            dp::mentions_a_program_key(data),
            row["mentions_a_program_key"].as_bool().unwrap(),
            "plists/{name} mentions"
        );
        // THE VERDICT, which is where the three problem outcomes live.
        assert_eq!(
            verdict(data),
            row["verdict"].as_str().unwrap(),
            "plists/{name} verdict: {why}"
        );
    }
}

// LAUNCHD'S OWN PRECEDENCE, stated on its own: the fixture puts
// ProgramArguments EARLIER in the file, so a reader that simply took the first
// key it saw fails here and nowhere else.
#[test]
fn program_wins_even_when_program_arguments_comes_first() {
    let xml = "<plist><dict>\n\
               \t<key>ProgramArguments</key>\n\t<array>\n\t\t<string>/from/arguments</string>\n\t</array>\n\
               \t<key>Program</key>\n\t<string>/from/program</string>\n\
               </dict></plist>";
    assert_eq!(
        dp::plist_program_path(xml.as_bytes()),
        Some("/from/program".to_string()),
        "launchd reads Program before ProgramArguments, and a plist carrying both read the \
         other way round sends the scan to a different directory"
    );
}

// THE DISTINCTION THAT DECIDES WHETHER THE SCAN REPORTS A GAP IN ITSELF.
#[test]
fn an_unrecognised_program_key_is_not_the_same_as_an_absent_one() {
    let absent = b"<plist><dict>\n\t<key>Label</key>\n\t<string>x</string>\n</dict></plist>";
    let unrecognised = b"<plist><dict>\n\t<key>ProgramArguments</key>\n\t<dict>\n\t\t<key>0</key>\n\t\t<string>/x</string>\n\t</dict>\n</dict></plist>";

    assert_eq!(
        verdict(absent),
        "ignored",
        "a plist with no Program key is an ORDINARY one: launchd has other ways to start \
         things and this scan does not claim to cover them"
    );
    assert!(
        verdict(unrecognised).starts_with("problem:"),
        "a plist whose Program key this pattern did not read is a GAP IN THE SCAN, and \
         reporting it as ordinary would hide one"
    );
    assert!(
        dp::mentions_a_program_key(unrecognised) && !dp::mentions_a_program_key(absent),
        "the two are told apart by whether a Program key is mentioned at all"
    );
}

// A RELATIVE PROGRAM IS A PROBLEM, NOT A DIRECTORY. `dir_of("sh")` is ".", and
// scanning the working directory would be a guess about what launchd resolved
// it against.
#[test]
fn a_relative_or_empty_program_is_a_problem_rather_than_a_directory() {
    for body in [
        "<string>sh</string>",
        "<string></string>",
        "<string>./x</string>",
    ] {
        let xml = format!("<plist><dict>\n\t<key>Program</key>\n\t{body}\n</dict></plist>");
        let v = verdict(xml.as_bytes());
        assert!(
            v.starts_with("problem:"),
            "{body} gave {v:?}; a program this scan cannot anchor must not become a target \
             directory"
        );
        assert!(
            !v.contains("target dir"),
            "{body} produced a target directory: {v}"
        );
    }
}

// THE ASCII WHITESPACE CLASS AGAIN. Go's `\s` is [\t\n\f\r ], so a plist
// indented with those matches and one indented with a non-breaking space does
// not — which is why this is hand-rolled rather than a regex.
#[test]
fn the_plist_patterns_tolerate_gos_whitespace_and_not_unicodes() {
    for ws in ["\t", "\n", "\u{000c}", "\r", " ", "\n\t\t"] {
        let xml = format!(
            "<plist><dict>{ws}<key>{ws}Program{ws}</key>{ws}<string>/x/y</string>{ws}</dict></plist>"
        );
        assert_eq!(
            dp::plist_program_path(xml.as_bytes()),
            Some("/x/y".to_string()),
            "{ws:?} is one of Go's five whitespace characters and must be tolerated"
        );
    }
    // A NON-BREAKING SPACE IS NOT IN GO'S CLASS, so the pattern does not match
    // across it — and EACH SIDE IS CHECKED ON ITS OWN. A single case padded on
    // both sides let a mutation survive: with the leading trim widened to
    // Unicode the trailing one still rejected the key, so the test could not
    // tell which half was doing the work.
    for (side, key) in [
        ("leading", "\u{00a0}Program"),
        ("trailing", "Program\u{00a0}"),
        ("both", "\u{00a0}Program\u{00a0}"),
        ("inside", "Pro\u{00a0}gram"),
    ] {
        let xml = format!("<plist><dict><key>{key}</key><string>/x/y</string></dict></plist>");
        assert_eq!(
            dp::plist_program_path(xml.as_bytes()),
            None,
            "a key with a non-breaking space on the {side} must NOT match: Go's \\s is the ASCII \
             set, and a Unicode-aware reader would find a program here that no Go rascal finds"
        );
    }
    // And the class itself, directly, so the five are named rather than
    // inferred from the two callers.
    for c in ['\t', '\n', '\u{000c}', '\r', ' '] {
        assert!(dp::is_go_space(c), "{c:?} is one of Go's five");
    }
    for c in ['\u{00a0}', '\u{2003}', '\u{feff}', '\u{000b}', 'x'] {
        assert!(
            !dp::is_go_space(c),
            "{c:?} is whitespace to Unicode (or not whitespace at all) but NOT one of Go's five, \
             and a reader that accepted it would read a plist no Go rascal reads"
        );
    }
}

#[test]
fn every_marker_fixture_reads_the_way_the_reference_read_it() {
    let v = launchd_vectors();
    let rows = v["markers"].as_array().expect("markers");
    // Drifted by two: 3 asked, 5 emitted.
    assert_eq!(
        rows.len(),
        5,
        "{} marker vectors; the file emits 5",
        rows.len()
    );
    for row in rows {
        let name = row["name"].as_str().unwrap();
        let data = unhex(row["hex"].as_str().unwrap());
        let why = row["why"].as_str().unwrap_or("");
        let want_err = row["error"].as_str().unwrap_or("");
        match dp::marker_from_bytes(&data) {
            Err(e) => assert!(
                !want_err.is_empty(),
                "markers/{name}: refused with {e:?}, the reference reads it. {why}"
            ),
            Ok(got) => {
                assert!(want_err.is_empty(), "markers/{name}: accepted {got:?}");
                assert_eq!(
                    got,
                    row["marker"].as_str().unwrap(),
                    "markers/{name}: {why}"
                );
            }
        }
    }
}

// TRAILING NULs ARE TRIMMED, because the section is padded to its alignment and
// the marker is a fixed-length token inside it. A port returning the raw section
// would compare a padded string against an unpadded one and find no match.
#[test]
fn a_padded_marker_section_is_trimmed_to_its_token() {
    let v = launchd_vectors();
    let rows = v["markers"].as_array().unwrap();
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
    // And the two FILES differ, so this is not passing because the fixtures are
    // identical.
    assert_ne!(
        plain["hex"].as_str().unwrap(),
        padded["hex"].as_str().unwrap(),
        "the two fixtures are the same bytes, so the trimming was never exercised"
    );
}

// AN ABSENT SECTION IS THE EMPTY STRING, NOT AN ERROR — which is what lets the
// scan pass over the dozens of legitimate dylibs beside a launchd program
// without reporting each one as a failure.
#[test]
fn a_library_with_no_marker_section_reads_as_empty_rather_than_failing() {
    let v = launchd_vectors();
    let row = v["markers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "no-marker-section")
        .expect("the unmarked fixture");
    let got = dp::marker_from_bytes(&unhex(row["hex"].as_str().unwrap()))
        .expect("an absent section is not an error");
    assert_eq!(got, "", "a third party's library reads as unmarked");
}

// ── Against this host's real launchd directories ───────────────────────────

#[cfg(target_os = "macos")]
#[test]
fn this_hosts_launchd_plists_read_without_panicking() {
    // Not an assertion about what is installed — that is host state — but about
    // the reader surviving whatever Apple and third parties actually ship,
    // which is the only way to find out that a shape exists that the patterns
    // do not handle.
    let home = std::env::var("HOME").unwrap_or_default();
    let mut read = 0;
    let mut targets = std::collections::BTreeSet::new();
    let mut binary = 0;
    let mut unrecognised = 0;
    for dir in dp::launchd_plist_dirs(&home) {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for e in entries.flatten() {
            let path = e.path();
            if path
                .extension()
                .and_then(|x| x.to_str())
                .map(str::to_lowercase)
                != Some("plist".into())
            {
                continue;
            }
            let Ok(data) = fs::read(&path) else { continue };
            read += 1;
            match verdict(&data).as_str() {
                v if v.starts_with("target dir: ") => {
                    targets.insert(v.trim_start_matches("target dir: ").to_string());
                }
                "problem: binary plist" => binary += 1,
                "problem: unrecognised Program shape" => unrecognised += 1,
                _ => {}
            }
        }
    }
    println!(
        "  read {read} plists on this host: {} target directories, {binary} binary, \
         {unrecognised} with a Program key in a shape the patterns did not read",
        targets.len()
    );
    // The one real claim: every target directory is absolute, because that is
    // the condition the verdict already applied.
    for t in &targets {
        assert!(
            t.starts_with('/'),
            "a target directory that is not absolute got through: {t:?}"
        );
    }
}

// A UNIVERSAL LIBRARY IS A REPORTED PROBLEM, NOT AN UNMARKED FILE. The generator
// never writes one, and reading a single slice's section would be a guess about
// which slice dyld loads — the fixture carries a DIFFERENT marker in each slice,
// so an implementation that picked one would have to pick wrong half the time.
//
// THIS TEST EXISTS BECAUSE A MUTATION SURVIVED WITHOUT IT: collapsing the
// refusal to `Ok(String::new())` made a universal library read as a third
// party's, and the scan would then have passed over it in silence.
#[test]
fn a_universal_or_unreadable_library_is_refused_rather_than_read_as_unmarked() {
    let v = launchd_vectors();
    let rows = v["markers"].as_array().unwrap();
    for name in ["universal-library", "not-macho-at-all"] {
        let row = rows
            .iter()
            .find(|r| r["name"] == name)
            .unwrap_or_else(|| panic!("the {name} fixture"));
        let data = unhex(row["hex"].as_str().unwrap());
        match dp::marker_from_bytes(&data) {
            Err(_) => {}
            Ok(marker) => panic!(
                "{name} read as the marker {marker:?}; it must be REFUSED, so the scan reports \
                 it did not cover the file rather than treating it as a third party's library"
            ),
        }
    }
    // And a THIN library with no section still reads as unmarked, so this
    // cannot pass by refusing everything.
    let unmarked = rows
        .iter()
        .find(|r| r["name"] == "no-marker-section")
        .expect("the unmarked fixture");
    assert_eq!(
        dp::marker_from_bytes(&unhex(unmarked["hex"].as_str().unwrap())),
        Ok(String::new())
    );
}

// And the fixture really does carry two different markers, so the claim above
// is about these bytes and not about an imagined file.
#[test]
fn the_universal_fixtures_two_slices_carry_different_markers() {
    let v = launchd_vectors();
    let row = v["markers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "universal-library")
        .expect("the universal fixture");
    let data = unhex(row["hex"].as_str().unwrap());
    let text = String::from_utf8_lossy(&data);
    for marker in ["0123456789abcdef", "fedcba9876543210"] {
        assert!(
            text.contains(marker),
            "the universal fixture does not carry {marker}, so the \"picking one would be \
             picking wrong half the time\" claim is not about these bytes"
        );
    }
}

// ── The family's two judgements ─────────────────────────────────────────────
//
// WHY A PROXY GETS SEVEN DISTINCT REFUSALS. A proxy is a library the host
// program loads INSTEAD of one it expected, so getting it wrong CRASHES the host
// — on a machine the operator is trying not to disturb, with an artefact already
// on disk.

fn family_vectors() -> Value {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/persist-dylibfamily-vectors.json"
    );
    let raw = fs::read_to_string(p).unwrap_or_else(|e| {
        panic!(
            "reading {p}: {e}\nRefresh it with: \
             cp pkg/command/testdata/persist-dylibfamily-vectors.json \
             core-rs/testdata/persist-dylibfamily-vectors.json"
        )
    });
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parsing {p}: {e}"))
}

fn facts_of(row: &Value) -> dp::LibraryFacts {
    dp::LibraryFacts {
        library: row["library"].as_str().unwrap().to_string(),
        host_binary: row["host_binary"].as_str().unwrap().to_string(),
        lib_machine: row["lib_machine"].as_str().unwrap().to_string(),
        lib_cputype: row["lib_cputype"].as_u64().unwrap() as u32,
        host_machines: strings(&row["host_machines"]),
        reexports: strings(&row["reexports"]),
        payload: row["payload"].as_str().unwrap().to_string(),
        payload_in_bytes: row["payload_in_bytes"].as_bool().unwrap(),
        backup: row["backup"].as_str().unwrap().to_string(),
    }
}

#[test]
fn the_family_constants_match_the_reference() {
    let v = family_vectors();
    let c = &v["constants"];
    assert_eq!(
        c["forward_prefix"].as_str().unwrap(),
        core_rs::persistwire::DARWIN_FORWARD_PREFIX
    );
    for flag in [
        "forward_target_is_base_name",
        "discrete_must_not_forward",
        "slot_must_forward",
        "every_reexport_must_match",
        "universal_host_matches_any",
        "empty_payload_checks_nothing",
    ] {
        assert!(
            c[flag].as_bool().unwrap(),
            "the reference records {flag} as true"
        );
    }
    assert_eq!(c["verify_combinations"].as_u64().unwrap(), 16);
    assert_eq!(c["host_machines_joined_with"].as_str().unwrap(), "/");
}

#[test]
fn every_library_problem_matches_the_reference() {
    let v = family_vectors();
    let rows = v["library_problems"].as_array().expect("library_problems");
    assert_eq!(
        rows.len(),
        14,
        "{} library-problem vectors; the file emits 14",
        rows.len()
    );
    for row in rows {
        let name = row["name"].as_str().unwrap();
        let why = row["why"].as_str().unwrap_or("");
        let (problem, readable) = dp::library_problem_from(&facts_of(row));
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

// THE ASYMMETRY BETWEEN THE TWO KEYS, as its own claim: a port that applied
// either rule to the other key would break a host in one of two OPPOSITE ways,
// and both breakages are at LOAD time, after the artefact is already on disk.
#[test]
fn the_two_keys_forwarding_rules_are_opposite() {
    let base = dp::LibraryFacts {
        library: "/tmp/libFoo.dylib".into(),
        host_binary: "/A/App".into(),
        lib_machine: "arm64".into(),
        lib_cputype: 0x0100_000c,
        host_machines: vec!["arm64".into()],
        ..Default::default()
    };
    let backup = "/A/Frameworks/libFoo.dylib.rd-00";
    let fwd = format!(
        "{}{}",
        core_rs::persistwire::DARWIN_FORWARD_PREFIX,
        dp::base_of(backup)
    );

    // DISCRETE: no forward is right, a forward is wrong.
    assert_eq!(
        dp::library_problem_from(&base).0,
        "",
        "a discrete proxy with no re-export must be accepted"
    );
    let mut discrete_fwd = base.clone();
    discrete_fwd.reexports = vec![fwd.clone()];
    let (p, readable) = dp::library_problem_from(&discrete_fwd);
    assert!(
        !p.is_empty(),
        "a discrete proxy that FORWARDS was accepted; dyld would fail the load of a library the \
         host was previously tolerating as absent, turning a tolerated gap into a crash"
    );
    assert!(
        readable,
        "that refusal must be readable=true: the library WAS read and found wrong"
    );

    // SLOT: a forward to the right name is right, no forward is wrong.
    let mut slot_fwd = base.clone();
    slot_fwd.backup = backup.into();
    slot_fwd.reexports = vec![fwd];
    assert_eq!(
        dp::library_problem_from(&slot_fwd).0,
        "",
        "a slot proxy forwarding to the right name must be accepted"
    );
    let mut slot_bare = base.clone();
    slot_bare.backup = backup.into();
    assert!(
        !dp::library_problem_from(&slot_bare).0.is_empty(),
        "a slot proxy that forwards NOTHING was accepted; every symbol the host resolves through \
         the genuine library would be gone the moment it is renamed aside"
    );
}

// THE FORWARD TARGET IS THE PREFIX PLUS THE *BASE* NAME, never the full path,
// because @loader_path already resolves to the directory. The row a port most
// easily gets wrong.
#[test]
fn the_forward_target_is_the_base_name_and_not_the_full_path() {
    let backup = "/A/Frameworks/libFoo.dylib.rd-00";
    let base = dp::LibraryFacts {
        library: "/tmp/libFoo.dylib".into(),
        host_binary: "/A/App".into(),
        lib_machine: "arm64".into(),
        lib_cputype: 0x0100_000c,
        host_machines: vec!["arm64".into()],
        backup: backup.into(),
        ..Default::default()
    };
    let prefix = core_rs::persistwire::DARWIN_FORWARD_PREFIX;

    let mut ok = base.clone();
    ok.reexports = vec![format!("{prefix}libFoo.dylib.rd-00")];
    assert_eq!(
        dp::library_problem_from(&ok).0,
        "",
        "the base name is right"
    );

    let mut full = base.clone();
    full.reexports = vec![format!("{prefix}{backup}")];
    assert!(
        !dp::library_problem_from(&full).0.is_empty(),
        "the FULL PATH after the prefix must be refused: @loader_path already resolves to the \
         directory, so this names a file nothing will ever create"
    );

    let mut bare = base.clone();
    bare.reexports = vec!["libFoo.dylib.rd-00".into()];
    assert!(
        !dp::library_problem_from(&bare).0.is_empty(),
        "the base name WITHOUT the prefix must be refused too"
    );

    // EVERY re-export must be the wanted one, not just one of them.
    let mut two = base.clone();
    two.reexports = vec![
        format!("{prefix}libFoo.dylib.rd-00"),
        format!("{prefix}libOther.dylib"),
    ];
    assert!(
        !dp::library_problem_from(&two).0.is_empty(),
        "a SECOND forward to a name nothing creates fails the load just as surely as a first"
    );
}

// A UNIVERSAL HOST MATCHES IF ANY SLICE DOES, because dyld loads the slice the
// process is running.
#[test]
fn a_universal_host_matches_a_proxy_for_either_of_its_slices() {
    let base = dp::LibraryFacts {
        library: "/tmp/libFoo.dylib".into(),
        host_binary: "/A/App".into(),
        lib_cputype: 0x0100_000c,
        host_machines: vec!["amd64".into(), "arm64".into()],
        ..Default::default()
    };
    for machine in ["amd64", "arm64"] {
        let mut f = base.clone();
        f.lib_machine = machine.into();
        assert_eq!(
            dp::library_problem_from(&f).0,
            "",
            "{machine} must match a universal host carrying it"
        );
    }
    // And a third architecture does not, with the refusal naming both the host
    // carries.
    let mut other = base.clone();
    other.lib_machine = "riscv64".into();
    let p = dp::library_problem_from(&other).0;
    assert!(
        p.contains("amd64/arm64"),
        "the refusal must name every architecture the host DOES carry, joined with a slash, so \
         the operator knows what to rebuild against: {p}"
    );
}

// AN EMPTY PAYLOAD CLAIMS NOTHING, so the `payload_in_bytes: false` beside it
// must not be read as a mismatch.
#[test]
fn an_empty_payload_claim_is_not_a_mismatch() {
    let f = dp::LibraryFacts {
        library: "/tmp/libFoo.dylib".into(),
        host_binary: "/A/App".into(),
        lib_machine: "arm64".into(),
        lib_cputype: 0x0100_000c,
        host_machines: vec!["arm64".into()],
        payload: String::new(),
        payload_in_bytes: false,
        ..Default::default()
    };
    assert_eq!(dp::library_problem_from(&f).0, "");

    // And a NON-empty payload that is absent from the bytes IS one.
    let mut claimed = f.clone();
    claimed.payload = "/var/lib/.helper".into();
    let p = dp::library_problem_from(&claimed).0;
    assert!(
        p.contains("compiled INTO the library on the console"),
        "the refusal must say why the param cannot fix it: {p}"
    );
}

// AN UNREADABLE ANSWER IS NOT A WRONG ONE. `locate` must not call a position
// infeasible on the strength of a library it could not understand.
#[test]
fn an_unrecognised_cpu_is_unreadable_rather_than_wrong() {
    let f = dp::LibraryFacts {
        library: "/tmp/libFoo.dylib".into(),
        host_binary: "/A/App".into(),
        lib_machine: String::new(),
        lib_cputype: 12,
        host_machines: vec!["arm64".into()],
        ..Default::default()
    };
    let (problem, readable) = dp::library_problem_from(&f);
    assert!(!problem.is_empty());
    assert!(
        !readable,
        "an unrecognised CPU type must be readable=FALSE: locate reports the position as it \
         stands rather than infeasible, because nothing was established about the library"
    );
    assert!(
        problem.contains("could not be determined"),
        "the message must say it could not determine rather than that it found a mismatch: \
         {problem}"
    );
}

// ── The verify truth table, all sixteen rows ───────────────────────────────

#[test]
fn every_one_of_the_sixteen_verify_combinations_matches_the_reference() {
    let v = family_vectors();
    let rows = v["slot_verify_table"]
        .as_array()
        .expect("slot_verify_table");
    assert_eq!(
        rows.len(),
        16,
        "the table must be EXHAUSTIVE: its four inputs are all filesystem state, so a branch no \
         arrangement of files happens to produce is unreachable through the filesystem and a \
         mutation on it survives"
    );
    for row in rows {
        let f = dp::SlotVerifyFacts {
            proxy_present: row["proxy_present"].as_bool().unwrap(),
            backup_present: row["backup_present"].as_bool().unwrap(),
            matches_genuine: row["matches_genuine"].as_bool().unwrap(),
            forwards_to_backup: row["forwards_to_backup"].as_bool().unwrap(),
        };
        let (p, a) = dp::slot_verify_outcome(f);
        let why = row["why"].as_str().unwrap_or("");
        assert_eq!(
            (p, a),
            (
                row["saw_present"].as_bool().unwrap(),
                row["saw_absent"].as_bool().unwrap()
            ),
            "slot_verify_table/{f:?}: {why}"
        );
        assert_eq!(
            dp::verdict_of(p, a).as_str(),
            row["verdict_if_alone"].as_str().unwrap(),
            "slot_verify_table/{f:?} verdict: {why}"
        );
    }
}

// THE ROW THE WHOLE TABLE EXISTS FOR.
#[test]
fn the_clean_revert_is_not_the_catch_all() {
    let (p, a) = dp::slot_verify_outcome(dp::SlotVerifyFacts {
        proxy_present: true,
        matches_genuine: true,
        backup_present: false,
        forwards_to_backup: false,
    });
    assert_eq!(
        (p, a),
        (false, true),
        "a clean revert must be absent only. Two blind stats misread it as `locator occupied, \
         backup absent` and fall into the catch-all, so a ledger row already correctly closed by \
         a revert could never close"
    );
    assert_eq!(dp::verdict_of(p, a), core_rs::persistwire::Verdict::Absent);
}

#[test]
fn the_ordinary_installed_shape_is_the_only_unambiguous_present() {
    let mut presents = 0;
    for mask in 0..16u8 {
        let f = dp::SlotVerifyFacts {
            proxy_present: mask & 8 != 0,
            backup_present: mask & 4 != 0,
            matches_genuine: mask & 2 != 0,
            forwards_to_backup: mask & 1 != 0,
        };
        if dp::verdict_of(dp::slot_verify_outcome(f).0, dp::slot_verify_outcome(f).1)
            == core_rs::persistwire::Verdict::Present
        {
            presents += 1;
            assert!(
                f.proxy_present && f.backup_present && f.forwards_to_backup && !f.matches_genuine,
                "{f:?} reported Present; the only unambiguous Present is a proxy that forwards \
                 to an existing backup and is NOT itself the genuine library"
            );
        }
    }
    assert_eq!(
        presents, 1,
        "exactly one of the sixteen combinations may be Present; {presents} were"
    );
}

#[test]
fn every_verdict_fold_matches_the_reference() {
    let v = family_vectors();
    for row in v["verdict_folds"].as_array().expect("verdict_folds") {
        let p = row["saw_present"].as_bool().unwrap();
        let a = row["saw_absent"].as_bool().unwrap();
        assert_eq!(
            dp::verdict_of(p, a).as_str(),
            row["verdict"].as_str().unwrap(),
            "verdict_folds/({p},{a}): {}",
            row["why"].as_str().unwrap_or("")
        );
    }
}

// THE NO-REPLACE RENAME'S CONTRACT, held on every platform even though the
// mechanism differs: `renamex_np(RENAME_EXCL)` on darwin, `renameat2
// (RENAME_NOREPLACE)` on Linux, and a reserve-then-replace fallback elsewhere
// that says in its own comment that it is not atomic.
//
// THE REFERENCE USES THE SYSCALL, and this test is why that matters: a
// reserve-then-rename port would pass the same assertions while leaving a
// window the kernel call does not have. The assertions cannot see atomicity, so
// the comment carries that part and this carries the answer.
#[test]
fn the_no_replace_rename_refuses_a_taken_destination_and_moves_a_free_one() {
    let dir = tempfile::tempdir().expect("scratch");
    let from = dir.path().join("genuine");
    let taken = dir.path().join("taken");
    fs::write(&from, b"the genuine library").expect("write");
    fs::write(&taken, b"somebody else's file").expect("write");

    let e = dp::rename_without_overwrite(&from.to_string_lossy(), &taken.to_string_lossy())
        .expect_err("a taken destination must be refused");
    assert!(
        e.contains("already exists; refusing to move"),
        "the refusal does not name the reason: {e}"
    );
    assert_eq!(
        fs::read(&taken).expect("read"),
        b"somebody else's file",
        "std::fs::rename OVERWRITES silently, which here would destroy the genuine library the \
         install is trying to preserve"
    );
    assert!(from.exists(), "the source was moved despite the refusal");

    let free = dir.path().join("free");
    dp::rename_without_overwrite(&from.to_string_lossy(), &free.to_string_lossy())
        .expect("a free destination");
    assert!(!from.exists() && free.exists());
    assert_eq!(fs::read(&free).expect("read"), b"the genuine library");
}

// A DESTINATION THAT IS A DANGLING SYMLINK IS TAKEN, which the atomic calls get
// right and a stat would not: the link exists even though its target does not.
#[cfg(unix)]
#[test]
fn a_dangling_symlink_destination_is_a_taken_name() {
    let dir = tempfile::tempdir().expect("scratch");
    let from = dir.path().join("genuine");
    fs::write(&from, b"the genuine library").expect("write");
    let nowhere = dir.path().join("nowhere/target");
    let dest = dir.path().join("dest");
    std::os::unix::fs::symlink(&nowhere, &dest).expect("symlink");

    assert_eq!(
        dp::stat_path_outcome(&dest.to_string_lossy()).0,
        dp::StatOutcome::Absent,
        "the premise: a stat reads a dangling symlink as absent, because metadata follows links"
    );
    assert!(
        dp::rename_without_overwrite(&from.to_string_lossy(), &dest.to_string_lossy()).is_err(),
        "a dangling symlink at the destination must count as TAKEN. A rename that followed it \
         would put the genuine library wherever the link points — anywhere on the host"
    );
    assert!(
        !nowhere.exists(),
        "the rename followed the symlink to {nowhere:?}"
    );
    assert!(from.exists(), "the source was moved");
}

/// XML COMMENTS, which this reader used to walk straight into.
///
/// Review C-M6 found that a comment containing `>` broke the entitlement scan
/// and graded the direction safe. MEASURED on Hackepeter-2.local 2026-12-09
/// against Go's `encoding/xml` — the decoder the reference uses, which skips a
/// comment whole — BOTH the mechanism and the grading were wrong:
///
/// ```text
///   <!-- a > <key>K</key><true/> -->
///        go ABSENT            this core Some(true)
///   <!-- a > <key>K</key><false/> --><key>K</key><true/>
///        go true              this core Some(false)
/// ```
///
/// The scan was not truncated: the `!`-prefixed tag was skipped and the scan
/// RESUMED INSIDE the comment, reading its contents as elements. And the first
/// row is the unsafe polarity this module's own header forbids — absent means
/// NOT opted out, so the reference refuses the position and the port accepted
/// it, after which an operator installs a proxy dyld will never load and
/// leaves an artefact behind for nothing.
///
/// EVERY ROW IS A MEASUREMENT, taken by running Go's decoder over the same
/// document rather than by reasoning about either implementation.
#[test]
fn an_xml_comment_is_skipped_whole_as_gos_decoder_skips_it() {
    const K: &str = "com.apple.security.cs.disable-library-validation";
    for (doc, want, why) in [
        (
            format!("<plist><dict><!-- a > b --><key>{K}</key><true/></dict></plist>"),
            Some(true),
            "a `>` inside a comment, with the real key after it",
        ),
        (
            format!(
                "<plist><dict><!-- <key>{K}</key><false/> --><key>{K}</key><true/></dict></plist>"
            ),
            Some(true),
            "a commented-out key BEFORE the real one: the comment must not win",
        ),
        (
            format!("<plist><dict><!-- a > <key>{K}</key><true/> --></dict></plist>"),
            None,
            "THE UNSAFE ONE: the only key in the document is inside a comment, so the \
             entitlement is ABSENT and the position must be refused. The port answered \
             Some(true) and accepted a position dyld will not load",
        ),
        (
            format!(
                "<plist><dict><!-- a > <key>{K}</key><false/> --><key>{K}</key><true/>\
                 </dict></plist>"
            ),
            Some(true),
            "and the real key still wins when a commented one disagrees with it",
        ),
        (
            format!("<plist><dict><!-- harmless --><key>{K}</key><true/></dict></plist>"),
            Some(true),
            "the ordinary case, which worked before and must keep working",
        ),
    ] {
        assert_eq!(
            dp::entitlement_bool(doc.as_bytes(), K),
            Ok(want),
            "entitlement_bool over {doc:?} differs from Go's own decoder. {why}"
        );
    }

    // AND AN UNCLOSED COMMENT IS AN ERROR, not a silent end of document: the
    // module's rule is that anything unreadable is an error rather than a
    // `false`, because reporting a position dyld refuses is the costly
    // direction.
    let truncated = format!("<plist><dict><!-- a > <key>{K}</key>");
    assert!(
        dp::entitlement_bool(truncated.as_bytes(), K).is_err(),
        "a comment that is never closed must be an error; reading it as absent turns a \
         truncated dump into a confident verdict"
    );
}

/// `Dir(Clean(path))`, which is what the reference asks for.
///
/// Review C-M4: the two pub entry points called `dir_of(host_binary)` where the
/// reference calls `filepath.Dir(filepath.Clean(hostBinary))`
/// (persist_apply_dylibproxy_darwin.go:230 and :266), and `dir_of` is Go's
/// `Dir`, which SPLITS BEFORE IT CLEANS. So the two disagree for any path with
/// a `.` component or a trailing separator — and the search's FIRST directory
/// is the host binary's own, the one position the family cares most about.
///
/// NOTHING WAS WRONG TODAY, because every family caller pre-cleans and no
/// vectors row carries such a position. That is exactly why it needed a test:
/// the next caller has no reason to know.
#[test]
fn the_host_directory_is_dir_of_the_cleaned_path() {
    for (raw, want) in [
        ("/A/MacOS/.", "/A"),
        ("/A/MacOS/", "/A"),
        ("/A/MacOS/sub/..", "/A"),
        ("/A/MacOS/helper", "/A/MacOS"),
        ("/A//MacOS//helper", "/A/MacOS"),
    ] {
        assert_eq!(
            dp::dir_of(&dp::clean(raw)),
            want,
            "Dir(Clean({raw:?})) is {want:?} in the reference; without the pre-clean the \
             search's first directory sits one component too deep"
        );
    }
    // AND THE TWO DIFFER, so the pre-clean is doing something: a test whose
    // inputs all cleaned to themselves would pass either way.
    assert_ne!(
        dp::dir_of("/A/MacOS/."),
        dp::dir_of(&dp::clean("/A/MacOS/.")),
        "Dir and Dir(Clean) agree on every input here, so this test cannot see the pre-clean"
    );
}
