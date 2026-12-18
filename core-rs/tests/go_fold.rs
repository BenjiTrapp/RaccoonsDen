//! Go's `strings.EqualFold`, held to the file the Go side emits.
//!
//! NORMATIVE: `core-rs/testdata/go-fold-vectors.json`, which carries the WHOLE
//! fold mapping rather than a sample. That is what makes the guard complete: a
//! Go toolchain whose Unicode tables reclassify one code point changes that
//! file, and this test fails — instead of a path comparison silently
//! disagreeing with the reference on a host nobody is watching.

use std::fs;

use serde_json::Value;

use core_rs::go_fold;

fn vectors() -> Value {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/go-fold-vectors.json");
    let raw = fs::read_to_string(p).unwrap_or_else(|e| {
        panic!(
            "reading {p}: {e}\nRefresh it with: \
             cp pkg/command/testdata/go-fold-vectors.json \
             core-rs/testdata/go-fold-vectors.json"
        )
    });
    serde_json::from_str(&raw).expect("the fold vectors are JSON")
}

/// THE EMBEDDED TABLE IS THE EMITTED TABLE, run for run.
#[test]
fn the_fold_table_is_the_one_go_emitted() {
    let v = vectors();
    let runs = v["simple_fold_runs"].as_array().expect("simple_fold_runs");

    assert_eq!(
        go_fold::SIMPLE_FOLD_RUNS.len(),
        runs.len(),
        "the embedded table has {} runs and the reference emits {} — regenerate it from \
         simple_fold_runs of core-rs/testdata/go-fold-vectors.json",
        go_fold::SIMPLE_FOLD_RUNS.len(),
        runs.len()
    );

    for (i, row) in runs.iter().enumerate() {
        let lo = row[0].as_i64().expect("lo") as u32;
        let hi = row[1].as_i64().expect("hi") as u32;
        let delta = row[2].as_i64().expect("delta") as i32;
        assert_eq!(
            go_fold::SIMPLE_FOLD_RUNS[i],
            (lo, hi, delta),
            "run {i} differs: embedded {:?}, reference (U+{lo:04X}..U+{hi:04X}, {delta})",
            go_fold::SIMPLE_FOLD_RUNS[i]
        );
    }

    // SORTED AND DISJOINT, which the binary search in `simple_fold` assumes.
    // The generator produces that by walking code points in order, so this
    // asserts a property of the FILE — one that, if lost, would make the search
    // answer wrongly without failing the comparison above.
    for w in go_fold::SIMPLE_FOLD_RUNS.windows(2) {
        assert!(
            w[0].1 < w[1].0,
            "the runs are not sorted and disjoint: {:?} then {:?}",
            w[0],
            w[1]
        );
    }
}

/// EVERY ORBIT WALKS IN GO'S OWN ORDER.
///
/// These 27 rows are the ones that separate a correct implementation from the
/// obvious wrong one: a port that lowercases both sides agrees with `EqualFold`
/// on every two-member orbit and disagrees on exactly these.
#[test]
fn every_orbit_walks_in_gos_order() {
    let v = vectors();
    let orbits = v["orbits"].as_array().expect("orbits");
    // TWENTY-SEVEN, NOT "AT LEAST TEN".
    //
    // It was `>= 10`, and the file emits 27 — a number both this module's doc
    // and the vectors note state. A regeneration that dropped seventeen orbits
    // would have passed, and the ledger's own C1 ruling says why that matters:
    // "the file HAD six and one was wrong, so a floor could not see it." A
    // floor is a sample, and this domain's whole claim is a rule.
    //
    // MEASURED: 27 orbits larger than a pair, over 84 runes, out of 2,994
    // non-trivially-folding ones — regenerated from Go 1.27.4 and diffed clean.
    // If Go's Unicode edition changes the count, re-measure and say so here
    // rather than widening this back to a floor.
    assert_eq!(
        orbits.len(),
        27,
        "{} orbits larger than a pair; the file emits 27, and those rows are the point of it",
        orbits.len()
    );

    for row in orbits {
        let codes: Vec<u32> = row["codes"]
            .as_array()
            .expect("codes")
            .iter()
            .map(|c| c.as_u64().expect("a code point") as u32)
            .collect();
        let why = row["why"].as_str().unwrap_or("");
        // A FLOOR ON PURPOSE: this is PER ROW, not per file. The array above
        // is checked exactly (27 orbits), but each orbit has its own size —
        // three members, four, more — and "larger than a pair" is precisely
        // what `>= 3` says. An exact number here would be a claim about one
        // row applied to all of them.
        assert!(
            codes.len() >= 3,
            "an orbit row with {} members",
            codes.len()
        );

        // Walking from the first member must visit the rest in order and come
        // back to where it started.
        let start = char::from_u32(codes[0]).expect("a scalar value");
        let mut at = start;
        for (i, want) in codes.iter().enumerate().skip(1) {
            at = go_fold::simple_fold(at);
            assert_eq!(
                at as u32, *want,
                "step {i} of the orbit starting at U+{:04X} reached U+{:04X}, reference says \
                 U+{want:04X}. {why}",
                codes[0], at as u32
            );
        }
        at = go_fold::simple_fold(at);
        assert_eq!(
            at, start,
            "the orbit starting at U+{:04X} does not wrap back to its smallest member; \
             SimpleFold is a cycle, and a walk that does not close would loop forever in \
             equal_fold. {why}",
            codes[0]
        );
    }
}

/// EVERY MEASURED PAIR, answered as Go answers it.
#[test]
fn every_measured_pair_folds_as_go_folds_it() {
    let v = vectors();
    for row in v["equal_fold"].as_array().expect("equal_fold") {
        let a = row["a"].as_str().expect("a");
        let b = row["b"].as_str().expect("b");
        let want = row["want"].as_bool().expect("want");
        let why = row["why"].as_str().unwrap_or("");
        let got = go_fold::equal_fold(a, b);
        assert_eq!(
            got, want,
            "equal_fold({a:?}, {b:?}) = {got}, the reference says {want}. {why}"
        );
        // AND IT IS SYMMETRIC, which the reference's own walk guarantees by
        // ordering the pair and which a port can easily lose.
        assert_eq!(
            go_fold::equal_fold(b, a),
            want,
            "equal_fold is not symmetric for {a:?} and {b:?}"
        );
    }
}

/// THE HARM, STATED AS A TEST: a path that differs only in the case of a
/// non-ASCII component must compare equal.
///
/// This is what the named gap cost. `dll_proxy::equal_fold` was ASCII-only, so
/// `C:\Users\Jörg\app\version.dll` and `C:\Users\JÖRG\app\version.dll` were
/// different places — and `same_path` gates an install and a revert. The Rust
/// core refused work the Go core performs, on an ordinary German-language host.
#[test]
fn a_windows_path_differing_only_in_non_ascii_case_is_the_same_path() {
    for (a, b, why) in [
        (
            r"C:\Users\Jörg\app\version.dll",
            r"C:\Users\JÖRG\app\version.dll",
            "a user folder with an umlaut, which is not exotic",
        ),
        (
            r"C:\Program Files\Müller\x.dll",
            r"C:\PROGRAM FILES\MÜLLER\X.DLL",
            "every component folded at once, ASCII and not",
        ),
        (
            r"C:\Ärger\x.dll",
            r"C:\ärger\x.dll",
            "the leading component",
        ),
        (
            r"C:\日本\x.dll",
            r"C:\日本\X.DLL",
            "CJK has no case, so it must survive unfolded while the ASCII tail folds",
        ),
    ] {
        assert!(
            go_fold::equal_fold(a, b),
            "{a} and {b} compare as different places: {why}. same_path gates an install and a \
             revert, so this core would refuse work the Go core performs."
        );
    }

    // AND IT STILL SAYS NO WHERE IT SHOULD. A fold that answered true for
    // everything would pass the block above and be far worse than the gap it
    // replaced.
    for (a, b, why) in [
        (
            r"C:\Users\Jörg\x.dll",
            r"C:\Users\Jorg\x.dll",
            "ö and o are not case variants of one another",
        ),
        (
            r"C:\Windows\System32\x.dll",
            r"C:\Windows\SysWOW64\x.dll",
            "two real and different directories",
        ),
        (
            "straße",
            "STRASSE",
            "EqualFold is rune-wise: ß does not expand to ss",
        ),
    ] {
        assert!(
            !go_fold::equal_fold(a, b),
            "{a} and {b} compare as the same place: {why}"
        );
    }
}
