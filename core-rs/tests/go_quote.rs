//! Go's `%q`, held to the file the Go side emits.
//!
//! NORMATIVE: `core-rs/testdata/go-quote-vectors.json`, which carries the WHOLE
//! printable-run table rather than a sample. That is what makes the guard
//! complete: a Go toolchain whose Unicode tables reclassify one code point
//! changes that file, and this test fails — instead of a refusal message
//! silently disagreeing with the reference on a host nobody is watching.

use std::fs;

use serde_json::Value;

use core_rs::go_quote;

fn vectors() -> Value {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/go-quote-vectors.json"
    );
    let raw = fs::read_to_string(p).unwrap_or_else(|e| {
        panic!(
            "reading {p}: {e}\nRefresh it with: \
             cp pkg/command/testdata/go-quote-vectors.json \
             core-rs/testdata/go-quote-vectors.json"
        )
    });
    serde_json::from_str(&raw).expect("the quote vectors are JSON")
}

/// THE EMBEDDED TABLE IS THE EMITTED TABLE, run for run.
///
/// A sample would not do. `strconv.IsPrint` is generated from Go's Unicode
/// tables, so the only honest check of a copy is the whole thing — and this is
/// the test that turns a toolchain update into a red build rather than a quiet
/// divergence in a message.
#[test]
fn the_printable_table_is_the_one_go_emitted() {
    let v = vectors();
    let runs = v["printable_runs"].as_array().expect("printable_runs");

    assert_eq!(
        go_quote::PRINTABLE_RUNS.len(),
        runs.len(),
        "the embedded table has {} runs and the reference emits {} — regenerate it from \
         printable_runs of core-rs/testdata/go-quote-vectors.json",
        go_quote::PRINTABLE_RUNS.len(),
        runs.len()
    );

    for (i, row) in runs.iter().enumerate() {
        let lo = row[0].as_u64().expect("a run's low end") as u32;
        let hi = row[1].as_u64().expect("a run's high end") as u32;
        assert_eq!(
            go_quote::PRINTABLE_RUNS[i],
            (lo, hi),
            "run {i} differs: embedded {:?}, reference U+{lo:04X}..U+{hi:04X}",
            go_quote::PRINTABLE_RUNS[i]
        );
    }

    // SORTED AND DISJOINT, which is what the binary search in `is_printable`
    // assumes. The generator produces that by walking code points in order, so
    // this asserts a property of the FILE rather than of the copy — and a file
    // that lost the property would make the search answer wrongly without
    // failing the comparison above.
    for w in go_quote::PRINTABLE_RUNS.windows(2) {
        assert!(
            w[0].1 < w[1].0,
            "the runs are not sorted and disjoint: {:?} then {:?}, which breaks the binary \
             search that reads them",
            w[0],
            w[1]
        );
    }
}

/// Every rune row, rendered exactly as Go renders it.
#[test]
fn every_measured_rune_renders_as_go_renders_it() {
    let v = vectors();
    for row in v["runes"].as_array().expect("runes") {
        let code = row["code"].as_u64().expect("code") as u32;
        let want = row["quote"].as_str().expect("quote");
        let why = row["why"].as_str().unwrap_or("");
        let c = char::from_u32(code).expect("the generator only emits scalar values");
        let got = go_quote::quote_rune(c);
        assert_eq!(
            got, want,
            "quote_rune(U+{code:04X}) is {got:?}, the reference says {want:?}. {why}"
        );
    }
}

/// Every string row, rendered exactly as Go renders it.
#[test]
fn every_measured_string_renders_as_go_renders_it() {
    let v = vectors();
    for row in v["strings"].as_array().expect("strings") {
        let input = row["in"].as_str().expect("in");
        let want = row["quote"].as_str().expect("quote");
        let why = row["why"].as_str().unwrap_or("");
        let got = go_quote::quote_str(input);
        assert_eq!(
            got, want,
            "quote_str({input:?}) is {got:?}, the reference says {want:?}. {why}"
        );
    }
}

/// THE HARM, STATED AS A TEST: an invisible character must not render
/// invisibly.
///
/// This is what the defect cost. `go_quote_str` escaped nothing above U+001F,
/// so a scope of `user` with a zero-width space appended produced
/// `systemd-unit scope must be "user" or "system", got "user"` — a refusal
/// reporting the rejected value as INDISTINGUISHABLE from the accepted one.
/// An operator reads that and concludes the tool is broken.
#[test]
fn an_invisible_character_is_not_reported_invisibly() {
    for (c, name) in [
        ('\u{00a0}', "no-break space"),
        ('\u{00ad}', "soft hyphen"),
        ('\u{200b}', "zero-width space"),
        ('\u{200e}', "left-to-right mark"),
        ('\u{2028}', "line separator"),
        ('\u{2060}', "word joiner"),
        ('\u{3000}', "ideographic space"),
        ('\u{feff}', "byte-order mark"),
    ] {
        let rendered = go_quote::quote_str(&format!("user{c}"));
        assert!(
            !rendered.contains(c),
            "the {name} (U+{:04X}) survived into the message as itself: {rendered:?} — which \
             reads as plain `user`, so the refusal reports the rejected value as identical to \
             the accepted one",
            c as u32
        );
        assert_eq!(
            rendered,
            format!("\"user\\u{:04x}\"", c as u32),
            "the {name} must render as its escape, and in Go's spelling of it"
        );

        // AND THE RUNE FORM TOO, which is what `refuse` carries for U+2028 and
        // U+2029 — the two this module lists separately because they are not
        // control characters in either language.
        let as_rune = go_quote::quote_rune(c);
        assert!(
            !as_rune.contains(c),
            "the {name} survived into a rune refusal as itself: {as_rune:?}"
        );
    }
}

/// AND THE OPPOSITE DIRECTION, because over-escaping is a divergence too.
///
/// A port that escaped everything above ASCII would turn a legitimate non-ASCII
/// value into `\u` noise an operator cannot read back. Go prints these raw.
#[test]
fn a_printable_non_ascii_value_stays_readable() {
    for s in ["中文", "café", "Ωμέγα", "日本語のパス", "😀"] {
        let got = go_quote::quote_str(s);
        assert_eq!(
            got,
            format!("\"{s}\""),
            "a printable value must come back readable, not escaped: {got}"
        );
        assert!(
            !got.contains("\\u") && !got.contains("\\U"),
            "{s} was escaped: {got}"
        );
    }
}

/// THE DOOR `an_invisible_character_is_not_reported_invisibly` DOES NOT WATCH.
///
/// That test drives `quote_str` directly, where an invalid byte cannot arrive: a
/// `&str` cannot hold one, which `quote_str`'s own doc says. But `agent::run`
/// does `String::from_utf8_lossy(&msg.payload)` before anything is dispatched,
/// so the byte arrives as U+FFFD — a valid, printable `char` — and is quoted
/// literally. MEASURED 2026-12-08 against `base64`-free raw payloads:
///
///   operator typed `colou\xffr=blue`  ->  go `"colou\xffr"`  here `"colou\u{fffd}r"`
///   operator typed `\x80=1`           ->  go `"\x80"`        here `"\u{fffd}"`
///
/// THE SECOND IS THE HARM: the whole key becomes ONE glyph, so two peers name
/// different options for the same line and an operator reading only this one
/// cannot tell which byte was wrong.
///
/// THIS TEST PINS THE DIVERGENCE RATHER THAN THE FIX, deliberately. Carrying the
/// raw bytes to the refusal means threading `&[u8]` through the whole dispatch
/// surface — `agent::run` to `commands::dispatch` to `tunnel::verb` — and that
/// is a named slice, not a line. What this stops is the divergence drifting
/// SILENTLY: if the lossy conversion is ever removed, this test fails and the
/// disclosure in `go_quote.rs` has to be retired with it, because a stale "this
/// core shows U+FFFD" would send an operator looking for a bug that is gone.
/// Review B-I4.
#[test]
fn a_stray_byte_reaches_the_operator_as_u_fffd_and_the_doc_says_so() {
    for (raw, want_key) in [
        (b"colou\xffr=blue".to_vec(), "\"colou\u{fffd}r\""),
        (b"\x80=1".to_vec(), "\"\u{fffd}\""),
    ] {
        // Exactly what `agent::run` does, then what the refusal does with it.
        let text = String::from_utf8_lossy(&raw);
        let key = text.split('=').next().unwrap_or("");
        let quoted = core_rs::go_quote::quote_str(key);
        assert_eq!(
            quoted, want_key,
            "the lossy conversion in `agent::run` changed shape. The reference quotes the raw \
             bytes (`\\xff`, `\\x80`); this core quotes U+FFFD. If that is no longer true, the \
             divergence recorded in go_quote.rs must be retired rather than left standing"
        );
    }

    // AND THE DISCLOSURE IS WHERE A READER OF `quote_str` WILL SEE IT. The old
    // sentence said the `\x` branch was "unreachable here", which is true of the
    // function and misleading about the peer — the shape this review called out.
    // NORMALISED, because `rustfmt` wraps doc comments and the first version of
    // this assertion failed on the CORRECT text: "misleading about the peer" had
    // been split across two `///` lines. A prose guard that matches raw bytes
    // fires on formatting, which is the same trap the cover-traffic guard in
    // docs/rustdivergences_test.go already records.
    let raw_src = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/go_quote.rs"))
        .expect("reading go_quote.rs");
    let src = {
        let mut t = raw_src.replace("///", " ").to_lowercase();
        t = t.replace("//", " ");
        t.split_whitespace().collect::<Vec<_>>().join(" ")
    };
    // Lower-cased as well: the module writes the sentence in capitals for
    // emphasis, which is the second half of the same trap.
    for want in ["from_utf8_lossy", "misleading about the peer"] {
        assert!(
            src.contains(want),
            "src/go_quote.rs no longer says {want:?}. `quote_str` is where someone checks what \
             an operator will read, and the function alone cannot tell them"
        );
    }
}
