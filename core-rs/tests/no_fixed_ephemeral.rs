//! Keeps a fixed ephemeral key out of production code.
//!
//! `EphemeralSecret::from_bytes`, `initiate_with` and `respond_with` exist so the
//! vectors can run the handshake with the private keys fixed. A caller that uses
//! them with a constant, or with a key it keeps, compiles, passes every functional
//! test, and silently loses forward secrecy: the one property `fs_handshake`
//! exists to provide. Nothing but this test stops a later task's `main` doing so.
//!
//! The scan is the one `no_direct_parse.rs` uses (`tests/common`), so it reads
//! code and not comments or strings, and a `#[cfg(test)]` item hides only itself.
//! It counts CALLS, not definitions, after joining a path broken across lines
//! (`EphemeralSecret\n    ::from_bytes(`), so `fn initiate_with(` is not a call
//! and `fs_handshake::initiate_with(` is. Known limits: it is textual, so an alias
//! (`use ... EphemeralSecret as E; E::from_bytes(..)`) evades it, and it reads
//! `src/` only (`tests/` may call all three, which is what they are for).

mod common;

use common::{production_code, rust_files};
use std::fs;
use std::path::Path;

/// The only production call of each, by file relative to `src/` and EXACT count.
/// Add a legitimate caller by naming it here with a reason; do not delete the
/// test. The count is exact so that refactoring the one use away leaves the guard
/// vacuous loudly rather than silently.
const ALLOWED: &[(&str, &str, usize, &str)] = &[(
    "fs_handshake.rs",
    "initiate_with",
    1,
    "`initiate`, which draws a fresh key and hands it straight in",
)];

/// What marks a vector-only entry point. `from_bytes` is matched only as
/// `EphemeralSecret::from_bytes`: `KnockKey::from_bytes` and `ObfsKey::from_bytes`
/// are ordinary.
const FORBIDDEN: &[&str] = &[
    "EphemeralSecret::from_bytes",
    "initiate_with",
    "respond_with",
];

fn normalise(code: &str) -> String {
    let mut s = code.split_whitespace().collect::<Vec<_>>().join(" ");
    for (from, to) in [(" ::", "::"), (":: ", "::"), (" (", "(")] {
        while s.contains(from) {
            s = s.replace(from, to);
        }
    }
    s
}

/// Calls of `name` in production code: occurrences followed by `(`, on a whole
/// identifier path, and not the definition `fn name(`.
fn calls_of(text: &str, name: &str) -> usize {
    let code = normalise(&production_code(text).unwrap_or_else(|e| panic!("{e}")));
    let needle = format!("{name}(");
    let mut n = 0;
    for (at, _) in code.match_indices(&needle) {
        let before = &code[..at];
        let prev = before.chars().next_back();
        if prev.is_some_and(|c| c.is_alphanumeric() || c == '_') {
            continue;
        }
        if before.ends_with("fn ") {
            continue;
        }
        n += 1;
    }
    n
}

fn all_calls(text: &str) -> usize {
    FORBIDDEN.iter().map(|f| calls_of(text, f)).sum()
}

#[test]
fn only_initiate_calls_the_vector_only_entry_points() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    assert!(
        files.len() >= 3,
        "found only {} source files under {}: the scan is not looking at the crate",
        files.len(),
        src.display()
    );

    let mut found = Vec::new();
    for f in &files {
        let rel = f
            .strip_prefix(&src)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let text = fs::read_to_string(f).unwrap();
        for name in FORBIDDEN {
            let n = calls_of(&text, name);
            let allowed = ALLOWED
                .iter()
                .find(|(p, f, _, _)| *p == rel && f == name)
                .map_or(0, |a| a.2);
            if n != allowed {
                found.push(format!("{rel}: {n} call(s) of {name}, {allowed} allowed"));
            }
        }
    }
    assert!(
        found.is_empty(),
        "a vector-only ephemeral-key entry point is called from production code ({}). A key that \
         is chosen rather than drawn, or kept for a second stream, is a stream that is not \
         forward secret, and every functional test still passes. Use `initiate` / `respond`, \
         which draw a fresh key. If a second caller is legitimate, name it in ALLOWED in this \
         file with its reason.",
        found.join("; ")
    );
}

#[test]
fn the_allowed_call_is_really_there() {
    // The exact count above is only a guard if the one allowed call exists: if
    // `initiate` stops calling `initiate_with`, the allowance is stale and this
    // says so instead of leaving a slot for someone else's call.
    let text =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/fs_handshake.rs"))
            .unwrap();
    assert_eq!(calls_of(&text, "initiate_with"), 1);
    assert_eq!(calls_of(&text, "respond_with"), 0);
    assert_eq!(calls_of(&text, "EphemeralSecret::from_bytes"), 0);
}

#[test]
fn the_scan_counts_what_it_claims_to_count() {
    // Calls, however the path is written.
    assert_eq!(
        all_calls("let s = EphemeralSecret::from_bytes([1; 32]);"),
        1
    );
    assert_eq!(
        all_calls("let s = fs_handshake::EphemeralSecret::from_bytes(k);"),
        1
    );
    assert_eq!(
        all_calls("let s = EphemeralSecret\n    ::from_bytes(k);"),
        1,
        "a path rustfmt breaks across lines must still be seen"
    );
    assert_eq!(all_calls("initiate_with(psk, s)"), 1);
    assert_eq!(
        all_calls("core_rs::fs_handshake::initiate_with (psk, s)"),
        1
    );
    assert_eq!(all_calls("respond_with(psk, &f, s)"), 1);
    assert_eq!(
        all_calls("let f = respond_with;"),
        0,
        "not a call, and an alias is a known limit"
    );
    // Not calls.
    assert_eq!(all_calls("pub fn initiate_with(psk: &str) {}"), 0);
    assert_eq!(all_calls("pub fn respond_with (psk: &str) {}"), 0);
    assert_eq!(all_calls("my_initiate_with(x)"), 0);
    assert_eq!(
        all_calls("let k = KnockKey::from_bytes(b); ObfsKey::from_bytes(b);"),
        0
    );
    assert_eq!(
        all_calls("/// EphemeralSecret::from_bytes(k)\n// initiate_with(p, s)"),
        0
    );
    assert_eq!(all_calls(r#"let m = "respond_with(a, b, c)";"#), 0);
    // A test-only item hides only itself.
    assert_eq!(
        all_calls("#[cfg(test)]\nmod tests { fn t() { initiate_with(p, s); } }"),
        0
    );
    assert_eq!(
        all_calls("#[cfg(test)]\nuse x::initiate_with;\nfn main() { initiate_with(p, s); }"),
        1,
        "a test-only `use` must not blind the scan to a later production call"
    );
    assert_eq!(
        all_calls("#[cfg(test)]\nmod tests { }\nfn main() { respond_with(p, &f, s); }"),
        1
    );
}
