//! Keeps the identify check from being skipped.
//!
//! `Config::parse` reads a configuration; it deliberately does NOT refuse an
//! empty identify agent, because the vectors' minimal image has none and must
//! parse. The refusal lives in `Config::for_startup`. Nothing but this test
//! stops a later task's `main` calling `parse` directly -- and a core that does
//! announces `rust-libp2p/...` beside Go peers announcing
//! `internal/sync-mesh@...`, which is an anomaly by contrast: exactly what the
//! identify field exists to prevent.
//!
//! The scan is textual and has known limits: an alias (`use ... Config as C;
//! C::parse(..)`) would evade it, and it reads `src/` only (`tests/` may call
//! `parse`).
//!
//! What it does NOT do is stop reading a file at some `#[cfg(test)]` line. An
//! earlier version did, and `#[cfg(test)]` is routinely put on a single `use` or
//! helper, after which everything below it in that file, a later `main`'s direct
//! call included, was unscanned. Instead each `#[cfg(test)]` removes exactly the
//! ITEM it is attached to, found by bracket depth (see `common::strip_cfg_test_items`),
//! so code after a test-only `use`, helper or `mod tests` is still scanned and a
//! `Config::parse` inside a test module is still allowed.

mod common;

use common::{production_code, rust_files};
use std::fs;
use std::path::Path;

/// The non-test call sites of `Config::parse` that are allowed, by file relative
/// to `src/` and EXACT count. Add a legitimate second caller by naming it here
/// with a reason; do not delete the test. The count is exact rather than a
/// ceiling so that refactoring `for_startup` away leaves the guard vacuous
/// loudly instead of silently.
const ALLOWED: &[(&str, usize, &str)] = &[(
    "corecfg.rs",
    1,
    "Config::for_startup, which is parse plus the identify check",
)];

const FORBIDDEN: &[&str] = &["Config::parse", "Self::parse"];

fn calls_in(text: &str) -> usize {
    let code = production_code(text).unwrap_or_else(|e| panic!("{e}"));
    FORBIDDEN.iter().map(|f| code.matches(f).count()).sum()
}

#[test]
fn only_for_startup_calls_config_parse() {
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
        let n: usize = match production_code(&fs::read_to_string(f).unwrap()) {
            Ok(code) => FORBIDDEN.iter().map(|p| code.matches(p).count()).sum(),
            Err(e) => panic!("{rel}: {e}"),
        };
        let allowed = ALLOWED
            .iter()
            .find(|(p, _, _)| *p == rel)
            .map_or(0, |a| a.1);
        if n != allowed {
            found.push(format!("{rel}: {n} call(s), {allowed} allowed"));
        }
    }
    assert!(
        found.is_empty(),
        "Config::parse is called outside Config::for_startup ({}). A core that calls parse \
         directly skips the identify-agent check and announces the library default \
         `rust-libp2p/...` beside Go peers announcing `internal/sync-mesh@...`: an anomaly by \
         contrast, which is the thing the field exists to prevent. Call Config::for_startup. If \
         a second caller is legitimate, name it in ALLOWED in this file with its reason.",
        found.join("; ")
    );
}

#[test]
fn the_scan_counts_what_it_claims_to_count() {
    // The guard above is only as good as the scan; pin its behaviour on text, so
    // a "simplification" that makes it match nothing goes red.
    assert_eq!(calls_in("let c = Config::parse(&img)?;"), 1);
    assert_eq!(calls_in("let c = corecfg::Config::parse(&img)?;"), 1);
    assert_eq!(calls_in("let c = Self::parse(image)?;"), 1);
    assert_eq!(calls_in("img.iter().map(Config::parse)"), 1);
    assert_eq!(calls_in("/// see [`Config::parse`]\n// Config::parse"), 0);
    assert_eq!(calls_in("/* Config::parse /* nested */ */ fn a() {}"), 0);
    assert_eq!(calls_in(r#"let m = "call Config::parse here";"#), 0);
    assert_eq!(calls_in(r##"let m = r#"Config::parse " still"#;"##), 0);
    assert_eq!(
        calls_in("#[cfg(not(test))]\nfn a() { Config::parse(&[]); }"),
        1
    );
}

/// The reviewer's finding, as code: a `#[cfg(test)]` line must not blind the
/// scan to what follows it.
#[test]
fn a_cfg_test_item_hides_only_itself() {
    // RED case: a test-only `use`, then a direct call later in the same file.
    assert_eq!(
        calls_in("#[cfg(test)] use std::fmt;\nfn main() { Config::parse(&[]); }"),
        1,
        "a `#[cfg(test)] use` must not stop the scan: a later direct parse would pass the guard"
    );
    assert_eq!(
        calls_in("#[cfg(test)]\nuse std::fmt;\nfn main() { Config::parse(&[]); }"),
        1
    );
    // A test-only helper whose signature has `;` inside brackets and whose body
    // has braces, then production code.
    assert_eq!(
        calls_in(
            "#[cfg(test)]\nfn helper(a: [u8; 4]) -> [u8; 2] { if true { [0; 2] } else { [1; 2] } }\n\
             fn main() { Config::parse(&[]); }"
        ),
        1
    );
    // Stacked attributes on the test-only item.
    assert_eq!(
        calls_in("#[cfg(test)]\n#[derive(Debug)]\nstruct S;\nfn main() { Config::parse(&[]); }"),
        1
    );
    // GREEN case: a genuine test module may call parse...
    assert_eq!(
        calls_in("fn a() {}\n#[cfg(test)]\nmod tests { use super::*; #[test] fn t() { Config::parse(&[]); } }"),
        0
    );
    // ...with braces in its strings and chars, which must not end it early...
    assert_eq!(
        calls_in(
            "#[cfg(test)]\nmod tests { fn t() { let s = \"}\"; let c = '}'; Config::parse(&[]); } }"
        ),
        0
    );
    // ...and code AFTER the test module is still scanned.
    assert_eq!(
        calls_in("#[cfg(test)]\nmod tests { fn t() { Config::parse(&[]); } }\nfn main() { Config::parse(&[]); }"),
        1
    );
}

#[test]
fn an_item_whose_end_cannot_be_found_fails_loudly() {
    // Better a red test than a guard that quietly skips the rest of the file.
    assert!(production_code("#[cfg(test)]\nmod tests { fn t() {").is_err());
    assert!(production_code("#[cfg(test)]\nfn f() -> u8").is_err());
}
