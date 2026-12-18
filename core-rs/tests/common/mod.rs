//! Source-scan helpers shared by the guards that read `src/` as text
//! (`no_direct_parse.rs`, `no_fixed_ephemeral.rs`).
//!
//! One scanner, not two: it strips comments and literal contents, and removes
//! each `#[cfg(test)]` ITEM by bracket depth without ever skipping the rest of a
//! file, and it fails rather than guesses when an item's end cannot be found.
//! Those properties were fixed under review once; a second copy would have to be
//! fixed again.
//!
//! Known limits, shared by every guard built on it: it is textual, so an alias
//! (`use ... as X`) evades it, and it reads `src/` only.

#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};

pub fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap_or_else(|e| panic!("reading {}: {e}", dir.display())) {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// Removes comments and the CONTENTS of string and char literals, so that a
/// `Config::parse` in prose, or a `{` inside a string, is neither counted nor
/// able to confuse the bracket depth used below. Newlines are kept.
pub fn blank_comments_and_literals(text: &str) -> String {
    let c: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < c.len() {
        let next = c.get(i + 1).copied();
        if c[i] == '/' && next == Some('/') {
            while i < c.len() && c[i] != '\n' {
                i += 1;
            }
        } else if c[i] == '/' && next == Some('*') {
            let mut depth = 1;
            i += 2;
            while i < c.len() && depth > 0 {
                if c[i] == '/' && c.get(i + 1) == Some(&'*') {
                    depth += 1;
                    i += 2;
                } else if c[i] == '*' && c.get(i + 1) == Some(&'/') {
                    depth -= 1;
                    i += 2;
                } else {
                    if c[i] == '\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
            }
        } else if c[i] == 'r'
            && (i == 0 || !(c[i - 1].is_alphanumeric() || c[i - 1] == '_'))
            && raw_string_hashes(&c, i + 1).is_some()
        {
            let hashes = raw_string_hashes(&c, i + 1).unwrap();
            i += 1 + hashes + 1;
            while i < c.len() && !(c[i] == '"' && c[i + 1..].iter().take(hashes).all(|h| *h == '#'))
            {
                i += 1;
            }
            i += 1 + hashes;
            out.push_str("\"\"");
        } else if c[i] == '"' {
            i += 1;
            while i < c.len() && c[i] != '"' {
                i += if c[i] == '\\' { 2 } else { 1 };
            }
            i += 1;
            out.push_str("\"\"");
        } else if c[i] == '\'' && next == Some('\\') {
            // '\n', '\'', '\u{..}': the closing quote is at least 3 on.
            i += 3;
            while i < c.len() && c[i] != '\'' {
                i += 1;
            }
            i += 1;
            out.push_str("' '");
        } else if c[i] == '\'' && c.get(i + 2) == Some(&'\'') {
            i += 3;
            out.push_str("' '");
        } else {
            // Includes a lifetime's lone `'`.
            out.push(c[i]);
            i += 1;
        }
    }
    out
}

/// `r"`, `r#"`, `r##"`...: the number of hashes if a raw string opens at `at`.
fn raw_string_hashes(c: &[char], at: usize) -> Option<usize> {
    let hashes = c[at..].iter().take_while(|h| **h == '#').count();
    (c.get(at + hashes) == Some(&'"')).then_some(hashes)
}

/// Removes every item annotated `#[cfg(test)]`, and nothing else.
///
/// WHY BRACKET DEPTH AND NOT "STOP AT `mod tests`". Stopping reads less code and
/// is blind to whatever follows; a later `main.rs` or `mesh.rs` item below a
/// test-only helper is exactly where a direct `parse` would go. Depth tracking
/// removes `#[cfg(test)] use x;`, `#[cfg(test)] fn f(a: [u8; 4]) {..}` and
/// `#[cfg(test)] mod tests {..}` alike and leaves the rest. It is made
/// trustworthy by running on text with comments and literals already blanked,
/// and by FAILING rather than guessing: an item whose end cannot be found is an
/// error, never "skip to the end of the file".
pub fn strip_cfg_test_items(code: &str) -> Result<String, String> {
    const ATTR: &str = "#[cfg(test)]";
    let mut out = String::new();
    let mut rest = code;
    while let Some(at) = rest.find(ATTR) {
        out.push_str(&rest[..at]);
        let item = &rest[at + ATTR.len()..];
        let (mut depth, mut end) = (0i32, None);
        for (i, ch) in item.char_indices() {
            match ch {
                '(' | '[' | '{' => depth += 1,
                ')' | ']' => depth -= 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(i + 1);
                        break;
                    }
                }
                ';' if depth == 0 => {
                    end = Some(i + 1);
                    break;
                }
                _ => {}
            }
            if depth < 0 {
                return Err("brackets close before the #[cfg(test)] item does".into());
            }
        }
        let end =
            end.ok_or("a #[cfg(test)] item never ends, so the rest of the file cannot be scanned")?;
        rest = &item[end..];
    }
    out.push_str(rest);
    Ok(out)
}

/// The text of `src` that counts: no comments, no literals, no test-only items.
pub fn production_code(text: &str) -> Result<String, String> {
    strip_cfg_test_items(&blank_comments_and_literals(text))
}
