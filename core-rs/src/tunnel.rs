//! `tunnel` — the pure layer, and an honest refusal for the rest.
//!
//! WHY THIS MODULE EXISTS AT ALL, because it reverses a recorded decision and
//! the next reader should not mistake that for drift. The approved spec
//! (`docs/superpowers/specs/2026-11-18-rust-rascal-interaction-and-language-selector-design.md`)
//! lists **"Any Tier B or Tier C command implemented in Rust"** as an explicit
//! NON-GOAL, and `tunnel` is Tier C. The operator asked for it on 2026-11-27
//! after being shown the measured price. The reversal is theirs.
//!
//! AND `tests/refusal.rs` IS WHY THE VECTORS CAME FIRST. It pins the carried
//! command set at *Tier A plus a named set*, and its reason for being written as
//! names rather than a predicate is exactly the risk here: "carrying one means
//! two implementations now answer it and may disagree".
//! `testdata/tunnel-vectors.json` is the answer to that, and nothing else is.
//!
//! # What is here, and what is refused
//!
//! PORTED: the verb dispatch and both usage strings, `applyTunnelOpts`'s five
//! keys (including the hex seed and `force`'s own truthiness),
//! `ParseProfileMode`, the per-platform Chrome and user-data path TABLES — data,
//! so they compile everywhere, the same rule the persistence catalogues follow —
//! and `Status`'s rendering.
//!
//! AND MORE THAN THE RENDERING, which this list used to understate (review
//! B-M15): `status` makes all three of the reference's HOST READS — the Chrome
//! binary search with `exec.LookPath`'s rule, the user-data directory, and the
//! `pgrep`/`tasklist` probe — in the reference's order and with its early
//! return (see [`status_in_order`]); and `revert` reads the user-data directory
//! BEFORE it parses its options, which is the reference's own asymmetry and the
//! one `verb_order` exists for. The port is a pure layer plus four host reads,
//! not a pure layer alone.
//!
//! WHERE THE PORT IS NARROWER THAN THE REFERENCE, said rather than framed away:
//! the module doc used to call the host half "only the existence check", and the
//! reference's check is an EXECUTABILITY check — `exec.LookPath` wants the mode
//! bits and rejects directories. `is_executable_file` now asks the same
//! question; the darwin bundle arm and the Windows arm still only stat, which is
//! what the reference does there too.
//!
//! REFUSED BY NAME, ONE SENTENCE PER VERB: `tunnel.DeployWithOptions` edits
//! Chrome's Secure Preferences and installs an Isolated Web App;
//! `tunnel.RevertProfile` restores those two preference files from their
//! backups and removes them. Chrome-version-dependent, with no vectors on
//! either side. The measured size is in the ledger with its date — see
//! [`DEPLOY_NOT_CARRIED`].
//!
//! THIS PARAGRAPH CARRIED TWO RETIRED CLAIMS UNTIL 2026-11-30 — a line count
//! that a later commit falsified, and one sentence attributing both verbs' work
//! to both functions — in the very file whose constants had been fixed to
//! remove them. Both corrections are announced fifty lines BELOW, on the
//! constants themselves; `git log -S` shows this paragraph surviving the commit
//! that fixed the count AND the commit that fixed the attribution.
//!
//! A DOC COMMENT IS THE ONE PLACE NOTHING CHECKS, which is why
//! `the_module_doc_does_not_carry_the_retired_claims` now reads this file's own
//! text. The retired wordings themselves are quoted in the ledger and on the
//! constants, not here — this guard is a blacklist and cannot tell an
//! explanation from a relapse.
//!
//! # The order is the reference's, verb by verb
//!
//! EACH VERB REFUSES THE WORK AND NOT THE VERB. Refusing at the verb would be
//! cheaper and worse: an operator with a typo in `seed=` would fix nothing,
//! learn nothing about the typo, and only hear that the verb is unavailable. So
//! every argument diagnostic a Go peer gives, this gives.
//!
//! BUT THE STEPS ARE NOT THE SAME FOR BOTH VERBS, and the first version of this
//! module got that wrong. It said "IT PARSES THE ARGUMENTS FIRST AND REFUSES THE
//! WORK" as a single rule for the module, with that same good reason attached —
//! and `revert` in the reference does the opposite: it finds Chrome's user data
//! BEFORE it looks at the options. So `revert colour=blue` on a host without
//! Chrome answers about the user data and never mentions the typo, while this
//! port answered `unknown option "colour"`. Two peers, same line, same host,
//! different answers. Measured 2026-11-28 with `HOME` pointed at an empty
//! directory; found by review the same day.
//!
//! THE ORDER NOW LIVES IN THE VECTORS, as `verb_order`, and both sides are held
//! to it:
//!
//!   - `deploy`: decode the payload, the bare mode token, the options, then the
//!     work — everything the operator typed is checked before the host is
//!     touched;
//!   - `revert`: find the user data directory, THEN the options, then the work;
//!   - `status`: the three host reads, then the rendering.
//!
//! A good reason is not a measurement. That is what this correction cost.

use std::fmt::Write as _;

/// `tunnel`'s short usage, naming all three verbs.
pub const USAGE_SHORT: &str =
    "usage: tunnel deploy <base64_swbn> <ws://proxy:port> [mode] [opts] | \
     tunnel revert | tunnel status";

/// `deploy`'s own usage, which is the longer one because it needs two arguments.
pub const USAGE_DEPLOY: &str = "usage: tunnel deploy <base64_swbn> <ws://proxy:port> \
     [temp|real|auto] [profile= seed= sid= force= backupext=]";

/// What this core answers for `deploy`, naming `deploy`'s OWN work.
///
/// BY NAME AND WITH THE REASON, which is this branch's Approach-C precedent:
/// `no such executor` tells an operator the binary never heard the word, and
/// that would be false — the parser above understood every argument.
/// ONE SENTENCE PER VERB, because one shared sentence lied about both.
///
/// IT SAID "tunnel.DeployWithOptions **and RevertProfile** edit Chrome's Secure
/// Preferences **and install an Isolated Web App**", attributing both verbs'
/// work to both functions. `RevertProfile` installs nothing: read at
/// `pkg/tunnel/profile_install.go:162`, it restores `Preferences` and
/// `Secure Preferences` from their `.bak` files and removes the backups. So an
/// operator running `tunnel revert` was told the verb they just invoked installs
/// an Isolated Web App — in the text whose only job is to be honest about what
/// is missing. Found by review 2026-11-28, measured 2026-11-30.
///
/// NO LINE COUNT IN EITHER. They said "1339 lines of pkg/tunnel", and the
/// `StatusText` extraction in the very commit that shipped them made that 1,363
/// — a number falsified by its own change, inside a string an operator reads.
/// The magnitude is carried by naming the work; the measured count is in the
/// ledger with its date.
///
/// BOTH HELD BYTE FOR BYTE against the vectors, so these and the Go-side
/// declaration of what a second core says cannot drift.
pub const DEPLOY_NOT_CARRIED: &str =
    "this core parses the arguments but does not carry the Chrome work — \
     tunnel.DeployWithOptions enables Chrome's IWA developer mode (Local State in `temp`, \
     Secure Preferences with a recomputed MAC in `real`), installs an Isolated Web App and \
     LAUNCHES THE BROWSER. Run it from a peer that has it (--via).";

/// What this core answers for `deploy`, naming `deploy`'s OWN work.
///
/// THE OLD WORDING WAS TRUE OF TWO MODES OF THREE and silent about the loudest
/// step (review B-M10). It said "edits Chrome's Secure Preferences", which is
/// `real`'s path; in `temp` the reference calls `EnableIWADevMode`, which edits
/// `Local State` in a throwaway profile (`pkg/tunnel/chrome.go:74`). And
/// NEITHER refusal mentioned that `DeployWithOptions` ends in
/// `LaunchChromeWithIWA` — it STARTS A BROWSER, which is the most consequential
/// thing an operator is not getting and the one with the largest footprint on
/// the host. A refusal that undersells the work makes `--via` look optional.
/// What this core answers for `revert`, naming `revert`'s OWN work.
pub const REVERT_NOT_CARRIED: &str =
    "this core parses the arguments but does not carry the Chrome work — \
     tunnel.RevertProfile restores Preferences and Secure Preferences from their backups and \
     removes them. Run it from a peer that has it (--via).";

/// Chrome's candidate locations on darwin, tried in order and before `$PATH`.
///
/// DATA, COMPILED EVERYWHERE, so a Linux host can verify the darwin row — the
/// same rule `persist`'s catalogues follow. ON THIS PLATFORM the host half is
/// an existence check and nothing more, which is what the reference does for
/// the bundles too; the LINUX table's check is `exec.LookPath`, i.e. existence
/// plus the mode bits plus not-a-directory. Said per table rather than once,
/// because the single sentence was wrong about one of the three (review B-M7).
pub const DARWIN_CHROME: &[&str] = &[
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "/Applications/Google Chrome Canary.app/Contents/MacOS/Google Chrome Canary",
    "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
];

/// The `$PATH` names tried on every non-Windows platform.
pub const PATH_CHROME: &[&str] = &[
    "google-chrome",
    "google-chrome-stable",
    "chromium-browser",
    "chromium",
];

/// Chrome's candidate locations on Windows, written with the variable names
/// rather than expanded: the expansion is the host's answer and this table is
/// the same on every host.
pub const WINDOWS_CHROME: &[&str] = &[
    r"%PROGRAMFILES%\Google\Chrome\Application\chrome.exe",
    r"%PROGRAMFILES(X86)%\Google\Chrome\Application\chrome.exe",
    r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe",
];

/// Where Chrome keeps its user data, per platform, unexpanded.
pub const USER_DATA_DIRS: &[(&str, &str)] = &[
    ("windows", r"%LOCALAPPDATA%\Google\Chrome\User Data"),
    ("darwin", "$HOME/Library/Application Support/Google/Chrome"),
    ("linux", "$HOME/.config/google-chrome"),
];

/// The profile install modes, and the one an absent token means.
pub const PROFILE_MODE_DEFAULT: &str = "auto";

/// What `revert` answers when it succeeds — carried for the contract even
/// though this core refuses the work, so the two sides cannot drift on it the
/// day it is ported.
pub const REVERT_REPLY: &str = "Profile reverted from backups";

/// Everything `applyTunnelOpts` can set.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct InstallOptions {
    pub mode: String,
    pub profile_name: String,
    pub seed: Vec<u8>,
    pub device_id: String,
    pub backup_ext: String,
    pub force: bool,
}

/// Go's `strconv.IsPrint` for a byte read as a rune.
///
/// THE RANGE IS MEASURED, not recalled: 0x20..=0x7E and 0xA1..=0xFF are
/// printable, with 0xAD — the soft hyphen — the one hole inside the upper range,
/// and 0xA0 (no-break space) excluded. That is exactly the 67 bytes Go gives no
/// quoted character to, counted over all 256 on 2026-11-28.
fn go_is_print_latin1(b: u8) -> bool {
    matches!(b, 0x20..=0x7E) || (matches!(b, 0xA1..=0xFF) && b != 0xAD)
}

/// Go's `hex.DecodeString`, including which fault it names when there are two.
///
/// MEASURED 2026-11-27, and the order is the half a port gets wrong: Go scans
/// PAIRS left to right, so an invalid byte inside a pair is reported even when
/// the input is also of odd length. `"0aZ"` is both, and Go says
/// `invalid byte: U+005A 'Z'`; `"0a0"` is only odd, and Go says
/// `odd length hex string`. A port that checked the length first would name the
/// wrong fault.
///
/// AND IT IS A RULE OVER BYTES, NOT CHARS. `"ä"` is two bytes and Go reports
/// `U+00C3 'Ã'` — byte 0xC3 read as a rune. So the scan is over bytes and the
/// message formats the byte, not the character it came from.
pub fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    hex_decode_bytes(s.as_bytes())
}

/// The same rule over raw bytes.
///
/// EXPORTED BECAUSE THE RULE CANNOT BE TESTED THROUGH A `&str`. Go's answer
/// depends on the BYTE, and three quarters of the bytes that matter are not
/// valid UTF-8 — so a test that went through a string would measure Rust's
/// lossy conversion rather than this function.
///
/// # The PARTIAL OUTPUT is dropped, and the reference returns it
///
/// `hex.DecodeString` returns `(dst[:i], err)` and
/// `base64.StdEncoding.DecodeString` returns `(dbuf[:n], err)` — the bytes
/// decoded BEFORE the fault, alongside the fault. A `Result` cannot carry both,
/// and this signature keeps the error.
///
/// NOT CHANGED, and the reason is the callers (review B-M13). Every caller on
/// BOTH sides discards it: Go's `applyTunnelOpts` does
/// `b, err := hex.DecodeString(val); if err != nil { return … }`, and this
/// crate's `seed=` and payload arms do the same. A signature that returned the
/// prefix would be a shape no caller uses, which is the dead surface this
/// branch spent a week removing from `fs_handshake`. It is written down here
/// rather than left to be rediscovered, because the day something DOES want
/// the prefix — a resumable transfer, a salvage path — this is the place that
/// has to change, and the reference already has the value to hand.
pub fn hex_decode_bytes(src: &[u8]) -> Result<Vec<u8>, String> {
    fn bad(b: u8) -> String {
        // Go's InvalidByteError renders with `%#U`, and fmt appends ` 'c'` ONLY
        // when `strconv.IsPrint` says the rune is printable. The first version
        // here appended it unconditionally, with a comment claiming `%q` — a
        // verb Go does not use. MEASURED over all 256 bytes on 2026-11-28:
        // exactly 67 get no character, and they are 0x00-0x1F, 0x7F, 0x80-0xA0
        // and 0xAD. Appending it anyway both differs from a Go peer and injects
        // a raw control byte into console output.
        if go_is_print_latin1(b) {
            format!(
                "encoding/hex: invalid byte: U+{:04X} '{}'",
                b as u32, b as char
            )
        } else {
            format!("encoding/hex: invalid byte: U+{:04X}", b as u32)
        }
    }
    fn val(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }

    let mut out = Vec::with_capacity(src.len() / 2);
    let mut i = 0;
    while i + 1 < src.len() {
        let hi = match val(src[i]) {
            Some(v) => v,
            None => return Err(bad(src[i])),
        };
        let lo = match val(src[i + 1]) {
            Some(v) => v,
            None => return Err(bad(src[i + 1])),
        };
        out.push(hi << 4 | lo);
        i += 2;
    }
    if src.len() % 2 == 1 {
        // The trailing byte: invalid wins over the length, as measured.
        let last = src[src.len() - 1];
        if val(last).is_none() {
            return Err(bad(last));
        }
        return Err("encoding/hex: odd length hex string".to_string());
    }
    Ok(out)
}

/// Go's `base64.StdEncoding.DecodeString`, error offsets and all.
///
/// FOUR ERROR POSITIONS, NOT TWO. The first version of this had two and a
/// comment saying the offset rule "matters as much as the refusal" — and a
/// review on 2026-11-28 measured three reachable disagreements with Go, all of
/// them padding faults, none of them covered by the rows this file pinned.
///
/// MEASURED AGAINST GO, 2026-11-28 and again 2026-12-08:
///
/// | input         | offset | why                                          |
/// |---------------|--------|----------------------------------------------|
/// | `"!!!!"`      | 0      | the offending byte, where it sits             |
/// | `"a!bc"`      | 1      | likewise                                      |
/// | `"AAA"`       | 0      | incomplete quantum: `si - j`, here 3 - 3      |
/// | `"A"`         | 0      | likewise, 1 - 1                               |
/// | `"AA="`       | 3      | one pad then the END: `len(src)`              |
/// | `"AA=x"`      | 2      | non-pad at the second pad: `si - 1`           |
/// | `"ab=c"`      | 2      | the same rule, different letters              |
/// | `"AA==AA"`    | 4      | data after a closed quantum, where it starts  |
/// | `"=AAA"`      | 0      | padding may not open a quantum                |
/// | `"A==="`      | 1      | nor sit second                                |
/// | `"A=AA"`      | 1      | even with data after it                       |
///
/// THE NEWLINE ROWS, which the table above did not have and which the sentence
/// above it called "the whole table" anyway. `\n` and `\r` are skipped
/// EVERYWHERE, and skipping them MOVES the offsets — nine of the thirty-three
/// inputs a review swept disagreed, because the happy path had been ported and
/// the two offset rules had not:
///
/// | input         | offset | the rule it pins                             |
/// |---------------|--------|----------------------------------------------|
/// | `"AA\n"`      | 1      | `si - j`: 3 - 2. `qstart` would say 0         |
/// | `"A\n"`       | 1      | 2 - 1                                         |
/// | `"AA\r"`      | 1      | `\r` counts the same as `\n`                  |
/// | `"AAA\n"`     | 1      | 4 - 3                                         |
/// | `"AA\n\n"`    | 2      | 4 - 2: every skipped byte moves it             |
/// | `"A\n\nB"`    | 2      | 4 - 2, with the skips in the middle            |
/// | `"AA\n\n\n"`  | 3      | 5 - 2                                          |
/// | `"AA=\nx"`    | 3      | `si - 1`: the byte BEFORE the offender, which |
/// |               |        | is the skipped `\n` and not the first pad      |
/// | `"\nAAA"`     | 1      | 4 - 3, with the skip before the quantum       |
/// | `"\n\nA"`     | 2      | 3 - 1                                          |
/// | `"AA=\n"`     | 4      | pad-then-end is still `len(src)`              |
/// | `"AA==\n"`    | ok     | a trailing newline after a closed quantum     |
/// | `"AA==\nAA"`  | 5      | data after it, at the first non-newline byte  |
///
/// Unreachable through [`verb`], which splits on whitespace first — but this is
/// `pub` and calls itself Go's decoder, so the next caller inherits whatever is
/// here. The completeness claim is the part that made it worse than the bug: a
/// reader had no reason to re-measure.
pub fn base64_decode(s: &str) -> Result<Vec<u8>, String> {
    fn err(at: usize) -> String {
        format!("illegal base64 data at input byte {at}")
    }
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }

    let src = s.as_bytes();
    // The next byte that is not a newline, with where it sits.
    let next = |mut at: usize| -> Option<(usize, u8)> {
        while at < src.len() {
            if src[at] != b'\n' && src[at] != b'\r' {
                return Some((at, src[at]));
            }
            at += 1;
        }
        None
    };

    let mut out = Vec::new();
    let mut i = 0usize;
    loop {
        let qstart = match next(i) {
            Some((p, _)) => p,
            // A run of newlines at the end is a clean finish.
            None => return Ok(out),
        };

        let mut q = [0u8; 4];
        let mut at = qstart;
        let mut j = 0usize;
        let mut pad_at: Option<usize> = None;

        while j < 4 {
            let (pos, b) = match next(at) {
                Some(p) => p,
                None => {
                    // ONE PAD AND THEN THE END reports len(src). A quantum that
                    // simply ran out reports `si - j` — the scan position minus
                    // the bytes it collected — which is Go's own
                    // `CorruptInputError(si - j)` and NOT the quantum's start.
                    //
                    // The two agree only when nothing was skipped inside the
                    // quantum. MEASURED 2026-12-08: `"AAA\n"` is byte 1 in Go
                    // and `qstart` is 0; `"AA\n\n\n"` is byte 3. Review B-I2.
                    return Err(err(if pad_at.is_some() {
                        src.len()
                    } else {
                        src.len() - j
                    }));
                }
            };
            if b == b'=' {
                if j < 2 {
                    // Padding may neither open a quantum nor sit second.
                    return Err(err(pos));
                }
                if pad_at.is_none() {
                    pad_at = Some(pos);
                }
                q[j] = 0;
                j += 1;
                at = pos + 1;
                continue;
            }
            if pad_at.is_some() {
                // A non-pad where the second pad belongs: Go names `si - 1`,
                // THE BYTE BEFORE THE OFFENDER — which equals the first pad
                // only when nothing was skipped between them.
                //
                // MEASURED 2026-12-08: `"AA=x"` is byte 2 and the first pad is
                // also 2, so the old rule looked right; `"AA=\nx"` is byte 3
                // in Go and the first pad is still 2. Review B-I2.
                //
                // `pos` is at least 2 here, because `pad_at` is only set once
                // `j >= 2`, so the subtraction cannot underflow.
                return Err(err(pos - 1));
            }
            match val(b) {
                Some(v) => q[j] = v,
                None => return Err(err(pos)),
            }
            j += 1;
            at = pos + 1;
        }

        let pads = if pad_at.is_some() {
            // How many of the four slots were padding.
            let mut n = 0;
            let mut k = qstart;
            let mut seen = 0;
            while seen < 4 {
                if let Some((pos, b)) = next(k) {
                    if b == b'=' {
                        n += 1;
                    }
                    k = pos + 1;
                    seen += 1;
                } else {
                    break;
                }
            }
            n
        } else {
            0
        };

        let n =
            u32::from(q[0]) << 18 | u32::from(q[1]) << 12 | u32::from(q[2]) << 6 | u32::from(q[3]);
        out.push((n >> 16) as u8);
        if pads < 2 {
            out.push((n >> 8) as u8);
        }
        if pads < 1 {
            out.push(n as u8);
        }

        i = at;
        if pads > 0 {
            // A padded quantum ends the input; anything after is named where it
            // starts.
            if let Some((pos, _)) = next(i) {
                return Err(err(pos));
            }
            return Ok(out);
        }
    }
}

/// Go's `ParseProfileMode`: case-SENSITIVE, with the three legal names in the
/// refusal.
pub fn parse_profile_mode(s: &str) -> Result<String, String> {
    match s {
        "" => Ok(PROFILE_MODE_DEFAULT.to_string()),
        "temp" | "real" | "auto" => Ok(s.to_string()),
        other => Err(format!(
            "invalid profile mode {} (want temp|real|auto)",
            crate::go_quote::quote_str(other)
        )),
    }
}

/// Go's `applyTunnelOpts`: five keys, and nothing else accepted.
///
/// AN UNKNOWN KEY IS REFUSED, NOT IGNORED, which is the half worth stating: a
/// silently dropped option is an install configured differently from what the
/// operator typed, and they would have no way to tell.
pub fn apply_opts(opts: &mut InstallOptions, tokens: &[&str]) -> Result<(), String> {
    for tok in tokens {
        let (key, val) = match tok.split_once('=') {
            Some(kv) => kv,
            None => {
                return Err(format!(
                    "bad option {} (want key=value)",
                    crate::go_quote::quote_str(tok)
                ))
            }
        };
        match key {
            "profile" => opts.profile_name = val.to_string(),
            "seed" => {
                opts.seed = hex_decode(val).map_err(|e| format!("seed must be hex: {e}"))?;
            }
            "sid" => opts.device_id = val.to_string(),
            "backupext" => opts.backup_ext = val.to_string(),
            // FORCE HAS ITS OWN TRUTHINESS: "1", or "true" in any case, and
            // nothing else. "yes" is false here, and a port that accepted it
            // would force an install the operator did not ask to force.
            "force" => opts.force = val == "1" || val.eq_ignore_ascii_case("true"),
            other => {
                return Err(format!(
                    "unknown option {}",
                    crate::go_quote::quote_str(other)
                ))
            }
        }
    }
    Ok(())
}

/// What `tunnel status` prints, from answers rather than from the host.
///
/// AN EMPTY `chrome_path` MEANS NOT FOUND, and that arm returns the whole answer
/// with NO trailing newline while the normal path writes three lines each ending
/// in one. The asymmetry is in the reference and is kept deliberately: a port
/// that tidied it would change what an operator reads.
pub fn status_text(chrome_path: &str, running: bool, user_data_dir: &str) -> String {
    if chrome_path.is_empty() {
        return "Chrome: not found".to_string();
    }
    let mut s = String::new();
    let _ = writeln!(s, "Chrome: {chrome_path}");
    s.push_str(if running {
        "Chrome: running\n"
    } else {
        "Chrome: not running\n"
    });
    if user_data_dir.is_empty() {
        s.push_str("User data: not found\n");
    } else {
        let _ = writeln!(s, "User data: {user_data_dir}");
    }
    s
}

/// This host's Chrome user-data directory, unexpanded row and all.
///
/// THE TABLE IS SHARED WITH THE OTHER PLATFORMS and only the expansion is host
/// code, which is what lets `tests/tunnel.rs` check all three rows from one
/// machine.
fn user_data_row() -> &'static str {
    let here = crate::persist::goos();
    for (goos, path) in USER_DATA_DIRS {
        if *goos == here {
            return path;
        }
    }
    // The default arm: every platform that is not windows or darwin.
    //
    // FOUND BY NAME, NOT BY INDEX. It was `USER_DATA_DIRS[2].1`, and nothing
    // pinned index 2 as the linux row: the tests match rows by `goos` and pin
    // the row COUNT, so reordering the table (and the JSON with it) would keep
    // every test green while this arm started returning the Windows or darwin
    // path. On FreeBSD or any future target that is a user-data path belonging
    // to a different operating system. Found by review 2026-11-28.
    USER_DATA_DIRS
        .iter()
        .find(|(g, _)| *g == "linux")
        .map(|(_, p)| *p)
        .expect("the user-data table has no linux row, which is the default arm")
}

/// Expands every variable the two path tables use.
///
/// IT KNEW TWO OF FOUR, which a review on 2026-11-28 found: `%PROGRAMFILES%`
/// and `%PROGRAMFILES(X86)%` were never substituted, so two of the three Windows
/// Chrome candidates could not match any path and `tunnel status` on a Windows
/// host reported `Chrome: not found` with Chrome installed in its default
/// place. `status` is the one verb this core answers, so it was the one verb
/// that could be wrong.
///
/// THE LONGER NAME IS REPLACED FIRST, or `%PROGRAMFILES(X86)%` would have its
/// prefix eaten and leave `(X86)%` behind.
/// `expand`, reachable from a test.
///
/// A WRAPPER RATHER THAN MAKING `expand` PUBLIC: the expansion is this module's
/// own business, and the only thing outside it needs is to check that no table
/// row survives it with a variable still in it.
pub fn expand_for_test(path: &str) -> String {
    expand(path)
}

/// This host's Chrome user-data directory, or the reference's own refusal.
///
/// THE ERROR IS GO'S, TWO LAYERS OF IT: `FindChromeUserDataDir` reports
/// `Chrome user data not found at <path>` and the `revert` arm wraps that in
/// `Chrome user data dir: `. Both halves are pinned in the vectors
/// (`user_data_not_found`, `user_data_dir_error_prefix`), because this is the
/// answer an operator gets from `revert` on any machine without Chrome — which
/// is most machines a core lands on.
///
/// `exists()` STANDS IN FOR `os.Stat`: Go treats ANY stat error as absent, and
/// so does this — including a permission error, which both then report as "not
/// found". Same answer from both peers, which matters more here than being
/// right about why.
fn user_data_dir() -> Result<String, String> {
    let p = expand(user_data_row());
    if !p.is_empty() && std::path::Path::new(&p).exists() {
        return Ok(p);
    }
    Err(format!(
        "Chrome user data dir: Chrome user data not found at {p}"
    ))
}

/// `$HOME` JOINS THE WAY `filepath.Join` JOINS, which a string replace does not.
///
/// `FindChromeUserDataDir` does `home, _ := os.UserHomeDir()` — DISCARDING the
/// error — and then `filepath.Join(home, "Library", …)`. Two consequences this
/// function used to get wrong, both MEASURED against Go on 2026-12-08:
///
/// | `HOME`  | reference                                  | this used to give |
/// |---------|--------------------------------------------|-------------------|
/// | unset   | `Library/Application Support/Google/Chrome` | `/Library/…`      |
/// | `/`     | `/Library/Application Support/Google/Chrome` | `//Library/…`     |
///
/// `filepath.Join` DROPS an empty element, so with no home the reference's path
/// is CWD-RELATIVE; a replace leaves the separator behind and makes it ABSOLUTE.
/// And on macOS `/Library/Application Support/Google/Chrome` is a real
/// system-wide location, so a Chrome-managed Mac with no `HOME` had this core's
/// `tunnel status` reporting a path where a Go peer reports not found, and
/// `revert` passing its host gate where a Go peer refuses. Join also Cleans, so
/// `HOME=/` must collapse to one separator.
///
/// AND THE `USERPROFILE` FALLBACK IS GONE because it could only ever be wrong.
/// `os.UserHomeDir` reads `$HOME` on unix and `USERPROFILE` on windows, and
/// `USER_DATA_DIRS` has NO `$HOME` row for windows — the windows row is
/// `%LOCALAPPDATA%\…`. So `$HOME` is only ever expanded where the reference
/// never consults `USERPROFILE`, and consulting it here could only invent a home
/// Go would not have used. Review B-I3.
///
/// The cleaning is applied ONLY in the `$HOME` branch: it is Go's unix-rules
/// `filepath.Clean`, and the windows row carries backslashes.
fn expand(path: &str) -> String {
    // AN UNSET WINDOWS VARIABLE DROPS ITS SEPARATOR WITH IT, which is what
    // `filepath.Join` does and what a plain replace does not (review B-M14).
    // Go builds these three paths as
    // `filepath.Join(os.Getenv("PROGRAMFILES"), "Google", …)`
    // (`pkg/tunnel/chrome.go:42`), and Join DROPS an empty element — so with
    // the variable unset the reference's candidate is RELATIVE
    // (`Google\Chrome\Application\chrome.exe`) while a replace leaves the
    // backslash behind and makes it ROOT-RELATIVE (`\Google\…`). That is the
    // same defect B-I3 fixed for `$HOME`, in the three rows the same fix did
    // not touch; on Windows `\Google\Chrome\Application\chrome.exe` names a
    // real location on the current drive, so the two peers would disagree about
    // whether Chrome exists.
    //
    // THE LONGER NAME IS SUBSTITUTED FIRST, or `%PROGRAMFILES(X86)%` has its
    // prefix eaten and leaves `(X86)%` behind.
    //
    // NO WINDOWS `Clean` IS APPLIED, and that is stated rather than omitted:
    // `filepath.Join` cleans, and nothing in `WINDOWS_CHROME` or
    // `USER_DATA_DIRS` carries a `.` or `..` component for cleaning to change,
    // so the only reachable difference would come from a variable whose VALUE
    // carries one. The windows cleaner this crate owns lives in the dll proxy
    // family and is held to its own 26-row contract there; reaching into it
    // from here would put a second caller on a function whose vectors do not
    // cover this use. Named as a gap: no Windows host is reachable on this
    // branch, so neither behaviour can be measured.
    let out = windows_var(path, "PROGRAMFILES(X86)");
    let out = windows_var(&out, "PROGRAMFILES");
    let out = windows_var(&out, "LOCALAPPDATA");
    if !out.contains("$HOME") {
        return out;
    }
    let home = std::env::var("HOME").unwrap_or_default();
    if home.is_empty() {
        return out.replace("$HOME/", "").replace("$HOME", "");
    }
    crate::dylib_proxy::clean(&out.replace("$HOME", &home))
}

/// Substitute `%NAME%`, dropping the separator after it when it is unset.
///
/// See [`expand`]: `filepath.Join` drops an empty element, separator and all.
fn windows_var(path: &str, name: &str) -> String {
    let token = format!("%{name}%");
    if !path.contains(&token) {
        return path.to_string();
    }
    let value = std::env::var(name).unwrap_or_default();
    if value.is_empty() {
        // Both separators, because an operator's own row may use either and
        // Windows accepts both.
        return path
            .replace(&format!("{token}\\"), "")
            .replace(&format!("{token}/"), "")
            .replace(&token, "");
    }
    path.replace(&token, &value)
}

/// `tunnel <verb> …`, with the arguments parsed before the work is refused.
pub fn verb(raw: &str) -> Result<String, String> {
    let parts: Vec<&str> = raw.split_whitespace().collect();
    if parts.is_empty() {
        return Err(USAGE_SHORT.to_string());
    }
    match parts[0] {
        "deploy" => {
            if parts.len() < 3 {
                return Err(USAGE_DEPLOY.to_string());
            }
            // Parsed in the reference's own order: the payload, then the
            // optional bare mode token, then the key=value options.
            base64_decode(parts[1]).map_err(|e| format!("decode .swbn data: {e}"))?;
            let mut opts = InstallOptions {
                mode: PROFILE_MODE_DEFAULT.to_string(),
                ..Default::default()
            };
            let mut rest = &parts[3..];
            if let Some(first) = rest.first() {
                if !first.contains('=') {
                    opts.mode = parse_profile_mode(first)?;
                    rest = &rest[1..];
                }
            }
            apply_opts(&mut opts, rest)?;
            Err(format!("tunnel deploy: {DEPLOY_NOT_CARRIED}"))
        }
        "revert" => {
            // THE HOST READ COMES FIRST HERE, unlike `deploy` — the reference's
            // order, not a tidier one. `revert colour=blue` on a host without
            // Chrome must answer about the user data, because that is what a Go
            // peer answers. See `verb_order` in the vectors.
            let _udd = user_data_dir()?;
            let mut opts = InstallOptions::default();
            apply_opts(&mut opts, &parts[1..])?;
            Err(format!("tunnel revert: {REVERT_NOT_CARRIED}"))
        }
        // THE THREE HOST READS, IN THE REFERENCE'S ORDER AND WITH ITS EARLY
        // RETURN. See `status_in_order`: the probes are arguments so the order
        // and the early return can be checked on a host that HAS Chrome
        // installed, which is where they are written.
        "status" => Ok(status_in_order(
            find_chrome,
            || user_data_dir().unwrap_or_default(),
            chrome_is_running,
        )),
        other => Err(format!(
            "unknown subcommand: {other} (use: deploy, revert, status)"
        )),
    }
}

/// `status`'s three host reads, in the reference's order and with its early
/// return, over the probes as arguments.
///
/// # Why the probes are parameters
///
/// So the ORDER and the EARLY RETURN can be checked on any host. On darwin
/// `find_chrome` tries the app bundles before `$PATH`, so a developer machine
/// with Chrome installed — this one has it, measured 2026-12-08 — cannot be
/// made to answer "not found" at all, and the branch that matters most would be
/// untestable where it is written. Counted rather than asserted in a comment,
/// which is the shape `persist_apply`'s `occupancy_from_systemctl_cat` already
/// uses for its fallback stat.
///
/// # The reference, step for step
///
/// `pkg/tunnel/deploy.go:153`:
///
/// ```text
/// chromePath, err := FindChrome()
/// if err != nil { return StatusText("", false, "") }
/// userDataDir, uerr := FindChromeUserDataDir()
/// if uerr != nil { userDataDir = "" }
/// return StatusText(chromePath, IsChromeRunning(), userDataDir)
/// ```
///
/// TWO THINGS THE PORT HAD WRONG, both found by review 2026-11-30:
///
///   - IT RAN ALL THREE PROBES UNCONDITIONALLY (B-M9). `chrome_is_running`
///     SPAWNS `pgrep -x chrome` or `tasklist`, which is a process-creation
///     event an EDR records — on exactly the hosts where the answer is
///     "Chrome: not found" and no probe can change it. A Go peer makes no such
///     event. For an implant that is the whole difference.
///   - THE ORDER WAS BACKWARDS (B-M1, in the vectors rather than here):
///     `userDataDir` is computed on its own line BEFORE `IsChromeRunning()` is
///     evaluated as StatusText's second argument, so Go reads the user-data
///     directory first. `verb_order`'s `status` row said the opposite and had
///     since the StatusText extraction; the row is corrected and this function
///     is what it describes.
fn status_in_order(
    find_chrome: impl FnOnce() -> String,
    user_data: impl FnOnce() -> String,
    running: impl FnOnce() -> bool,
) -> String {
    let chrome = find_chrome();
    if chrome.is_empty() {
        return status_text("", false, "");
    }
    let dir = user_data();
    let is_running = running();
    status_text(&chrome, is_running, &dir)
}

/// [`status_in_order`], reachable from a test.
///
/// The probes are closures so a test can COUNT them; see that function on why
/// the host cannot answer this question on a Mac with Chrome installed.
pub fn status_in_order_for_test(
    find_chrome: impl FnOnce() -> String,
    user_data: impl FnOnce() -> String,
    running: impl FnOnce() -> bool,
) -> String {
    status_in_order(find_chrome, user_data, running)
}

/// Whether a path is something `exec.LookPath` would hand back.
///
/// EXISTENCE IS NOT ENOUGH, and that was the defect: this scan used
/// `Path::exists()` while Go uses `exec.LookPath`, which requires the
/// EXECUTABLE MODE BITS and rejects DIRECTORIES. MEASURED against Go
/// 2026-11-30: with a directory named `chromium` on `PATH`, LookPath says not
/// found; with a mode-0644 file named `chromium`, LookPath says not found; only
/// mode 0755 is found. So a directory or an unrunnable file anywhere on `PATH`
/// made this core report it as Chrome's path — `tunnel status` naming a binary
/// that cannot be run, while a Go peer on the same host said not found.
/// Found by review 2026-11-28.
///
/// OFF UNIX there are no mode bits to ask about, so the check falls back to
/// "exists and is a file", which is what the Windows arm of the reference does
/// with `os.Stat`.
fn is_executable_file(p: &std::path::Path) -> bool {
    let Ok(md) = std::fs::metadata(p) else {
        return false;
    };
    if !md.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        // ANY of the three execute bits, which is what LookPath accepts:
        // mode 0100 is enough. Measured 2026-11-30.
        md.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        // No mode bits to ask about; "exists and is a file" is what the
        // reference's Windows arm gets from os.Stat too.
        true
    }
}

/// Whether Chrome is running, by the probe the reference uses.
///
/// `pgrep -x chrome` OFF WINDOWS AND `tasklist` ON IT, which is what
/// `pkg/tunnel/chrome.go` does — not a cheaper guess. A failure to run the
/// probe answers `false`, which is the only honest arm when the question could
/// not be asked: the alternative is a positive claim with nothing behind it.
///
/// NOTE, carried from the reference rather than fixed here: on macOS the process
/// is `Google Chrome`, so `pgrep -x chrome` never matches there. That is Go's
/// own gap and this port reproduces it deliberately — a Rust peer answering
/// differently from a Go peer on the same host would be the worse of the two
/// defects.
fn chrome_is_running() -> bool {
    let argv = chrome_running_argv();
    match std::process::Command::new(argv[0])
        .args(&argv[1..])
        .output()
    {
        Ok(out) => chrome_running_verdict(
            crate::persist::goos(),
            out.status.success(),
            &String::from_utf8_lossy(&out.stdout),
        ),
        // The probe could not be run at all; Go's `exec.Command(...).Output()`
        // returns an error here too and answers false.
        Err(_) => false,
    }
}

/// What the reference concludes from the probe's exit status and its stdout.
///
/// # A non-zero exit is `false` on BOTH arms, and the Windows one was not
///
/// Review B-M8. Go reaches this probe through `exec.Command(...).Output()`,
/// which returns an ERROR on a non-zero exit, so `if err != nil { return false }`
/// covers it. Rust's `.output()` returns `Ok` with a failed status, so the
/// Windows arm was parsing the stdout of a `tasklist` that had FAILED where a
/// Go peer answered false.
///
/// # Why it is a function of three values
///
/// So the Windows rule can be checked from a Mac. The decision is the whole
/// divergence and it needs no process to make — the same reason
/// `status_in_order` takes its probes as arguments, and the same reason
/// `persist::render_probes_for` takes its platform as one.
pub fn chrome_running_verdict(goos: &str, exited_zero: bool, stdout: &str) -> bool {
    if !exited_zero {
        return false;
    }
    if goos == "windows" {
        // Go: `strings.Contains(string(out), "chrome.exe")`.
        return stdout.contains("chrome.exe");
    }
    // Go: `err == nil && len(out) > 0`.
    !stdout.is_empty()
}

/// The argv the reference runs for this probe, per platform.
///
/// `/NH` WAS MISSING on the Windows arm (review B-M8). `pkg/tunnel/chrome.go`
/// passes it, and the header row `tasklist` prints without it is
/// locale-dependent text that this check greps — so the port was grepping
/// strictly more output than the reference, for a substring the header happens
/// not to contain today. The argv is carried in `tunnel-vectors.json` as
/// `chrome_running_probe` now, taken from the reference's own map, because
/// nothing on either side carried it and a Mac could see neither mistake.
///
/// WINDOWS BEHAVIOUR IS UNVERIFIED: no Windows host is reachable on this
/// branch, so what is held is the argv and the status rule.
fn chrome_running_argv() -> &'static [&'static str] {
    chrome_running_argv_for(crate::persist::goos())
}

/// [`chrome_running_argv`] with the platform as an ARGUMENT.
///
/// The split `persist::render_probes_for` already argues for, in the same
/// words: it exists so the platform name is not the one thing a test cannot
/// vary. Without it the Windows row of `chrome_running_probe` could only be
/// checked on Windows, which on this branch's hosts means never. The two
/// spellings live here ONCE — a second copy for the test would be the
/// duplication the vectors exist to remove.
pub fn chrome_running_argv_for(goos: &str) -> &'static [&'static str] {
    if goos == "windows" {
        &["tasklist", "/FI", "IMAGENAME eq chrome.exe", "/NH"]
    } else {
        &["pgrep", "-x", "chrome"]
    }
}

/// `is_executable_file`, reachable from a test.
///
/// THE UNIT RATHER THAN THE SEARCH, and that is deliberate: on darwin
/// `find_chrome` tries the app bundles BEFORE `$PATH`, so on a Mac with Chrome
/// installed a PATH-level test answers with the bundle and measures nothing
/// about the scan. The rule Go's `exec.LookPath` applies is what the port got
/// wrong, so the rule is what a test should ask about.
pub fn is_executable_file_for_test(p: &std::path::Path) -> bool {
    is_executable_file(p)
}

/// Chrome's path on this host, or empty.
fn find_chrome() -> String {
    if crate::persist::goos() == "darwin" {
        for p in DARWIN_CHROME {
            if std::path::Path::new(p).exists() {
                return (*p).to_string();
            }
        }
    }
    if crate::persist::goos() != "windows" {
        if let Ok(path) = std::env::var("PATH") {
            for name in PATH_CHROME {
                for dir in path.split(':') {
                    // An EMPTY element: Go's LookPath maps it to "." and then
                    // REFUSES the result — measured 2026-11-30, it returns the
                    // relative name together with "cannot run executable found
                    // relative to current directory". So Go yields no usable
                    // path for an empty element either, and skipping it gives
                    // the same answer an operator sees.
                    if dir.is_empty() {
                        continue;
                    }
                    let c = std::path::Path::new(dir).join(name);
                    if is_executable_file(&c) {
                        return c.to_string_lossy().into_owned();
                    }
                }
            }
        }
        return String::new();
    }
    for p in WINDOWS_CHROME {
        let e = expand(p);
        if !e.is_empty() && std::path::Path::new(&e).exists() {
            return e;
        }
    }
    String::new()
}
