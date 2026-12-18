//! The shared `persist apply` layer: argument parsing, the two injection
//! refusals, the renderers, and the two locator inverses that decide whether a
//! `revert` may touch a path at all.
//!
//! The contract is `core-rs/testdata/persist-apply-vectors.json`, a
//! byte-identical copy of `pkg/command/testdata/persist-apply-vectors.json`; a
//! Go test compares the two.
//!
//! # The two refusal sets differ on purpose
//!
//! This is the single most important thing in the file.
//!
//! - [`UNIT_FIELD_REFUSED`] is `"\$%`, because `ExecStart=` wraps the payload in
//!   DOUBLE quotes, inside which systemd still performs quoted-string escaping,
//!   environment substitution and specifier expansion.
//! - [`PROFILE_LINE_REFUSED`] is `'` ALONE, because the profile line wraps the
//!   payload in SINGLE quotes, inside which a POSIX shell interprets nothing at
//!   all except the quote character itself.
//!
//! A port that reused the unit set for the profile would refuse characters that
//! cannot do anything there. A port that reused the PROFILE set for the unit
//! would UNDER-refuse and allow a real injection — `$` alone is enough. They
//! are one shared constant away from each other.
//!
//! # Everything here is pure
//!
//! No filesystem beyond reading `$HOME`, no shell, no systemctl — so every
//! function is compiled and checked on every platform, including the Windows
//! rows no host on this branch can run.
//!
//! # The registry carries the stand-ins, not yet the native implementations
//!
//! Every family whose mechanism is real on SOME platform is registered on every
//! platform, standing in for itself where it cannot run — so a lookup answers
//! `dylib-proxy requires darwin, running on linux` rather than
//! `no such executor`, which would say this binary has never heard of the word.
//!
//! The families whose mechanism is real on THIS platform are still absent and
//! answer `no such executor`, which understates what this core will do rather
//! than overstating it.
//!
//! # IT IS REACHABLE FROM THE MESH, and this comment used to say it was not
//!
//! "`persist` is not wired into the dispatch at all, so none of this is
//! reachable from the mesh" was TRUE when it was written (`e760c86e`,
//! 2026-11-20) and FALSE three days and twenty-one commits later, when
//! `537293c3` wired it: `commands.rs` dispatches `"persist"` to
//! [`crate::persist::persist`], which routes `apply` straight to [`apply_verb`].
//! Nobody updated the sentence, so the understatement kept an excuse it no
//! longer had — the wrong reason protecting the gap better than no reason
//! would have.
//!
//! WHAT AN OPERATOR ACTUALLY GETS, measured on darwin/arm64 2026-11-26:
//!
//! ```text
//! persist apply --exec=systemd-unit     → systemd-unit requires linux, running on darwin
//! persist apply --exec=dll-proxy        → dll-proxy requires windows, running on darwin
//! persist apply --exec=shell-profile    → no such executor "shell-profile"
//! persist apply --exec=vscode-extension → no such executor "vscode-extension"
//! ```
//!
//! `no such executor "<key>"` IS GO'S OWN SENTENCE — `unregistered_reply` in
//! `persist-registry-vectors.json` — for a key NEITHER core has. Two of the four
//! lines above use it for a key the Go core HAS: the words are the reference's,
//! the situation is not. For `shell-profile` that only diverges on linux, where
//! Go implements it; `vscode-extension` is native on all three platforms, so it
//! diverges everywhere.
//!
//! THE CATALOGUE AND THE EXECUTOR THEREFORE DISAGREE INSIDE ONE BINARY:
//! [`crate::persist::probe_all`] lists `vscode-extension-<goos>` with a risk
//! level and a detection hint on every platform, and `apply` says it has never
//! heard of the word. Naming the gap instead would mint a sentence with no Go
//! twin, which is a decision and not a cleanup — recorded here rather than
//! taken silently.

use std::collections::BTreeMap;

use crate::persistwire::{self as pw, Artefact};

// ── Argument parsing ────────────────────────────────────────────────────────

/// Every `--name=value` pair, in a sorted map.
///
/// ONLY THE `=` FORM IS ACCEPTED, because a bare `--name value` would be
/// ambiguous once a value may itself start with `--`, which a path or a
/// description legitimately may. The tokenizer honours quotes (shared with
/// `reident`, as Go shares its own), so a description can be prose and a payload
/// can be a path with a space in it.
///
/// A REPEATED KEY SILENTLY TAKES THE LAST VALUE, which is the map assignment's
/// behaviour rather than a decision — reproduced because a port using a
/// multimap would differ.
///
/// The map is sorted because Go prints one with sorted keys, and `persist scan`
/// echoes its rejected params back through that formatting.
pub fn parse_kv_flags(raw: &str) -> Result<BTreeMap<String, String>, String> {
    let toks = crate::beacon::split_args(raw)?;
    let mut out = BTreeMap::new();
    for t in toks {
        if !t.starts_with("--") {
            return Err(format!(
                "unexpected argument {} (want --flag=value)",
                crate::go_quote::quote_str(&t)
            ));
        }
        let Some(eq) = t.find('=') else {
            return Err(format!(
                "flag {} needs a value (want --flag=value)",
                crate::go_quote::quote_str(&t)
            ));
        };
        out.insert(t[2..eq].to_string(), t[eq + 1..].to_string());
    }
    Ok(out)
}

/// Go's `%v` on a `map[string]string`: `map[a:1 b:2]`, keys sorted.
///
/// Reproduced because `persist scan` echoes its rejected params back through it,
/// and an operator reads that line. `persist facts` echoes through the SAME one:
/// it had a second copy, and a `BTreeMap` is what makes the repeated-key answer
/// agree with Go's map rather than listing both.
pub(crate) fn go_map_format(m: &BTreeMap<String, String>) -> String {
    let body = m
        .iter()
        .map(|(k, v)| format!("{k}:{v}"))
        .collect::<Vec<_>>()
        .join(" ");
    format!("map[{body}]")
}

/// The executor key, and the remaining params with `exec` removed.
pub fn exec_key_and_params(raw: &str) -> Result<(String, BTreeMap<String, String>), String> {
    let mut flags = parse_kv_flags(raw)?;
    let key = flags.get("exec").cloned().unwrap_or_default();
    if key.is_empty() {
        return Err("--exec=<key> is required".into());
    }
    flags.remove("exec");
    Ok((key, flags))
}

/// The executor key and the artefact descriptor, both required.
///
/// THE EXEC KEY IS CHECKED FIRST, so a line missing both is told about the exec.
/// An empty value is as good as absent: `--exec=` is refused rather than
/// accepted as a family named `""`.
pub fn require_exec_and_artefact(
    flags: &BTreeMap<String, String>,
) -> Result<(String, String), String> {
    let key = flags.get("exec").cloned().unwrap_or_default();
    if key.is_empty() {
        return Err("--exec=<key> is required".into());
    }
    let artefact = flags.get("artefact").cloned().unwrap_or_default();
    if artefact.is_empty() {
        return Err("--artefact=<descriptor> is required".into());
    }
    Ok((key, artefact))
}

// ── The executor registry ───────────────────────────────────────────────────

/// What `probe-locator` answers.
///
/// THE TWO FACTS ARE INDEPENDENT and never collapsed into one: a mechanism can
/// be available at a name that is already taken, and overwriting something
/// already on the host and then deleting it during cleanup is the worst outcome
/// this tool can produce.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocateResult {
    pub feasible: bool,
    pub occupied: bool,
    pub reason: String,
}

/// What an apply produced: the artefacts it created, AND the error if it did not
/// finish.
///
/// BOTH, NEVER ONE OR THE OTHER — which `Result` cannot express and which the
/// reference deliberately does. Go's `apply(params) (persistwire.Artefacts,
/// error)` returns a non-nil value WITH a non-nil error (rulings R28/R29/R30),
/// and this port flattened it into `Result<Vec<Artefact>, String>`. The
/// forced choice lost the partial result at every point where it mattered:
/// `apply_verb` had no fold at all, `persist_linux` dropped `arts` on all three
/// of its post-write failures while the comment above them claimed they carried
/// it, and the two proxy families worked around the signature by hand-writing
/// `\nartefact: …` — colon-space, where [`pw::ARTEFACT_LINE_PREFIX`] is
/// `artefact=`, so `parse_artefact_line` skipped it and the descriptor was
/// UNREADABLE.
///
/// WHAT THAT COST, in the words of `controller/persist.go`'s own comment on the
/// console's only recovery path: "Returning (nil, err) here for a partial
/// success would make that artefact — on a customer's host, under a randomised
/// name nobody can guess — unremovable for good." For the two slot families the
/// genuine system library has already been renamed aside at that point.
#[derive(Debug, Default)]
pub struct Applied {
    /// Everything this apply really wrote, whether it finished or not.
    pub artefacts: Vec<Artefact>,
    /// Why it did not finish, if it did not.
    pub error: Option<String>,
}

impl Applied {
    /// A finished apply.
    pub fn done(artefacts: Vec<Artefact>) -> Applied {
        Applied {
            artefacts,
            error: None,
        }
    }

    /// A refusal that wrote NOTHING — the ordinary error case.
    pub fn refused(error: impl Into<String>) -> Applied {
        Applied {
            artefacts: Vec::new(),
            error: Some(error.into()),
        }
    }

    /// A failure AFTER something real was written. The artefacts travel with it.
    pub fn partial(artefacts: Vec<Artefact>, error: impl Into<String>) -> Applied {
        Applied {
            artefacts,
            error: Some(error.into()),
        }
    }

    /// The artefacts, asserting the apply finished.
    ///
    /// NAMED FOR WHAT IT ASSERTS, not borrowed from `Result`: the whole reason
    /// [`Applied`] exists is that an apply can produce BOTH halves, so a test
    /// helper called `expect` would invite exactly the one-sided reading that
    /// cost this port its partial results.
    pub fn expect_done(self, msg: &str) -> Vec<Artefact> {
        assert!(
            self.error.is_none(),
            "{msg}: expected a finished apply, got the error {:?}",
            self.error
        );
        self.artefacts
    }

    /// The error, asserting there was one. Says nothing about the artefacts —
    /// a test that cares about those must look at them.
    pub fn expect_error(self, msg: &str) -> String {
        match self.error {
            Some(e) => e,
            None => panic!(
                "{msg}: expected a failure, got {} artefact(s)",
                self.artefacts.len()
            ),
        }
    }
}

impl Swept {
    /// The hits, asserting the sweep looked everywhere it meant to.
    pub fn expect_clean(self, msg: &str) -> Vec<pw::ScanHit> {
        assert!(
            self.problems.is_empty(),
            "{msg}: expected a clean sweep, got the problems {:?}",
            self.problems
        );
        self.hits
    }

    /// The problems joined as one string, asserting there was at least one.
    pub fn expect_problem(self, msg: &str) -> String {
        assert!(
            !self.problems.is_empty(),
            "{msg}: expected a problem, got {} hit(s) and none",
            self.hits.len()
        );
        self.problems.join("; ")
    }
}

/// What a sweep found: hits AND problems, together.
///
/// R48, in the reference's own words: "a partially failed sweep must not lose
/// what it found — hits and problems travel together, never one at the cost of
/// the other." The same `Result` flattening lost opposite halves in opposite
/// directions here — `persist_linux` threw the hits away and `dylib_family`
/// threw the problems away — so one host answered an error with no locators and
/// another read a partial sweep as complete.
#[derive(Debug, Default)]
pub struct Swept {
    /// Every locator the sweep did find.
    pub hits: Vec<pw::ScanHit>,
    /// Everything it could not look at, one reason each.
    pub problems: Vec<String>,
}

impl Swept {
    /// A sweep that looked everywhere it meant to.
    pub fn clean(hits: Vec<pw::ScanHit>) -> Swept {
        Swept {
            hits,
            problems: Vec::new(),
        }
    }
}

/// One persistence mechanism this binary can drive.
pub trait ExecFamily: Send + Sync {
    /// Install. Returns what it wrote and, if it failed, why — see [`Applied`]
    /// for why those are not alternatives.
    fn apply(&self, params: &BTreeMap<String, String>) -> Applied;
    fn revert(&self, arts: &[Artefact]) -> Result<(), String>;
    /// Unknown is a REAL ANSWER, not an error: a probe that could not look must
    /// not be read as "it is gone".
    fn verify(&self, arts: &[Artefact]) -> Result<pw::Verdict, String>;
    fn locate(&self, params: &BTreeMap<String, String>) -> Result<LocateResult, String>;
    /// Sweep for locators this family would have created. See [`Swept`].
    fn scan(&self) -> Swept;
    /// What this family's apply WRITES — the console's only way to know before
    /// an install runs.
    fn artefact_kind(&self) -> pw::Kind;
}

/// Every family this build carries. See [`families_registered`], which is where
/// the matrix lives — this is the name the verbs look through.
pub fn families() -> Vec<(&'static str, &'static dyn ExecFamily)> {
    families_registered()
}

fn lookup_exec_family(key: &str) -> Result<&'static dyn ExecFamily, String> {
    families()
        .into_iter()
        .find(|(k, _)| *k == key)
        .map(|(_, f)| f)
        .ok_or_else(|| format!("no such executor {}", crate::go_quote::quote_str(key)))
}

/// A family's own declaration of what its apply writes.
///
/// `None` for an UNREGISTERED key — never collapsed into either kind, both of
/// which are real answers a real family gave. An unregistered key gave none.
pub fn family_artefact_kind(key: &str) -> Option<pw::Kind> {
    families()
        .into_iter()
        .find(|(k, _)| *k == key)
        .map(|(_, f)| f.artefact_kind())
}

// ── The five verbs ──────────────────────────────────────────────────────────

/// `persist apply --exec=<key> [--param=value …]`
///
/// The descriptor is the LAST output line, prefixed `artefact=`, so a caller
/// that reads only the final line still gets it.
///
/// WHEN apply FAILS AFTER WRITING SOMETHING REAL it returns the artefact
/// alongside the error, folded into the error TEXT using the same renderer the
/// success body uses — one renderer for both shapes, so they cannot disagree
/// about what that line looks like. Discarding it would leave an artefact
/// nothing will ever remove.
pub fn apply_verb(raw: &str) -> Result<String, String> {
    let (key, params) = exec_key_and_params(raw).map_err(|e| format!("persist apply: {e}"))?;
    let fam = lookup_exec_family(&key).map_err(|e| format!("persist apply: {e}"))?;
    let out = fam.apply(&params);
    match (out.error, out.artefacts.is_empty()) {
        // Failed after writing something real: the descriptor is folded into
        // the error TEXT with the same renderer the success body uses, which is
        // what `controller`'s `ParseArtefactLine(err.Error())` recovers. Go does
        // exactly this at the same layer (pkg/command/persist_apply.go:200).
        (Some(e), false) => Err(format!(
            "persist apply {key}: {e}\n{}",
            pw::encode_artefact_line(&out.artefacts)
        )),
        (Some(e), true) => Err(format!("persist apply {key}: {e}")),
        (None, true) => Err(format!(
            "persist apply {key}: succeeded but produced no artefact; nothing for remove to act on"
        )),
        (None, false) => Ok(format!(
            "applied {key}\n{}",
            pw::encode_artefact_line(&out.artefacts)
        )),
    }
}

/// `persist revert --exec=<key> --artefact=<descriptor>`
///
/// THE FAMILY IS LOOKED UP BEFORE THE DESCRIPTOR IS DECODED, so an unknown
/// family is reported as such rather than as a bad descriptor.
pub fn revert_verb(raw: &str) -> Result<String, String> {
    let flags = parse_kv_flags(raw).map_err(|e| format!("persist revert: {e}"))?;
    let (key, art_str) =
        require_exec_and_artefact(&flags).map_err(|e| format!("persist revert: {e}"))?;
    let fam = lookup_exec_family(&key).map_err(|e| format!("persist revert: {e}"))?;
    let arts = pw::decode_artefacts(&art_str).map_err(|e| format!("persist revert {key}: {e}"))?;
    fam.revert(&arts)
        .map_err(|e| format!("persist revert {key}: {e}"))?;
    Ok(pw::encode_reverted_reply(&key))
}

/// `persist verify --exec=<key> --artefact=<descriptor>`
pub fn verify_verb(raw: &str) -> Result<String, String> {
    let flags = parse_kv_flags(raw).map_err(|e| format!("persist verify: {e}"))?;
    let (key, art_str) =
        require_exec_and_artefact(&flags).map_err(|e| format!("persist verify: {e}"))?;
    let fam = lookup_exec_family(&key).map_err(|e| format!("persist verify: {e}"))?;
    let arts = pw::decode_artefacts(&art_str).map_err(|e| format!("persist verify {key}: {e}"))?;
    let verdict = fam
        .verify(&arts)
        .map_err(|e| format!("persist verify {key}: {e}"))?;
    Ok(pw::encode_verdict_reply(verdict))
}

/// `persist probe-locator --exec=<key> [--param=value …]`
pub fn probe_locator_verb(raw: &str) -> Result<String, String> {
    let (key, params) =
        exec_key_and_params(raw).map_err(|e| format!("persist probe-locator: {e}"))?;
    let fam = lookup_exec_family(&key).map_err(|e| format!("persist probe-locator: {e}"))?;
    let res = fam
        .locate(&params)
        .map_err(|e| format!("persist probe-locator {key}: {e}"))?;
    Ok(pw::encode_locate_reply(
        res.feasible,
        res.occupied,
        &res.reason,
    ))
}

/// `persist scan --exec=<key>`
///
/// TAKES NOTHING ELSE, and echoes the rejected params back so the operator sees
/// what was refused.
pub fn scan_verb(raw: &str) -> Result<String, String> {
    let (key, params) = exec_key_and_params(raw).map_err(|e| format!("persist scan: {e}"))?;
    if !params.is_empty() {
        return Err(format!(
            "persist scan: takes no params beyond --exec, got {}",
            go_map_format(&params)
        ));
    }
    let fam = lookup_exec_family(&key).map_err(|e| format!("persist scan: {e}"))?;
    let swept = fam.scan();
    if !swept.problems.is_empty() {
        let why = swept.problems.join("; ");
        if swept.hits.is_empty() {
            return Err(format!("persist scan {key}: {why}"));
        }
        // PROBLEMS AND HITS TOGETHER, which is R48 and is why `scan` returns
        // both: a sweep that could not read one directory and found a locator in
        // another must say so, or the operator reads a partial answer as
        // complete. Go folds them the same way, at the same layer
        // (pkg/command/persist_apply.go:312).
        return Err(format!(
            "persist scan {key}: {why}\n{}",
            pw::encode_scan_lines(&swept.hits)
        ));
    }
    if swept.hits.is_empty() {
        return Ok(pw::no_locators_found_reply(&key));
    }
    Ok(pw::encode_scan_lines(&swept.hits))
}

// ── The two injection refusals ──────────────────────────────────────────────

/// Refused in a systemd unit field.
///
/// `"` closes the quotes `ExecStart=` is wrapped in; `\` starts a systemd
/// quoted-string escape sequence, so a literal backslash is not literal once
/// inside them; `$` triggers `ExecStart=`'s own environment-variable
/// substitution; `%` triggers specifier expansion, and not only in `ExecStart=`
/// — `Description=` honours specifiers too.
pub const UNIT_FIELD_REFUSED: &str = "\"\\$%";

/// Refused in a shell profile line.
///
/// THE ONE CHARACTER THE SINGLE QUOTING DOES NOT NEUTRALISE. Inside single
/// quotes a POSIX shell interprets nothing — not `$`, not a backtick, not `\`,
/// `;`, `&`, `|`, `<`, `>`, `(` or `)` — so reusing the unit set here would
/// refuse characters that cannot do anything, and would still miss the one that
/// can: a literal `'` closes the quoting early, and whatever follows runs as
/// live shell syntax rather than being read as part of the path.
pub const PROFILE_LINE_REFUSED: &str = "'";

/// REFUSED RATHER THAN ESCAPED, which matches the console-side validator's own
/// rule: the same value needs different escaping in `ExecStart=` than in
/// `Description=`, so no single escape function is right for both, and a
/// silently altered value would render a unit that does not say what was asked
/// for.
pub fn refuse_unit_field_injection(field: &str, value: &str) -> Result<(), String> {
    refuse(field, value, UNIT_FIELD_REFUSED)
}

/// Control characters are refused here NOT because they would escape the single
/// quotes — an embedded newline stays inside them in POSIX shell syntax — but
/// because they would turn ONE managed line into two on disk, which breaks this
/// family's own bookkeeping: [`contains_shell_profile_line`] and
/// [`strip_shell_profile_line`] both assume the inserted text is exactly one
/// line, and idempotency and byte-exact undo both depend on it.
pub fn refuse_shell_profile_line_injection(field: &str, value: &str) -> Result<(), String> {
    refuse(field, value, PROFILE_LINE_REFUSED)
}

fn refuse(field: &str, value: &str, set: &str) -> Result<(), String> {
    for c in value.chars() {
        if crate::go_quote::is_control(c) || c == '\u{2028}' || c == '\u{2029}' || set.contains(c) {
            return Err(format!(
                "{field}: character {} is refused rather than escaped",
                crate::go_quote::quote_rune(c)
            ));
        }
    }
    Ok(())
}

// ── systemd unit: paths, markers, body ──────────────────────────────────────

pub const UNIT_SYSTEM_DIR: &str = "/etc/systemd/system";
pub const UNIT_USER_DIR_UNDER_HOME: &str = ".config/systemd/user";
pub const UNIT_SUFFIX: &str = ".service";

/// The plausible default `Description=` when none was given.
///
/// DELIBERATELY NOT RANDOM: a random string in a Description field is itself a
/// signature, and plausible PROSE is the point — which only a human can supply.
/// The residual is real and named in the paired detection rule's honest scope:
/// an operator who leaves it unset gets THIS sentence on every deployment, and
/// `^Description=background helper service [0-9a-f]{16}$` is one grep that finds
/// this tool's units wherever that is true.
pub const UNIT_DEFAULT_DESCRIPTION: &str = "background helper service";

/// Where a unit for `scope` and `name` would live.
///
/// `name` TRAVELS AS A BARE FILE-NAME COMPONENT. A path separator or `..` would
/// let it escape the directory, and this is the LAST place that can stop a
/// directly-invoked apply that bypassed the console's own validation.
///
/// An empty `home` with `scope=user` is REFUSED rather than defaulted:
/// expanding against an empty home would silently turn a user-scoped unit into
/// a root-scoped one, which is the bug the older `linuxUnitPath` had when it
/// fell back to `/root`.
pub fn systemd_unit_path(scope: &str, name: &str, home: &str) -> Result<String, String> {
    if name.is_empty() {
        return Err("systemd-unit needs a name".into());
    }
    if name.contains('/') || name.contains('\\') || name == "." || name == ".." {
        return Err(format!(
            "systemd-unit name {} is not a safe unit name",
            crate::go_quote::quote_str(name)
        ));
    }
    match scope {
        // CLEANED, because Go builds these with `filepath.Join` and Join is
        // documented to Clean its result (pkg/command/persist_apply.go:364,376).
        // A raw `format!` with `HOME=/` or `/root/` produced `//.config/...` or
        // a doubled separator, and then a descriptor a GO rascal wrote could not
        // be reverted by a Rust one: scope_and_name_from_unit_path compared the
        // locator's directory against the uncleaned form and refused.
        //
        // `dylib_proxy::clean` is the unix-rules cleaner, and it is the one
        // measured EXACT against `filepath.Clean` on darwin over 36 paths with
        // zero divergences — the same instrument the Windows port was built
        // with. It is not darwin-gated; only the family that uses it is.
        "system" => Ok(crate::dylib_proxy::clean(&format!(
            "{UNIT_SYSTEM_DIR}/{name}{UNIT_SUFFIX}"
        ))),
        "user" => {
            if home.is_empty() {
                return Err("systemd-unit scope=user needs $HOME set, and refuses to guess".into());
            }
            Ok(crate::dylib_proxy::clean(&format!(
                "{home}/{UNIT_USER_DIR_UNDER_HOME}/{name}{UNIT_SUFFIX}"
            )))
        }
        other => Err(format!(
            "systemd-unit scope must be \"user\" or \"system\", got {}",
            crate::go_quote::quote_str(other)
        )),
    }
}

/// Go's `\s` character class, which is the ASCII set and NOT Unicode whitespace.
///
/// MEASURED, and the reason the three patterns in this module are hand-rolled
/// rather than regexes: Go's RE2 `\s` is `[\t\n\f\r ]` and EXCLUDES the vertical
/// tab (0x0B). Rust's `regex` crate uses Unicode whitespace, which includes it
/// and the non-breaking and ideographic spaces too — so a regex port would
/// extract a marker where Go extracts nothing.
fn is_go_space(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\u{000c}' | '\r' | ' ')
}

/// Append the marker to a description as a BARE token.
///
/// An earlier `[marker:xxxx]` form was itself a fixed cross-engagement,
/// cross-deployment string — one grep that finds this tool's artefacts anywhere,
/// independent of the hex value inside it. A bare token at the end of an
/// otherwise ordinary sentence carries the same information without being a grep
/// target on its own.
pub fn with_marker_tag(description: &str, marker: &str) -> String {
    let description = if description.is_empty() {
        UNIT_DEFAULT_DESCRIPTION
    } else {
        description
    };
    if marker.is_empty() {
        return description.to_string();
    }
    format!("{description} {marker}")
}

/// [`with_marker_tag`]'s inverse.
///
/// A 16-character LOWERCASE hex token at end-of-string, preceded by start or by
/// one of Go's five whitespace characters. Anchored to the end so a human
/// description that happens to CONTAIN sixteen hex characters in the middle is
/// never misread, and lowercase-only so an upper-case marker would be appended
/// and then never found again — an asymmetry the vectors record.
pub fn extract_marker(description: &str) -> String {
    let chars: Vec<char> = description.chars().collect();
    if chars.len() < 16 {
        return String::new();
    }
    let start = chars.len() - 16;
    if !chars[start..]
        .iter()
        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    {
        return String::new();
    }
    if start > 0 && !is_go_space(chars[start - 1]) {
        return String::new();
    }
    chars[start..].iter().collect()
}

/// Read the `Description=` value out of a unit body, so `scan` can report what
/// apply wrote without re-parsing the whole INI-like format.
pub fn unit_description(body: &str) -> String {
    for line in body.split('\n') {
        // Go's (?m)^Description=(.*)$ — `.` excludes \n, and a trailing \r is
        // part of the capture because `$` matches before the \n only.
        if let Some(rest) = line.strip_prefix("Description=") {
            return rest.to_string();
        }
    }
    String::new()
}

/// Render a `.service` unit body.
///
/// THE PAYLOAD IS WRAPPED IN DOUBLE QUOTES UNCONDITIONALLY, regardless of
/// validation, and that is a second line of defence rather than spacing
/// support: systemd treats `-`, `@`, `+`, `!` and `:` as `ExecStart=` PREFIX
/// characters when they are the very first byte of the field —
/// ignore-exit-status, argv[0] override, run with full privileges — and the
/// console-side validator does not constrain a leading one in a path value. The
/// quote makes the byte systemd reads right after `ExecStart=` always our own
/// `"`, never the payload's, so a payload of `-/opt/x` is read as a literal
/// path and never as "ignore this unit's exit status".
///
/// Pure: no validation of its own. Callers run
/// [`refuse_unit_field_injection`] on payload, description and marker first.
pub fn systemd_unit_content(payload: &str, description: &str, marker: &str) -> String {
    let desc = with_marker_tag(description, marker);
    format!(
        "[Unit]\n\
         Description={desc}\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart=\"{payload}\"\n\
         Restart=always\n\
         RestartSec=30\n\
         \n\
         [Install]\n\
         WantedBy=default.target\n"
    )
}

/// [`systemd_unit_path`]'s inverse: the one place `revert` decides whether a
/// locator is something an apply could actually have produced.
///
/// THE SUFFIX IS CHECKED FIRST and has its own message, so a file in the right
/// directory with the wrong extension is told about the extension — the thing
/// the operator can fix.
///
/// Then the locator's DIRECTORY is compared against the two exact absolute
/// directories [`systemd_unit_path`] can produce — never a prefix or substring
/// match — so a path nested below one of them, or merely sharing its leading
/// characters, is refused. Revert must never delete something this family did
/// not create; a forged locator from a directly-invoked `persist revert` is
/// exactly the input this guards against.
///
/// With an empty `home` the user comparison is SKIPPED rather than erroring,
/// which is an asymmetry with [`shell_profile_from_path`] and is the reference's.
pub fn scope_and_name_from_unit_path(
    locator: &str,
    home: &str,
) -> Result<(String, String), String> {
    // SPLIT WITH THE SAME RULES GO USES, not with `rsplit_once('/')`. Go takes
    // `filepath.Dir`/`filepath.Base`, both of which Clean, so it accepts
    // `/etc/systemd/system//x.service`, `..././x.service` and
    // `.../sub/../x.service` — and a trailing separator, where `Base` strips it
    // and this used to leave `name` empty and report the WRONG refusal ("not a
    // .service unit path" instead of "not a location this family would have
    // created"). The practical cost was that a locator a Go rascal wrote could
    // not always be reverted by a Rust one.
    let dir = crate::dylib_proxy::dir_of(locator);
    let base = crate::dylib_proxy::base_of(locator);
    let name = base.strip_suffix(UNIT_SUFFIX).unwrap_or("");
    if name.is_empty() {
        return Err(format!("{locator}: not a .service unit path"));
    }
    if dir == UNIT_SYSTEM_DIR {
        return Ok(("system".into(), name.into()));
    }
    if !home.is_empty()
        && dir == crate::dylib_proxy::clean(&format!("{home}/{UNIT_USER_DIR_UNDER_HOME}"))
    {
        return Ok(("user".into(), name.into()));
    }
    Err(format!(
        "{locator}: not a systemd-unit location this family would have created \
         (expected {UNIT_SYSTEM_DIR} or $HOME/.config/systemd/user)"
    ))
}

/// Name what is in the way, when something is.
///
/// The operator has to see WHAT occupies the name, because overwriting something
/// already on the host and then deleting it during cleanup is the worst outcome
/// this tool can produce.
pub fn with_occupied_locator(occupied: bool, locator: &str, reason: &str) -> String {
    if !occupied {
        return reason.to_string();
    }
    format!("{reason}; occupied by {locator}")
}

// ── shell profile: paths, line, bookkeeping ─────────────────────────────────

/// Where a shell-profile artefact for `profile` would live.
///
/// ONLY `bashrc` AND `zshrc`. `profile-d` is refused BY NAME: `/etc/profile.d/x.sh`
/// is a brand-new file in a root-owned directory — a discrete artefact, not the
/// slot this family produces. The catalogue dropped it for that reason, and the
/// refusal stays here independently, because `persist apply` is directly
/// invocable and must not assume the catalogue ran first.
pub fn shell_profile_path(profile: &str, home: &str) -> Result<String, String> {
    if home.is_empty() {
        return Err("shell-profile needs $HOME set, and refuses to guess".into());
    }
    match profile {
        // Cleaned for systemd_unit_path's reason: Go's `filepath.Join(home,
        // ".bashrc")` Cleans, and `HOME=/` otherwise yields `//.bashrc`.
        "bashrc" => Ok(crate::dylib_proxy::clean(&format!("{home}/.bashrc"))),
        "zshrc" => Ok(crate::dylib_proxy::clean(&format!("{home}/.zshrc"))),
        other => Err(format!(
            "shell-profile profile must be \"bashrc\" or \"zshrc\", got {}",
            crate::go_quote::quote_str(other)
        )),
    }
}

/// [`shell_profile_path`]'s inverse.
///
/// AN EXACT MATCH AGAINST THE WHOLE PATH, never a prefix or substring check. A
/// unit name is one component inside a known directory, so that family's
/// invariant is "which directory, exactly"; a shell profile has no such
/// sub-structure to nest anything under, so "exactly" here means the entire
/// path byte for byte — `$HOME/.bashrc2` and `$HOME/.bashrc/evil` must be
/// refused as readily as a path under someone else's home.
///
/// AND IT CLEANS, BECAUSE ITS BUILDER CLEANS. It did not, and that was the
/// defect: [`shell_profile_path`] builds with `clean` — the comment four lines
/// above it says so, "for `systemd_unit_path`'s reason" — while this compared
/// the RAW `format!`. Go uses `filepath.Join` on both sides
/// (`pkg/command/persist_apply.go:614` and `:642`), so the pair round-trips
/// there.
///
/// MEASURED by review 2026-11-30, with these three bodies in a standalone
/// program:
///
/// | `$HOME`     | apply wrote        | revert / verify        |
/// |-------------|--------------------|------------------------|
/// | `/home/op`  | `/home/op/.bashrc` | ok                     |
/// | `/`         | `/.bashrc`         | **REFUSED**            |
/// | `/root/`    | `/root/.bashrc`    | **REFUSED**            |
/// | `/root/.`   | `/root/.bashrc`    | **REFUSED**            |
///
/// `shell-profile` is one of the two native families this core registers on
/// Linux, and `HOME=/` is called "ordinary in a container, and in a systemd
/// unit with `User=`" by a comment in this very file. So `apply` appended the
/// line and `revert` answered *"not a shell-profile location this family would
/// have created"* about a path it had just written — and a locator a GO rascal
/// wrote could not be reverted by a Rust peer either, which is the whole
/// premise of the port.
///
/// WHY NO VECTOR SAW IT: every `profile_paths` row uses `/home/op`, and
/// `with_scratch_home` hands out a `tempfile::tempdir()`, which is always
/// already clean. The identical defect was found and fixed for the UNIT path —
/// `a_unit_path_is_cleaned_and_its_inverse_accepts_what_go_accepts` drives
/// `["/", "/root/", "/root/."]` — and not carried across to this pair.
pub fn shell_profile_from_path(locator: &str, home: &str) -> Result<String, String> {
    if home.is_empty() {
        return Err("shell-profile needs $HOME set, and refuses to guess".into());
    }
    if locator == crate::dylib_proxy::clean(&format!("{home}/.bashrc")) {
        return Ok("bashrc".into());
    }
    if locator == crate::dylib_proxy::clean(&format!("{home}/.zshrc")) {
        return Ok("zshrc".into());
    }
    Err(format!(
        "{locator}: not a shell-profile location this family would have created \
         (expected $HOME/.bashrc or $HOME/.zshrc)"
    ))
}

/// The one line this family ever inserts.
///
/// The payload is wrapped in SINGLE quotes unconditionally — the same
/// relationship [`systemd_unit_content`]'s unconditional `ExecStart="%s"` has to
/// its own refusal set — and it is what keeps a payload containing a space one
/// shell word instead of two. The trailing `&` backgrounds it, so a login shell
/// is not left blocked waiting for the payload to exit.
///
/// The marker, when present, is a bare `#` comment holding ONLY the token: bash
/// treats everything after `#` to end-of-line as inert text, so the marker never
/// needs — and must never receive — the quoting the payload gets, and `scan` can
/// recover it by shape alone without touching the quoted part at all.
pub fn shell_profile_line(payload: &str, marker: &str) -> String {
    let mut line = format!("'{payload}' &");
    if !marker.is_empty() {
        line.push_str(&format!(" # {marker}"));
    }
    line
}

/// [`shell_profile_line`]'s inverse for the marker half.
///
/// Hand-rolled for the same reason [`extract_marker`] is: Go's `\s` is ASCII.
/// The shape is `#`, Go-whitespace, 16 lowercase hex, Go-whitespace,
/// end-of-line.
pub fn extract_shell_profile_marker(line: &str) -> String {
    let chars: Vec<char> = line.chars().collect();
    // Walk back over trailing whitespace, then sixteen hex digits, then
    // whitespace, and require a '#'.
    let mut i = chars.len();
    while i > 0 && is_go_space(chars[i - 1]) {
        i -= 1;
    }
    if i < 16 {
        return String::new();
    }
    let tok_start = i - 16;
    if !chars[tok_start..i]
        .iter()
        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    {
        return String::new();
    }
    let mut j = tok_start;
    while j > 0 && is_go_space(chars[j - 1]) {
        j -= 1;
    }
    if j == 0 || chars[j - 1] != '#' {
        return String::new();
    }
    chars[tok_start..i].iter().collect()
}

/// Is `line` present as a WHOLE line in `content`?
pub fn contains_shell_profile_line(content: &[u8], line: &str) -> bool {
    String::from_utf8_lossy(content)
        .split('\n')
        .any(|l| l == line)
}

/// Add `line` as a new trailing line.
///
/// EXACTLY ONE SEPARATING NEWLINE, ALWAYS — even when the original is empty,
/// which leaves a leading blank line in a freshly created profile.
/// Cosmetically odd, harmless since a shell ignores blank lines, and the POINT:
/// a conditional rule ("only add a newline if one is not already there") cannot
/// be inverted from the result alone, because the result alone cannot say which
/// case produced it — and [`strip_shell_profile_line`] must invert this without
/// being told anything about the original's shape.
pub fn append_shell_profile_line(original: &[u8], line: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(original.len() + line.len() + 2);
    out.extend_from_slice(original);
    out.push(b'\n');
    out.extend_from_slice(line.as_bytes());
    out.push(b'\n');
    out
}

/// [`append_shell_profile_line`]'s inverse.
///
/// `None` when `current` does not have the exact shape the append would have
/// produced for SOME original — it does not end with `line\n`, or what remains
/// before it does not end with the separator the append always adds. Either is
/// "this file did not end in exactly what was installed", which revert and
/// apply's idempotency check both treat as "cannot safely tell what changed",
/// never as licence to guess.
pub fn strip_shell_profile_line(current: &[u8], line: &str) -> Option<Vec<u8>> {
    let suffix = format!("{line}\n").into_bytes();
    if !current.ends_with(&suffix) {
        return None;
    }
    let rest = &current[..current.len() - suffix.len()];
    // The append never produces a bare "line\n" with nothing before the
    // separator it always adds, so an empty rest means this file was not
    // produced by it.
    if rest.is_empty() || rest[rest.len() - 1] != b'\n' {
        return None;
    }
    Some(rest[..rest.len() - 1].to_vec())
}

/// sha256, hex-encoded, over a file's raw bytes.
///
/// Used ONLY to detect whether content changed, never to restore it — see
/// [`ShellProfilePrevious`] for why a hash is carried instead of a copy.
pub fn shell_profile_content_hash(b: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b);
    h.finalize().iter().map(|x| format!("{x:02x}")).collect()
}

/// What `Artefact.previous` encodes for this family — NEVER the file's actual
/// prior content.
///
/// Storing somebody's whole `.bashrc` would be both a privacy problem (it is
/// their file, with their content) and stale by the time revert runs, since they
/// may have edited it since the install. A hash lets revert VERIFY nothing else
/// changed without ever holding a copy of what did not change.
///
/// `existed` is kept DISTINCT from the hash: sha256 of nothing is the same value
/// whether the file was absent or present-but-empty, yet revert's two outcomes
/// for those differ — delete the file entirely, or write back an empty one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellProfilePrevious {
    pub existed: bool,
    pub hash: String,
    pub line: String,
}

/// A NUL is safe as the separator here specifically because neither field can
/// contain one: the hash is hex, and the line is built from values
/// [`refuse_shell_profile_line_injection`] has already refused every control
/// character in, NUL included.
pub const PROFILE_PREVIOUS_SEPARATOR: char = '\u{0}';

impl ShellProfilePrevious {
    pub fn encode(&self) -> String {
        let existed = if self.existed { "1" } else { "0" };
        format!(
            "{existed}{PROFILE_PREVIOUS_SEPARATOR}{}{PROFILE_PREVIOUS_SEPARATOR}{}",
            self.hash, self.line
        )
    }

    /// Strict about shape — exactly three parts — for the same reason the
    /// artefact decoder is: a descriptor that arrived half-understood must never
    /// be acted on as if it were fully understood.
    pub fn decode(s: &str) -> Result<Self, String> {
        let mut it = s.splitn(3, PROFILE_PREVIOUS_SEPARATOR);
        let (Some(existed), Some(hash), Some(line)) = (it.next(), it.next(), it.next()) else {
            return Err("shell-profile: previous value is not in the expected shape".into());
        };
        Ok(Self {
            existed: existed == "1",
            hash: hash.to_string(),
            line: line.to_string(),
        })
    }
}

// ── The off-platform stand-ins ──────────────────────────────────────────────
//
// The contract is `core-rs/testdata/persist-registry-vectors.json`.
//
// WHAT HAPPENS WHEN A LOOKUP MISSES IS NOT A DETAIL. `no such executor
// "dylib-proxy"` tells an operator this binary has never heard of the word;
// `dylib-proxy requires darwin, running on linux` tells them the mechanism
// exists and this host is the wrong one. Those lead to different next steps and
// only one of them is true — so every family whose mechanism is real SOMEWHERE
// is registered on every platform, standing in for itself where it cannot run.

/// A family on a platform whose mechanism it is not.
///
/// ONE IMPLEMENTATION for all five stand-ins, parameterised by the family's
/// name, the OS it needs and the kind it declares — because Go's three
/// stand-ins are the same eight methods three times over, and three copies of
/// "answer honestly" is three places for one of them to start guessing.
pub struct StandIn {
    /// The registry key, which for a slot variant is NOT the family name.
    pub key: &'static str,
    /// What the refusal message names — the FAMILY, shared by both of a
    /// mechanism's two keys, because Go's two keys share one struct.
    pub family: &'static str,
    /// The platform whose mechanism this is.
    pub requires: &'static str,
    /// What the real implementation's apply writes. Declared even here, because
    /// the console reads the kind BEFORE an install to decide whether
    /// reconfiguring may install before removing.
    pub kind: pw::Kind,
}

impl StandIn {
    /// `<family> requires <os>, running on <goos>`.
    ///
    /// `goos()` and not Rust's own platform name: on a Mac this must say
    /// `running on darwin`, which is what a Go rascal beside it says.
    fn unsupported(&self) -> String {
        self.unsupported_on(crate::persist::goos())
    }

    /// [`Self::unsupported`] with the platform as a PARAMETER rather than read
    /// from the build.
    ///
    /// IT EXISTS SO THE PLATFORM NAME IS NOT THE ONE THING A TEST CANNOT VARY —
    /// the same argument `persist::render_probes_for` makes, in the same words,
    /// for the same reason.
    ///
    /// `stub_answers` carries SIX rows, one per (family, platform) pair the
    /// matrix has a stand-in for, and the message is the only thing in them that
    /// depends on the platform. With the platform read from the build,
    /// `tests/persist_registry.rs` had to `continue` every row whose `on_goos`
    /// did not match, so TWO of the six were checked on a Mac, two on Linux and
    /// two on Windows — and this repo's hosts mean the Windows pair was checked
    /// never. Review A-I6, 2026-11-30.
    pub fn unsupported_on(&self, goos: &str) -> String {
        format!(
            "{} requires {}, running on {}",
            self.family, self.requires, goos
        )
    }
}

impl ExecFamily for StandIn {
    fn apply(&self, _params: &BTreeMap<String, String>) -> Applied {
        // Nothing was written, so nothing travels with the refusal.
        Applied::refused(self.unsupported())
    }

    fn revert(&self, _arts: &[Artefact]) -> Result<(), String> {
        Err(self.unsupported())
    }

    /// UNKNOWN, NOT AN ERROR. This host cannot look, and persistwire's
    /// three-state vocabulary exists precisely so that "could not look" is
    /// never read as "it is gone" — which would send an operator away believing
    /// a cleanup succeeded.
    fn verify(&self, _arts: &[Artefact]) -> Result<pw::Verdict, String> {
        Ok(pw::Verdict::Unknown)
    }

    /// AN ANSWER, NOT A FAILURE: infeasible, unoccupied, and the reason as
    /// prose. A console asking "could an install go here" gets a usable no.
    fn locate(&self, _params: &BTreeMap<String, String>) -> Result<LocateResult, String> {
        Ok(LocateResult {
            feasible: false,
            occupied: false,
            reason: self.unsupported(),
        })
    }

    /// NOTHING, AND NO ERROR — which the verb renders as `no <family> locators
    /// found`. The mechanism cannot exist here, so finding none is correct and
    /// complete rather than a failure to look.
    fn scan(&self) -> Swept {
        // NOT A PROBLEM, and that distinction is the whole point of the
        // stand-in: the mechanism does not exist on this platform, so there is
        // nowhere it could have been and nothing went wrong looking.
        Swept::default()
    }

    /// THE SAME KIND THE REAL IMPLEMENTATION WRITES, carried in the field
    /// rather than hardcoded, so the two proxy keys each answer their own truth
    /// even though neither can run apply here. The console reads the kind
    /// BEFORE an install, to decide whether reconfiguring may install before
    /// removing.
    fn artefact_kind(&self) -> pw::Kind {
        self.kind
    }
}

/// "Could a file be created here", under a name the executor families can
/// reach.
///
/// Exposed rather than duplicated: the probe layer and the executor layer must
/// not come to different answers about the same path — a `probe` that says a
/// location is feasible and an `apply` that then refuses it would send an
/// operator looking for a fault that is in the disagreement itself.
pub fn dir_creatable_pub(path: &str) -> bool {
    crate::persist::dir_creatable_for(std::path::Path::new(path))
}

/// Every stand-in, for EVERY platform, as DATA.
///
/// WHY THIS IS NOT cfg-GATED, where Go uses build tags. Go must gate its
/// stand-in FILES, because the file that would otherwise occupy that name holds
/// the real implementation and calls platform APIs. A stand-in calls nothing —
/// it formats a sentence and returns three fixed answers — so there is nothing
/// to gate, and gating it anyway would mean each platform could only check its
/// own third of the matrix.
///
/// THAT IS NOT A HYPOTHETICAL. The first shape of this code did gate them, and
/// two mutations survived because of it: changing `dylib-proxy-slot`'s declared
/// kind, and never registering the dylib stand-ins at all, were both invisible
/// on a Mac — the code they touched was not compiled here. Same class as the
/// probe catalogues, which are data for the same reason.
///
/// The REGISTRY is still per-platform: [`families_registered`] filters this by
/// the running platform, which produces exactly the set Go's build tags
/// produce.
pub const STAND_INS: &[StandIn] = &[
    StandIn {
        key: "systemd-unit",
        family: "systemd-unit",
        requires: "linux",
        kind: pw::Kind::Discrete,
    },
    StandIn {
        key: "dylib-proxy",
        family: "dylib-proxy",
        requires: "darwin",
        kind: pw::Kind::Discrete,
    },
    StandIn {
        // THE KEY AND THE FAMILY NAME DIFFER, and the message carries the
        // FAMILY: Go's two proxy keys share one struct, so both report
        // "dylib-proxy requires darwin". A port that put the key in the message
        // would say "dylib-proxy-slot requires darwin", which no Go rascal says.
        key: "dylib-proxy-slot",
        family: "dylib-proxy",
        requires: "darwin",
        kind: pw::Kind::Slot,
    },
    StandIn {
        key: "dll-proxy",
        family: "dll-proxy",
        requires: "windows",
        kind: pw::Kind::Discrete,
    },
    StandIn {
        key: "dll-proxy-slot",
        family: "dll-proxy",
        requires: "windows",
        kind: pw::Kind::Slot,
    },
];

/// Every family this build carries, sorted by key.
///
/// A family is registered exactly when its mechanism is NOT this platform's —
/// which is the same set Go's `//go:build !<goos>` tags produce, decided at run
/// time instead of compile time so the matrix above stays checkable everywhere.
///
/// `shell-profile` IS THE ONE FAMILY WITH NO STAND-IN, and deliberately: its two
/// catalogue techniques are both Linux-only, so there is no platform on which an
/// operator can be sent to it. It is the one family where `no such executor` is
/// the honest answer.
///
/// THE NATIVE IMPLEMENTATIONS ARE NOT ALL HERE. On each platform some families
/// whose mechanism IS real there are still absent, so they answer
/// `no such executor` — which understates what this core will do rather than
/// overstating it.
///
/// AND IT IS REACHABLE: this said `persist` is not wired into the dispatch at
/// all, which stopped being true at `537293c3`. See the module doc for the
/// measured answers and what they cost.
pub fn families_registered() -> Vec<(&'static str, &'static dyn ExecFamily)> {
    families_registered_for(crate::persist::goos())
}

/// [`families_registered`] with the platform as a PARAMETER.
///
/// The companion of [`StandIn::unsupported_on`], and for the same reason: a
/// conformance row that names a platform can only be replayed on that platform
/// while the platform is read from the build. Review A-I6.
pub fn families_registered_for(here: &str) -> Vec<(&'static str, &'static dyn ExecFamily)> {
    let mut out: Vec<(&'static str, &'static dyn ExecFamily)> = STAND_INS
        .iter()
        .filter(|s| s.requires != here)
        .map(|s| (s.key, s as &'static dyn ExecFamily))
        .collect();
    // THE TWO NATIVE LINUX FAMILIES, registered only where their mechanisms
    // are real — the same set Go's build tags produce. They are COMPILED on
    // every platform, because nothing in them needs a Linux API, which is what
    // lets this Mac exercise their orchestration against a scratch $HOME.
    //
    // `shell-profile` has no stand-in, so off Linux it is simply absent and
    // `no such executor` is the honest answer: its two catalogue techniques are
    // both Linux-only, and there is no platform on which an operator can be
    // sent to it.
    if here == "linux" {
        out.push(("systemd-unit", &crate::persist_linux::SYSTEMD_UNIT));
        out.push(("shell-profile", &crate::persist_linux::SHELL_PROFILE));
    }
    // THE TWO DARWIN PROXY FAMILIES. Their orchestration is compiled
    // everywhere — it is std::fs plus the decisions already ported — but it is
    // only REGISTERED here, because `codesign` and the launchd directories are
    // real only on macOS and an apply refused for a missing codesign would be a
    // worse answer than a stand-in's honest "wrong platform".
    if here == "darwin" {
        out.push(("dylib-proxy", &crate::dylib_family::DYLIB_PROXY));
        out.push(("dylib-proxy-slot", &crate::dylib_family::DYLIB_PROXY_SLOT));
    }
    // THE TWO WINDOWS PROXY FAMILIES. Registered here even though their SCAN
    // reports a named gap rather than enumerating directories: apply, revert,
    // verify and locate all work, and a stand-in that refused everything would
    // be a worse answer than four working verbs and one honest gap.
    //
    // NOTHING ON THIS BRANCH HAS RUN THIS BRANCH. There is no Windows host, so
    // this registration is compiled and never reached — which is why the
    // decisions underneath it were lifted out and tested on the hosts that do
    // exist, rather than left behind a cfg.
    if here == "windows" {
        out.push(("dll-proxy", &crate::dll_family::DLL_PROXY));
        out.push(("dll-proxy-slot", &crate::dll_family::DLL_PROXY_SLOT));
    }
    out.sort_by_key(|(k, _)| *k);
    out
}

// ── The Linux families' pure decisions ──────────────────────────────────────
//
// The contract is `core-rs/testdata/persist-linuxfam-vectors.json`.
//
// `systemd-unit` and `shell-profile` are mostly I/O over the layer above: they
// stat, read, write and shell out. What is NOT I/O is the handful of DECISIONS
// those calls feed — and every one of them returns a plausible answer when it
// is wrong. Nothing crashes; an operator simply reads a verdict that is not
// true. Those live here, unconditional and checkable on every platform, for the
// same reason the probe catalogues and the stand-in matrix do.

/// The `--user`/`--system` flag systemctl needs to act on the right instance.
///
/// apply, revert and locate all derive it the same way, so they can never
/// disagree about which systemd they mean.
///
/// ANYTHING THAT IS NOT `user` IS SYSTEM, the empty string included. The callers
/// default the scope to `user` before they get here, so the fallthrough is
/// reachable only from a scope [`systemd_unit_path`] would already have refused.
pub fn systemctl_args_for_scope(scope: &str) -> &'static [&'static str] {
    if scope == "user" {
        &["--user"]
    } else {
        &["--system"]
    }
}

/// Fold what a verify saw across several artefacts into one answer.
///
/// PRESENT AND ABSENT TOGETHER IS UNKNOWN, not "mostly there". One install can
/// leave several artefacts, and a descriptor where some survived and some did
/// not has no honest single verdict — either one would tell the operator a
/// cleanup finished or never started.
///
/// Nothing seen at all reads as ABSENT, which is reachable only from an empty
/// loop; the callers refuse an empty descriptor before they get here.
pub fn combine_verdicts(saw_present: bool, saw_absent: bool) -> pw::Verdict {
    match (saw_present, saw_absent) {
        (true, true) => pw::Verdict::Unknown,
        (true, false) => pw::Verdict::Present,
        _ => pw::Verdict::Absent,
    }
}

/// The one stderr sentence that means "this name is free" rather than "I could
/// not ask".
///
/// ANCHORED TO THE EXACT SENTENCE FOR THIS NAME, trailing full stop included,
/// and not a loose `No files found for`. An unanchored check would accept a
/// stderr that merely carried the phrase — about a different unit, say — and
/// fall through to the stat fallback, which is the UNSAFE direction: a false
/// "occupied" costs the operator a rename, a false "free" means installing over
/// somebody else's unit and then deleting it during cleanup.
///
/// The anchoring moves the residual risk to the safe side. The only way it can
/// now be wrong is failing to recognise a genuine miss it should have — a name
/// systemd had to escape prints a different literal string than the one asked
/// for — and that falls through to "could not ask" and occupied.
///
/// It is a real coupling to another program's wording, stated rather than
/// hidden: if systemd rephrases it, every name reads as possibly occupied,
/// which is the right direction to fail in.
pub fn systemctl_no_such_unit(name: &str) -> String {
    format!("No files found for {name}.service.")
}

/// Read the outcome of `systemctl cat <name>.service` into the two facts
/// `probe-locator` reports.
///
/// THREE OUTCOMES, AND THE MIDDLE ONE IS THE POINT:
///
/// - IT SUCCEEDED: something answers to that name. The detail names the file,
///   taken from the first `# ` line systemctl prints above the unit body, or the
///   unit name itself when there is none.
/// - IT FAILED WITH ANYTHING ELSE: the search that would let anybody say the
///   name is free NEVER RAN, so occupancy is reported as TRUE with a reason
///   that says so. A bus that is unreachable is strictly LESS information than
///   a unit that is absent and must not be treated as more conclusive —
///   reporting it as a clean negative would silently degrade the collision
///   guard to a narrow own-path stat while telling the operator the broad
///   search ran and found the name free.
/// - IT FAILED WITH EXACTLY THAT SENTENCE: the name is free as far as systemd
///   is concerned, and the only remaining question is whether a file already
///   sits where this family would write.
pub fn occupancy_from_systemctl_cat(
    ok: bool,
    stdout: &str,
    stderr: &str,
    err_text: &str,
    name: &str,
    fallback: &str,
    // A PROBE, NOT AN ANSWER, because the stat it performs is an observable
    // artefact and only ONE of the four outcomes below needs it. Taken as a
    // bool, the caller stat'ed `/etc/systemd/system/<name>.service` on every
    // occupancy check — including the three where systemctl had already answered
    // definitively — which is one more filesystem access in an audit log, on
    // exactly the directory a detection rule watches. `FnOnce` says the rest:
    // it is consulted at most once, and often not at all.
    //
    // Go's side takes the same shape (`fallbackExists func() bool`), so the two
    // signatures still read as one contract.
    fallback_exists: impl FnOnce() -> bool,
) -> (bool, String) {
    if ok {
        for line in stdout.split('\n') {
            if let Some(p) = line.strip_prefix("# ") {
                return (true, format!("occupied by {}", p.trim()));
            }
        }
        return (true, format!("occupied by {name}.service"));
    }
    // COLLAPSED TO ONE LINE, measured rather than tidy: systemd's own "Failed
    // to connect to bus" failure prints TWICE — it retries once internally —
    // with a newline between the copies, and trimming only the ends would let
    // that interior newline reach a single-line locate reply.
    let flat = stderr.split_whitespace().collect::<Vec<_>>().join(" ");
    if !flat.contains(&systemctl_no_such_unit(name)) {
        let shown = if flat.is_empty() { err_text } else { &flat };
        return (
            true,
            format!(
                "could not determine occupancy, refusing conservatively (systemctl cat: {shown})"
            ),
        );
    }
    // THE ONLY PLACE THE STAT IS NEEDED, and therefore the only place it runs.
    if fallback_exists() {
        return (true, format!("occupied by {fallback}"));
    }
    (false, String::new())
}

/// Join a feasibility reason to an occupancy detail.
///
/// THE DETAIL IS NOT RUN THROUGH [`with_occupied_locator`], deliberately: that
/// function's generic `; occupied by X` would ASSERT a collision at the fallback
/// path even in the could-not-ask case, when the honest fact is that the search
/// which would let anybody say that never ran.
pub fn append_occupancy_detail(reason: &str, detail: &str) -> String {
    if detail.is_empty() {
        return reason.to_string();
    }
    format!("{reason}; {detail}")
}

/// The fallbacks every parameter has, because `persist apply` is directly
/// invocable and must not assume the console filled anything in.
///
/// THE SCOPE DEFAULTS TO `user`, not `system`: a bare invocation then installs
/// something that works rather than something that fails on privilege.
pub const SYSTEMD_SCOPE_DEFAULT: &str = "user";
/// And the profile to `bashrc`, not `zshrc` — a port that picked the other
/// would edit a different file for the same command.
pub const PROFILE_DEFAULT: &str = "bashrc";

/// `v`, or `def` when `v` is empty — the shape every "the console supplied
/// nothing" fallback takes.
pub fn non_empty<'a>(v: &'a str, def: &'a str) -> &'a str {
    if v.is_empty() {
        def
    } else {
        v
    }
}
