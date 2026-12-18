//! The two dylib-proxy families: the orchestration on top of
//! [`crate::dylib_proxy`]'s reading and decisions.
//!
//! # Why this is its own module, and compiled everywhere
//!
//! Go gates the whole family behind `//go:build darwin`, because the file that
//! would otherwise hold the name holds the off-platform stand-in. Nothing in
//! the ORCHESTRATION needs a macOS API, though — it is `std::fs` and the
//! decisions already ported — so it is compiled on every platform and only
//! REGISTERED on darwin. That is what lets the apply, revert and verify paths
//! be driven end to end against a scratch directory on any host, including the
//! lab, while the real registration stays where the mechanism is real.
//!
//! The two parts that DO need macOS stay where they are: `codesign`, which
//! reads the entitlement and the signature, and the launchd directories the
//! scan walks.
//!
//! # The two keys, and why they are opposite
//!
//! `dylib-proxy` installs where NOTHING exists: a missing `LC_LOAD_WEAK_DYLIB`
//! is skipped silently by dyld, so nothing at the position was ever required by
//! the host, and a planted file cannot crash something already tolerated as
//! absent. Its proxy must therefore NOT forward.
//!
//! `dylib-proxy-slot` REPLACES a library that is there, renaming the genuine one
//! aside — so its proxy MUST forward to the new name, or every symbol the host
//! resolves through it disappears.

use std::collections::BTreeMap;

use crate::dylib_proxy as dp;
use crate::persist_apply::{with_occupied_locator, Applied, ExecFamily, LocateResult, Swept};
use crate::persistwire::{self as pw, Artefact};

/// One of the two keys.
pub struct DylibProxyFamily {
    kind: pw::Kind,
}

// THERE IS NO `key` FIELD, AND THAT IS THE REFERENCE'S CHOICE RATHER THAN AN
// OVERSIGHT. The messages do not derive their prefix from the key: a parameter
// BOTH keys need says `dylib-proxy:` even under `dylib-proxy-slot`, and only
// the slot-specific ones say `dylib-proxy-slot:`. Measured against
// pkg/command/persist_apply_dylibproxy_darwin.go, where
// "dylib-proxy: position is required" is reached by both keys. A port that
// "improved" this by interpolating the key would change five operator-facing
// strings, so there is a test for it.

/// `dylib-proxy`: install where nothing exists.
pub static DYLIB_PROXY: DylibProxyFamily = DylibProxyFamily {
    kind: pw::Kind::Discrete,
};

/// `dylib-proxy-slot`: replace a library that is there.
pub static DYLIB_PROXY_SLOT: DylibProxyFamily = DylibProxyFamily {
    kind: pw::Kind::Slot,
};

// ── The staged library, read and judged ─────────────────────────────────────

/// Why the staged library must not be installed, and whether the answer is
/// about the library or about our ability to read it.
///
/// THE I/O ONLY, with every judgement in [`dp::library_problem_from`]. The split
/// is what lets the vectors carry combinations no file on any host happens to
/// have.
pub fn inspect_library(
    library: &str,
    host_binary: &str,
    payload: &str,
    backup: &str,
) -> (String, bool) {
    let raw = match std::fs::read(library) {
        Ok(r) => r,
        Err(e) => {
            return (
                format!("dylib-proxy: could not read the staged library {library}: {e}"),
                false,
            )
        }
    };

    // A FAT OR MALFORMED FILE HERE WAS NOT BUILT BY THE PIPELINE. pkg/proxylib
    // builds exactly one proxy for exactly one architecture, so anything else
    // is a silent load failure waiting to break the host program.
    //
    // THIS IS THE CONTAINER CHECK, AND NOTHING ELSE. `thin_cputype_of` is the
    // analogue of Go's `macho.NewFile`: it succeeds for MachO32/MachO64 and
    // refuses everything else, which is exactly the question this refusal is
    // worded for.
    let lib_cputype = match dp::thin_cputype_of(&raw) {
        Ok(c) => c,
        Err(e) => {
            return (
                format!(
                    "dylib-proxy: {library} is not a thin Mach-O this family can read ({e}) — \
                     pkg/proxylib builds exactly one proxy for exactly one architecture, so a \
                     fat or malformed file here was not built by that pipeline, and installing \
                     it would be a silent load failure that breaks the host program"
                ),
                false,
            )
        }
    };

    let host_machines = match dp::host_machines(host_binary) {
        Ok(m) => m,
        Err(e) => {
            return (
                format!(
                    "dylib-proxy: could not read host-binary {host_binary}'s own architecture, \
                     so whether {library} matches it could not be determined: {e}"
                ),
                false,
            )
        }
    };

    // AND THE RE-EXPORT DECODE IS ITS OWN REFUSAL, FOURTH AND LAST, which is
    // where the reference puts it.
    //
    // `facts_from_bytes` does TWO jobs — parse the container and walk the load
    // commands — and this function used to call it first and report any failure
    // as "is not a thin Mach-O this family can read". So Go's fourth refusal,
    // "re-export load commands could not be decoded", was folded into the
    // second, and the ORDER was inverted as well: the reference reads the host
    // binary's architecture BEFORE decoding re-exports.
    //
    // THE COST WAS A WRONG INSTRUCTION TO AN OPERATOR. There is a committed
    // fixture for it — `reexport-name-offset-past-the-command`, whose re-export
    // name offset falls outside its own load command, which is what a truncated
    // or half-copied file looks like. The old code answered "is not a thin
    // Mach-O … was not built by that pipeline", so an operator who had staged a
    // half-copied proxy was told to rebuild it with the right tool. The
    // remediation is the opposite: copy it again.
    //
    // The container check above has already passed here, so `FileKind::parse`
    // inside `facts_from_bytes` cannot be the failure — only the load-command
    // walk can, which is what makes this attribution sound rather than merely
    // better-worded. Review C-I3, 2026-11-30.
    let facts = match dp::facts_from_bytes(&raw) {
        Ok(f) => f,
        Err(e) => {
            return (
                format!(
                    "dylib-proxy: {library}'s re-export load commands could not be decoded, so \
                     what it forwards to could not be determined: {e}"
                ),
                false,
            )
        }
    };

    dp::library_problem_from(&dp::LibraryFacts {
        library: library.to_string(),
        host_binary: host_binary.to_string(),
        lib_machine: dp::cpu_name(lib_cputype).to_string(),
        lib_cputype,
        host_machines,
        reexports: facts.reexports,
        payload: payload.to_string(),
        payload_in_bytes: !payload.is_empty() && contains(&raw, payload.as_bytes()),
        backup: backup.to_string(),
    })
}

/// `bytes::Contains`, for the payload check.
///
/// THE SAME BODY AS `dll_family::contains`, which writes it correctly. This one
/// had `return !needle.is_empty() && false;` — an expression that is `false`
/// whatever the needle is, so the `is_empty` half computed nothing (review
/// C-M1). Clippy says nothing about it, which is why it survived: `&& false` is
/// a legal constant-folded expression and no lint in the default set objects.
/// Written as one expression now, as the sibling has it.
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && needle.len() <= haystack.len()
        && haystack.windows(needle.len()).any(|w| w == needle)
}

fn require_library_matches_install(
    library: &str,
    host_binary: &str,
    payload: &str,
    backup: &str,
) -> Result<(), String> {
    let (problem, _) = inspect_library(library, host_binary, payload, backup);
    if problem.is_empty() {
        Ok(())
    } else {
        Err(problem)
    }
}

// ── apply ───────────────────────────────────────────────────────────────────

impl DylibProxyFamily {
    /// The parameters both keys need, cleaned.
    ///
    /// EVERY ONE IS REQUIRED AND NAMED SEPARATELY. A default position would be
    /// a guess about which program on the host to attach to, and there is no
    /// answer this core could guess that would not risk a host it was told
    /// nothing about.
    fn common(
        &self,
        params: &BTreeMap<String, String>,
    ) -> Result<(String, String, String), String> {
        let get = |k: &str| params.get(k).cloned().unwrap_or_default();
        let position = get("position");
        let host_binary = get("host-binary");
        let library = get("library");
        if position.is_empty() {
            return Err("dylib-proxy: position is required".into());
        }
        if host_binary.is_empty() {
            return Err("dylib-proxy: host-binary is required".into());
        }
        if library.is_empty() {
            return Err("dylib-proxy: library is required".into());
        }
        Ok((dp::clean(&position), dp::clean(&host_binary), library))
    }
}

/// Install where nothing exists.
///
/// PUBLIC BECAUSE THE SIGNATURE CHECK SITS ABOVE IT. `apply` runs `codesign`
/// first, so on any host that refuses an unsigned staged library — which is
/// every macOS host, for a fixture nobody signed — this layer is unreachable
/// through the family and a mutation in it survives. It is the same split the
/// reference makes, with applyDylibProxyDiscrete as its own function.
///
/// THE EXCLUSIVE CREATE IS THE WHOLE SAFETY. A file that appeared between the
/// stat and the write would be destroyed by a plain copy, with no backup — so
/// the copy refuses rather than truncating, and the stat above is a courtesy
/// that produces a better message rather than the thing that makes it safe.
pub fn apply_discrete(position: &str, library: &str) -> Applied {
    match dp::stat_path_outcome(position) {
        (dp::StatOutcome::Present, _) => {
            return Applied::refused(format!(
                "dylib-proxy: position {position} is already occupied; the discrete key only \
                 installs where nothing already exists (use dylib-proxy-slot to replace an \
                 existing library)"
            ))
        }
        (dp::StatOutcome::Unknown, e) => {
            return Applied::refused(format!(
                "dylib-proxy: could not determine whether position {position} is free, refusing \
                 conservatively: {}",
                e.unwrap_or_default()
            ))
        }
        _ => {}
    }

    match dp::copy_file_contents(library, position, true) {
        Ok(_) => Applied::done(vec![Artefact {
            kind: pw::Kind::Discrete,
            locator: position.to_string(),
            previous: String::new(),
            previous_existed: false,
        }]),
        Err(e) => Applied::refused(format!(
            "dylib-proxy: installing {library} at {position}: {e}"
        )),
    }
}

/// Replace a library that is there.
///
/// PUBLIC FOR THE SAME REASON AS [`apply_discrete`]: the signature check above
/// it makes this layer unreachable through the family on a host with a real
/// `codesign`.
///
/// THE ORDER MATTERS AND THE PARTIAL RESULT IS RETURNED. The genuine library is
/// moved aside FIRST and its digest recorded, then the proxy is copied in. If
/// the copy fails the artefact is still returned with the error, because the
/// genuine library is now at the backup path and a teardown needs to know
/// where — a `nil` there would strand it.
pub fn apply_slot(position: &str, library: &str, genuine: &str, suffix: &str) -> Applied {
    if !dp::same_path(genuine, position) {
        return Applied::refused(format!(
            "dylib-proxy-slot: genuine {genuine} is not at position {position}; the replace case \
             can only move aside a library it finds exactly where the proxy is about to go"
        ));
    }

    match dp::stat_path_outcome(genuine) {
        (dp::StatOutcome::Absent, _) => {
            return Applied::refused(format!(
                "dylib-proxy-slot: genuine library {genuine} does not exist, nothing to move aside"
            ))
        }
        (dp::StatOutcome::Unknown, e) => {
            return Applied::refused(format!(
                "dylib-proxy-slot: could not confirm genuine library {genuine} is present, \
                 refusing: {}",
                e.unwrap_or_default()
            ))
        }
        _ => {}
    }

    let backup = format!("{genuine}{suffix}");
    match dp::stat_path_outcome(&backup) {
        (dp::StatOutcome::Present, _) => {
            return Applied::refused(format!(
                "dylib-proxy-slot: backup name {backup} is already taken, refusing to overwrite it"
            ))
        }
        (dp::StatOutcome::Unknown, e) => {
            return Applied::refused(format!(
                "dylib-proxy-slot: could not determine whether backup name {backup} is free, \
                 refusing conservatively: {}",
                e.unwrap_or_default()
            ))
        }
        _ => {}
    }

    // THE DIGEST IS TAKEN BEFORE THE MOVE, because it is the only thing that
    // will later tell a genuine library from something else sitting at the
    // backup path.
    // BEFORE THE MOVE, so a failure here has written nothing and carries no
    // artefact. Everything after the rename does.
    let original = match std::fs::read(genuine) {
        Ok(b) => b,
        Err(e) => {
            return Applied::refused(format!(
                "dylib-proxy-slot: reading {genuine} before moving it aside: {e}"
            ))
        }
    };
    let hash_hex = dp::sha256_hex_of(&original);

    if let Err(e) = dp::rename_without_overwrite(genuine, &backup) {
        // The move itself did not happen, so the genuine library is still where
        // it was and there is no artefact to report.
        return Applied::refused(format!(
            "dylib-proxy-slot: moving {genuine} to {backup}: {e}"
        ));
    }

    let art = Artefact {
        kind: pw::Kind::Slot,
        locator: position.to_string(),
        previous: dp::encode_previous(&backup, &hash_hex),
        previous_existed: true,
    };

    if let Err(e) = dp::copy_file_contents(library, position, false) {
        // THE ARTEFACT TRAVELS WITH THE ERROR. The genuine library is at the
        // backup path now, and a teardown that got nothing back could not find
        // it.
        return Applied::partial(
            vec![art],
            format!(
                "dylib-proxy-slot: {genuine} is now at {backup}, but installing the proxy at {position} failed: {e}"
            ),
        );
    }
    Applied::done(vec![art])
}

// ── revert ──────────────────────────────────────────────────────────────────

/// Put the genuine library back.
///
/// IT REFUSES TWICE RATHER THAN RESTORING SOMETHING THAT IS NOT THE ORIGINAL.
/// The backup path is checked against the locator first — a forged descriptor
/// naming any other path would move an arbitrary file over the library — and
/// then the backup's own bytes are hashed against what the install recorded.
///
/// A BACKUP THAT IS GONE IS A STRANDING, NOT A DELETION. Removing the proxy
/// with nothing to put back would leave the host program with neither — so the
/// proxy stays and the refusal says why. The one exception is a locator that
/// already hashes to the genuine library: the revert is simply already done.
pub fn revert_slot(locator: &str, previous: &str) -> Result<(), String> {
    let (backup, want_hash) = dp::slot_backup(locator, previous)?;

    match dp::stat_path_outcome(&backup) {
        (dp::StatOutcome::Absent, _) => {
            if let Ok(raw) = std::fs::read(locator) {
                if dp::sha256_hex_of(&raw) == want_hash {
                    // ALREADY DONE: the genuine library is at the locator and
                    // the backup is gone, which is exactly what a completed
                    // revert leaves.
                    return Ok(());
                }
            }
            return Err(format!(
                "{locator}: backup {backup} is gone; stranding rather than destroying the proxy \
                 with nothing to restore it from"
            ));
        }
        (dp::StatOutcome::Unknown, e) => {
            return Err(format!(
                "{locator}: could not confirm backup {backup} is present, refusing \
                 conservatively: {}",
                e.unwrap_or_default()
            ))
        }
        _ => {}
    }

    let original = std::fs::read(&backup).map_err(|e| {
        format!("{locator}: reading backup {backup} to verify it before restoring: {e}")
    })?;
    if dp::sha256_hex_of(&original) != want_hash {
        return Err(format!(
            "{locator}: backup {backup} does not hash to what install recorded; stranding rather \
             than restoring something that is not the original"
        ));
    }

    // THIS RENAME MAY OVERWRITE, and must: the proxy is at the locator and the
    // genuine library is going back on top of it. That is the one place in this
    // family where overwriting is the point.
    std::fs::rename(&backup, locator)
        .map_err(|e| format!("{locator}: restoring the genuine library from backup {backup}: {e}"))
}

// ── the trait ───────────────────────────────────────────────────────────────

impl ExecFamily for DylibProxyFamily {
    fn apply(&self, params: &BTreeMap<String, String>) -> Applied {
        let (position, host_binary, library) = match self.common(params) {
            Ok(t) => t,
            Err(e) => return Applied::refused(e),
        };
        let payload = params.get("payload").cloned().unwrap_or_default();

        // THE POSITION MUST BE SOMEWHERE THE HOST CAN LOAD FROM, and an
        // unanswerable question is refused rather than read as yes.
        let reason = dp::require_position_is_loadable(&position, &host_binary);
        if !reason.is_empty() {
            return Applied::refused(reason);
        }

        // A PROXY WITHOUT A USABLE SIGNATURE WILL NOT LOAD on a modern macOS,
        // so installing it would leave an artefact behind for nothing.
        if let Err(e) = dp::require_code_signature(&library) {
            return Applied::refused(e);
        }

        match self.kind {
            pw::Kind::Discrete => {
                if let Err(e) =
                    require_library_matches_install(&library, &host_binary, &payload, "")
                {
                    return Applied::refused(e);
                }
                apply_discrete(&position, &library)
            }
            pw::Kind::Slot => {
                let genuine = params.get("genuine").cloned().unwrap_or_default();
                let suffix = params.get("backup-suffix").cloned().unwrap_or_default();
                if genuine.is_empty() {
                    return Applied::refused("dylib-proxy-slot: genuine is required");
                }
                if suffix.is_empty() {
                    return Applied::refused("dylib-proxy-slot: backup-suffix is required");
                }
                // A SUFFIX WITH A SEPARATOR IN IT WOULD PUT THE BACKUP SOMEWHERE
                // ELSE ENTIRELY, and the backup check that guards revert assumes
                // it cannot.
                if let Err(e) = dp::safe_backup_suffix(&suffix) {
                    return Applied::refused(e);
                }
                let genuine = dp::clean(&genuine);
                if let Err(e) = require_library_matches_install(
                    &library,
                    &host_binary,
                    &payload,
                    &format!("{genuine}{suffix}"),
                ) {
                    return Applied::refused(e);
                }
                apply_slot(&position, &library, &genuine, &suffix)
            }
        }
    }

    fn revert(&self, arts: &[Artefact]) -> Result<(), String> {
        let mut problems: Vec<String> = Vec::new();
        for a in arts {
            if a.kind != self.kind {
                problems.push(format!(
                    "{}: this key only produces {:?} artefacts, got {:?}",
                    a.locator,
                    self.kind.as_str(),
                    a.kind.as_str()
                ));
                continue;
            }
            let locator = dp::clean(&a.locator);
            match self.kind {
                pw::Kind::Discrete => {
                    // A LOCATOR ALREADY GONE IS NOT A PROBLEM: the install's own
                    // file is what this removes, and nothing there means nothing
                    // to remove.
                    if let Err(e) = std::fs::remove_file(&locator) {
                        if e.kind() != std::io::ErrorKind::NotFound {
                            problems.push(format!("removing {locator}: {e}"));
                        }
                    }
                }
                pw::Kind::Slot => {
                    if let Err(e) = revert_slot(&locator, &a.previous) {
                        problems.push(e);
                    }
                }
            }
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(format!("revert incomplete: {}", problems.join("; ")))
        }
    }

    fn verify(&self, arts: &[Artefact]) -> Result<pw::Verdict, String> {
        if arts.is_empty() {
            return Err("no artefacts in descriptor".into());
        }
        let (mut saw_present, mut saw_absent) = (false, false);
        for a in arts {
            if a.kind != self.kind {
                return Err(format!(
                    "{}: this key only produces {:?} artefacts, got {:?}",
                    a.locator,
                    self.kind.as_str(),
                    a.kind.as_str()
                ));
            }
            let locator = dp::clean(&a.locator);

            let (proxy, _) = dp::stat_path_outcome(&locator);
            if proxy == dp::StatOutcome::Unknown {
                // COULD NOT LOOK IS UNKNOWN, and Unknown is a real answer.
                return Ok(pw::Verdict::Unknown);
            }

            if self.kind == pw::Kind::Discrete {
                if proxy == dp::StatOutcome::Present {
                    saw_present = true;
                } else {
                    saw_absent = true;
                }
                continue;
            }

            let (backup, want_hash) = dp::slot_backup(&locator, &a.previous)?;
            let (backup_outcome, _) = dp::stat_path_outcome(&backup);
            if backup_outcome == dp::StatOutcome::Unknown {
                return Ok(pw::Verdict::Unknown);
            }

            let mut matches_genuine = false;
            let mut forwards_to_backup = false;
            if proxy == dp::StatOutcome::Present {
                let Ok(raw) = std::fs::read(&locator) else {
                    return Ok(pw::Verdict::Unknown);
                };
                matches_genuine = dp::sha256_hex_of(&raw) == want_hash;
                if !matches_genuine {
                    forwards_to_backup = dp::library_forwards_to(&raw, &backup);
                }
            }

            let (p, abs) = dp::slot_verify_outcome(dp::SlotVerifyFacts {
                proxy_present: proxy == dp::StatOutcome::Present,
                backup_present: backup_outcome == dp::StatOutcome::Present,
                matches_genuine,
                forwards_to_backup,
            });
            saw_present = saw_present || p;
            saw_absent = saw_absent || abs;
        }
        Ok(dp::verdict_of(saw_present, saw_absent))
    }

    fn locate(&self, params: &BTreeMap<String, String>) -> Result<LocateResult, String> {
        let get = |k: &str| params.get(k).cloned().unwrap_or_default();
        // AN INFEASIBLE ANSWER, NOT AN ERROR. `locate` is the question an
        // operator asks BEFORE committing, so a missing parameter is reported
        // as a reason they can read and fix — an error would look like the probe
        // itself failing.
        let position = get("position");
        let host_binary = get("host-binary");
        if position.is_empty() {
            return Ok(infeasible("dylib-proxy: position is required"));
        }
        if host_binary.is_empty() {
            return Ok(infeasible("dylib-proxy: host-binary is required"));
        }
        let position = dp::clean(&position);
        let host_binary = dp::clean(&host_binary);

        let reason = dp::require_position_is_loadable(&position, &host_binary);
        if !reason.is_empty() {
            return Ok(infeasible(&reason));
        }

        // THE ENTITLEMENT, which is what actually decides. An unreadable answer
        // is refused exactly like Library Validation being enforced, never read
        // as feasible, because the wrong direction of error here is reporting a
        // position dyld will actually refuse.
        let (allowed, ent_reason) = match dp::host_allows_foreign_libraries(&host_binary) {
            Ok(v) => v,
            Err(e) => {
                return Ok(infeasible(&format!(
                    "dylib-proxy: could not determine whether {host_binary} carries {} — \
                     unreadable entitlements are refused exactly like Library Validation being \
                     enforced, never read as feasible, because the wrong direction of error here \
                     is reporting a position dyld will actually refuse: {e}",
                    dp::DISABLE_LIBRARY_VALIDATION
                )));
            }
        };
        if !allowed {
            return Ok(infeasible(&ent_reason));
        }

        match self.kind {
            pw::Kind::Discrete => {
                // THE LIBRARY IS JUDGED BEFORE THE POSITION, and its problem
                // becomes the WHOLE reason rather than being appended: a proxy
                // that cannot work makes the position's own writability beside
                // the point, and an operator reading a reason that said both
                // would have to work out which one blocks them.
                let problem = library_problem_for_locate(params, &host_binary, "");
                if !problem.is_empty() {
                    return Ok(infeasible(&problem));
                }
                Ok(locate_discrete(&position, &ent_reason))
            }
            pw::Kind::Slot => {
                let genuine = get("genuine");
                let suffix = get("backup-suffix");
                if genuine.is_empty() {
                    return Ok(infeasible("dylib-proxy-slot: genuine is required"));
                }
                if suffix.is_empty() {
                    return Ok(infeasible("dylib-proxy-slot: backup-suffix is required"));
                }
                if let Err(e) = dp::safe_backup_suffix(&suffix) {
                    return Ok(infeasible(&e));
                }
                let genuine = dp::clean(&genuine);
                let problem =
                    library_problem_for_locate(params, &host_binary, &format!("{genuine}{suffix}"));
                if !problem.is_empty() {
                    return Ok(infeasible(&problem));
                }
                Ok(locate_slot(&position, &genuine, &suffix, &ent_reason))
            }
        }
    }

    fn scan(&self) -> Swept {
        let home = std::env::var("HOME").unwrap_or_default();
        let mut problems: Vec<String> = Vec::new();
        let mut target_dirs: std::collections::BTreeSet<String> = Default::default();

        // PHASE ONE: which directories hold a binary launchd starts.
        for dir in dp::launchd_plist_dirs(&home) {
            let entries = match std::fs::read_dir(&dir) {
                Ok(e) => e,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => {
                    problems.push(format!("{dir}: {e}"));
                    continue;
                }
            };
            for entry in entries.flatten() {
                let path = entry.path();
                // `file_type()`, NOT `is_dir()`: the latter FOLLOWS SYMLINKS and
                // Go's `DirEntry.IsDir()` does not. Measured 2026-11-30: a
                // symlink `link.plist -> realdir/` is READ by Go, fails
                // `os.ReadFile` with "is a directory", and lands in
                // `problems` — where this scan skipped it in silence, which
                // is the one shape its contract forbids.
                let is_dir = entry
                    .file_type()
                    .map(|t| t.is_dir())
                    .unwrap_or_else(|_| path.is_dir());
                if is_dir || !has_extension(&path, "plist") {
                    continue;
                }
                let p = path.to_string_lossy().into_owned();
                let data = match std::fs::read(&path) {
                    Ok(d) => d,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(e) => {
                        problems.push(format!("{p}: {e}"));
                        continue;
                    }
                };
                if dp::is_binary_plist(&data) {
                    problems.push(format!(
                        "{p}: binary-format plist, not parsed by this scan (see its own doc \
                         comment)"
                    ));
                    continue;
                }
                match dp::plist_program_path(&data) {
                    Some(program) if program.starts_with('/') => {
                        target_dirs.insert(dp::dir_of(&program));
                    }
                    Some(program) => problems.push(format!(
                        "{p}: Program/ProgramArguments resolved to {program:?}, not a usable \
                         absolute path"
                    )),
                    None if dp::mentions_a_program_key(&data) => problems.push(format!(
                        "{p}: carries a Program key in a shape this scan does not read"
                    )),
                    None => {}
                }
            }
        }

        // PHASE TWO: which libraries in those directories carry our marker.
        //
        // AN UNMARKED DYLIB IS NOT A HIT, which is the opposite of the other
        // families: a directory beside a launchd program holds dozens of
        // legitimate libraries, and a dylib's mere presence is not a place this
        // family would install.
        let mut hits = Vec::new();
        for dir in &target_dirs {
            let entries = match std::fs::read_dir(dir) {
                Ok(e) => e,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => {
                    problems.push(format!("{dir}: {e}"));
                    continue;
                }
            };
            for entry in entries.flatten() {
                let path = entry.path();
                // `file_type()`, NOT `is_dir()`: the latter FOLLOWS SYMLINKS and
                // Go's `DirEntry.IsDir()` does not. Measured 2026-11-30: a
                // symlink `link.dylib -> realdir/` is READ by Go, fails
                // `os.ReadFile` with "is a directory", and lands in
                // `problems` — where this scan skipped it in silence, which
                // is the one shape its contract forbids.
                let is_dir = entry
                    .file_type()
                    .map(|t| t.is_dir())
                    .unwrap_or_else(|_| path.is_dir());
                if is_dir || !has_extension(&path, "dylib") {
                    continue;
                }
                let p = path.to_string_lossy().into_owned();
                // GO'S THREE-WAY SWITCH, as three variants. The middle arm
                // read `Err(e) if e.contains("No such file")` — a match on
                // `io::Error`'s Display text, which comes from the C library's
                // `strerror` and is neither a stable string nor the question
                // being asked. Go asks `os.IsNotExist(merr)`.
                match dp::read_marker(&p) {
                    dp::MarkerRead::Marker(marker) if !marker.is_empty() => {
                        hits.push(pw::ScanHit { locator: p, marker })
                    }
                    // An honest absence of a marker, and NOT a hit: a directory
                    // beside a launchd program holds dozens of legitimate
                    // libraries.
                    dp::MarkerRead::Marker(_) => {}
                    // Listed by the directory read a moment ago, gone by the
                    // time this reached it — nothing left at this locator.
                    dp::MarkerRead::Absent => {}
                    dp::MarkerRead::Unreadable(e) => problems.push(e),
                }
            }
        }
        hits.sort_by(|a, b| a.locator.cmp(&b.locator));

        // BOTH HALVES, ALWAYS. This read `if !problems.is_empty() && hits.is_empty()`
        // — so any hit at all made the problems vanish, and an operator whose
        // /Library/LaunchDaemons was unreadable read a partial sweep as
        // complete. R48, in the reference's own words: "a partially failed sweep
        // must not lose what it found — hits and problems travel together, never
        // one at the cost of the other."
        let problems = if problems.is_empty() {
            problems
        } else {
            vec![format!("dylib-proxy scan: {}", problems.join("; "))]
        };
        Swept { hits, problems }
    }

    fn artefact_kind(&self) -> pw::Kind {
        self.kind
    }
}

/// A case-folded extension match, as Go's `strings.EqualFold(filepath.Ext(...))`
/// does — a `.PLIST` on a case-insensitive volume is the same file.
///
/// AND IT IS `filepath.Ext`'S RULE NOW, NOT `Path::extension`'S. The doc named
/// Go's expression and the code did not reproduce it: `filepath.Ext` is
/// everything from the LAST DOT in the final element, so `Ext(".plist")` is
/// `".plist"` — while `Path::extension()` returns `None` for a name that is
/// nothing but an extension. MEASURED over six spellings 2026-11-30: one of six
/// disagreed, and the one that did is a file named exactly `.plist` (or
/// `.dylib`), which a Go rascal READS and this scan passed over in silence.
///
/// A SILENT SKIP IS THE ONE SHAPE THIS SCAN'S CONTRACT FORBIDS. The sibling
/// family refuses to return an empty list rather than imply a clean host, and
/// the `cut.dylib` test exists because an unreadable library "VANISHED from the
/// sweep". Found by review 2026-11-30.
/// [`has_extension`], reachable from a test.
pub fn has_extension_for_test(path: &std::path::Path, want: &str) -> bool {
    has_extension(path, want)
}

fn has_extension(path: &std::path::Path, want: &str) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    // `filepath.Ext`: from the last dot in the final element, or "" if none.
    match name.rfind('.') {
        Some(i) => name[i + 1..].eq_ignore_ascii_case(want),
        None => false,
    }
}

/// Where nothing exists yet.
///
/// THE REASON SAYS WHY THIS IS THE SAFE KEY. A missing `LC_LOAD_WEAK_DYLIB` is
/// skipped silently by dyld, so nothing at the position was ever required by the
/// host before now — a planted file cannot crash something already tolerated as
/// absent.
fn locate_discrete(position: &str, ent_reason: &str) -> LocateResult {
    let writable = crate::persist_apply::dir_creatable_pub(&dp::dir_of(position));
    let mut reason = ent_reason.to_string();
    if writable {
        reason.push_str(
            "; a missing LC_LOAD_WEAK_DYLIB is skipped silently by dyld, so nothing at position \
             was ever required by the host before now; there is nothing to break — a planted \
             file cannot crash something that was already tolerated as absent",
        );
    } else {
        reason.push_str("; dylib-proxy location not writable");
    }

    match dp::stat_path_outcome(position) {
        (dp::StatOutcome::Present, _) => LocateResult {
            feasible: writable,
            occupied: true,
            reason: with_occupied_locator(true, position, &reason),
        },
        (dp::StatOutcome::Unknown, e) => LocateResult {
            feasible: writable,
            occupied: true,
            reason: format!(
                "{reason}; could not determine occupancy, refusing conservatively: {}",
                e.unwrap_or_default()
            ),
        },
        _ => LocateResult {
            feasible: writable,
            occupied: false,
            reason,
        },
    }
}

/// Where a library already is.
///
/// THE REASON STATES AN OPEN QUESTION RATHER THAN GUESSING AN ANSWER TO IT:
/// writing the proxy breaks the signed `.app` bundle's own seal, and whether
/// that matters for an app already past Gatekeeper on the target host is not
/// established and cannot be settled in this lab.
fn locate_slot(position: &str, genuine: &str, suffix: &str, ent_reason: &str) -> LocateResult {
    if !dp::same_path(genuine, position) {
        return LocateResult {
            reason: format!(
                "dylib-proxy-slot: genuine {genuine} is not at position {position}; the replace \
                 case can only move aside a library it finds exactly where the proxy is about to \
                 go"
            ),
            ..Default::default()
        };
    }

    match dp::stat_path_outcome(genuine) {
        (dp::StatOutcome::Absent, _) => {
            return LocateResult {
                reason: format!(
                    "dylib-proxy-slot: genuine library {genuine} does not exist, nothing to move \
                     aside"
                ),
                ..Default::default()
            }
        }
        (dp::StatOutcome::Unknown, e) => {
            return LocateResult {
                reason: format!(
                    "dylib-proxy-slot: could not confirm genuine library {genuine} is present, \
                     refusing: {}",
                    e.unwrap_or_default()
                ),
                ..Default::default()
            }
        }
        _ => {}
    }

    let writable = crate::persist_apply::dir_creatable_pub(&dp::dir_of(position));
    let mut reason = format!(
        "{ent_reason}; dylib-proxy-slot: writing the proxy at {position} breaks the signed .app \
         bundle's own seal, if {position} sits inside one — whether that matters for an app \
         already past Gatekeeper on the target host is not established and cannot be settled in \
         this lab; this reason states the open question rather than guessing an answer to it"
    );
    if !writable {
        reason.push_str("; dylib-proxy-slot location not writable");
    }

    let backup = format!("{genuine}{suffix}");
    match dp::stat_path_outcome(&backup) {
        (dp::StatOutcome::Present, _) => LocateResult {
            feasible: writable,
            occupied: true,
            reason: with_occupied_locator(true, &backup, &reason),
        },
        (dp::StatOutcome::Unknown, e) => LocateResult {
            feasible: writable,
            occupied: true,
            reason: format!(
                "{reason}; could not determine whether backup name {backup} is free, refusing \
                 conservatively: {}",
                e.unwrap_or_default()
            ),
        },
        _ => LocateResult {
            feasible: writable,
            occupied: false,
            reason,
        },
    }
}

/// An answer that says why, without claiming anything is there.
///
/// `feasible` AND `occupied` BOTH FALSE: the position was never reached, so
/// saying it is occupied would be an invention and saying it is feasible would
/// be worse.
fn infeasible(reason: &str) -> LocateResult {
    LocateResult {
        feasible: false,
        occupied: false,
        reason: reason.to_string(),
    }
}

/// The staged library's problem, for `locate` — but ONLY one the inspection
/// could actually establish.
///
/// A LIBRARY IT COULD NOT READ IS NOT A REASON TO CALL A POSITION INFEASIBLE.
/// The position's own feasibility is a separate question, and an unreadable
/// staging path says nothing about it: `locate` is run before the library is
/// necessarily staged at all.
fn library_problem_for_locate(
    params: &BTreeMap<String, String>,
    host_binary: &str,
    backup: &str,
) -> String {
    let library = params.get("library").cloned().unwrap_or_default();
    if library.is_empty() {
        return String::new();
    }
    let payload = params.get("payload").cloned().unwrap_or_default();
    let (problem, readable) = inspect_library(&library, host_binary, &payload, backup);
    if !readable {
        return String::new();
    }
    problem
}
