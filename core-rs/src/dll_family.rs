//! The two dll-proxy families: the orchestration on top of
//! [`crate::dll_proxy`]'s reading and decisions.
//!
//! # What this can and cannot establish, measured
//!
//! THERE IS NO WINDOWS HOST FOR THIS WORK. So the split matters more than
//! anywhere else on this branch: the orchestration below is `std::fs` plus the
//! decisions already ported, and it is driven END TO END against a scratch
//! directory on darwin and in the lab. Of the reference family's 1,440 lines,
//! 363 are decisions and 918 are this. 109 are genuinely Windows-only.
//!
//! WHAT IS NOT ESTABLISHED, AND IS NOT CLAIMED: whether a real Windows loader
//! behaves as the install assumes, whether the directory-writability probe
//! answers the same as the reference's `CreateFile(GENERIC_WRITE)` check, and
//! the scan's trigger enumeration — which reads services and scheduled tasks
//! through Windows APIs and is 1,666 lines in another package. The scan says so
//! rather than inventing a directory list; see [`DllProxyFamily::scan`].
//!
//! # How Windows differs from darwin here
//!
//! THE POSITION MUST BE IN THE HOST BINARY'S OWN DIRECTORY. Windows resolves a
//! DLL next to the executable first, and there is no rpath to widen that — so
//! unlike the dylib family, which asks the host what directories it searches,
//! this one has exactly one answer and checks it.
//!
//! THERE IS NO SIGNATURE CHECK. The dylib family refuses a proxy `codesign`
//! will not vouch for, because dyld will not load it; Windows has no equivalent
//! gate on an ordinary DLL load, so the reference does not pretend to one.

use std::collections::BTreeMap;

use crate::dll_proxy as dp;
use crate::persist_apply::{with_occupied_locator, Applied, ExecFamily, LocateResult, Swept};
use crate::persistwire::{self as pw, Artefact};

/// One of the two keys.
pub struct DllProxyFamily {
    kind: pw::Kind,
}

impl DllProxyFamily {
    /// The key as the console spells it.
    ///
    /// UNLIKE THE DYLIB FAMILY, THIS ONE NEEDS IT: the scan's gap names the key
    /// it is about, because an operator reading the message has to know which
    /// of the two verbs did not look. Every other message here takes the
    /// reference's own prefix — `dll-proxy` for a parameter both keys need,
    /// `dll-proxy-slot` only for the slot's own — so this is derived rather
    /// than stored, and there is nothing to interpolate into the shared
    /// refusals by mistake.
    fn key(&self) -> &'static str {
        match self.kind {
            pw::Kind::Discrete => "dll-proxy",
            pw::Kind::Slot => "dll-proxy-slot",
        }
    }
}

/// `dll-proxy`: install where nothing exists.
pub static DLL_PROXY: DllProxyFamily = DllProxyFamily {
    kind: pw::Kind::Discrete,
};

/// `dll-proxy-slot`: replace a library that is there.
pub static DLL_PROXY_SLOT: DllProxyFamily = DllProxyFamily {
    kind: pw::Kind::Slot,
};

/// `reasonIf`, as the reference spells it.
fn reason_if(ok: bool, yes: &str, no: &str) -> String {
    if ok {
        yes.into()
    } else {
        no.into()
    }
}

// ── The staged library, read and judged ─────────────────────────────────────

/// Why the staged library must not be installed, and whether the answer is
/// about the library or about our ability to read it.
///
/// THE I/O ONLY, with every judgement in [`dp::library_problem_from`].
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
                format!("dll-proxy: could not read the staged library {library}: {e}"),
                false,
            )
        }
    };
    let lib = match dp::pe_facts(&raw) {
        Ok(f) => f,
        Err(e) => {
            return (
                format!(
                    "dll-proxy: {library} is not a PE this family can read ({e}) — installing it \
                     would be a silent load failure that breaks the host program (spec §8.1 \
                     step 2)"
                ),
                false,
            )
        }
    };
    let host_raw = match std::fs::read(host_binary) {
        Ok(r) => r,
        Err(e) => {
            return (
                format!(
                    "dll-proxy: could not read host-binary {host_binary} as a PE, so whether \
                     {library} matches its architecture could not be determined: {e}"
                ),
                false,
            )
        }
    };
    let host = match dp::pe_facts(&host_raw) {
        Ok(f) => f,
        Err(e) => {
            return (
                format!(
                    "dll-proxy: could not read host-binary {host_binary} as a PE, so whether \
                     {library} matches its architecture could not be determined: {e}"
                ),
                false,
            )
        }
    };

    dp::library_problem_from(&dp::LibraryFacts {
        library: library.to_string(),
        host_binary: host_binary.to_string(),
        export_table_note: lib.export_table_note,
        lib_machine: lib.machine,
        host_machine: host.machine,
        forwards: lib.forwards,
        payload: payload.to_string(),
        payload_in_bytes: !payload.is_empty() && contains(&raw, payload.as_bytes()),
        backup: backup.to_string(),
    })
}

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

/// Install where nothing exists.
///
/// PUBLIC BECAUSE THE DECISIONS SIT ABOVE IT, as on darwin: a test going through
/// `apply` would be asserting against whichever check refuses first, and on a
/// host with no staged PE that is always the library inspection.
///
/// THE EXCLUSIVE CREATE IS THE WHOLE SAFETY. The stat above it produces a better
/// message; the create is what makes it safe. A dangling symlink or junction at
/// the position reads as absent to a stat and would be written THROUGH by a
/// plain copy.
pub fn apply_discrete(position: &str, library: &str) -> Applied {
    match crate::dylib_proxy::stat_path_outcome(position) {
        (crate::dylib_proxy::StatOutcome::Present, _) => {
            return Applied::refused(format!(
                "dll-proxy: position {position} is already occupied; the discrete key only \
                 installs where nothing already exists (use dll-proxy-slot to replace an \
                 existing library)"
            ))
        }
        (crate::dylib_proxy::StatOutcome::Unknown, e) => {
            return Applied::refused(format!(
                "dll-proxy: could not determine whether position {position} is free, refusing \
                 conservatively: {}",
                e.unwrap_or_default()
            ))
        }
        _ => {}
    }
    match crate::dylib_proxy::copy_file_contents(library, position, true) {
        Ok(_) => Applied::done(vec![Artefact {
            kind: pw::Kind::Discrete,
            locator: position.to_string(),
            previous: String::new(),
            previous_existed: false,
        }]),
        Err(e) => Applied::refused(format!(
            "dll-proxy: installing {library} at {position}: {e}"
        )),
    }
}

/// Replace a library that is there.
///
/// THE ORDER MATTERS AND THE PARTIAL RESULT TRAVELS WITH THE ERROR, as on
/// darwin: the genuine library is moved aside first and its digest recorded, so
/// a failed copy afterwards leaves a backup a teardown must be able to find.
pub fn apply_slot(position: &str, library: &str, genuine: &str, suffix: &str) -> Applied {
    use crate::dylib_proxy::{
        copy_file_contents, encode_previous, rename_without_overwrite, sha256_hex_of,
        stat_path_outcome, StatOutcome,
    };

    if !dp::same_path(genuine, position) {
        return Applied::refused(format!(
            "dll-proxy-slot: genuine {genuine} is not at position {position}; the replace case \
             can only move aside a library it finds exactly where the proxy is about to go"
        ));
    }
    match stat_path_outcome(genuine) {
        (StatOutcome::Absent, _) => {
            return Applied::refused(format!(
                "dll-proxy-slot: genuine library {genuine} does not exist, nothing to move aside"
            ))
        }
        (StatOutcome::Unknown, e) => {
            return Applied::refused(format!(
                "dll-proxy-slot: could not confirm genuine library {genuine} is present, \
                 refusing: {}",
                e.unwrap_or_default()
            ))
        }
        _ => {}
    }

    // THE BACKUP IS A PLAIN CONCATENATION, not a path join: the suffix is
    // checked to contain no separator precisely so this cannot move the backup
    // somewhere else.
    let backup = format!("{genuine}{suffix}");
    match stat_path_outcome(&backup) {
        (StatOutcome::Present, _) => {
            return Applied::refused(format!(
                "dll-proxy-slot: backup name {backup} is already taken, refusing to overwrite it"
            ))
        }
        (StatOutcome::Unknown, e) => {
            return Applied::refused(format!(
                "dll-proxy-slot: could not determine whether backup name {backup} is free, \
                 refusing conservatively: {}",
                e.unwrap_or_default()
            ))
        }
        _ => {}
    }

    // BEFORE THE MOVE, so a failure here has written nothing and carries no
    // artefact. Everything after the rename does.
    let original = match std::fs::read(genuine) {
        Ok(b) => b,
        Err(e) => {
            return Applied::refused(format!(
                "dll-proxy-slot: reading {genuine} before moving it aside: {e}"
            ))
        }
    };
    let hash_hex = sha256_hex_of(&original);

    if let Err(e) = rename_without_overwrite(genuine, &backup) {
        // The move itself did not happen, so the genuine library is still where
        // it was and there is no artefact to report.
        return Applied::refused(format!("dll-proxy-slot: moving {genuine} to {backup}: {e}"));
    }

    let art = Artefact {
        kind: pw::Kind::Slot,
        locator: position.to_string(),
        previous: encode_previous(&backup, &hash_hex),
        previous_existed: true,
    };
    if let Err(e) = copy_file_contents(library, position, false) {
        return Applied::partial(
            vec![art],
            format!(
                "dll-proxy-slot: {genuine} is now at {backup}, but installing the proxy at \
                 {position} failed: {e}"
            ),
        );
    }
    Applied::done(vec![art])
}

// ── revert ──────────────────────────────────────────────────────────────────

/// Put the genuine library back.
///
/// THE SAME TWO REFUSALS AS ON DARWIN: the backup path is checked against the
/// locator before anything acts on it, and then the backup's own bytes are
/// hashed against what the install recorded. A backup that is GONE is a
/// stranding, not a deletion — except when the locator already hashes to the
/// genuine library, where the revert is simply already done.
pub fn revert_slot(locator: &str, previous: &str) -> Result<(), String> {
    use crate::dylib_proxy::{sha256_hex_of, slot_backup, stat_path_outcome, StatOutcome};

    let (backup, want_hash) = slot_backup(locator, previous)?;
    match stat_path_outcome(&backup) {
        (StatOutcome::Absent, _) => {
            if let Ok(raw) = std::fs::read(locator) {
                if sha256_hex_of(&raw) == want_hash {
                    return Ok(());
                }
            }
            return Err(format!(
                "{locator}: backup {backup} is gone; stranding rather than destroying the proxy \
                 with nothing to restore it from"
            ));
        }
        (StatOutcome::Unknown, e) => {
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
    if sha256_hex_of(&original) != want_hash {
        return Err(format!(
            "{locator}: backup {backup} does not hash to what install recorded; stranding rather \
             than restoring something that is not the original"
        ));
    }
    std::fs::rename(&backup, locator)
        .map_err(|e| format!("{locator}: restoring the genuine library from backup {backup}: {e}"))
}

// ── the trait ───────────────────────────────────────────────────────────────

impl DllProxyFamily {
    /// The parameters both keys need, cleaned under Windows rules.
    ///
    /// THE POSITION MUST BE IN THE HOST BINARY'S OWN DIRECTORY, which is the one
    /// structural difference from the dylib family. Windows resolves a DLL next
    /// to the executable first and there is no rpath to widen that, so unlike
    /// the dylib family — which asks the host what directories it searches —
    /// this one has exactly one answer and checks it.
    fn common(
        &self,
        params: &BTreeMap<String, String>,
    ) -> Result<(String, String, String), String> {
        let get = |k: &str| params.get(k).cloned().unwrap_or_default();
        let position = get("position");
        let host_binary = get("host-binary");
        let library = get("library");
        if position.is_empty() {
            return Err("dll-proxy: position is required".into());
        }
        if host_binary.is_empty() {
            return Err("dll-proxy: host-binary is required".into());
        }
        if library.is_empty() {
            return Err("dll-proxy: library is required".into());
        }
        let position = dp::clean(&position);
        let host_binary = dp::clean(&host_binary);
        if !dp::same_dir(&position, &host_binary) {
            return Err(format!(
                "dll-proxy: position {position} is not in host-binary {host_binary}'s own \
                 directory"
            ));
        }
        Ok((position, host_binary, library))
    }
}

impl ExecFamily for DllProxyFamily {
    fn apply(&self, params: &BTreeMap<String, String>) -> Applied {
        let (position, host_binary, library) = match self.common(params) {
            Ok(t) => t,
            Err(e) => return Applied::refused(e),
        };
        let payload = params.get("payload").cloned().unwrap_or_default();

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
                    return Applied::refused("dll-proxy-slot: genuine is required");
                }
                if suffix.is_empty() {
                    return Applied::refused("dll-proxy-slot: backup-suffix is required");
                }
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
        use crate::dylib_proxy::{sha256_hex_of, slot_backup, stat_path_outcome, StatOutcome};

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

            let (proxy, _) = stat_path_outcome(&locator);
            if proxy == StatOutcome::Unknown {
                return Ok(pw::Verdict::Unknown);
            }
            if self.kind == pw::Kind::Discrete {
                if proxy == StatOutcome::Present {
                    saw_present = true;
                } else {
                    saw_absent = true;
                }
                continue;
            }

            let (backup, want_hash) = slot_backup(&locator, &a.previous)?;
            let (backup_outcome, _) = stat_path_outcome(&backup);
            if backup_outcome == StatOutcome::Unknown {
                return Ok(pw::Verdict::Unknown);
            }

            let mut matches_genuine = false;
            let mut forwards_to_backup = false;
            if proxy == StatOutcome::Present {
                let Ok(raw) = std::fs::read(&locator) else {
                    return Ok(pw::Verdict::Unknown);
                };
                matches_genuine = sha256_hex_of(&raw) == want_hash;
                if !matches_genuine {
                    // AN UNREADABLE PE IS NOT A FORWARDER, and the table below
                    // folds that to Unknown rather than to Absent.
                    forwards_to_backup = dp::pe_facts(&raw)
                        .map(|f| dp::forwards_to_module(&f, &backup))
                        .unwrap_or(false);
                }
            }

            // THE SAME TABLE THE DYLIB FAMILY USES — the reference's two switch
            // statements were measured to be line-for-line identical, and a
            // second copy of a truth table is a second chance to disagree.
            let (p, abs) =
                crate::dylib_proxy::slot_verify_outcome(crate::dylib_proxy::SlotVerifyFacts {
                    proxy_present: proxy == StatOutcome::Present,
                    backup_present: backup_outcome == StatOutcome::Present,
                    matches_genuine,
                    forwards_to_backup,
                });
            saw_present = saw_present || p;
            saw_absent = saw_absent || abs;
        }
        Ok(crate::dylib_proxy::verdict_of(saw_present, saw_absent))
    }

    fn locate(&self, params: &BTreeMap<String, String>) -> Result<LocateResult, String> {
        let get = |k: &str| params.get(k).cloned().unwrap_or_default();
        let position = get("position");
        let host_binary = get("host-binary");
        if position.is_empty() {
            return Ok(infeasible("dll-proxy: position is required"));
        }
        if host_binary.is_empty() {
            return Ok(infeasible("dll-proxy: host-binary is required"));
        }
        let position = dp::clean(&position);
        let host_binary = dp::clean(&host_binary);
        if !dp::same_dir(&position, &host_binary) {
            return Ok(infeasible(&format!(
                "dll-proxy: position {position} is not in host-binary {host_binary}'s own \
                 directory"
            )));
        }

        match self.kind {
            pw::Kind::Discrete => {
                let problem = library_problem_for_locate(params, &host_binary, "");
                if !problem.is_empty() {
                    return Ok(infeasible(&problem));
                }
                Ok(locate_discrete(&position))
            }
            pw::Kind::Slot => {
                let genuine = get("genuine");
                let suffix = get("backup-suffix");
                if genuine.is_empty() {
                    return Ok(infeasible("dll-proxy-slot: genuine is required"));
                }
                if suffix.is_empty() {
                    return Ok(infeasible("dll-proxy-slot: backup-suffix is required"));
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
                Ok(locate_slot(&position, &genuine, &suffix))
            }
        }
    }

    /// THE TRIGGER ENUMERATION IS NOT PORTED, AND THIS SAYS SO.
    ///
    /// The reference's scan takes its directories from
    /// `dllhunt.TriggerDirectories`, which reads services and scheduled tasks
    /// through Windows APIs — 1,666 lines in another package, none of which can
    /// be run or checked from this project's hosts.
    ///
    /// A PARTIAL REBUILD WOULD BE WORSE THAN NONE. It would find fewer
    /// directories and report that as a complete answer, which is the one shape
    /// a scan must never have: an operator reading an empty hit list would take
    /// it for a clean host.
    ///
    /// So this returns the gap, in the same words `dllhunt` itself uses off
    /// Windows — READ THIS AS UNKNOWN, NOT AS CLEAN. The marker reading it would
    /// have used is ported and tested ([`dp::marker_from_bytes`]); what is
    /// missing is only the list of directories to point it at.
    fn scan(&self) -> Swept {
        // A PROBLEM AND NO HITS, which is exactly the shape of a named gap: this
        // core did not look, so it cannot report either locators or their
        // absence. `Swept::clean(vec![])` would claim it swept and found
        // nothing, which is the one answer this refusal exists to avoid.
        Swept {
            hits: Vec::new(),
            problems: vec![format!(
            "dll-proxy scan: the trigger enumeration is not ported to this core. The reference \
             derives its directories from the services and scheduled tasks on the host, through \
             Windows APIs this core does not carry — so no trigger-derived directories were \
             enumerated. READ THIS AS UNKNOWN, NOT AS CLEAN: a {} proxy may be installed on this \
             host and this scan would not have found it. The marker reading is ported, so a \
             directory named by hand can still be examined through `persist facts`.",
                self.key()
            )],
        }
    }

    fn artefact_kind(&self) -> pw::Kind {
        self.kind
    }
}

/// An answer that says why, without claiming anything is there.
fn infeasible(reason: &str) -> LocateResult {
    LocateResult {
        feasible: false,
        occupied: false,
        reason: reason.to_string(),
    }
}

/// The staged library's problem, for `locate` — but ONLY one the inspection
/// could actually establish.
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

/// Where nothing exists yet.
fn locate_discrete(position: &str) -> LocateResult {
    use crate::dylib_proxy::{stat_path_outcome, StatOutcome};

    let feasible = dir_creatable(&dp::dir_of(position));
    let reason = reason_if(
        feasible,
        "dll-proxy location writable",
        "dll-proxy location not writable",
    );

    match stat_path_outcome(position) {
        (StatOutcome::Present, _) => LocateResult {
            feasible,
            occupied: true,
            reason: with_occupied_locator(true, position, &reason),
        },
        (StatOutcome::Unknown, e) => LocateResult {
            feasible,
            occupied: true,
            reason: format!(
                "{reason}; could not determine occupancy, refusing conservatively: {}",
                e.unwrap_or_default()
            ),
        },
        _ => LocateResult {
            feasible,
            occupied: false,
            reason,
        },
    }
}

/// Where a library already is.
fn locate_slot(position: &str, genuine: &str, suffix: &str) -> LocateResult {
    use crate::dylib_proxy::{stat_path_outcome, StatOutcome};

    if !dp::same_path(genuine, position) {
        return LocateResult {
            reason: format!(
                "dll-proxy-slot: genuine {genuine} is not at position {position}; the replace \
                 case can only move aside a library it finds exactly where the proxy is about to \
                 go"
            ),
            ..Default::default()
        };
    }
    match stat_path_outcome(genuine) {
        (StatOutcome::Absent, _) => {
            return LocateResult {
                reason: format!(
                    "dll-proxy-slot: genuine library {genuine} does not exist, nothing to move \
                     aside"
                ),
                ..Default::default()
            }
        }
        (StatOutcome::Unknown, e) => {
            return LocateResult {
                reason: format!(
                    "dll-proxy-slot: could not confirm genuine library {genuine} is present, \
                     refusing: {}",
                    e.unwrap_or_default()
                ),
                ..Default::default()
            }
        }
        _ => {}
    }

    let backup = format!("{genuine}{suffix}");
    let feasible = dir_creatable(&dp::dir_of(position));
    let reason = reason_if(
        feasible,
        "dll-proxy-slot location writable",
        "dll-proxy-slot location not writable",
    );

    match stat_path_outcome(&backup) {
        (StatOutcome::Present, _) => LocateResult {
            feasible,
            occupied: true,
            reason: with_occupied_locator(true, &backup, &reason),
        },
        (StatOutcome::Unknown, e) => LocateResult {
            feasible,
            occupied: true,
            reason: format!(
                "{reason}; could not determine whether backup name {backup} is free, refusing \
                 conservatively: {}",
                e.unwrap_or_default()
            ),
        },
        _ => LocateResult {
            feasible,
            occupied: false,
            reason,
        },
    }
}

/// Can a file be created in this directory?
///
/// THE MECHANISM DIFFERS FROM THE REFERENCE'S AND THAT IS STATED RATHER THAN
/// GLOSSED — but the old statement named the wrong mechanism, in the dangerous
/// direction.
///
/// IT SAID "this uses the create-and-remove probe the rest of this core uses".
/// It does not: `dir_creatable_pub` is `persist::dir_creatable_for`, whose own
/// doc says "READ-ONLY: it never creates anything" — `access(2)` plus a walk up
/// to the nearest existing ancestor. Claiming that `locate` WRITES, when
/// `locate`'s contract across this subsystem is that it writes nothing, is a
/// false claim someone could act on: avoid running `locate` on a production
/// host, or "fix" it. Found by review 2026-11-30.
///
/// AND THE REAL MECHANISM ANSWERED `true` IN TWO CASES THE REFERENCE ANSWERS
/// `false`, both measured on darwin/arm64 2026-11-30, and both reachable from
/// an ordinary typo in `position`:
///
///   - a directory that does not exist — the reference says false, because
///     "nothing has been created here for apply to use either";
///   - a REGULAR FILE where a directory is expected — the reference says false,
///     because "a file can never hold another file inside it, regardless of
///     which account is asking".
///
/// Neither is an ACL question, so neither was covered by the honest Windows
/// carve-out below; both were checkable on unix and were not checked. The stat
/// is first now, exactly as `windowsDirCreatable` does it, and the probe only
/// runs on something that exists and is a directory.
///
/// WHAT REMAINS UNESTABLISHED is only the ACL half. The reference opens the
/// directory with `CreateFile(GENERIC_WRITE, FILE_FLAG_BACKUP_SEMANTICS)`,
/// which asks Windows directly; `access(2)` cannot. A directory whose ACL
/// denies creation but permits opening for write would answer yes there and no
/// here, and the reverse is possible under a deny-write-on-handle ACL. Both
/// answers feed `feasible`, so the consequence is an operator told a position
/// is unusable when it is, or usable when it is not — the latter costing them
/// an attempt. Named here because no test on this project's hosts can settle
/// it.
/// `dir_creatable`, reachable from a test.
///
/// A WRAPPER, the way `expand` and `is_executable_file` are reached: the probe
/// is this module's business, and what a test needs is the two answers the
/// reference gives that this used to get wrong.
pub fn dir_creatable_for_test(dir: &str) -> bool {
    dir_creatable(dir)
}

fn dir_creatable(dir: &str) -> bool {
    // THE STAT FIRST, as the reference does. See the note above: without it a
    // non-existent directory and a plain file both answered "creatable".
    match std::fs::metadata(dir) {
        Ok(md) if md.is_dir() => {}
        _ => return false,
    }
    crate::persist_apply::dir_creatable_pub(dir)
}
