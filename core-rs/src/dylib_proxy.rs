//! The dylib-proxy family's Mach-O reading and its pure helpers.
//!
//! The contract is `core-rs/testdata/persist-dylib-vectors.json`.
//!
//! # Why this layer is its own module
//!
//! Go gets Mach-O from `debug/macho` in its standard library. Rust does not, so
//! this reads load commands through the `object` crate — and the two libraries
//! present the same file differently enough that the reading, not just the
//! decisions on top of it, needs its own tests. It is also the layer that can be
//! checked against REAL binaries: every executable on a Mac is a specimen, and
//! `/bin/ls` is a fat one with two slices.
//!
//! # Compiled everywhere, used only on darwin
//!
//! Nothing here needs a macOS API — `object` parses bytes — so the reading is
//! compiled and tested on every platform. A Mach-O file copied onto a Linux host
//! reads identically, which is what lets the lab check this too.
//!
//! # The question this layer answers
//!
//! "Can this host binary load a library from that directory?" A dylib proxy only
//! works if the position sits somewhere the host's own load commands already
//! search: its own directory, plus every `LC_RPATH` it carries with
//! `@executable_path` and `@loader_path` expanded. An unanswerable question is
//! REFUSED rather than read as yes — the whole family's safety rests on that.

use std::path::PathBuf;

use object::read::macho::{
    FatArch, LoadCommandVariant, MachHeader, MachOFatFile32, MachOFatFile64,
};
use object::{Endianness, FileKind};

/// `LC_REEXPORT_DYLIB`. Not in `object`'s constant set under a name this uses,
/// so it is spelled out with its high bit — `LC_REQ_DYLD` — which is part of the
/// value and not a flag to mask off.
pub const LC_REEXPORT_DYLIB: u32 = 0x8000_001f;

/// The separator inside a slot artefact's `previous` value.
///
/// A NUL is safe here for the same reason it is in the shell-profile family: the
/// two fields are a PATH and a hex digest, and neither can contain one.
pub const DYLIB_PREV_SEPARATOR: char = '\u{0}';

/// Go's `filepath.Clean`, for the comparisons this family makes.
///
/// IT IS NOT `std::fs::canonicalize`: that resolves symlinks and touches the
/// filesystem, so it fails for a path that does not exist yet — which is
/// exactly the case `locate` asks about. This is the lexical cleaning Go does:
/// collapse separators, drop `.`, resolve `..` against the previous component,
/// and leave a leading `/` or a leading `..` alone.
pub fn clean(path: &str) -> String {
    if path.is_empty() {
        return ".".into();
    }
    let rooted = path.starts_with('/');
    let mut out: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                match out.last() {
                    Some(&"..") => out.push(".."),
                    Some(_) => {
                        out.pop();
                    }
                    None => {
                        // A leading `..` survives in a relative path and is
                        // dropped in a rooted one, because `/..` is `/`.
                        if !rooted {
                            out.push("..");
                        }
                    }
                }
            }
            p => out.push(p),
        }
    }
    let joined = out.join("/");
    match (rooted, joined.is_empty()) {
        (true, _) => format!("/{joined}"),
        (false, true) => ".".into(),
        (false, false) => joined,
    }
}

/// Go's `filepath.Dir`, which SPLITS BEFORE IT CLEANS.
///
/// MEASURED, and not what a translation produces: `Dir("/usr/lib/")` is
/// `/usr/lib`, not `/usr`. Go scans back from the end for a separator and cleans
/// what is BEFORE it — so a trailing separator makes the whole path its own
/// directory. Cleaning first, which drops the trailing separator, gives `/usr`
/// and is wrong by one component for every path an operator typed with a
/// trailing slash.
pub fn dir_of(path: &str) -> String {
    match path.rfind('/') {
        Some(i) => clean(&path[..i + 1]),
        None => ".".into(),
    }
}

/// Go's `%v` on a `[]string`: `[a b c]`, WITHOUT quotes.
///
/// Rust's `{:?}` on a `Vec<String>` gives `["a" "b" "c"]` with them, and these
/// lists go into a reason an operator reads and a console may compare — so the
/// difference is a divergence rather than a style choice. The vectors caught it.
pub fn go_list(items: &[String]) -> String {
    format!("[{}]", items.join(" "))
}

/// Do two paths name the same place, lexically?
pub fn same_path(a: &str, b: &str) -> bool {
    clean(a) == clean(b)
}

/// What a stat found.
///
/// THREE STATES, NOT TWO. "I could not look" is not "it is absent": a permission
/// error on the path an artefact names must never be read as the artefact being
/// gone, which would tell an operator a cleanup finished.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatOutcome {
    Absent,
    Present,
    Unknown,
}

pub fn stat_path_outcome(path: &str) -> (StatOutcome, Option<String>) {
    match std::fs::metadata(path) {
        Ok(_) => (StatOutcome::Present, None),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (StatOutcome::Absent, None),
        Err(e) => (StatOutcome::Unknown, Some(e.to_string())),
    }
}

pub fn sha256_hex_of(b: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b);
    h.finalize().iter().map(|x| format!("{x:02x}")).collect()
}

/// Encode a slot artefact's `previous`: where the genuine library was moved to,
/// and its digest.
pub fn encode_previous(backup: &str, sha: &str) -> String {
    format!("{backup}{DYLIB_PREV_SEPARATOR}{sha}")
}

/// Strict about shape — exactly two parts — for the same reason the artefact
/// decoder is: a descriptor that arrived half-understood must never be acted on,
/// and acting on this one MOVES A FILE BACK over another.
pub fn decode_previous(s: &str) -> Result<(String, String), String> {
    let mut it = s.splitn(2, DYLIB_PREV_SEPARATOR);
    match (it.next(), it.next()) {
        (Some(backup), Some(sha)) => Ok((backup.to_string(), sha.to_string())),
        _ => Err("dylib-proxy-slot: previous value is not in the expected shape".into()),
    }
}

/// Is this a suffix that keeps the backup beside the library it backs up?
///
/// A SEPARATOR WOULD PUT THE BACKUP SOMEWHERE ELSE ENTIRELY, and
/// [`backup_is_locator_with_suffix`] — the check that stops a forged descriptor
/// moving an arbitrary file over the library — assumes it cannot. The two are a
/// pair: this one is checked at install time and that one at revert time, and
/// they must agree about what a suffix is.
///
/// IT IS A SHARED VALUE because `apply` and `locate` both check it, and because
/// `apply` only reaches it after a real `codesign` run — so a mutation there is
/// unreachable on a host staging an unsigned fixture. Seventh time on this
/// branch that a surviving mutation meant a decision belonged in one named
/// place.
pub fn safe_backup_suffix(suffix: &str) -> Result<(), String> {
    if suffix.contains('/') {
        return Err(format!(
            "dylib-proxy-slot: backup-suffix {} is not a safe suffix (contains a path \
             separator)",
            crate::go_quote::quote_str(suffix)
        ));
    }
    Ok(())
}

/// Is `backup` the locator plus a suffix, and nothing else?
///
/// THIS IS WHAT STOPS A FORGED DESCRIPTOR FROM MOVING AN ARBITRARY FILE over the
/// library. `revert` restores the backup by renaming it onto the locator, so a
/// `previous` naming any other path would overwrite the library with somebody
/// else's file. The suffix may not contain a separator, so
/// `/usr/lib/x.dylib/../../../etc/passwd` is refused as readily as an unrelated
/// absolute path.
pub fn backup_is_locator_with_suffix(backup: &str, locator: &str) -> bool {
    if backup.len() <= locator.len() {
        return false;
    }
    if &backup[..locator.len()] != locator {
        return false;
    }
    !backup[locator.len()..].contains('/')
}

/// The backup a slot artefact names, checked before anything acts on it.
pub fn slot_backup(locator: &str, previous: &str) -> Result<(String, String), String> {
    let (backup, sha) = decode_previous(previous).map_err(|e| format!("{locator}: {e}"))?;
    let backup = clean(&backup);
    if !backup_is_locator_with_suffix(&backup, locator) {
        return Err(format!(
            "{locator}: backup {backup} is not this library's own backup (not locator plus a \
             suffix)"
        ));
    }
    Ok((backup, sha))
}

// ── Mach-O ──────────────────────────────────────────────────────────────────

/// The architectures a host binary carries, in Go's vocabulary.
///
/// ONLY amd64 AND arm64 ARE NAMED, as the reference names them: a slice this
/// family does not recognise contributes nothing rather than an invented name,
/// and a file with no recognised slice is an error rather than an empty answer.
pub fn cpu_name(cputype: u32) -> &'static str {
    match cputype {
        object::macho::CPU_TYPE_X86_64 => "amd64",
        object::macho::CPU_TYPE_ARM64 => "arm64",
        _ => "",
    }
}

/// Every architecture in `host_binary`.
pub fn host_machines(host_binary: &str) -> Result<Vec<String>, String> {
    let data = std::fs::read(host_binary)
        .map_err(|e| format!("{host_binary} is not a Mach-O file this family can read: {e}"))?;
    match FileKind::parse(&*data) {
        Ok(FileKind::MachOFat32) | Ok(FileKind::MachOFat64) => {
            let cputypes = fat_cputypes(&data)?;
            let out: Vec<String> = cputypes
                .iter()
                .map(|c| cpu_name(*c))
                .filter(|n| !n.is_empty())
                .map(|n| n.to_string())
                .collect();
            if out.is_empty() {
                return Err(format!(
                    "{host_binary} is a universal binary whose slices report no architecture this \
                     family recognises"
                ));
            }
            Ok(out)
        }
        Ok(FileKind::MachO32) | Ok(FileKind::MachO64) => {
            let cputype = thin_cputype_of(&data)?;
            let name = cpu_name(cputype);
            if name.is_empty() {
                return Err(format!(
                    "{host_binary} reports an unrecognised CPU type 0x{cputype:x}"
                ));
            }
            Ok(vec![name.to_string()])
        }
        // THE WRAPPED CAUSE IS PART OF THE SENTENCE, as it is in the reference:
        // `persist_dylib_pure.go:244` is
        // `fmt.Errorf("%s is not a Mach-O file this family can read: %w", path, err)`,
        // and the port dropped everything after the colon (review C-M9). The
        // detail is what tells an operator whether they staged a text file, a
        // truncated download or a PE — three different next steps behind one
        // sentence. `object`'s own message stands in for `macho.Open`'s, which
        // is the closest this side can get and is better than nothing at all.
        Ok(other) => Err(format!(
            "{host_binary} is not a Mach-O file this family can read: unsupported format \
             {other:?}"
        )),
        Err(e) => Err(format!(
            "{host_binary} is not a Mach-O file this family can read: {e}"
        )),
    }
}

fn fat_cputypes(data: &[u8]) -> Result<Vec<u32>, String> {
    // THE FAT HEADER'S WIDTH IS NOT THE SLICES' WIDTH. `/bin/ls` on an Apple
    // Silicon Mac is a MachOFat32 — a 32-bit fat header — carrying a 64-bit
    // arm64 slice. A port that read the header width as the architecture would
    // report every universal binary as 32-bit.
    match FileKind::parse(data) {
        Ok(FileKind::MachOFat32) => Ok(MachOFatFile32::parse(data)
            .map_err(|e| format!("a universal binary's header could not be read: {e}"))?
            .arches()
            .iter()
            .map(|a| a.cputype())
            .collect()),
        Ok(FileKind::MachOFat64) => Ok(MachOFatFile64::parse(data)
            .map_err(|e| format!("a universal binary's header could not be read: {e}"))?
            .arches()
            .iter()
            .map(|a| a.cputype())
            .collect()),
        _ => Err("not a universal binary".into()),
    }
}

/// The CPU type of a THIN Mach-O file.
///
/// Public because the family needs it beside the load-command facts, and a
/// second parse there would be a second chance to disagree about the same bytes.
pub fn thin_cputype_of(data: &[u8]) -> Result<u32, String> {
    match FileKind::parse(data) {
        Ok(FileKind::MachO64) => {
            let h = object::macho::MachHeader64::<Endianness>::parse(data, 0)
                .map_err(|e| format!("a Mach-O header could not be read: {e}"))?;
            let e = h.endian().map_err(|_| "unknown byte order".to_string())?;
            Ok(h.cputype(e))
        }
        Ok(FileKind::MachO32) => {
            let h = object::macho::MachHeader32::<Endianness>::parse(data, 0)
                .map_err(|e| format!("a Mach-O header could not be read: {e}"))?;
            let e = h.endian().map_err(|_| "unknown byte order".to_string())?;
            Ok(h.cputype(e))
        }
        _ => Err("not a thin Mach-O file".into()),
    }
}

/// What a slice's load commands say, for the two commands this family reads.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LoadCommandFacts {
    /// Every `LC_RPATH`, in the order the file carries them.
    pub rpaths: Vec<String>,
    /// Every `LC_REEXPORT_DYLIB` name.
    pub reexports: Vec<String>,
}

fn read_slice<M: MachHeader<Endian = Endianness>>(
    data: &[u8],
    offset: u64,
) -> Result<LoadCommandFacts, String> {
    let h =
        M::parse(data, offset).map_err(|e| format!("a Mach-O header could not be read: {e}"))?;
    let e = h.endian().map_err(|_| "unknown byte order".to_string())?;
    let mut cmds = h
        .load_commands(e, data, offset)
        .map_err(|e| format!("the load commands could not be read: {e}"))?;
    let mut facts = LoadCommandFacts::default();
    while let Some(cmd) = cmds
        .next()
        .map_err(|e| format!("a load command could not be read: {e}"))?
    {
        if cmd.cmd() == LC_REEXPORT_DYLIB {
            facts.reexports.push(reexport_name(cmd.raw_data(), e)?);
            continue;
        }
        if let Ok(LoadCommandVariant::Rpath(rp)) = cmd.variant() {
            let s = cmd
                .string(e, rp.path)
                .map_err(|e| format!("an LC_RPATH's own path could not be read: {e}"))?;
            facts.rpaths.push(String::from_utf8_lossy(s).into_owned());
        }
    }
    Ok(facts)
}

/// The library name inside an `LC_REEXPORT_DYLIB` command.
///
/// READ FROM THE RAW COMMAND rather than through a typed accessor, because the
/// offset is a field INSIDE the command and a name that points past the
/// command's own bytes is a malformed file this family refuses rather than
/// reads. `object` would give the same bytes; doing it by hand is what makes the
/// bounds check explicit, and the reference carries the same check for the same
/// reason.
fn reexport_name(raw: &[u8], e: Endianness) -> Result<String, String> {
    if raw.len() < 12 {
        return Err(format!(
            "an LC_REEXPORT_DYLIB load command ({} bytes) could not be decoded — it is shorter \
             than its own header",
            raw.len()
        ));
    }
    let off = match e {
        Endianness::Little => u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
        Endianness::Big => u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]),
    } as usize;
    if off >= raw.len() {
        return Err(format!(
            "an LC_REEXPORT_DYLIB load command ({} bytes) could not be decoded — its name offset \
             falls outside the command itself",
            raw.len()
        ));
    }
    let name = &raw[off..];
    let end = name.iter().position(|b| *b == 0).unwrap_or(name.len());
    Ok(String::from_utf8_lossy(&name[..end]).into_owned())
}

/// Every `LC_RPATH` and `LC_REEXPORT_DYLIB` in `host_binary`, across every slice.
///
/// EVERY SLICE, as the reference does: a universal binary's rpaths can differ
/// per architecture, and a position that only one slice can load from is one the
/// family must know about.
pub fn load_command_facts(host_binary: &str) -> Result<LoadCommandFacts, String> {
    let data = std::fs::read(host_binary)
        .map_err(|e| format!("{host_binary} is not a Mach-O file this family can read: {e}"))?;
    facts_from_bytes(&data)
        .map_err(|e| format!("{host_binary} is not a Mach-O file this family can read: {e}"))
}

/// The same, for bytes already in hand — which is what makes this testable
/// against a fixture on any platform.
pub fn facts_from_bytes(data: &[u8]) -> Result<LoadCommandFacts, String> {
    match FileKind::parse(data) {
        Ok(FileKind::MachOFat32) | Ok(FileKind::MachOFat64) => {
            let mut all = LoadCommandFacts::default();
            for (offset, is64) in fat_slices(data)? {
                let facts = if is64 {
                    read_slice::<object::macho::MachHeader64<Endianness>>(data, offset)?
                } else {
                    read_slice::<object::macho::MachHeader32<Endianness>>(data, offset)?
                };
                all.rpaths.extend(facts.rpaths);
                all.reexports.extend(facts.reexports);
            }
            Ok(all)
        }
        Ok(FileKind::MachO64) => read_slice::<object::macho::MachHeader64<Endianness>>(data, 0),
        Ok(FileKind::MachO32) => read_slice::<object::macho::MachHeader32<Endianness>>(data, 0),
        other => Err(format!("its kind reads as {other:?}")),
    }
}

/// Each slice's offset, and whether its own header is 64-bit.
///
/// THE SLICE'S WIDTH IS READ FROM THE SLICE, not inferred from the fat header:
/// a 32-bit fat header routinely carries 64-bit slices.
fn fat_slices(data: &[u8]) -> Result<Vec<(u64, bool)>, String> {
    let offsets: Vec<u64> = match FileKind::parse(data) {
        Ok(FileKind::MachOFat32) => MachOFatFile32::parse(data)
            .map_err(|e| format!("a universal binary's header could not be read: {e}"))?
            .arches()
            .iter()
            .map(|a| a.offset() as u64)
            .collect(),
        Ok(FileKind::MachOFat64) => MachOFatFile64::parse(data)
            .map_err(|e| format!("a universal binary's header could not be read: {e}"))?
            .arches()
            .iter()
            .map(|a| a.offset())
            .collect(),
        _ => return Err("not a universal binary".into()),
    };
    let mut out = Vec::with_capacity(offsets.len());
    for off in offsets {
        let at = off as usize;
        if at + 4 > data.len() {
            return Err(format!(
                "a universal binary names a slice at offset {off}, past the end of the file"
            ));
        }
        // The slice's own magic says its width: 0xfeedfacf is 64-bit,
        // 0xfeedface is 32-bit, either byte order.
        let m = &data[at..at + 4];
        let is64 = m == [0xcf, 0xfa, 0xed, 0xfe] || m == [0xfe, 0xed, 0xfa, 0xcf];
        let is32 = m == [0xce, 0xfa, 0xed, 0xfe] || m == [0xfe, 0xed, 0xfa, 0xce];
        if !is64 && !is32 {
            return Err(format!(
                "a universal binary's slice at offset {off} does not begin with a Mach-O magic"
            ));
        }
        out.push((off, is64));
    }
    Ok(out)
}

/// Every directory `host_binary` can load a library from, and the rpaths that
/// could not be resolved.
///
/// ITS OWN DIRECTORY FIRST, then every `LC_RPATH` with `@executable_path` and
/// `@loader_path` expanded to it. The result is SORTED, because it is reported
/// to an operator and a stable list is one they can compare between hosts.
///
/// A RELATIVE RPATH IS SKIPPED, NOT GUESSED AT. It resolves against the
/// process's own working directory at launch, which this family cannot know —
/// and an rpath carrying some other `@` token after expansion
/// (`@rpath/...`, say) is skipped for the same reason. The skipped ones are
/// RETURNED rather than dropped, so the refusal can say how much it could not
/// see.
pub fn host_search_dirs(host_binary: &str) -> Result<(Vec<String>, Vec<String>), String> {
    let facts = load_command_facts(host_binary)?;
    // `Dir(Clean(path))`, NOT `Dir(path)`. The reference pre-cleans at both
    // call sites — `filepath.Dir(filepath.Clean(hostBinary))` at
    // persist_apply_dylibproxy_darwin.go:230 and :266 — and `dir_of` is Go's
    // Dir, which SPLITS BEFORE IT CLEANS. MEASURED: `Dir(Clean("/A/MacOS/."))`
    // is `/A` and `Dir("/A/MacOS/.")` is `/A/MacOS`, so a host binary named
    // with a `.` or a trailing slash put the search's first directory one
    // component deep. Every family caller happens to pre-clean today, which is
    // why nothing was wrong — and `loadable_reason_from` is held to the
    // vectors, where no row carries such a position (review C-M4).
    Ok(search_dirs_from(
        &dir_of(&clean(host_binary)),
        &facts.rpaths,
    ))
}

/// The same decision, from a host directory and a list of rpaths — pure, so the
/// vectors can carry rpath shapes no binary on this host happens to have.
pub fn search_dirs_from(host_dir: &str, rpaths: &[String]) -> (Vec<String>, Vec<String>) {
    let mut dirs = vec![host_dir.to_string()];
    let mut skipped = Vec::new();
    for rp in rpaths {
        // DEFENCE IN DEPTH WITH NO DISTINGUISHING INPUT, measured and stated
        // rather than left as a branch that looks tested: every relative rpath
        // is also caught by the absolute check below, after expansion and
        // cleaning. A mutation removing this cannot change an outcome, so no
        // test can make one bite — the guard is kept because it rejects the
        // input where it is READ rather than three steps later, and because the
        // reference carries it.
        if !rp.starts_with('@') && !rp.starts_with('/') {
            skipped.push(rp.clone());
            continue;
        }
        let expanded = rp
            .replace("@executable_path", host_dir)
            .replace("@loader_path", host_dir);
        // THIS ONE HAS A DISTINGUISHING INPUT and the vectors carry it:
        // `/opt/@rpath/lib` is ABSOLUTE and still carries a token, so the
        // absolute check below would keep it as a searchable directory that
        // does not exist. @rpath is resolved by dyld against OTHER rpaths,
        // which is a question this layer does not answer.
        if expanded.contains('@') {
            skipped.push(rp.clone());
            continue;
        }
        let expanded = clean(&expanded);
        if !expanded.starts_with('/') {
            skipped.push(rp.clone());
            continue;
        }
        if !dirs.contains(&expanded) {
            dirs.push(expanded);
        }
    }
    dirs.sort();
    (dirs, skipped)
}

/// Why `position` is not somewhere `host_binary` can load from, or the empty
/// string when it is.
///
/// AN UNANSWERABLE QUESTION IS REFUSED RATHER THAN READ AS YES. If the host's
/// load commands cannot be read at all, the reason says so and names the error —
/// the family's whole safety rests on not assuming a position is loadable.
/// The same decision, from a host directory and a list of rpaths — pure, so the
/// vectors can carry rpath shapes no binary on this host happens to have.
pub fn loadable_reason_from(
    position: &str,
    host_binary: &str,
    host_dir: &str,
    rpaths: &[String],
) -> String {
    let (dirs, skipped) = search_dirs_from(host_dir, rpaths);
    let pos_dir = dir_of(position);
    if dirs.contains(&pos_dir) {
        return String::new();
    }
    let mut reason = format!(
        "dylib-proxy: position {position} is not in any directory host-binary {host_binary} can \
         load from — it declares {} (its own directory, plus every LC_RPATH it carries, \
         with @executable_path/@loader_path expanded)",
        go_list(&dirs)
    );
    if !skipped.is_empty() {
        reason.push_str(&format!(
            "; {} LC_RPATH entr(ies) could not be resolved and were not guessed at: {} \
             (a relative rpath resolves against the process's own working directory, which this \
             family cannot know)",
            skipped.len(),
            go_list(&skipped)
        ));
    }
    reason
}

pub fn require_position_is_loadable(position: &str, host_binary: &str) -> String {
    let facts = match load_command_facts(host_binary) {
        Ok(f) => f,
        Err(e) => {
            return format!(
                "dylib-proxy: could not read host-binary {host_binary}'s own load commands, so \
                 whether it can load anything from {position}'s directory could not be \
                 determined, and an unanswerable question is refused rather than read as yes: {e}"
            )
        }
    };
    // `Dir(Clean(path))` here too; see `host_search_dirs` on why.
    loadable_reason_from(
        position,
        host_binary,
        &dir_of(&clean(host_binary)),
        &facts.rpaths,
    )
}

/// Does `raw` carry an `LC_REEXPORT_DYLIB` naming `backup`?
///
/// WHAT MAKES A PROXY A PROXY. The library we installed must re-export the
/// genuine one it displaced, or the host loads it and finds none of the symbols
/// it wanted — which is a crash, on a host the operator is trying not to
/// disturb.
///
/// ONE ACCEPTED FORM, THE PREFIXED ONE, as the reference accepts
/// (`pkg/command/persist_apply_dylibproxy_darwin.go`: `want :=
/// persistwire.DarwinForwardPrefix + filepath.Base(backup)`, and nothing else).
///
/// IT ACCEPTED THREE, and the doc stated the widening AS THE REFERENCE'S RULE:
/// "Both the bare name and the `@loader_path/`-prefixed form count, because the
/// generator writes the latter." That is false about the reference, and it is
/// the sentence that would have stopped the next reader checking.
///
/// WORSE, THIS FILE'S OWN INSTALL SIDE DISAGREED WITH IT. `library_problem_from`
/// requires EVERY re-export to equal the prefixed form, and
/// `tests/dylib_proxy.rs` asserts the bare base name "must be refused too". So
/// the family's `apply` refused what its `verify` called ours — and
/// `slot_verify_outcome`'s own comment names the harm: "PRESENT would tell an
/// operator a third party's file is our proxy." On one host state a Rust peer
/// reported `Present` where a Go peer reported `Unknown`, so the ledger treated
/// the same host differently depending on which core answered.
///
/// VERIFY MUST NOT ACCEPT WHAT APPLY REFUSES. The reviewer graded this Important
/// on reachability — neither the generator nor the install can produce a library
/// re-exporting the bare name — and said it is Critical if that invariant is
/// read as correctness rather than conformance. It is: a verify that is more
/// permissive than its own install is a verify that can bless a file the family
/// would never have written. Found by review 2026-11-30.
///
/// `base_of` RATHER THAN `rsplit('/')`, because they differ: for a trailing
/// slash `filepath.Base` gives the last component and `rsplit` gives `""`.
pub fn library_forwards_to(raw: &[u8], backup: &str) -> bool {
    let Ok(facts) = facts_from_bytes(raw) else {
        return false;
    };
    let want = format!(
        "{}{}",
        crate::persistwire::DARWIN_FORWARD_PREFIX,
        base_of(backup)
    );
    facts.reexports.contains(&want)
}

/// A path's last component, as `filepath.Base` gives it.
///
/// `filepath.Base` DOES NOT CLEAN, and this used to. That is a one-word
/// difference with nine answers behind it: `Base("/a/b/.")` is `"."` and
/// `Base("/a/b/..")` is `".."`, where cleaning first yields `"b"` and `"a"` —
/// the last component of a DIFFERENT path. Measured: 9 of 39 spellings
/// disagreed, every one of them a `.` or `..` final component.
///
/// It matters because `scope_and_name_from_unit_path` reads this to recover a
/// unit's name: for `/etc/systemd/system/x.service/.` Go gets `"."`, strips no
/// `.service` suffix and refuses with "not a .service unit path", while
/// cleaning first got `"x.service"` and refused with the OTHER message. Same
/// decision, different reason — and a reason is what an operator acts on.
///
/// Ported in the shape of `dll_proxy::base_of`, which is the same function for
/// the Windows rules and was already verbatim: strip trailing separators, drop
/// the volume name (always empty here), take everything after the last
/// separator, and answer the separator itself when nothing is left.
pub fn base_of(path: &str) -> String {
    if path.is_empty() {
        return ".".into();
    }
    let mut p = path;
    while !p.is_empty() && p.as_bytes()[p.len() - 1] == b'/' {
        p = &p[..p.len() - 1];
    }
    let out = match p.rfind('/') {
        Some(i) => &p[i + 1..],
        None => p,
    };
    if out.is_empty() {
        // IT WAS ALL SEPARATORS, so the last component is the root itself.
        return "/".into();
    }
    out.to_string()
}

/// Copy `src` over `dst`, optionally refusing to overwrite.
///
/// `exclusive` REFUSES RATHER THAN TRUNCATING, which is what the install needs:
/// writing a proxy over a file that appeared between the check and the write
/// would destroy it with no backup.
pub fn copy_file_contents(src: &str, dst: &str, exclusive: bool) -> Result<bool, String> {
    let data = std::fs::read(src).map_err(|e| format!("reading {src}: {e}"))?;
    if exclusive {
        use std::io::Write;
        let mut f = match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dst)
        {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(format!(
                    "{dst} already exists; refusing to overwrite it rather than destroying what \
                     is there"
                ))
            }
            Err(e) => return Err(format!("creating {dst}: {e}")),
        };
        f.write_all(&data)
            .map_err(|e| format!("writing {dst}: {e}"))?;
        return Ok(true);
    }
    let existed = std::fs::metadata(dst).is_ok();
    std::fs::write(dst, &data).map_err(|e| format!("writing {dst}: {e}"))?;
    Ok(!existed)
}

/// Rename `old` to `new`, REFUSING if `new` already exists.
///
/// `std::fs::rename` OVERWRITES, silently, which here would destroy the genuine
/// library the install is trying to preserve. So this asks the kernel for a
/// no-replace rename, which is what the reference does:
///
///   - darwin: `renamex_np(..., RENAME_EXCL)`, Apple's own analogue of
///     `renameat2`. This is what Go's `unix.RenamexNp` calls.
///   - linux: `renameat2(..., RENAME_NOREPLACE)`.
///
/// THE MECHANISM IS GATED AND THE CONTRACT IS NOT. Both calls are ATOMIC: the
/// kernel refuses, so there is no window between a check and the move. The
/// fallback below is not atomic in the same way and says so — it is compiled
/// for the platforms that have neither call, where this family does not
/// register anyway.
///
/// MEASURED, not assumed: the contract test drives both the refusal and the
/// success on every platform this crate builds for, so the fallback is held to
/// the same answer even though it reaches it differently.
pub fn rename_without_overwrite(old: &str, new: &str) -> Result<(), String> {
    match rename_noreplace(old, new) {
        Ok(()) => Ok(()),
        Err(RenameNoReplace::Exists) => Err(format!(
            "{new} already exists; refusing to move {old} onto it rather than destroying what is \
             there"
        )),
        Err(RenameNoReplace::Other(e)) => Err(format!("moving {old} to {new}: {e}")),
    }
}

/// What a no-replace rename can say.
enum RenameNoReplace {
    /// The destination is taken, which is the answer this family acts on.
    Exists,
    Other(String),
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
fn rename_noreplace(old: &str, new: &str) -> Result<(), RenameNoReplace> {
    use std::ffi::CString;
    let from = CString::new(old).map_err(|e| RenameNoReplace::Other(e.to_string()))?;
    let to = CString::new(new).map_err(|e| RenameNoReplace::Other(e.to_string()))?;
    // SAFETY: both pointers are NUL-terminated and live for the call.
    let rc = unsafe { libc::renamex_np(from.as_ptr(), to.as_ptr(), libc::RENAME_EXCL) };
    if rc == 0 {
        return Ok(());
    }
    let e = std::io::Error::last_os_error();
    if e.kind() == std::io::ErrorKind::AlreadyExists {
        return Err(RenameNoReplace::Exists);
    }
    Err(RenameNoReplace::Other(e.to_string()))
}

#[cfg(target_os = "linux")]
fn rename_noreplace(old: &str, new: &str) -> Result<(), RenameNoReplace> {
    use std::ffi::CString;
    let from = CString::new(old).map_err(|e| RenameNoReplace::Other(e.to_string()))?;
    let to = CString::new(new).map_err(|e| RenameNoReplace::Other(e.to_string()))?;

    // THE RAW SYSCALL, NOT libc's WRAPPER, and this is not a style choice.
    // `libc::renameat2` is DECLARED for musl but the static musl libc in Rust's
    // sysroot does not DEFINE it — measured: the lib and the release binary both
    // build, and the test binary fails to link with
    // `undefined symbol: renameat2`.
    //
    // THAT NEAR-MISS IS WORTH THE COMMENT. The release binary links because
    // `goos()` folds to a compile-time constant, so on Linux the
    // `if here == "darwin"` registration branch is provably dead and the whole
    // darwin family — including this call — is stripped. "It builds on all three
    // targets" is therefore NOT the same as "it links on all three targets": only
    // the test binary, which names these functions directly, found it.
    //
    // SAFETY: both pointers are NUL-terminated and live for the call. AT_FDCWD
    // makes relative paths resolve as the rest of this family's paths do, and
    // they are absolute in practice.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if rc == 0 {
        return Ok(());
    }
    let e = std::io::Error::last_os_error();
    if e.kind() == std::io::ErrorKind::AlreadyExists {
        return Err(RenameNoReplace::Exists);
    }
    // A KERNEL OR FILESYSTEM WITHOUT RENAME_NOREPLACE falls back rather than
    // failing: renameat2 arrived in 3.15 and some filesystems still refuse the
    // flag with EINVAL. The fallback is not atomic and says so, and this family
    // only ever REGISTERS on darwin — the Linux path exists so the tests can
    // hold the contract on both hosts.
    if matches!(
        e.raw_os_error(),
        Some(libc::ENOSYS) | Some(libc::EINVAL) | Some(libc::EOPNOTSUPP)
    ) {
        return rename_noreplace_by_reservation(old, new);
    }
    Err(RenameNoReplace::Other(e.to_string()))
}

/// Everywhere else: reserve the destination, then replace the reservation.
///
/// NOT ATOMIC, AND THE COMMENT IS THE POINT. `create_new` closes the ordinary
/// race — nobody else can take the name once it exists — but between the
/// reservation and the rename, something that DELETED our reservation and
/// created its own file there would be overwritten. The two platforms this
/// family actually registers on both have the atomic call, so this is reached
/// only by a build for a platform where nothing registers.
#[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "linux")))]
fn rename_noreplace(old: &str, new: &str) -> Result<(), RenameNoReplace> {
    rename_noreplace_by_reservation(old, new)
}

/// Reserve the destination, then replace the reservation.
///
/// NOT ATOMIC, AND THE COMMENT IS THE POINT. `create_new` closes the ordinary
/// race — nobody else can take the name once it exists — but between the
/// reservation and the rename, something that DELETED our reservation and
/// created its own file there would be overwritten. Both platforms this family
/// registers on have an atomic call; this is the Linux ENOSYS fallback and the
/// path for a build where nothing registers.
#[cfg(not(any(target_os = "macos", target_os = "ios")))]
fn rename_noreplace_by_reservation(old: &str, new: &str) -> Result<(), RenameNoReplace> {
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(new)
    {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(RenameNoReplace::Exists)
        }
        Err(e) => return Err(RenameNoReplace::Other(e.to_string())),
    }
    if let Err(e) = std::fs::rename(old, new) {
        // A failed rename must not leave an empty file where the backup should
        // be.
        let _ = std::fs::remove_file(new);
        return Err(RenameNoReplace::Other(e.to_string()));
    }
    Ok(())
}

/// A path with the given suffix appended — the shape every backup takes.
pub fn with_suffix(locator: &str, suffix: &str) -> PathBuf {
    PathBuf::from(format!("{locator}{suffix}"))
}

// ── The entitlement that decides whether the technique works at all ─────────
//
// The contract is `core-rs/testdata/persist-entitlement-vectors.json`.
//
// WHY THIS MATTERS MORE THAN IT LOOKS. Permissions and rpaths are the questions
// an operator thinks of; this is the one that actually decides. With Library
// Validation enforced — the default for any signed app that does not opt out —
// dyld refuses a library not signed by Apple or by the app's own team, WHATEVER
// THE DIRECTORY PERMISSIONS SAY.
//
// ANYTHING UNREADABLE IS AN ERROR, NOT A FALSE. The wrong direction of error
// here is reporting a position dyld will actually refuse, after which an
// operator installs a proxy that never loads — leaving an artefact behind for
// nothing.

/// The entitlement whose presence, set to true, lets a foreign library load.
pub const DISABLE_LIBRARY_VALIDATION: &str = "com.apple.security.cs.disable-library-validation";

/// Read `key`'s boolean out of an entitlements plist.
///
/// `Ok(None)` is the key being ABSENT, which is a definite answer and the
/// ordinary case for an app that never opted out. `Ok(Some(v))` is the key
/// present with that value. An `Err` is a value this reader will not guess at, a
/// key with nothing after it, or a document that is not parseable XML.
///
/// THE SHAPE IT LOOKS FOR is a `<key>NAME</key>` followed by the NEXT start
/// element, which must be `<true/>` or `<false/>`. A plist is an ordered
/// key-then-value sequence, so the next element IS the value.
///
/// IT DOES NOT TRACK NESTING, which the vectors record as a known looseness: a
/// key with this name inside another dictionary reads as the top-level one.
/// Nothing Apple emits has that shape, and the reference does the same — a port
/// must not tighten it unilaterally.
pub fn entitlement_bool(data: &[u8], key: &str) -> Result<Option<bool>, String> {
    // A BINARY PLIST MUST BE REFUSED RATHER THAN MISPARSED. `codesign -d
    // --entitlements :-` emits one on some macOS versions, and this reader is an
    // XML one — so the caller reports "could not determine" rather than "not
    // opted out". Go reaches the same refusal through its XML decoder, which
    // rejects the NUL bytes a binary plist carries; the check is explicit here
    // because a hand-rolled scanner would otherwise walk straight past them.
    for b in data {
        if *b < 0x20 && *b != b'\t' && *b != b'\n' && *b != b'\r' {
            return Err(format!(
                "parsing entitlements plist: illegal character 0x{b:02x}, which XML does not \
                 permit — a binary plist reaches this reader looking like one"
            ));
        }
    }
    let text = std::str::from_utf8(data)
        .map_err(|e| format!("parsing entitlements plist: not UTF-8: {e}"))?;

    let mut rest = text;
    let mut saw_key = false;
    while let Some(open) = rest.find('<') {
        rest = &rest[open..];

        // A COMMENT RUNS TO `-->`, NOT TO THE FIRST `>`.
        //
        // THIS WAS A DEFECT WITH THE UNSAFE POLARITY REACHABLE, and the review
        // that found it (C-M6) called the direction safe. MEASURED on
        // Hackepeter-2.local 2026-12-09 against Go's `encoding/xml`, which
        // skips a comment whole:
        //
        //   `<!-- a > <key>K</key><true/> -->`
        //        go: ABSENT          this core: Some(true)
        //   `<!-- a > <key>K</key><false/> --><key>K</key><true/>`
        //        go: true            this core: Some(false)
        //
        // The first is the dangerous one and it is the one this module's own
        // header forbids: absent means NOT opted out, so the reference refuses
        // the position and the port ACCEPTED it — an operator then installs a
        // proxy dyld will not load and leaves an artefact behind for nothing.
        // The second inverts a real answer, so two peers disagree about a
        // position that works.
        //
        // The scan was not "truncated", which is what the finding said: the
        // `!`-prefixed tag was skipped and the scan resumed INSIDE the comment,
        // reading its contents as elements.
        if let Some(body) = rest.strip_prefix("<!--") {
            let Some(end) = body.find("-->") else {
                return Err(
                    "parsing entitlements plist: a comment was opened and never closed".to_string(),
                );
            };
            rest = &body[end + 3..];
            continue;
        }

        let Some(close) = rest.find('>') else {
            return Err(
                "parsing entitlements plist: a tag was opened and never closed".to_string(),
            );
        };
        let tag = &rest[1..close];
        rest = &rest[close + 1..];

        // Declarations and doctypes carry no element name. A comment is handled
        // above, because its own body may contain `>`.
        if tag.starts_with('?') || tag.starts_with('!') {
            continue;
        }
        // A closing tag is not a start element, which is what the value scan
        // looks for.
        if tag.starts_with('/') {
            continue;
        }
        let name = tag
            .trim_end_matches('/')
            .split_whitespace()
            .next()
            .unwrap_or("");

        if saw_key {
            return match name {
                "true" => Ok(Some(true)),
                "false" => Ok(Some(false)),
                other => Err(format!(
                    "entitlement {key} has a non-boolean value (<{other}>), refusing to guess"
                )),
            };
        }
        if name != "key" {
            continue;
        }
        // The key's text runs to its closing tag.
        let Some(end) = rest.find('<') else {
            return Err("parsing entitlements plist: a <key> was opened and never closed".into());
        };
        let this_key = rest[..end].trim();
        saw_key = this_key == key;
    }
    if saw_key {
        // THE KEY IS THERE AND THE DOCUMENT DOES NOT SAY WHAT IT IS. Reading
        // that as absent would turn a truncated dump into a confident "not
        // opted out".
        return Err(format!(
            "entitlement {key} has a <key> with no value following it"
        ));
    }
    Ok(None)
}

/// Does this entitlement value mean a foreign library may load?
///
/// ONLY `Some(true)` DOES. Absent and present-and-false both mean the technique
/// is unavailable, and they produce the same operator-facing sentence — but they
/// are different facts and a port that tested `is_some()` would report an
/// EXPLICIT opt-out-switched-off as an opt-out.
///
/// IT IS A FUNCTION RATHER THAN AN EXPRESSION INSIDE
/// [`host_allows_foreign_libraries`] because that path needs a real `codesign`
/// run, and no binary on this host carries the entitlement set to FALSE — so the
/// case was unreachable and a mutation collapsing it survived. The decision is a
/// value so the tests can reach all three inputs. Fifth time this pattern has
/// paid on this branch: when a mutation survives, the usual cause is a branch
/// behind an unavailable dependency.
pub fn allowed_from(value: Option<bool>) -> bool {
    value == Some(true)
}

/// The sentence an operator reads, for each of the two answers.
///
/// THE REFUSAL CLOSES THE OBVIOUS NEXT THOUGHT — `whatever the directory
/// permissions say` — because a writable Frameworks directory is exactly what
/// would make an operator try anyway.
pub fn library_validation_reason(host_binary: &str, allowed: bool) -> String {
    if allowed {
        return format!(
            "dylib-proxy: {host_binary} carries {DISABLE_LIBRARY_VALIDATION} set to true — \
             Library Validation is disabled for this host, so a proxy signed by someone other \
             than Apple or this app's own team can still load"
        );
    }
    format!(
        "dylib-proxy: {host_binary} does not carry {DISABLE_LIBRARY_VALIDATION} set to true — \
         with Library Validation enforced (the default for a signed app that does not opt out, \
         or one whose opt-out is explicitly switched back off), dyld will refuse a proxy not \
         signed by Apple or this app's own team, whatever the directory permissions say"
    )
}

/// Whether `host_binary` has opted out of Library Validation, by asking
/// `codesign`.
///
/// AN UNREADABLE ANSWER IS AN ERROR, which the caller turns into a refusal — the
/// same treatment Library Validation being enforced gets, for the same reason.
pub fn host_allows_foreign_libraries(host_binary: &str) -> Result<(bool, String), String> {
    let out = std::process::Command::new("codesign")
        .args(["-d", "--entitlements", ":-", host_binary])
        .output()
        .map_err(|e| {
            format!(
                "codesign is not on PATH, so this host cannot read {host_binary}'s \
                     entitlements at all: {e}"
            )
        })?;
    if !out.status.success() {
        return Err(format!(
            "reading {host_binary}'s entitlements (codesign -d --entitlements :-): exit status \
             {}\n{}",
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let value = entitlement_bool(&out.stdout, DISABLE_LIBRARY_VALIDATION).map_err(|e| {
        format!(
            "{host_binary}'s entitlements dump did not parse as the plist it claims to be, so \
             whether it carries {DISABLE_LIBRARY_VALIDATION} could not be determined: {e}"
        )
    })?;
    let allowed = allowed_from(value);
    Ok((allowed, library_validation_reason(host_binary, allowed)))
}

/// Refuse a path that has no usable code signature.
///
/// A PROXY WITHOUT ONE WILL NOT LOAD on a modern macOS, so installing it would
/// leave an artefact behind for nothing. No `codesign` on PATH is also a
/// refusal: this host cannot tell whether the file is signed at all, and
/// guessing is the direction that costs the operator a cleanup.
pub fn require_code_signature(path: &str) -> Result<(), String> {
    let out = std::process::Command::new("codesign")
        .args(["-v", path])
        .output()
        .map_err(|e| {
            format!(
                "dylib-proxy: codesign is not on PATH, so this host cannot determine whether \
                 {path} is signed at all; refusing rather than guessing: {e}"
            )
        })?;
    if !out.status.success() {
        let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
        combined.push_str(&String::from_utf8_lossy(&out.stderr));
        return Err(format!(
            "dylib-proxy: {path} has no usable code signature and will not load on a modern \
             macOS: exit status {}\n{}",
            out.status.code().unwrap_or(-1),
            combined.trim()
        ));
    }
    Ok(())
}

// ── The launchd plist scan ──────────────────────────────────────────────────
//
// The contract is `core-rs/testdata/persist-launchd-vectors.json`.
//
// TWO PHASES, AND THE SECOND ONE IS THE POINT. A dylib proxy sits next to a
// binary somebody else launches, so finding proxies means finding the binaries
// launchd starts and then looking in THEIR directories. Phase one reads every
// `.plist` in the launchd directories for its `Program` or first
// `ProgramArguments` entry; phase two reads every `.dylib` in each of those
// directories for a marker.
//
// AN UNMARKED DYLIB IS NOT A HIT HERE, which is the opposite of the
// systemd-unit and shell-profile families. A directory beside a launchd program
// holds dozens of legitimate libraries, so listing them all would drown the
// report — and unlike a unit file or a profile, a dylib's mere presence is not
// a place this family would install. Only a MARKED one is ours.

/// A binary property list's magic.
pub const BINARY_PLIST_MAGIC: &[u8] = b"bplist00";

/// Is this a binary plist rather than an XML one?
///
/// DETECTED, NOT PARSED. Apple's binary format is a different reader entirely,
/// and the scan reports such a file as a PROBLEM rather than skipping it
/// silently — so an operator knows the scan did not cover it.
pub fn is_binary_plist(data: &[u8]) -> bool {
    data.starts_with(BINARY_PLIST_MAGIC)
}

/// Go's `\s`: the FIVE ASCII characters `[\t\n\f\r ]`, and nothing else.
///
/// ONE PLACE, because it was spelled out in three and a mutation collapsing the
/// leading trim to Rust's `trim_start` SURVIVED: the trailing trim still carried
/// the explicit class, so a key padded on both sides was rejected either way and
/// no test could tell. The fix is the usual one on this branch — the decision
/// becomes a value, and the tests then reach each side on its own.
///
/// Rust's `char::is_whitespace` follows the Unicode White_Space property, which
/// includes U+00A0 NO-BREAK SPACE. A plist padded with one would match a
/// Unicode-aware reader and not a Go rascal, so the difference is a divergence
/// rather than pedantry.
pub fn is_go_space(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\u{000c}' | '\r' | ' ')
}

/// Drop Go-whitespace from the front — used between elements, where only what
/// comes next matters.
fn skip_go_space(s: &str) -> &str {
    s.trim_start_matches(is_go_space)
}

/// Drop Go-whitespace from BOTH ends — used on a key's own text, which plutil
/// writes on its own line.
fn trim_go_space(s: &str) -> &str {
    s.trim_matches(is_go_space)
}

/// The program a launchd plist starts.
///
/// `Program` FIRST, THEN THE FIRST `ProgramArguments` ENTRY, which is launchd's
/// own precedence. Returns `None` when neither key is present in a shape this
/// reader recognises — which the caller distinguishes from "present but
/// unusable", because the two mean different things to an operator.
///
/// HAND-ROLLED RATHER THAN A REGEX, for the same reason as the markers: Go's
/// `\s` is the ASCII set and Rust's `regex` crate uses Unicode whitespace, so a
/// plist indented with a non-breaking space would match there and not here.
pub fn plist_program_path(data: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(data);
    if let Some(p) = after_key_string(&text, "Program") {
        return Some(p);
    }
    after_key_array_first_string(&text, "ProgramArguments")
}

/// `<key>NAME</key>` then `<string>VALUE</string>`, with Go's whitespace class
/// between and inside the key.
fn after_key_string(text: &str, key: &str) -> Option<String> {
    let mut rest = text;
    loop {
        let at = rest.find("<key>")?;
        rest = &rest[at + 5..];
        let close = rest.find("</key>")?;
        let name = trim_go_space(&rest[..close]);
        let after = &rest[close + 6..];
        rest = after;
        if name != key {
            continue;
        }
        let after = skip_go_space(after);
        let Some(body) = after.strip_prefix("<string>") else {
            // THE KEY IS THERE IN A SHAPE THIS PATTERN DOES NOT RECOGNISE. The
            // caller reports that as a problem rather than as absence, because
            // a plist that names a Program this scan could not read is a gap in
            // the scan and not an empty directory.
            return None;
        };
        let end = body.find("</string>")?;
        return Some(body[..end].to_string());
    }
}

/// `<key>NAME</key>` then `<array>` then its first `<string>`.
fn after_key_array_first_string(text: &str, key: &str) -> Option<String> {
    let mut rest = text;
    loop {
        let at = rest.find("<key>")?;
        rest = &rest[at + 5..];
        let close = rest.find("</key>")?;
        let name = trim_go_space(&rest[..close]);
        let after = &rest[close + 6..];
        rest = after;
        if name != key {
            continue;
        }
        let after = skip_go_space(after);
        // `?` RATHER THAN `let…else { return None }`, which reads the same here:
        // this function returns Option and the absent case IS "no answer". Not to
        // be confused with the Applied-returning apply paths, where `?` cannot
        // express a failure that still carries artefacts and the explicit return
        // is the point (see persist_apply.rs).
        let arr = skip_go_space(after.strip_prefix("<array>")?);
        let body = arr.strip_prefix("<string>")?;
        let end = body.find("</string>")?;
        return Some(body[..end].to_string());
    }
}

/// Does the text carry a `Program`-ish key at all?
///
/// Used only to tell "no Program key" from "a Program key this pattern did not
/// recognise" — the distinction that decides whether the scan reports a gap.
pub fn mentions_a_program_key(data: &[u8]) -> bool {
    String::from_utf8_lossy(data).contains("<key>Program")
}

/// The launchd directories this family looks in.
///
/// THE USER'S OWN FIRST, because a proxy that needs no root is the one an
/// unprivileged operator can install — and the order is the scan's reporting
/// order.
pub fn launchd_plist_dirs(home: &str) -> Vec<String> {
    let mut dirs = Vec::new();
    if !home.is_empty() {
        dirs.push(format!("{home}/Library/LaunchAgents"));
    }
    dirs.push("/Library/LaunchAgents".into());
    dirs.push("/Library/LaunchDaemons".into());
    dirs
}

/// Read a proxy's engagement marker out of its `.rdmark` section.
///
/// THE MARKER IS WRITTEN BY THE GENERATOR, NEVER BY THIS CORE: the console
/// builds the library and this core only ever copies a file it was handed into
/// place, so it has nothing of its own left to stamp. Reading it is how a scan
/// tells our artefacts from a third party's.
///
/// AN EMPTY STRING MEANS THE SECTION IS ABSENT, which is a third party's
/// library and not an error. A section that EXISTS AND CANNOT BE READ is an
/// `Err`, which is a third fact — and conflating it with "absent" is what this
/// doc used to promise and the code used to get wrong.
///
/// WHY IT MATTERED: an unmarked dylib is deliberately NOT a scan hit
/// (`dylib_family`), so a library of ours whose `.rdmark` section could not be
/// read was neither a hit nor a problem — it VANISHED from the sweep. The
/// reachable trigger is a truncated file, i.e. an interrupted copy, which is
/// precisely the half-installed state a scan exists to find. The PE side had
/// already fixed this class, in its own words: "conflating the two is what let
/// a broken fixture agree with itself on the reference side."
///
/// Go is explicit about the same thing at
/// pkg/command/persist_apply_dylibproxy_darwin.go:1444 — `sec.Data()`'s error
/// becomes a problem carrying the path, because "it is a file this probe could
/// not read, a different fact".
pub fn read_marker(path: &str) -> MarkerRead {
    let data = match std::fs::read(path) {
        Ok(d) => d,
        // THE KIND, NOT THE TEXT. This used to flatten every failure into a
        // `String` and the caller then asked `e.contains("No such file")` —
        // which is `std::io::Error`'s Display, built by the C library's
        // `strerror`, and therefore neither stable nor the thing being asked
        // about. Go asks `os.IsNotExist(merr)`, so this asks the same question
        // of the same value.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return MarkerRead::Absent,
        Err(e) => return MarkerRead::Unreadable(format!("{path}: {e}")),
    };
    match marker_from_bytes(&data) {
        Ok(m) => MarkerRead::Marker(m),
        Err(e) => MarkerRead::Unreadable(format!("{path}: {e}")),
    }
}

/// What reading a marker found — Go's three-way switch, as three variants.
///
/// THREE OUTCOMES AND NOT TWO, because the reference's own scan branches three
/// ways (`persist_apply_dylibproxy_darwin.go:1715`) and the middle one is the
/// easiest to lose.
pub enum MarkerRead {
    /// The section's contents. AN EMPTY STRING IS LEGAL AND NOT A HIT: no
    /// section at all is a third party's library, or one of ours from before
    /// markers existed.
    Marker(String),
    /// The file is GONE. Listed by a directory read a moment ago and absent by
    /// the time this reached it, so there is nothing at this locator to report
    /// either way — not a hit, and not a problem.
    Absent,
    /// Unreadable, locked, or not a Mach-O at all: a file this probe COULD NOT
    /// READ, which is a different fact from a file without a marker and travels
    /// as a problem carrying the path.
    Unreadable(String),
}

/// The same, for bytes in hand — which is what makes it testable against a
/// fixture on any platform.
pub fn marker_from_bytes(data: &[u8]) -> Result<String, String> {
    use object::read::macho::{MachOFile32, MachOFile64};

    match FileKind::parse(data) {
        Ok(FileKind::MachO64) => {
            let f = MachOFile64::<Endianness>::parse(data)
                .map_err(|e| format!("not a Mach-O file this family can read: {e}"))?;
            marker_of(&f)
        }
        Ok(FileKind::MachO32) => {
            let f = MachOFile32::<Endianness>::parse(data)
                .map_err(|e| format!("not a Mach-O file this family can read: {e}"))?;
            marker_of(&f)
        }
        // A UNIVERSAL LIBRARY IS NOT WHAT THE GENERATOR WRITES, and reading one
        // slice's section would be a guess about which slice loads. Reported as
        // unreadable rather than half-read.
        other => Err(format!(
            "not a thin Mach-O file this family can read: {other:?}"
        )),
    }
}

fn marker_of<'d, O: object::Object<'d>>(f: &O) -> Result<String, String> {
    use object::ObjectSection;
    let want = crate::persistwire::PROXY_MARKER_SECTION;
    for s in f.sections() {
        // A NAME THAT DOES NOT DECODE IS NOT OURS, and skipping it loses
        // nothing: a Mach-O section name is a fixed 16-byte field and ours is
        // ASCII, so a name `object` cannot read as UTF-8 cannot be equal to it.
        // Said rather than left implicit, because the `.ok() == Some(…)` it
        // replaces read like a swallowed error.
        if s.name().ok() != Some(want) {
            continue;
        }
        return match s.data() {
            Ok(d) => {
                // TRIMMED OF TRAILING NULs, because the section is padded to
                // its alignment and the marker is a fixed-length token inside
                // it.
                let end = d.iter().rposition(|b| *b != 0).map(|i| i + 1).unwrap_or(0);
                Ok(String::from_utf8_lossy(&d[..end]).into_owned())
            }
            // THE THIRD FACT. Not "no marker": the section is there and this
            // probe could not read it.
            Err(e) => Err(format!("reading the {want} section: {e}")),
        };
    }
    Ok(String::new())
}

// ── The library inspection, as a decision over facts ────────────────────────
//
// The contract is `core-rs/testdata/persist-dylibfamily-vectors.json`.
//
// WHY A PROXY GETS SEVEN DISTINCT REFUSALS. A proxy is a library the host
// program loads INSTEAD of one it expected. Get it wrong and the host CRASHES —
// on a machine the operator is trying not to disturb, with an artefact already
// on disk. So the install refuses on seven grounds rather than finding out at
// load time, and each refusal names what would break and how to rebuild.
//
// THE ASYMMETRY BETWEEN THE TWO KEYS IS THE THING TO GET RIGHT. The DISCRETE
// key installs where nothing exists, so the proxy must NOT forward: a missing
// LC_LOAD_WEAK_DYLIB is skipped silently by dyld, so nothing at the position was
// ever required, and a proxy that re-exports would make dyld fail the load of a
// library the host was previously tolerating as ABSENT — turning a tolerated gap
// into a crash. The SLOT key renames a genuine library aside, so the proxy MUST
// forward to its new name or every symbol the host resolves through it
// disappears.

/// Everything the library inspection decides on.
///
/// IT IS FACTS AND NOT PATHS because reading the library and the host binary is
/// I/O, and deciding what their contents MEAN is not. Lifting the decision out
/// lets the vectors carry combinations no file on any host happens to have — a
/// library whose re-export names the wrong backup, say.
#[derive(Debug, Clone, Default)]
pub struct LibraryFacts {
    /// For the messages.
    pub library: String,
    /// For the messages.
    pub host_binary: String,
    /// The staged library's architecture in Go's vocabulary, or empty when its
    /// CPU type is one this family does not recognise.
    pub lib_machine: String,
    pub lib_cputype: u32,
    /// Every architecture the host binary carries.
    pub host_machines: Vec<String>,
    /// Every `LC_REEXPORT_DYLIB` name in the staged library.
    pub reexports: Vec<String>,
    /// The path the install claims the library launches.
    pub payload: String,
    /// Whether that string appears anywhere in the library's bytes.
    pub payload_in_bytes: bool,
    /// Where the genuine library will be renamed to, or empty for the discrete
    /// case where there is no genuine library at all.
    pub backup: String,
}

/// Why this library must not be installed, and whether the answer is about the
/// library or about our ability to read it.
///
/// `readable` IS WHAT `locate` NEEDS: a library it could not read is not a
/// reason to call a position infeasible, while a library it read and found wrong
/// is.
pub fn library_problem_from(f: &LibraryFacts) -> (String, bool) {
    if f.lib_machine.is_empty() {
        return (
            format!(
                "dylib-proxy: {} reports an unrecognised CPU type 0x{:x}, so whether it matches \
                 {} could not be determined",
                f.library, f.lib_cputype, f.host_binary
            ),
            false,
        );
    }
    // A UNIVERSAL HOST MATCHES IF *ANY* SLICE DOES, because dyld loads the slice
    // the process is running.
    if !f.host_machines.contains(&f.lib_machine) {
        return (
            format!(
                "dylib-proxy: {} is {} but host-binary {} is {} — a wrong-architecture proxy is \
                 a silent load failure that breaks the host program (spec §8.1 step 2); rebuild \
                 the proxy against this host binary",
                f.library,
                f.lib_machine,
                f.host_binary,
                f.host_machines.join("/")
            ),
            true,
        );
    }

    if f.backup.is_empty() {
        // THE DISCRETE CASE: nothing exists at the position, so there is no
        // renamed-aside original for a re-export to resolve to.
        if !f.reexports.is_empty() {
            return (
                format!(
                    "dylib-proxy: {} re-exports {}, but this key installs at a position where \
                     nothing exists — there is no renamed-aside original for a re-export to \
                     resolve to, so dyld would fail the load of a library the host was \
                     previously tolerating as absent; build this one with --mode stub",
                    f.library,
                    go_list(&f.reexports)
                ),
                true,
            );
        }
    } else {
        // THE SLOT CASE: the genuine library is about to be renamed aside, so
        // the proxy MUST forward to its new name.
        //
        // THE PREFIX PLUS THE *BASE* NAME, never the full path, because
        // @loader_path already resolves to the directory. That is the one a port
        // most easily gets wrong.
        let want = format!(
            "{}{}",
            crate::persistwire::DARWIN_FORWARD_PREFIX,
            base_of(&f.backup)
        );
        if f.reexports.is_empty() {
            return (
                format!(
                    "dylib-proxy-slot: {} carries no LC_REEXPORT_DYLIB at all — it forwards \
                     nothing, so every symbol the host program resolves through {} would be \
                     gone the moment the genuine library is renamed aside",
                    f.library, f.backup
                ),
                true,
            );
        }
        // EVERY re-export must be the wanted one, not just one of them: a
        // second forward to a name nothing creates fails the load just as
        // surely as a first.
        for got in &f.reexports {
            if *got != want {
                return (
                    format!(
                        "dylib-proxy-slot: {} re-exports {:?}, but this install renames the \
                         genuine library to {}, so the proxy must re-export {:?} — a proxy \
                         forwarding to a name nothing will ever create breaks the host program \
                         on its next load; rebuild it with --forward-to {}",
                        f.library,
                        got,
                        f.backup,
                        want,
                        base_of(&f.backup)
                    ),
                    true,
                );
            }
        }
    }

    // THE PAYLOAD IS COMPILED INTO THE LIBRARY ON THE CONSOLE, so the param
    // cannot change what a staged library launches. An EMPTY payload claims
    // nothing, so there is nothing to check.
    if !f.payload.is_empty() && !f.payload_in_bytes {
        return (
            format!(
                "dylib-proxy: {} does not contain the payload path {:?} anywhere in its bytes, \
                 so it was not built with the payload this install names — the payload is \
                 compiled INTO the library on the console, so the param cannot change what a \
                 staged library launches; rebuild the proxy with --payload {}, or correct the \
                 param",
                f.library, f.payload, f.payload
            ),
            true,
        );
    }
    (String::new(), true)
}

// ── The slot verify truth table ────────────────────────────────────────────

/// What verify can observe about one slot artefact.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SlotVerifyFacts {
    pub proxy_present: bool,
    pub backup_present: bool,
    pub matches_genuine: bool,
    pub forwards_to_backup: bool,
}

/// Fold those four facts into the two flags the verdict is built from.
///
/// IT IS A VALUE AND THE VECTORS LIST ALL SIXTEEN COMBINATIONS, because every
/// input is filesystem state: a branch no arrangement of files on the testing
/// host happens to produce is unreachable by any test that goes through the
/// filesystem, and a mutation on it survives.
pub fn slot_verify_outcome(f: SlotVerifyFacts) -> (bool, bool) {
    if !f.proxy_present && !f.backup_present {
        // Nothing at locator, no backup either: no trace of this install
        // remains.
        return (false, true);
    }
    if f.proxy_present && f.matches_genuine && !f.backup_present {
        // THE CLEAN REVERT — the genuine library back at locator and the backup
        // gone. Two blind stats misread this as "locator occupied, backup
        // absent" and fall into the catch-all, so a ledger row already correctly
        // closed by a revert could never close.
        return (false, true);
    }
    if f.proxy_present && f.matches_genuine && f.backup_present {
        // The genuine is back AND our own backup is still there: a HALF-reverted
        // install. Absent would be a lie, because a file our install created is
        // still on the host even though the position looks clean.
        return (true, true);
    }
    if f.proxy_present && f.forwards_to_backup && f.backup_present {
        // THE ORDINARY INSTALLED SHAPE: the library at locator re-exports
        // through the forward prefix plus the backup's base name, and the backup
        // it forwards to is still there.
        return (true, false);
    }
    // Every other combination — nothing at locator but the backup survives;
    // something at locator that is neither the genuine nor forwarding to the
    // backup; or the proxy stranded without its forward target — is a state the
    // host is still modified by, but neither a clean Present nor an honest
    // Absent. ABSENT would let the ledger drop a row that still needs a revert,
    // and PRESENT would tell an operator a third party's file is our proxy.
    (true, true)
}

/// The fold across every artefact in a descriptor.
///
/// PARTIALLY THERE IS UNKNOWN, as in every family: one install can leave several
/// artefacts, and "one present and one absent" has no honest single verdict.
pub fn verdict_of(saw_present: bool, saw_absent: bool) -> crate::persistwire::Verdict {
    use crate::persistwire::Verdict;
    match (saw_present, saw_absent) {
        (true, true) => Verdict::Unknown,
        (true, false) => Verdict::Present,
        _ => Verdict::Absent,
    }
}
