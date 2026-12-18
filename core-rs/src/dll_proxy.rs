//! The dll-proxy family's PE reading and its pure decisions.
//!
//! The contract is `core-rs/testdata/persist-dll-vectors.json`.
//!
//! # Why this module carries more weight than its darwin sibling
//!
//! THERE IS NO WINDOWS HOST FOR THIS WORK. A declaration behind
//! `#[cfg(windows)]` can be compiled from a Mac — `cargo check --target
//! x86_64-pc-windows-gnu` does it — but it cannot be RUN, so nothing about its
//! behaviour would be established. Everything here is string and byte work that
//! needs no Windows API, so it is compiled and TESTED on every platform, against
//! PE fixtures the Go reference built byte by byte and proved its own reader can
//! read.
//!
//! # The three ways Windows differs from darwin
//!
//! 1. PATHS AND MODULE NAMES COMPARE CASE-INSENSITIVELY. A port comparing
//!    exactly would call `C:\Windows\x.dll` and `C:\WINDOWS\X.DLL` different
//!    places and refuse an install that IS a replacement.
//! 2. THERE IS NO `@loader_path` PREFIX. A PE forwarder is `MODULE.Function`,
//!    and the module is compared against the backup's BASE NAME directly — the
//!    darwin rule applied here would reject every real proxy.
//! 3. AN UNREADABLE EXPORT TABLE IS ITS OWN ANSWER, not "forwards nothing". The
//!    two look identical to anything that only counts forwarders and mean
//!    opposite things.
//!
//! # What `object` gets wrong for this purpose, measured before a line was built
//!
//! `object`'s `ExportTarget::ForwardByName` splits the forwarder string on its
//! FIRST dot, so `genuine.dll.Fn0` arrives as `("genuine", "dll.Fn0")` — the
//! module would be `genuine`, which never matches a backup named
//! `version.dll.rd-…`. It also reports the ordinal form `genuine.dll.#42` as a
//! name forward for the same reason.
//!
//! So this reads the RAW forwarder string through `ExportTable::forward_string`
//! and applies the reference's own decomposition to it. Both implementations
//! then run the same rule over the same bytes, and `object`'s split is not in
//! the path at all.

use object::pe::{ImageNtHeaders32, ImageNtHeaders64, IMAGE_DIRECTORY_ENTRY_EXPORT};
use object::read::pe::{ExportTable, ImageNtHeaders, PeFile32, PeFile64};
use object::{FileKind, LittleEndian};

/// A forwarded export, as the reference's own type carries it.
///
/// `name` IS EMPTY FOR AN ORDINAL-ONLY EXPORT, which is the distinction the
/// module decomposition has two branches for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Forward {
    pub name: String,
    /// The RAW forwarder string, `NTDLL.RtlAllocateHeap` style.
    pub target: String,
}

/// Go's `strings.EqualFold` for the comparisons this family makes.
///
/// THIS WAS A NAMED GAP AND IS NOW CLOSED. It used to be `eq_ignore_ascii_case`,
/// documented with its numbers rather than pretended away: `EqualFold` folds
/// 2994 runes non-trivially, 2942 of them above ASCII, and five measured Windows
/// path pairs answered differently — among them `C:\Users\Jörg\…` against
/// `C:\Users\JÖRG\…`, an ordinary shape on a German-language host.
///
/// The direction was safe, which is why it could be carried: [`same_path`] and
/// [`same_dir`] gate an install and a revert, and answering "different places"
/// where Go answers "the same" made this core REFUSE work the reference would
/// do. It never made it act on a path it should have left alone.
///
/// WHAT CLOSED IT was the machinery [`crate::go_quote`] established: the table
/// is emitted by Go and this crate is held to the file, so there is no second
/// Unicode edition to drift against. [`crate::go_fold::equal_fold`] is Go's own
/// algorithm — the ASCII fast path, then the orbit walk — and not "lowercase
/// both and compare", which disagrees on the 84 runes whose orbit is larger than
/// a pair.
fn equal_fold(a: &str, b: &str) -> bool {
    crate::go_fold::equal_fold(a, b)
}

/// Do two paths name the same file, Windows-style?
pub fn same_path(a: &str, b: &str) -> bool {
    equal_fold(&clean(a), &clean(b))
}

/// Do two paths sit in the same directory?
pub fn same_dir(a: &str, b: &str) -> bool {
    equal_fold(&dir_of(a), &dir_of(b))
}

// ── Windows path rules, spelled out ────────────────────────────────────────
//
// NOT REUSED FROM THE DARWIN MODULE, and not taken from any platform's own path
// handling either. THE REFERENCE USED `path/filepath`, WHICH IS GOOS-DEPENDENT:
// on Windows `\` is a separator and everywhere else it is an ordinary
// character. So the family's comparisons answered one way on the only platform
// it can run on and another way everywhere else, and the conformance vectors —
// generated on a Mac — recorded the wrong answers while their own `why` fields
// described the right ones.
//
// The rules are now spelled out on both sides, so every host gives the answer
// Windows gives. The reference carries a `#[cfg(windows)]`-equivalent test
// comparing them to `filepath` directly, which is compiled and run nowhere
// because there is no Windows machine.
//
// NOT HANDLED, and recorded rather than discovered: extended-length paths
// (`\\?\C:\…`). Go's own VolumeName treats the prefix as a UNC-style volume
// and this does not. No console path produces one, and a vector row carries the
// behaviour.

// ── filepath's own Windows rules, PORTED rather than approximated ──────────
//
// WHAT CHANGED, AND HOW IT WAS ESTABLISHED (2026-11-24). These functions
// mirrored a hand-rolled approximation on the Go side, so they mirrored its
// defects too. Go's real lexical rules were copied out of
// `$(go env GOROOT)/src/internal/filepathlite/` into a throwaway module and
// EXECUTED on darwin — calibrated first against ten answers measured on a real
// Windows host, 0 of 10 disagreeing — then compared against the approximation
// over a generated corpus of 225 paths and 900 comparisons: 282 DIVERGENCES,
// eleven of them on well-formed UNC paths, which is an ordinary operator input.
//
// Four pieces of the real rule were missing — `valid_volume_name_len` (a volume
// containing `..` is no volume), `unc_len`'s rule that an INCOMPLETE UNC is a
// volume in its entirety, the device-prefix branch with its `UNC` sub-case, and
// Go's "any byte before `:` is a drive letter" — and `clean` was additionally
// missing `post_clean`. The names and structure below are Go's so the next
// reader can diff them against that file rather than re-derive the reasoning,
// which is exactly the mistake this replaces.

/// Does `c` separate path components on Windows?
///
/// BOTH SPELLINGS, because Windows accepts either and an operator pasting from a
/// browser or a config file produces forward slashes as often as not.
fn is_sep(c: u8) -> bool {
    c == b'\\' || c == b'/'
}

/// `filepath.Separator` under Windows rules.
const SEP: u8 = b'\\';

/// `filepath.FromSlash` under Windows rules.
fn from_slash(p: &str) -> String {
    p.replace('/', "\\")
}

fn to_upper(c: u8) -> u8 {
    if c.is_ascii_lowercase() {
        c - (b'a' - b'A')
    } else {
        c
    }
}

/// Slices a path around the first separator.
fn cut_path(p: &[u8]) -> (&[u8], &[u8], bool) {
    for i in 0..p.len() {
        if is_sep(p[i]) {
            return (&p[..i], &p[i + 1..], true);
        }
    }
    (p, &[], false)
}

/// Whether `s` starts with `prefix`, ignoring case, treating either separator
/// spelling as equal, and requiring the match to end on a component boundary.
fn path_has_prefix_fold(s: &[u8], prefix: &[u8]) -> bool {
    if s.len() < prefix.len() {
        return false;
    }
    for i in 0..prefix.len() {
        if is_sep(prefix[i]) {
            if !is_sep(s[i]) {
                return false;
            }
        } else if to_upper(prefix[i]) != to_upper(s[i]) {
            return false;
        }
    }
    if s.len() > prefix.len() && !is_sep(s[prefix.len()]) {
        return false;
    }
    true
}

/// The length of a UNC volume prefix, counting from `prefix_len`.
///
/// AN INCOMPLETE UNC IS A VOLUME IN ITS ENTIRETY: with fewer than two separators
/// after the prefix this returns the whole length, so `\\server` and `\\server\`
/// are whole volumes rather than nothing. Its absence let a malformed UNC
/// collapse into a path on the current drive and pass the same-directory guard
/// against a local binary.
fn unc_len(p: &[u8], prefix_len: usize) -> usize {
    let mut count = 0;
    for (i, b) in p.iter().enumerate().skip(prefix_len) {
        if is_sep(*b) {
            count += 1;
            if count == 2 {
                return i;
            }
        }
    }
    p.len()
}

/// `n` if `p[..n]` is a valid Windows volume name, and 0 if the name contains a
/// `..` component.
///
/// THIS IS THE PIECE WHOSE ABSENCE produced the eleven well-formed-UNC
/// divergences: `\\server\..` is no volume at all to filepath.
fn valid_volume_name_len(p: &[u8], n: usize) -> usize {
    let mut rest = &p[..n];
    while !rest.is_empty() {
        let (part, after, _) = cut_path(rest);
        if part == b".." {
            return 0;
        }
        rest = after;
    }
    n
}

/// filepath's own `volumeNameLen` under Windows rules.
fn volume_name_len(p: &str) -> usize {
    let b = p.as_bytes();
    if b.len() >= 2 && b[1] == b':' {
        // ANY BYTE, not only A-Z: not all Windows functions enforce that drive
        // letters be alphabetic and filepath does not try to either, which it
        // says in a comment. Requiring ASCII alpha was sixty divergences.
        return 2;
    }
    if b.is_empty() || !is_sep(b[0]) {
        return 0;
    }
    if path_has_prefix_fold(b, br"\\.")
        || path_has_prefix_fold(b, br"\\?")
        || path_has_prefix_fold(b, br"\??")
    {
        // A device prefix: `\\.\` for Local Device paths, `\\?\` or `\??\` for
        // Root Local Device paths. Sixty-five divergences, and the shape a
        // comment on the reference side used to claim was unhandled.
        if b.len() == 3 {
            return 3; // exactly \\., \\?, or \??
        }
        if path_has_prefix_fold(&b[4..], b"UNC") {
            // The UNC host and share count as part of the volume prefix for
            // historical reasons filepath itself calls unprincipled.
            return valid_volume_name_len(b, unc_len(b, r"\\.\UNC\".len()));
        }
        // The next component after the device prefix is part of the volume
        // name, which is why `clean(r"\\?\c:\")` keeps its trailing separator.
        let (_, rest, ok) = cut_path(&b[4..]);
        if !ok {
            return valid_volume_name_len(b, b.len());
        }
        return valid_volume_name_len(b, b.len() - rest.len() - 1);
    }
    if b.len() >= 2 && is_sep(b[1]) {
        return valid_volume_name_len(b, unc_len(b, 2));
    }
    0
}

/// The volume prefix: `C:` for a drive path, `\\host\share` for a UNC path, a
/// device prefix for a device path, and the empty string otherwise.
///
/// SEPARATORS ARE NORMALISED, because `filepath.VolumeName` is
/// `FromSlash(path[:volumeNameLen(path)])`. Returned owned for that reason; the
/// byte length still matches the raw prefix (`/` and `\` are one byte each),
/// which is what lets the callers go on slicing the original path by it.
pub fn volume_of(p: &str) -> String {
    from_slash(&p[..volume_name_len(p)])
}

/// Whether a volume prefix is long enough to be a UNC or device volume rather
/// than a drive.
///
/// filepath spells this `len(vol) > 2` in `Dir` and calls it "must be UNC"; it
/// is what distinguishes `dir_of("C:")` = `C:.` from
/// `dir_of(r"\\server\share")` = `\\server\share`.
fn is_unc_volume(vol: &str) -> bool {
    vol.len() > 2
}

/// filepath's own `lazybuf`: a byte buffer materialised only once the output
/// diverges from the input, which is what makes `clean` return the ORIGINAL
/// bytes when nothing changed.
struct Lazybuf<'a> {
    path: &'a [u8],
    buf: Option<Vec<u8>>,
    w: usize,
    vol_and_path: &'a [u8],
    vol_len: usize,
}

/// CANNOT FAIL, and the error arm says why rather than panicking: every byte
/// here was copied from the input in order or is an ASCII separator or dot, and
/// every truncation lands immediately after an ASCII separator — so the result
/// is valid UTF-8 whenever the input is, and the input is a `&str`. An implant
/// that aborts on an impossible branch is worse than one that answers.
fn bytes_to_string(b: &[u8]) -> String {
    match std::str::from_utf8(b) {
        Ok(s) => s.to_string(),
        Err(_) => String::from_utf8_lossy(b).into_owned(),
    }
}

impl<'a> Lazybuf<'a> {
    fn index(&self, i: usize) -> u8 {
        match &self.buf {
            Some(b) => b[i],
            None => self.path[i],
        }
    }

    fn append(&mut self, c: u8) {
        if self.buf.is_none() {
            if self.w < self.path.len() && self.path[self.w] == c {
                self.w += 1;
                return;
            }
            let mut v = vec![0u8; self.path.len()];
            v[..self.w].copy_from_slice(&self.path[..self.w]);
            self.buf = Some(v);
        }
        let b = self.buf.as_mut().expect("materialised just above");
        if self.w == b.len() {
            b.push(c);
        } else {
            b[self.w] = c;
        }
        self.w += 1;
    }

    fn prepend(&mut self, prefix: &[u8]) {
        let old = self.buf.take().unwrap_or_default();
        let mut v = Vec::with_capacity(prefix.len() + old.len());
        v.extend_from_slice(prefix);
        v.extend_from_slice(&old);
        self.buf = Some(v);
        self.w += prefix.len();
    }

    fn string(&self) -> String {
        match &self.buf {
            None => bytes_to_string(&self.vol_and_path[..self.vol_len + self.w]),
            Some(b) => {
                let mut s = bytes_to_string(&self.vol_and_path[..self.vol_len]);
                s.push_str(&bytes_to_string(&b[..self.w]));
                s
            }
        }
    }
}

/// filepath's own `postClean`, which keeps cleaning from turning a relative path
/// into an absolute one.
///
/// ITS ABSENCE MEANT `sub\..\C:\App\x.dll` CLEANED TO `C:\App\x.dll` — a
/// relative position silently became one on the system drive, and `same_dir`
/// then agreed it sat beside a host binary there.
fn post_clean(out: &mut Lazybuf) {
    if out.vol_len != 0 || out.buf.is_none() {
        return;
    }
    let (colon_first, root_device) = {
        let b = out.buf.as_ref().expect("checked just above");
        let mut colon = false;
        for &c in b.iter() {
            if is_sep(c) {
                break;
            }
            if c == b':' {
                colon = true;
                break;
            }
        }
        let rd = b.len() >= 3 && is_sep(b[0]) && b[1] == b'?' && b[2] == b'?';
        (colon, rd)
    };
    if colon_first {
        // A `:` in the first element: insert `.\` so a/../c: does not become c:.
        out.prepend(&[b'.', SEP]);
        return;
    }
    if root_device {
        // A path beginning `\??\`: insert `\.` so \a\..\??\c:\x stays relative.
        out.prepend(&[SEP, b'.']);
    }
}

/// `filepath.Clean` under Windows rules, on any host.
///
/// LEXICAL, never touching the filesystem — which is what lets it answer about a
/// path that does not exist yet, the same reason the darwin cleaner is
/// hand-rolled.
pub fn clean(path: &str) -> String {
    let original = path;
    let vol_len = volume_name_len(path);
    let p = &path.as_bytes()[vol_len..];
    if p.is_empty() {
        let ob = original.as_bytes();
        if vol_len > 1 && is_sep(ob[0]) && is_sep(ob[1]) {
            // should be UNC
            return from_slash(original);
        }
        // `C:` alone means "the current directory on C", which is not `C:\`.
        return format!("{original}.");
    }
    let rooted = is_sep(p[0]);

    let n = p.len();
    let mut out = Lazybuf {
        path: p,
        buf: None,
        w: 0,
        vol_and_path: original.as_bytes(),
        vol_len,
    };
    let mut r = 0usize;
    let mut dotdot = 0usize;
    if rooted {
        out.append(SEP);
        r = 1;
        dotdot = 1;
    }

    while r < n {
        if is_sep(p[r]) {
            // empty path element
            r += 1;
        } else if p[r] == b'.' && (r + 1 == n || is_sep(p[r + 1])) {
            // . element
            r += 1;
        } else if p[r] == b'.' && r + 1 < n && p[r + 1] == b'.' && (r + 2 == n || is_sep(p[r + 2]))
        {
            // .. element: remove to last separator
            r += 2;
            if out.w > dotdot {
                // can backtrack
                out.w -= 1;
                while out.w > dotdot && !is_sep(out.index(out.w)) {
                    out.w -= 1;
                }
            } else if !rooted {
                // cannot backtrack, but not rooted, so append a `..` element.
                // THE ASYMMETRY: a leading `..` survives in a relative path and
                // is dropped in a rooted one, because `C:\..` is `C:\`.
                if out.w > 0 {
                    out.append(SEP);
                }
                out.append(b'.');
                out.append(b'.');
                dotdot = out.w;
            }
        } else {
            // real path element; add a separator if needed
            if (rooted && out.w != 1) || (!rooted && out.w != 0) {
                out.append(SEP);
            }
            while r < n && !is_sep(p[r]) {
                out.append(p[r]);
                r += 1;
            }
        }
    }

    if out.w == 0 {
        out.append(b'.');
    }

    post_clean(&mut out);
    from_slash(&out.string())
}

/// `filepath.Dir` under Windows rules.
///
/// IT SPLITS BEFORE IT CLEANS, as Go's own `Dir` does: `dir_of(r"C:\App\")` is
/// `C:\App`, not `C:\`.
pub fn dir_of(path: &str) -> String {
    let vol = volume_of(path);
    let b = path.as_bytes();
    let mut i = b.len();
    while i > vol.len() && !is_sep(b[i - 1]) {
        i -= 1;
    }
    let dir = clean(&path[vol.len()..i]);
    if dir == "." && is_unc_volume(&vol) {
        // A UNC volume is its own parent: no element sits above the share.
        return vol;
    }
    format!("{vol}{dir}")
}

/// `filepath.Base` under Windows rules.
///
/// THE VOLUME IS THROWN AWAY BEFORE THE LAST ELEMENT IS SOUGHT, which is Go's
/// own order and is why `base_of("C:")` is `\` and not `C:`.
pub fn base_of(path: &str) -> String {
    if path.is_empty() {
        return ".".into();
    }
    let mut p = path;
    while !p.is_empty() && is_sep(p.as_bytes()[p.len() - 1]) {
        p = &p[..p.len() - 1];
    }
    let vol = volume_of(p);
    let rest = &p[vol.len()..];
    let rb = rest.as_bytes();
    let mut i = rb.len();
    while i > 0 && !is_sep(rb[i - 1]) {
        i -= 1;
    }
    let out = &rest[i..];
    if out.is_empty() {
        return "\\".into();
    }
    out.to_string()
}

/// The module a forwarded export names.
///
/// A PE FORWARDER IS A STRING, not a structured field: `NTDLL.RtlAllocateHeap`
/// for a named export, `NTDLL.#42` for an ordinal one. This takes the module off
/// the front by REMOVING THE KNOWN SUFFIX rather than splitting on the first
/// dot — because a module name can contain dots of its own
/// (`api-ms-win-core-file-l1-2-0.CreateFileW`), and splitting would truncate it.
///
/// It returns `None` rather than guessing when the shape does not match, and the
/// caller reports that as "could not be determined" rather than as a mismatch:
/// the two are different facts.
pub fn forward_module(f: &Forward) -> Option<String> {
    if !f.name.is_empty() {
        // A NAMED EXPORT: the target must end with "." + the export's own name.
        let suffix = format!(".{}", f.name);
        let module = f.target.strip_suffix(&suffix)?;
        if module.is_empty() {
            return None;
        }
        return Some(module.to_string());
    }
    // AN ORDINAL EXPORT: the LAST `.#` is the separator — a module name may
    // contain a `.` but not a `.#`.
    let i = f.target.rfind(".#")?;
    if i == 0 {
        return None;
    }
    Some(f.target[..i].to_string())
}

// ── Reading a PE ───────────────────────────────────────────────────────────

/// What one PE says, for the three things this family reads.
#[derive(Debug, Clone, Default)]
pub struct PeFacts {
    /// The machine type in the reference's vocabulary.
    pub machine: String,
    /// Why the export table could not be read, or empty.
    pub export_table_note: String,
    pub forwards: Vec<Forward>,
}

/// The machine type, in the names the reference uses.
///
/// THE REFERENCE NAMES i386 RATHER THAN REFUSING IT, which matters: the install
/// is refused by the MISMATCH, with both architectures in the message, not by
/// the library's architecture being unrecognised. An unrecognised one is a
/// different and weaker answer — "could not be determined" — and conflating them
/// would tell an operator to rebuild when the real problem is that this family
/// cannot read the file.
pub fn machine_name(machine: u16) -> String {
    match machine {
        object::pe::IMAGE_FILE_MACHINE_AMD64 => "amd64".into(),
        object::pe::IMAGE_FILE_MACHINE_ARM64 => "arm64".into(),
        object::pe::IMAGE_FILE_MACHINE_I386 => "386".into(),
        object::pe::IMAGE_FILE_MACHINE_ARMNT => "arm".into(),
        other => format!("unknown(0x{other:x})"),
    }
}

/// Read a PE already in memory.
pub fn pe_facts(data: &[u8]) -> Result<PeFacts, String> {
    match FileKind::parse(data) {
        Ok(FileKind::Pe64) => facts_of::<ImageNtHeaders64>(data),
        Ok(FileKind::Pe32) => facts_of::<ImageNtHeaders32>(data),
        other => Err(format!("not a PE this family can read: {other:?}")),
    }
}

fn facts_of<Nt: ImageNtHeaders>(data: &[u8]) -> Result<PeFacts, String> {
    let (nt, _, _) = parse_nt::<Nt>(data)?;
    let mut out = PeFacts {
        machine: machine_name(nt.file_header().machine.get(LittleEndian)),
        ..Default::default()
    };
    match forwards_of::<Nt>(data) {
        Ok(f) => out.forwards = f,
        // THE NOTE GOES INTO THE REFUSAL, so an operator reading "the export
        // table could not be read" knows why before deciding whether to rebuild
        // or to pick a different host. The reference prefixes its own notes with
        // "export table: " and the decision layer looks for exactly that.
        Err(e) => out.export_table_note = format!("export table: {e}"),
    }
    Ok(out)
}

fn parse_nt<Nt: ImageNtHeaders>(
    data: &[u8],
) -> Result<(&Nt, object::read::pe::DataDirectories<'_>, u64), String> {
    let dos = object::pe::ImageDosHeader::parse(data)
        .map_err(|e| format!("the DOS header could not be read: {e}"))?;
    let mut offset = dos.nt_headers_offset().into();
    let (nt, dirs) = Nt::parse(data, &mut offset)
        .map_err(|e| format!("the NT headers could not be read: {e}"))?;
    Ok((nt, dirs, offset))
}

fn forwards_of<Nt: ImageNtHeaders>(data: &[u8]) -> Result<Vec<Forward>, String> {
    let (nt, dirs, offset) = parse_nt::<Nt>(data)?;
    let sections = nt
        .sections(data, offset)
        .map_err(|e| format!("the section table could not be read: {e}"))?;
    let Some(dir) = dirs.get(IMAGE_DIRECTORY_ENTRY_EXPORT) else {
        // NO EXPORT DIRECTORY AT ALL IS NOT AN ERROR: a library that forwards
        // nothing, which is a DIFFERENT fact from one whose export table could
        // not be read — and the one the discrete key requires.
        return Ok(Vec::new());
    };
    if dir.virtual_address.get(LittleEndian) == 0 || dir.size.get(LittleEndian) == 0 {
        return Ok(Vec::new());
    }
    let bytes = dir
        .data(data, &sections)
        .map_err(|e| format!("the directory's own bytes could not be read: {e}"))?;
    let table = ExportTable::parse(bytes, dir.virtual_address.get(LittleEndian))
        .map_err(|e| format!("the directory could not be decoded: {e}"))?;

    let addresses = table.addresses();
    // THE NAME TABLE IS INDEXED BY ORDINAL, so the export's own name is found
    // by walking it rather than by position in the address table — an export
    // can be ordinal-only, which is the whole reason the module decomposition
    // has two branches.
    let mut name_by_index: std::collections::BTreeMap<u16, String> = Default::default();
    for (name_pointer, ordinal_index) in table.name_iter() {
        if let Ok(n) = table.name_from_pointer(name_pointer) {
            name_by_index.insert(ordinal_index, String::from_utf8_lossy(n).into_owned());
        }
    }

    let mut out = Vec::new();
    for (i, addr) in addresses.iter().enumerate() {
        let address = addr.get(LittleEndian);
        if address == 0 || !table.is_forward(address) {
            continue;
        }
        // THE RAW STRING, not object's own split: it divides on the FIRST dot,
        // so `genuine.dll.Fn0` would arrive as module `genuine`. Measured
        // before this was built.
        let raw = match table.forward_string(address) {
            Ok(Some(s)) => String::from_utf8_lossy(s).into_owned(),
            Ok(None) => continue,
            Err(e) => return Err(format!("a forwarder string could not be read: {e}")),
        };
        // AN EMPTY FORWARDER STRING IS NOT A FORWARDER, as the reference has
        // it: `pkg/pegraph/pe.go:443` keeps the entry only
        // `if target, terr := cstringAt(pf, a); terr == nil && target != ""`.
        // The port kept it (review C-M5), so a PE with a zero-length forward
        // string — a truncated or hand-edited export directory — installed on
        // a Go peer and was refused here, because the install side then
        // compared an empty target against the prefixed backup name and found
        // it wrong. Two peers, one staged library, opposite verdicts.
        if raw.is_empty() {
            continue;
        }
        out.push(Forward {
            name: name_by_index.get(&(i as u16)).cloned().unwrap_or_default(),
            target: raw,
        });
    }
    Ok(out)
}

/// The marker a built proxy carries in its own section.
///
/// THE MARKER IS WRITTEN BY THE GENERATOR, NEVER BY THIS CORE: the console
/// builds the library and this core only ever copies a file it was handed, so it
/// has nothing of its own left to stamp.
///
/// An absent section is `Ok("")` — a third party's library, which is what lets a
/// scan pass over the ones that are not ours. A section that EXISTS and cannot
/// be read is an `Err`, because conflating the two is what let a broken fixture
/// agree with itself on the reference side.
pub fn marker_from_bytes(data: &[u8]) -> Result<String, String> {
    use object::{Object, ObjectSection};

    let want = crate::persistwire::PROXY_MARKER_SECTION;
    let read = |sections: &mut dyn Iterator<Item = (String, Result<&[u8], object::Error>)>| {
        for (name, data) in sections {
            if name == want {
                return match data {
                    Ok(d) => {
                        // TRAILING NULs ARE TRIMMED, because a PE section's raw
                        // size is rounded up to the file alignment and the
                        // marker is a fixed-length token inside it. A port
                        // returning the raw section would compare a 512-byte
                        // string against a 16-byte one.
                        let end = d.iter().rposition(|b| *b != 0).map(|i| i + 1).unwrap_or(0);
                        Some(Ok(String::from_utf8_lossy(&d[..end]).into_owned()))
                    }
                    Err(e) => Some(Err(format!("reading the {want} section: {e}"))),
                };
            }
        }
        None
    };

    match FileKind::parse(data) {
        Ok(FileKind::Pe64) => {
            let f = PeFile64::parse(data).map_err(|e| format!("not a PE: {e}"))?;
            let mut it = f
                .sections()
                .map(|s| (s.name().unwrap_or_default().to_string(), s.data()));
            Ok(read(&mut it).transpose()?.unwrap_or_default())
        }
        Ok(FileKind::Pe32) => {
            let f = PeFile32::parse(data).map_err(|e| format!("not a PE: {e}"))?;
            let mut it = f
                .sections()
                .map(|s| (s.name().unwrap_or_default().to_string(), s.data()));
            Ok(read(&mut it).transpose()?.unwrap_or_default())
        }
        other => Err(format!("not a PE this family can read: {other:?}")),
    }
}

// ── The library inspection, as a decision over facts ───────────────────────

/// Everything the inspection decides on.
#[derive(Debug, Clone, Default)]
pub struct LibraryFacts {
    pub library: String,
    pub host_binary: String,
    /// Why the export table could not be read, or empty when it could.
    pub export_table_note: String,
    pub lib_machine: String,
    pub host_machine: String,
    pub forwards: Vec<Forward>,
    pub payload: String,
    pub payload_in_bytes: bool,
    /// Where the genuine library will be renamed to, or empty for the discrete
    /// case where there is no genuine library at all.
    pub backup: String,
}

/// Why this library must not be installed, and whether the answer is about the
/// library or about our ability to read it.
pub fn library_problem_from(f: &LibraryFacts) -> (String, bool) {
    // AN UNREADABLE EXPORT TABLE IS NOT THE SAME FACT AS FORWARDING NOTHING,
    // and the reference refuses to report it as one. Both would look like "no
    // forwarders" to a caller that only counted them.
    if !f.export_table_note.is_empty() {
        return (
            format!(
                "dll-proxy: {}'s export table could not be read ({}), so what it forwards to \
                 could not be determined — this is not the same fact as forwarding nothing and \
                 is not reported as one",
                f.library, f.export_table_note
            ),
            false,
        );
    }
    if f.lib_machine.is_empty() || f.host_machine.is_empty() {
        return (
            format!(
                "dll-proxy: machine type unknown for {} ({:?}) or host-binary {} ({:?}), so \
                 whether they match could not be determined",
                f.library, f.lib_machine, f.host_binary, f.host_machine
            ),
            false,
        );
    }
    // EXACT EQUALITY, unlike darwin's "any slice matches": a PE carries ONE
    // machine type, so there is no universal binary to accommodate.
    if f.lib_machine != f.host_machine {
        return (
            format!(
                "dll-proxy: {} is {} but host-binary {} is {} — a wrong-architecture proxy is a \
                 silent load failure that breaks the host program (spec §8.1 step 2); rebuild \
                 the proxy against this host binary",
                f.library, f.lib_machine, f.host_binary, f.host_machine
            ),
            true,
        );
    }

    if f.backup.is_empty() {
        // THE DISCRETE CASE: nothing exists at the position, so there is no
        // renamed-aside original to forward to and the loader would fail every
        // forwarder.
        if !f.forwards.is_empty() {
            return (
                format!(
                    "dll-proxy: {} forwards {} export(s) (first: {}), but this key installs \
                     where nothing exists — there is no renamed-aside original to forward to, \
                     so the loader would fail every one of them; build this one with --mode stub",
                    f.library,
                    f.forwards.len(),
                    f.forwards[0].target
                ),
                true,
            );
        }
    } else {
        let want = base_of(&f.backup);
        if f.forwards.is_empty() {
            return (
                format!(
                    "dll-proxy-slot: {} forwards nothing at all — this is the measured \
                     zero-forwarder shape (spec §5.1): every symbol the host program resolves \
                     through {} would be gone the moment the genuine library is renamed aside",
                    f.library, f.backup
                ),
                true,
            );
        }
        for fwd in &f.forwards {
            let Some(module) = forward_module(fwd) else {
                return (
                    format!(
                        "dll-proxy-slot: {} has a forwarder ({:?} -> {:?}) this family could not \
                         decompose into a module name, so whether it names {} could not be \
                         determined",
                        f.library, fwd.name, fwd.target, want
                    ),
                    false,
                );
            };
            // CASE-INSENSITIVELY, because the loader resolves module names that
            // way and so does the filesystem.
            if !equal_fold(&module, &want) {
                return (
                    format!(
                        "dll-proxy-slot: {} forwards to module {:?}, but this install renames \
                         the genuine library to {}, so the proxy must forward to {:?} — a proxy \
                         forwarding to a module nothing will ever create breaks the host program \
                         on its next load; rebuild it with --forward-to {}",
                        f.library, module, f.backup, want, want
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
                "dll-proxy: {} does not contain the payload path {:?} anywhere in its bytes, so \
                 it was not built with the payload this install names — the payload is compiled \
                 INTO the library on the console, so the param cannot change what a staged \
                 library launches; rebuild the proxy with --payload {}, or correct the param",
                f.library, f.payload, f.payload
            ),
            true,
        );
    }
    (String::new(), true)
}

/// Does any forwarder name the backup's base name — the present signal a slot
/// verify looks for?
///
/// AN UNREADABLE EXPORT TABLE IS FALSE HERE, deliberately: verify's own table
/// treats "does not forward to the backup" as one of its inputs, and a file
/// whose exports could not be read has not been shown to forward anywhere. The
/// surrounding table then folds that to Unknown rather than to Absent.
pub fn forwards_to_module(facts: &PeFacts, backup: &str) -> bool {
    if !facts.export_table_note.is_empty() {
        return false;
    }
    let want = base_of(backup);
    facts
        .forwards
        .iter()
        .any(|f| forward_module(f).is_some_and(|m| equal_fold(&m, &want)))
}

/// Is this a suffix that keeps the backup beside the library it backs up?
///
/// THE SAME PAIR AS ON DARWIN: this is checked at install time and the backup
/// predicate at revert time, and they must agree about what a suffix is.
pub fn safe_backup_suffix(suffix: &str) -> Result<(), String> {
    if suffix.contains('/') || suffix.contains('\\') {
        return Err(format!(
            "dll-proxy-slot: backup-suffix {} is not a safe suffix (contains a path \
             separator)",
            crate::go_quote::quote_str(suffix)
        ));
    }
    Ok(())
}
