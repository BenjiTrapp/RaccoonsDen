//! `gatekeeper`: what macOS will do with a path at launch — and, with `clear`,
//! making it do nothing.
//!
//! The contract is `core-rs/testdata/gatekeeper-vectors.json`, a byte-identical
//! copy of `pkg/command/testdata/gatekeeper-vectors.json`; a Go test compares
//! the two.
//!
//! # The sentences are the contract
//!
//! This command reads ONE extended attribute. It does not verify a code
//! signature and it does not check notarization, which are Gatekeeper's other
//! inputs — so "no quarantine" means *Gatekeeper will not assess this on a
//! default Mac* and NOT *Apple trusts this*. Every verdict carries a note
//! saying so, and that is not decoration: an operator who read a paraphrase
//! would draw the wrong conclusion about a payload. A port that shortened these
//! strings would be wrong in the dangerous direction, so they are reproduced
//! byte for byte.
//!
//! # Off darwin it reports NO result
//!
//! Not a clean one. `supported: false`, and an assessment that says to run it on
//! the target. Answering "not quarantined" on Linux would tell an operator their
//! payload launches unassessed on a Mac it has never touched — and this core's
//! usual home IS Linux, so the wrong answer would be the common one.

use std::ffi::CString;

/// The attribute LaunchServices and Gatekeeper consult.
pub const QUARANTINE_ATTR: &str = "com.apple.quarantine";

pub const USAGE: &str = "usage: gatekeeper <path> [clear] [json]";

const OFF_TARGET: &str = "com.apple.quarantine is a macOS-only attribute — run this ON the target macOS host; here it cannot be read";
const OFF_TARGET_NOTE: &str =
    "off-target: reporting no result rather than a misleading 'clean' verdict";
const QUARANTINED: &str = "QUARANTINED — Gatekeeper WILL assess this on first launch; an unsigned/un-notarized bundle is blocked or prompts. `clear` strips it.";
const NOT_QUARANTINED: &str = "NOT quarantined — Gatekeeper will NOT assess this on a default Mac; even an unsigned bundle launches without a prompt (the goal of a non-quarantining/SMB delivery).";
const STRIPPED: &str = "quarantine attribute STRIPPED — Gatekeeper will no longer assess this path on launch (active evasion; authorized-lab-only)";
const NOTHING_TO_CLEAR: &str = "no quarantine attribute present — nothing to clear; Gatekeeper already will not assess this path";
const ONLY_XATTR_NOTE: &str =
    "this checks ONLY the quarantine xattr, not code signature/notarization";
const CLEARED_NOTES: [&str; 2] = [
    "code signing / notarization are NOT checked here; 'cleared' ≠ 'trusted by Apple'",
    "a quarantined copy (browser/Mail/AirDrop) would re-acquire the attribute",
];
const NOOP_NOTE: &str = "clear was a no-op (idempotent)";

/// What the command reports. The field names and the omissions are the JSON an
/// operator's console parses.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct Report {
    pub path: String,
    pub supported: bool,
    pub quarantine_present: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub quarantine_value: String,
    #[serde(skip_serializing_if = "is_false")]
    pub cleared: bool,
    pub assessment: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    #[serde(rename = "error", skip_serializing_if = "String::is_empty")]
    pub err: String,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// Does `tok` set the flag `name`?
///
/// Bare, or with `=true`, `=1`, `=yes` or `=on`, lower-cased after trimming.
/// `clear=false` MATCHES NOTHING and is therefore not a negation: it falls
/// through and becomes the PATH. Reproduced because that is the reference's
/// behaviour and the vectors pin the consequence.
fn flag_is(tok: &str, name: &str) -> bool {
    let t = tok.trim().to_lowercase();
    t == name
        || t == format!("{name}=true")
        || t == format!("{name}=1")
        || t == format!("{name}=yes")
        || t == format!("{name}=on")
}

/// The arguments, resolved. The FIRST non-flag token is the path and a second is
/// silently ignored.
pub fn parse(args: &str) -> Result<(String, bool, bool), String> {
    let mut path = String::new();
    let mut clear = false;
    let mut as_json = false;
    for tok in args.split_whitespace() {
        if flag_is(tok, "json") {
            as_json = true;
        } else if flag_is(tok, "clear") {
            clear = true;
        } else if path.is_empty() {
            path = tok.to_string();
        }
    }
    if path.is_empty() {
        return Err(USAGE.to_string());
    }
    Ok((path, clear, as_json))
}

/// Render a report the way the reference does.
pub fn render(rep: &Report, as_json: bool) -> String {
    if as_json {
        return serde_json::to_string(rep).unwrap_or_default();
    }
    let mut b = format!("Gatekeeper: {}\n", rep.path);
    if !rep.supported {
        b.push_str(&format!("  ⚠  {}\n", rep.assessment));
    } else {
        b.push_str(&format!("  quarantine: present={}", rep.quarantine_present));
        if !rep.quarantine_value.is_empty() {
            // Go's %q on a string: quoted with escapes.
            b.push_str(&format!("  value={}", go_quote(&rep.quarantine_value)));
        }
        if rep.cleared {
            b.push_str("  (cleared)");
        }
        b.push('\n');
        b.push_str(&format!("  {}\n", rep.assessment));
    }
    for n in &rep.notes {
        b.push_str(&format!("  ⚠  {n}\n"));
    }
    if !rep.err.is_empty() {
        b.push_str(&format!("  error: {}\n", rep.err));
    }
    b.trim_end_matches('\n').to_string()
}

/// Go's `%q` for the subset that can appear in a quarantine value.
///
/// The real values are ASCII semicolon-separated fields, so the escapes that
/// matter are the quote and the backslash; the rest is here so an odd value does
/// not produce something a parser reads differently.
fn go_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// `gatekeeper <path> [clear] [json]`.
pub fn gatekeeper(args: &str) -> Result<String, String> {
    let (path, do_clear, as_json) = parse(args)?;
    let mut rep = Report {
        path: path.clone(),
        supported: true,
        ..Default::default()
    };

    let read = read_quarantine(&path);
    match read {
        Err(QuarantineError::Unsupported) => {
            rep.supported = false;
            rep.assessment = OFF_TARGET.into();
            rep.notes.push(OFF_TARGET_NOTE.into());
            return Ok(render(&rep, as_json));
        }
        Err(QuarantineError::Io(e)) => {
            rep.err = e.clone();
            // The report is produced AND the command fails, as the reference
            // does: the JSON form carries the error too.
            return Err(render(&rep, as_json));
        }
        Ok((present, value)) => {
            rep.quarantine_present = present;
            rep.quarantine_value = value;
        }
    }

    if do_clear {
        if !rep.quarantine_present {
            // `cleared` STAYS FALSE: the command must not claim it stripped
            // something that was not there.
            rep.assessment = NOTHING_TO_CLEAR.into();
            rep.notes.push(NOOP_NOTE.into());
            return Ok(render(&rep, as_json));
        }
        if let Err(e) = clear_quarantine(&path) {
            rep.err = e;
            return Err(render(&rep, as_json));
        }
        rep.cleared = true;
        rep.quarantine_present = false;
        rep.assessment = STRIPPED.into();
        rep.notes
            .extend(CLEARED_NOTES.iter().map(|s| s.to_string()));
        return Ok(render(&rep, as_json));
    }

    rep.assessment = if rep.quarantine_present {
        QUARANTINED.into()
    } else {
        NOT_QUARANTINED.into()
    };
    rep.notes.push(ONLY_XATTR_NOTE.into());
    Ok(render(&rep, as_json))
}

/// Why the attribute could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuarantineError {
    /// Not darwin. A verdict is impossible, not clean.
    Unsupported,
    Io(String),
}

/// Read the quarantine attribute.
///
/// A MISSING ATTRIBUTE IS NOT AN ERROR: `ENOATTR` is the ordinary "Gatekeeper
/// will not gate this" state and comes back as `(false, "")`.
#[cfg(target_os = "macos")]
pub fn read_quarantine(path: &str) -> Result<(bool, String), QuarantineError> {
    let (cpath, cname) = c_args(path)?;
    // macOS getxattr takes two arguments Linux's does not: a position (only
    // meaningful for resource forks) and options. Passing the Linux shape would
    // not compile, and guessing them would read a wrong offset.
    let size = unsafe {
        libc::getxattr(
            cpath.as_ptr(),
            cname.as_ptr(),
            std::ptr::null_mut(),
            0,
            0,
            0,
        )
    };
    if size < 0 {
        return match std::io::Error::last_os_error().raw_os_error() {
            Some(libc::ENOATTR) => Ok((false, String::new())),
            _ => Err(QuarantineError::Io(
                std::io::Error::last_os_error().to_string(),
            )),
        };
    }
    if size == 0 {
        return Ok((true, String::new()));
    }
    let mut buf = vec![0u8; size as usize];
    let n = unsafe {
        libc::getxattr(
            cpath.as_ptr(),
            cname.as_ptr(),
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
            0,
            0,
        )
    };
    if n < 0 {
        return match std::io::Error::last_os_error().raw_os_error() {
            Some(libc::ENOATTR) => Ok((false, String::new())),
            _ => Err(QuarantineError::Io(
                std::io::Error::last_os_error().to_string(),
            )),
        };
    }
    buf.truncate(n as usize);
    Ok((true, String::from_utf8_lossy(&buf).into_owned()))
}

#[cfg(not(target_os = "macos"))]
pub fn read_quarantine(_path: &str) -> Result<(bool, String), QuarantineError> {
    Err(QuarantineError::Unsupported)
}

/// Remove the quarantine attribute. IDEMPOTENT: clearing a clean file succeeds.
#[cfg(target_os = "macos")]
pub fn clear_quarantine(path: &str) -> Result<(), String> {
    let (cpath, cname) = c_args(path).map_err(|e| match e {
        QuarantineError::Io(m) => m,
        QuarantineError::Unsupported => "unsupported".to_string(),
    })?;
    let r = unsafe { libc::removexattr(cpath.as_ptr(), cname.as_ptr(), 0) };
    if r < 0 {
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::ENOATTR) {
            return Ok(());
        }
        return Err(e.to_string());
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
pub fn clear_quarantine(_path: &str) -> Result<(), String> {
    Err("quarantine xattr operations are only supported on darwin".into())
}

/// Set the attribute. For tests and for reproducing a quarantined download;
/// there is no command for it, as in the reference.
#[cfg(target_os = "macos")]
pub fn set_quarantine(path: &str, value: &str) -> Result<(), String> {
    let (cpath, cname) = c_args(path).map_err(|_| "bad path".to_string())?;
    let r = unsafe {
        libc::setxattr(
            cpath.as_ptr(),
            cname.as_ptr(),
            value.as_ptr() as *const libc::c_void,
            value.len(),
            0,
            0,
        )
    };
    if r < 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
pub fn set_quarantine(_path: &str, _value: &str) -> Result<(), String> {
    Err("quarantine xattr operations are only supported on darwin".into())
}

#[cfg(target_os = "macos")]
fn c_args(path: &str) -> Result<(CString, CString), QuarantineError> {
    // A path with an interior NUL cannot reach a syscall. Reported as an I/O
    // fault rather than silently truncated, which is what a lossy conversion
    // would do — and a truncated path is a verdict about a different file.
    let cpath = CString::new(path)
        .map_err(|_| QuarantineError::Io("the path contains a NUL byte".to_string()))?;
    let cname = CString::new(QUARANTINE_ATTR).expect("a constant with no NUL");
    Ok((cpath, cname))
}

#[cfg(not(target_os = "macos"))]
#[allow(dead_code)]
fn c_args(_path: &str) -> Result<(CString, CString), QuarantineError> {
    Err(QuarantineError::Unsupported)
}
