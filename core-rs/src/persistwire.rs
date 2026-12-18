//! The persistence wire protocol: the artefact descriptors and replies both
//! sides of an install agree on.
//!
//! The contract is `core-rs/testdata/persistwire-vectors.json`, a
//! byte-identical copy of `pkg/persistwire/testdata/persistwire-vectors.json`;
//! a Go test compares the two.
//!
//! # An artefact descriptor is the only record of where an install put something
//!
//! The console decides what to install, this core installs it and answers with
//! where it put it, and `remove` and `verify` later use that answer to find it
//! again. A descriptor the two sides read differently is a `remove` that
//! deletes the wrong thing, or finds nothing at all.
//!
//! # The codec is double base64, in a specific dialect
//!
//! Each string field is base64url-encoded, the JSON array of those is
//! serialised, and the result is base64url-encoded again. URL-safe alphabet
//! (`-_`, never `+/`), RAW (no `=` padding), STRICT (non-zero trailing bits
//! refused on decode). A port using standard base64 produces a descriptor that
//! looks right and decodes to nothing.
//!
//! # Everything here is pure
//!
//! No host state, no filesystem, no clock — which is why this module is checked
//! completely from any platform, Windows rows included, rather than needing a
//! live run.

use base64::Engine as _;
use serde::{Deserialize, Serialize};

/// URL-safe, unpadded, strict — Go's `base64.RawURLEncoding.Strict()`.
///
/// `URL_SAFE_NO_PAD` refuses padding and, by default, refuses non-zero trailing
/// bits, which is exactly the pair Go's `.Strict()` adds to `RawURLEncoding`.
const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// Whether an artefact was created or edited into place, which decides how it
/// is removed and in what order it can be reconfigured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Created, such as a new unit file. Removing it means DELETING it, and a
    /// second can exist beside the first, so reconfiguring may install before
    /// removing.
    Discrete,
    /// A single slot, or an edit to a shared file that already existed: a
    /// registry value, a profile line. There is only one, so reconfiguring has
    /// to remove BEFORE installing, and removing means restoring `previous`
    /// rather than deleting.
    Slot,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Discrete => "discrete",
            Kind::Slot => "slot",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "discrete" => Some(Kind::Discrete),
            "slot" => Some(Kind::Slot),
            _ => None,
        }
    }
}

/// The handle to one thing an install left on a host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Artefact {
    pub kind: Kind,
    /// Whatever the executor needs to find it again: a file path, a registry
    /// value, a task name. OPAQUE to this module, which is why it is
    /// base64-encoded rather than escaped — a locator may contain spaces, a
    /// newline, quotes or non-ASCII and must survive byte for byte.
    pub locator: String,
    /// What a slot held before the install replaced it. THE ONLY COPY: without
    /// it, reverting a slot could only delete it and would destroy what was
    /// there. A discrete artefact has nothing to restore and must leave this
    /// empty.
    pub previous: String,
    /// Separates a slot that held NOTHING from one that did not exist, a
    /// distinction an empty `previous` cannot carry on its own — and revert's
    /// two outcomes for them differ: write back an empty value, or delete.
    pub previous_existed: bool,
}

/// The JSON shape inside the outer base64 layer.
///
/// THE FIELD ORDER AND THE TWO OMISSIONS ARE THE CONTRACT. Go's `json.Marshal`
/// follows declaration order and both `previous` and `previous_existed` carry
/// `omitempty`, so an empty previous and a false previous_existed are ABSENT
/// rather than present-and-empty. `deny_unknown_fields` is Go's
/// `DisallowUnknownFields`: a descriptor that arrived half-understood must never
/// be acted on as if it were fully understood, because what it is understood to
/// say is where to delete.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireArtefact {
    kind: String,
    locator: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    previous: String,
    #[serde(default, skip_serializing_if = "is_false")]
    previous_existed: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// Encode a descriptor.
pub fn encode_artefacts(arts: &[Artefact]) -> String {
    let wire: Vec<WireArtefact> = arts
        .iter()
        .map(|a| WireArtefact {
            kind: a.kind.as_str().to_string(),
            locator: B64.encode(a.locator.as_bytes()),
            previous: B64.encode(a.previous.as_bytes()),
            previous_existed: a.previous_existed,
        })
        .collect();
    // serde_json cannot fail on this shape; a panic here would mean the struct
    // changed under us, which a test would have caught first.
    let raw = serde_json::to_vec(&wire).expect("a Vec of plain structs always serialises");
    B64.encode(raw)
}

/// Decode a descriptor, refusing anything half-understood.
pub fn decode_artefacts(s: &str) -> Result<Vec<Artefact>, String> {
    if s.is_empty() {
        // An error, never an empty list: "nothing to remove" and "I could not
        // read what to remove" are different answers, and only one of them is
        // safe to act on.
        return Err("persistwire: empty artefact descriptor".into());
    }
    let raw = B64
        .decode(s)
        .map_err(|e| format!("persistwire: artefact descriptor is not base64url: {e}"))?;
    // serde_json refuses trailing data after the value, which is Go's
    // `dec.Token() != io.EOF` check.
    let wire: Vec<WireArtefact> = serde_json::from_slice(&raw)
        .map_err(|e| format!("persistwire: artefact descriptor is not valid: {e}"))?;

    let mut out = Vec::with_capacity(wire.len());
    for (i, w) in wire.iter().enumerate() {
        let locator = B64
            .decode(&w.locator)
            .map_err(|e| format!("persistwire: artefact {i}: locator is not base64url: {e}"))?;
        let previous = B64
            .decode(&w.previous)
            .map_err(|e| format!("persistwire: artefact {i}: previous is not base64url: {e}"))?;
        let kind = Kind::parse(&w.kind).ok_or_else(|| {
            format!(
                "persistwire: artefact {i}: unknown kind {}",
                crate::go_quote::quote_str(&w.kind)
            )
        })?;
        // REFUSED, NOT MANGLED. These were `String::from_utf8_lossy`, which
        // replaces an invalid byte with U+FFFD and says nothing — and the
        // locator IS THE PATH REVERT DELETES. Every family's revert tolerates
        // `NotFound` (correctly, matching Go), so a mangled path produced
        // NotFound, was ignored, and `revert` answered "reverted <key>" with the
        // artefact still on disk.
        //
        // THE FIELDS ARE BASE64 FOR EXACTLY THIS REASON, in `wireArtefact`'s own
        // words (pkg/persistwire/artefact.go:83): "a lossy encoding would have
        // revert restore a mangled value and report success." A locator this
        // core cannot represent is one it cannot act on, so it refuses — the
        // direction this module's opening paragraph demands.
        let locator = String::from_utf8(locator).map_err(|_| {
            format!("persistwire: artefact {i}: locator is not valid UTF-8 after decoding")
        })?;
        let previous = String::from_utf8(previous).map_err(|_| {
            format!("persistwire: artefact {i}: previous is not valid UTF-8 after decoding")
        })?;
        let art = Artefact {
            kind,
            locator,
            previous,
            previous_existed: w.previous_existed,
        };
        validate(&art).map_err(|e| format!("persistwire: artefact {i}: {e}"))?;
        out.push(art);
    }
    Ok(out)
}

/// A THREE-STATE DISCIPLINE, not a pair of booleans.
fn validate(a: &Artefact) -> Result<(), String> {
    match a.kind {
        Kind::Discrete => {
            if !a.previous.is_empty() {
                return Err(
                    "a discrete artefact has nothing to restore but carries a previous value"
                        .into(),
                );
            }
            if a.previous_existed {
                return Err(
                    "a discrete artefact was created, not edited in place, but claims a \
                            previous value existed"
                        .into(),
                );
            }
        }
        Kind::Slot => {
            if !a.previous.is_empty() && !a.previous_existed {
                // Refused rather than guessed at: revert could not tell whether
                // to delete the slot or restore an empty value into it.
                return Err(
                    "a slot carries a previous value but says nothing existed before, so \
                            revert could not tell whether to delete or restore"
                        .into(),
                );
            }
        }
    }
    if a.locator.is_empty() {
        return Err("no locator".into());
    }
    Ok(())
}

pub const ARTEFACT_LINE_PREFIX: &str = "artefact=";

/// The descriptor as its own line, so a caller that reads only the last line of
/// a reply still gets it.
pub fn encode_artefact_line(arts: &[Artefact]) -> String {
    format!("{ARTEFACT_LINE_PREFIX}{}", encode_artefacts(arts))
}

/// Find a descriptor anywhere in `s`.
///
/// EVERY LINE IS SCANNED, and a line that carries the prefix but does not
/// decode is NOT a find — the scan continues, so a malformed line cannot mask a
/// good one later in the text. That matters because when an apply fails AFTER
/// writing something real, the descriptor rides in the ERROR text: it is the
/// only record of what landed, and discarding it would leave an artefact
/// nothing will ever remove.
pub fn parse_artefact_line(s: &str) -> Option<Vec<Artefact>> {
    for line in s.split('\n') {
        let Some(rest) = line.trim().strip_prefix(ARTEFACT_LINE_PREFIX) else {
            continue;
        };
        if let Ok(arts) = decode_artefacts(rest) {
            if !arts.is_empty() {
                return Some(arts);
            }
        }
    }
    None
}

/// What a `verify` found. UNKNOWN IS A REAL ANSWER, not an error: a probe that
/// could not look must not be read as "it is gone", which would send the
/// operator away believing a cleanup succeeded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Present,
    Absent,
    Unknown,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Present => "present",
            Verdict::Absent => "absent",
            Verdict::Unknown => "unknown",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "present" => Some(Verdict::Present),
            "absent" => Some(Verdict::Absent),
            "unknown" => Some(Verdict::Unknown),
            _ => None,
        }
    }
}

pub fn encode_verdict_reply(v: Verdict) -> String {
    format!("verdict={}", v.as_str())
}

/// Anything that is not one of the three states is refused rather than passed
/// through.
pub fn parse_verdict_reply(s: &str) -> Option<Verdict> {
    Verdict::parse(s.trim().strip_prefix("verdict=")?)
}

/// `probe-locator`'s answer.
///
/// THE TWO FACTS ARE INDEPENDENT and never collapsed into one: a mechanism can
/// be available (feasible) at a name that is already taken (occupied), and
/// overwriting something already on the host and then deleting it during
/// cleanup is the worst outcome this tool can produce.
pub fn encode_locate_reply(feasible: bool, occupied: bool, reason: &str) -> String {
    format!("feasible={feasible} occupied={occupied} reason={reason}")
}

/// Read a locate reply.
///
/// The reason is THE REST OF THE LINE and is never escaped, so it may contain
/// spaces and even the other fields' own prefixes: each separator is cut at its
/// FIRST occurrence.
pub fn parse_locate_reply(s: &str) -> Option<(bool, bool, String)> {
    let rest = s.trim().strip_prefix("feasible=")?;
    let (feasible, rest) = rest.split_once(" occupied=")?;
    let (occupied, reason) = rest.split_once(" reason=")?;
    Some((
        parse_bool(feasible)?,
        parse_bool(occupied)?,
        reason.to_string(),
    ))
}

/// Go's `strconv.ParseBool`, which is LOOSER than Rust's `"true".parse()`.
///
/// It accepts `1`, `t`, `T`, `TRUE`, `True`, `true` and their false
/// counterparts. The encoder only ever writes `true`/`false`, so this matters
/// only for reading — but a port that used Rust's parse would refuse a reply a
/// Go console accepts.
fn parse_bool(s: &str) -> Option<bool> {
    match s {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Some(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Some(false),
        _ => None,
    }
}

pub fn encode_reverted_reply(exec_key: &str) -> String {
    format!("reverted {exec_key}")
}

pub fn parse_reverted_reply(s: &str) -> Option<&str> {
    let key = s.strip_prefix("reverted ")?;
    if key.is_empty() {
        None
    } else {
        Some(key)
    }
}

/// One technique in a wire-form probe reply.
///
/// NOTE THE FIELD ORDER ON THE WIRE: name, feasible, RISK, reason. Go's
/// `ProbeLine` declares Reason BEFORE Risk and the encoder writes them the other
/// way round. Both are free text, so following the declaration would produce a
/// line that still parses and means something else — an operator would read a
/// risk level where the reason belongs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeLine {
    pub name: String,
    pub feasible: bool,
    pub reason: String,
    pub risk: String,
}

pub const PROBE_LINE_PREFIX: &str = "probe=";
pub const PROBE_PLATFORM_PREFIX: &str = "platform=";

/// The `--wire` form of a probe reply.
///
/// An empty platform OMITS the `platform=` line entirely rather than sending an
/// empty one. The fields are TAB-separated and the reason is not escaped, so a
/// reason containing a tab would produce a line with more fields than the format
/// has — a hazard the reference shares and the vectors measure, rather than one
/// a port should tighten unilaterally.
pub fn encode_probe_reply(platform: &str, lines: &[ProbeLine]) -> String {
    let mut out: Vec<String> = Vec::with_capacity(lines.len() + 1);
    if !platform.is_empty() {
        out.push(format!("{PROBE_PLATFORM_PREFIX}{platform}"));
    }
    for l in lines {
        out.push(format!(
            "{PROBE_LINE_PREFIX}{}\t{}\t{}\t{}",
            l.name, l.feasible, l.risk, l.reason
        ));
    }
    out.join("\n")
}

/// One locator a scan found, with any engagement marker on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanHit {
    pub locator: String,
    /// Empty when no marker was found — which travels as `-`.
    pub marker: String,
}

pub const SCAN_LINE_PREFIX: &str = "locator=";
pub const SCAN_MARKER_SEPARATOR: &str = " marker=";
/// What an absent marker travels as.
///
/// A port that sent the empty string would produce `marker=` with nothing after
/// it, which the reference's parser SKIPS — silently dropping the hit, so a
/// third party's artefact would vanish from the report rather than being listed
/// as unmarked.
pub const SCAN_EMPTY_MARKER: &str = "-";

pub fn encode_scan_lines(hits: &[ScanHit]) -> String {
    hits.iter()
        .map(|h| {
            let marker = if h.marker.is_empty() {
                SCAN_EMPTY_MARKER
            } else {
                &h.marker
            };
            // SCAN_MARKER_SEPARATOR, not a hand-built " marker=": the decoder
            // two hundred lines below splits on that constant, so a space or a
            // letter changed in one place and not the other is a line this
            // core writes and cannot read. Review A-M6.
            format!(
                "{SCAN_LINE_PREFIX}{}{SCAN_MARKER_SEPARATOR}{}",
                h.locator, marker
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Read scan lines.
///
/// A line whose marker is EMPTY or contains a SPACE is skipped, because a marker
/// with a space in it cannot be told from the start of another field. The
/// encoder will happily write one, so that round trip loses the hit — a known
/// asymmetry the vectors record rather than smooth over: real markers are 16 hex
/// characters, and a port that made the parser lenient would read a corrupted
/// line as a hit.
pub fn parse_scan_lines(s: &str) -> Option<Vec<ScanHit>> {
    let mut hits = Vec::new();
    for line in s.split('\n') {
        let Some(rest) = line.trim().strip_prefix(SCAN_LINE_PREFIX) else {
            continue;
        };
        let Some((locator, marker)) = rest.split_once(SCAN_MARKER_SEPARATOR) else {
            continue;
        };
        if locator.is_empty() || marker.is_empty() || marker.contains(' ') {
            continue;
        }
        hits.push(ScanHit {
            locator: locator.to_string(),
            marker: if marker == SCAN_EMPTY_MARKER {
                String::new()
            } else {
                marker.to_string()
            },
        });
    }
    if hits.is_empty() {
        None
    } else {
        Some(hits)
    }
}

/// The reply when a scan found nothing at all — distinct from an empty scan
/// body, which would parse as "I could not read the reply".
pub fn no_locators_found_reply(family: &str) -> String {
    format!("no {family} locators found")
}

/// The section name a proxy artefact carries its marker in.
pub const PROXY_MARKER_SECTION: &str = ".rdmark";

/// dyld's resolution placeholder, not a location.
pub const DARWIN_FORWARD_PREFIX: &str = "@loader_path/";

/// The four host facts a fingerprint is derived from, in their fixed order.
///
/// Also reachable as [`crate::persist::facts_reply`], which is where the command
/// uses it; both call this one so the two cannot drift.
pub fn encode_facts_reply(
    machine_id: &str,
    hostname: &str,
    boot_platform: &str,
    primary_mac: &str,
) -> String {
    format!(
        "machine-id={machine_id} hostname={hostname} boot-platform={boot_platform} primary-mac={primary_mac}"
    )
}
