//! The capability refusal: the one sentence this core answers a command it does
//! not carry with.
//!
//! # Why a refusal and not an "unknown command"
//!
//! A command this build was not given the capability for is not a typo, and
//! saying "unknown command" makes it indistinguishable from one — and from an
//! unsupported platform, and from a controller newer than the core. The Go side
//! therefore REGISTERS a stub rather than omitting the command, and this core
//! answers by the same rule: the refusal states the cause and the two ways out,
//! `--via` a peer that has the capability, or a wider profile.
//!
//! The text is byte-identical to the Go core's, pinned by
//! `testdata/refusal-vectors.json`. It has to be: the controller matches the
//! stable prefix to offer `--via`, the live demo asserts six separate patterns
//! against it, and a near-miss passes five of them.
//!
//! # What the text may contain
//!
//! Everything in it travels to a PEER. It carries the command, its capability
//! group or its tier, the profile and the short build id, and nothing else — no
//! path, no errno, no hostname, no module detail. The Go side keeps host-only
//! detail in a separate field of its error, reachable locally and never
//! rendered; this side has no such field, because there is nowhere for it to
//! leak to.
//!
//! The four causes are coarse on purpose. `SignatureInvalid` is the ONE answer
//! for every way verification can fail — wrong seal key, not an envelope,
//! untrusted signer, trusted but wrong signer, empty payload — because telling
//! those apart hands the peer a PSK-correctness oracle.
//!
//! # The table
//!
//! [`table`] is every name the Go core classifies, with its tier and the
//! capability group that gates it. It is generated from
//! `pkg/command/testdata/refusal-vectors.json`'s `complete_table`, and a test
//! compares the two in BOTH directions: a missing row would be answered as an
//! unknown command, and an invented row would name a capability that does not
//! exist.

use crate::corecfg::Config;

/// The stable prefix every capability refusal carries.
///
/// NOT REWORDABLE ON THIS SIDE ALONE, and the reason is the contract rather
/// than the console: `testdata/refusal-vectors.json` is replayed byte for byte
/// here and on the Go side, and `scripts/full-live-demo.sh` asserts six
/// separate patterns against the text on a live mesh. An older comment here
/// said the controller matches the prefix to offer `--via`; MEASURED
/// 2026-12-08, a grep over `controller/` finds no reader of it, so that was a
/// true conclusion resting on a mechanism that does not exist. The same
/// sentence was in `pkg/command/capstub.go` and is corrected there too.
pub const CAP_UNAVAILABLE_PREFIX: &str = "capability-unavailable:";

/// What a FAILED command's reply carries on the wire, before anything else.
///
/// # This core was omitting it
///
/// `pkg/command/handler.go` sends `"error: " + err.Error()` for every command
/// whose handler returned an error, and a capability refusal IS an error on
/// that side (`capRefusal`). MEASURED LIVE on mesh A 2026-12-08, one
/// controller session, `fld-a-rust` against `fld-a-r1` and `fld-a-min`:
///
/// ```text
///     go   retime    error: retime unavailable: this rascal has no HTTPS-polling beacon …
///     rust retime           retime unavailable: this rascal has no HTTPS-polling beacon …
///     go   harvest   error: capability-unavailable: not-baked-no-source: "harvest" needs …
///     rust bof-list         capability-unavailable: not-baked-no-source: "bof-list" needs …
/// ```
///
/// IT IS NOT DECORATION. `controller/graph.go:1007`, `:1122`, `:1338` and
/// `:1652`, `adapi.go:415`, `intercept.go:78` and `:248`,
/// `logexplorer.go:518` and `engagement.go:277` all branch on
/// `strings.HasPrefix(resp, "error:")` — so a peer that omits it has its
/// FAILURES read as DATA: parsed as JSON, or handed to the operator as a
/// result.
///
/// # Where it is added, and where it is not
///
/// In [`crate::agent`], which is this core's `handler.go`. NOT in
/// [`crate::commands`]: on the Go side `Execute` returns a bare error and the
/// handler wraps it, and `thin-vectors.json`'s `err_text` rows are that bare
/// text. Adding it a layer lower would double it on the wire and break those
/// rows.
pub const ERROR_REPLY_PREFIX: &str = "error: ";

/// How much of the build id the refusal shows.
pub const BUILD_ID_MAX_BYTES: usize = 12;

/// What an unstamped profile renders as.
const UNSET_PROFILE: &str = "full";

/// What an unstamped build id renders as.
const UNSET_BUILD_ID: &str = "-";

/// Why a command is refused.
///
/// Four, and coarse: see the module docs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cause {
    /// Not compiled in, and no module source is wired.
    NotBakedNoSource,
    /// A module exists in principle but could not be fetched or run. Nothing
    /// about its contents is implied.
    ModuleUnavailable,
    /// A module arrived and did not pass verification. The one cause for every
    /// way that can happen.
    SignatureInvalid,
    /// The command needs the core's own session, handles or network identity and
    /// can never run as a child process.
    BakedOnly,
}

impl Cause {
    /// The token the text carries, and the one the vectors name.
    pub fn token(self) -> &'static str {
        match self {
            Cause::NotBakedNoSource => "not-baked-no-source",
            Cause::ModuleUnavailable => "module-unavailable",
            Cause::SignatureInvalid => "signature-invalid",
            Cause::BakedOnly => "baked-only",
        }
    }
}

/// How much of this core a command needs: see `pkg/command/tiers.go` for the
/// deriving rule and the per-command reasons.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier {
    /// A thin wrapper over the standard library or a facility the core carries
    /// anyway. This core carries Tier A.
    A,
    /// Needs a package that IS deliverable as a Class II capability module.
    B,
    /// Needs a package that is not deliverable: baked-only, the module plane
    /// itself, or a facility rather than a conduit through one.
    C,
}

impl Tier {
    pub fn as_str(self) -> &'static str {
        match self {
            Tier::A => "A",
            Tier::B => "B",
            Tier::C => "C",
        }
    }
}

/// What a name the Tier A dispatch did not claim resolves to.
#[derive(Debug)]
pub enum Unclaimed {
    /// The refusal text, ready to send.
    Refused(String),
    /// The name is in no classification this core has. The honest answer, and
    /// the only place "unknown command" is correct: a controller newer than
    /// this build knows commands it cannot.
    Unknown,
}

/// Every name the Go core classifies: the command, its tier, and the capability
/// group that gates it if any.
///
/// GENERATED from `pkg/command/testdata/refusal-vectors.json`'s
/// `complete_table`; a test compares the two in both directions. The group is
/// `None` for the ungrouped Tier C core commands and for all of Tier A.
#[rustfmt::skip]
const TABLE: &[(&str, Tier, Option<&str>)] = &[
    ("bloodhound",      Tier::C, Some("recon")),
    ("bof",             Tier::C, Some("bof")),
    ("bof-flush",       Tier::C, Some("bof")),
    ("bof-list",        Tier::C, Some("bof")),
    ("bof-preload",     Tier::C, Some("bof")),
    ("bof-run",         Tier::C, Some("bof")),
    ("bootstage",       Tier::C, None),
    ("busybof",         Tier::C, Some("bof")),
    ("cd",              Tier::A, None),
    ("clipboard",       Tier::C, Some("media")),
    ("cloud",           Tier::B, Some("cloud")),
    ("deploy",          Tier::B, Some("lateral")),
    ("discover",        Tier::B, Some("lateral")),
    ("dllhunt",         Tier::B, Some("recon")),
    ("download",        Tier::A, None),
    ("dylibscan",       Tier::B, Some("recon")),
    ("env",             Tier::A, None),
    ("exfil",           Tier::C, None),
    ("forward",         Tier::C, None),
    ("gatekeeper",      Tier::A, None),
    ("getsystem",       Tier::C, Some("bof")),
    ("harvest",         Tier::B, Some("creds")),
    ("hash",            Tier::A, None),
    ("info",            Tier::C, None),
    ("intercept",       Tier::C, Some("tap")),
    ("kill",            Tier::A, None),
    ("ldap",            Tier::B, Some("recon")),
    ("logtap",          Tier::C, Some("tap")),
    ("ls",              Tier::A, None),
    ("lsjson",          Tier::A, None),
    ("mkdir",           Tier::A, None),
    ("morph",           Tier::A, None),
    ("netintel",        Tier::C, Some("netintel")),
    ("netshare-search", Tier::B, Some("lateral")),
    ("peek",            Tier::A, None),
    ("pegraph",         Tier::B, Some("recon")),
    ("persist",         Tier::A, None),
    ("privesc",         Tier::C, Some("privesc")),
    ("proxy",           Tier::C, Some("tap")),
    ("ps",              Tier::A, None),
    ("purge",           Tier::A, None),
    ("pwd",             Tier::A, None),
    ("recon",           Tier::B, Some("recon")),
    ("reident",         Tier::A, None),
    ("relay",           Tier::C, Some("relay")),
    ("relayscan",       Tier::B, Some("recon")),
    ("retime",          Tier::A, None),
    ("ringreaper",      Tier::C, Some("ioring")),
    ("rly",             Tier::C, Some("lateral")),
    ("run",             Tier::A, None),
    ("runbof",          Tier::C, Some("bof")),
    ("runrefl",         Tier::C, None),
    ("scan",            Tier::A, None),
    ("screen",          Tier::C, Some("media")),
    ("security",        Tier::B, Some("recon")),
    ("smb",             Tier::C, Some("lateral")),
    ("socks",           Tier::C, None),
    ("spearphish",      Tier::B, Some("mail")),
    ("spray",           Tier::B, Some("recon")),
    ("tcc",             Tier::B, Some("recon")),
    ("tunnel",          Tier::C, None),
    ("upload",          Tier::A, None),
    ("validate",        Tier::B, Some("lateral")),
    ("vmloot",          Tier::B, Some("vmloot")),
    ("weblogs",         Tier::B, Some("recon")),
    ("winrm",           Tier::B, Some("recon")),
    ("wql",             Tier::B, Some("recon")),
];

/// The classification table, for a caller that wants to walk it.
pub fn table() -> &'static [(&'static str, Tier, Option<&'static str>)] {
    TABLE
}

/// How this core classifies `name`, or `None` when it does not.
pub fn classify(name: &str) -> Option<(Tier, Option<&'static str>)> {
    TABLE
        .iter()
        .find(|(n, _, _)| *n == name)
        .map(|(_, tier, group)| (*tier, *group))
}

/// The one refusal text for a command whose capability group was not compiled
/// into this build.
///
/// `profile` and `build_id` are the RAW stamped values: an empty profile renders
/// as `full`, an empty build id as `-`, and a longer one is cut to its first
/// twelve bytes. All three rules have vectors.
pub fn refusal(cause: Cause, name: &str, group: &str, profile: &str, build_id: &str) -> String {
    // `{:?}` on a string is Go's `%q` for every name and group this table
    // carries, which are ASCII, and it ESCAPES rather than letting a quote out
    // of the field -- so a name arriving from a controller cannot close the
    // quoted field early and forge the rest of the sentence.
    format!(
        "{} {}: {:?} needs capability {:?}, which is not compiled into this build \
         (profile={} build={}) — run it from a peer that has it (--via), or deploy a wider profile",
        CAP_UNAVAILABLE_PREFIX,
        cause.token(),
        name,
        group,
        render_profile(profile),
        render_build_id(build_id),
    )
}

/// The text for a command this core does not carry at all, as distinct from
/// [`refusal`], where the capability was compiled out of a build that could have
/// had it.
///
/// It names the TIER and no capability. The commands it covers belong to no
/// capability group, so `needs capability "<group>"` has nothing true to say —
/// and a sentence naming a `core` capability would contradict the peer's own
/// `info` answer, which reports `core` as a capability it has.
pub fn not_carried_refusal(name: &str, tier: Tier, profile: &str, build_id: &str) -> String {
    format!(
        "{} {}: {:?} is a Tier {} command that this core does not carry (profile={} build={}) \
         — run it from a peer that has it (--via)",
        CAP_UNAVAILABLE_PREFIX,
        Cause::NotBakedNoSource.token(),
        name,
        tier.as_str(),
        render_profile(profile),
        render_build_id(build_id),
    )
}

/// What a name the Tier A dispatch did not claim resolves to.
///
/// NOTE ON THE SIGNATURE. The plan wrote this with a separate `module_source:
/// bool`; it is read from the configuration instead, deliberately. The
/// configuration already carries `module_source`, and a second way to say
/// whether a source is wired is a second answer that can disagree with the
/// first — on exactly the question that decides which of two next steps the
/// operator is given.
///
/// Two of the four causes are reachable from here, and only two honestly can
/// be: `SignatureInvalid` is stamped where verification fails, by the module
/// loader, and `BakedOnly` where the baked table says a group can never be
/// delivered. Guessing either from a name alone would mean a second verdict
/// source beside the one the configuration carries.
pub fn dispatch_unclaimed(name: &str, cfg: &Config) -> Unclaimed {
    let (tier, group) = match classify(name) {
        Some(c) => c,
        // Not a command this build has ever heard of. Saying anything about
        // capabilities here would claim knowledge this core does not have.
        None => return Unclaimed::Unknown,
    };

    match group {
        Some(group) => {
            let cause = if cfg.module_source.trim().is_empty() {
                Cause::NotBakedNoSource
            } else {
                // A source is wired, so the command could in principle arrive as
                // a module and has not. Nothing about why, and nothing about the
                // source itself, reaches the text.
                Cause::ModuleUnavailable
            };
            Unclaimed::Refused(refusal(cause, name, group, &cfg.profile, &cfg.build_id))
        }
        // No capability gates it: an ungrouped Tier C core command, or a Tier A
        // command this core has not ported yet. Both are "this core does not
        // carry it", which is a different sentence.
        None => Unclaimed::Refused(not_carried_refusal(name, tier, &cfg.profile, &cfg.build_id)),
    }
}

fn render_profile(profile: &str) -> &str {
    if profile.is_empty() {
        UNSET_PROFILE
    } else {
        profile
    }
}

/// The build id as the refusal shows it: `-` when unstamped, otherwise its first
/// twelve BYTES.
///
/// Bytes, not characters, because Go cuts `id[:12]`. A build id is hex in every
/// path that stamps one, so the two agree — but a non-ASCII id would be cut
/// mid-character by Go, and this function refuses to split a character rather
/// than emit a replacement byte: the vectors do not cover it, and an invalid
/// UTF-8 fragment in a text that travels to a peer is worse than a slightly
/// shorter id.
fn render_build_id(build_id: &str) -> String {
    if build_id.is_empty() {
        return UNSET_BUILD_ID.to_string();
    }
    if build_id.len() <= BUILD_ID_MAX_BYTES {
        return build_id.to_string();
    }
    let mut end = BUILD_ID_MAX_BYTES;
    while end > 0 && !build_id.is_char_boundary(end) {
        end -= 1;
    }
    build_id[..end].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_has_no_duplicate_rows() {
        // classify() returns the FIRST match, so a duplicated name would make
        // one of its two rows unreachable and the table's own meaning unclear.
        let mut seen = std::collections::BTreeSet::new();
        for (name, _, _) in TABLE {
            assert!(seen.insert(*name), "{name:?} appears twice in the table");
        }
        assert_eq!(seen.len(), TABLE.len());
    }

    #[test]
    fn a_long_non_ascii_build_id_is_not_cut_mid_character() {
        // Not a vector: no stamping path produces one. It is here because the
        // alternative to handling it is a panic on a slice boundary, in the code
        // that answers a peer.
        let id = "ααααααααα"; // 2 bytes each: 18 bytes, boundary at 12 is clean
        assert_eq!(render_build_id(id), "αααααα");
        let id = "a\u{3b1}\u{3b1}\u{3b1}\u{3b1}\u{3b1}\u{3b1}"; // boundary at 12 falls mid-character
        let got = render_build_id(id);
        assert!(id.starts_with(&got) && got.len() <= 12, "got {got:?}");
    }
}
