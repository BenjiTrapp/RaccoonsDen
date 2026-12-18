//! Reader for the core's build-time configuration, which travels appended to the
//! core's own image.
//!
//! # Why it exists
//!
//! Go configures a core with `-ldflags -X`, writing values into the binary as it
//! is linked. Rust has no equivalent for an already-built binary, and one of the
//! three build paths is exactly that: a prebuilt core configured afterwards. So
//! all of them read this blob, rather than two baking values in and one reading
//! them with a precedence rule between.
//!
//! ```text
//! <core image> || blob || sha256(blob)[0..16] || "RDCORECFG" || uint32be(len(blob))
//! ```
//!
//! The blob is JSON. The contract is `testdata/corecfg-vectors.json`, emitted by
//! the Go writer in `pkg/corecfg`; this module is correct when it reproduces
//! those vectors, not when it resembles that source.
//!
//! # Integrity-checked, not signed
//!
//! The digest detects corruption and truncation, which is what a fetched and
//! appended artefact really risks. It cannot authenticate: the operator key that
//! would verify a signature is a field *inside* the blob, so whoever can rewrite
//! the blob can re-sign it. Authenticity is the image's business -- whole images
//! are signed with the operator key and verified before a core replaces itself.
//!
//! # Why a backward scan and not a fixed offset
//!
//! Anything appended after the blob (an Authenticode certificate table, say)
//! displaces a trailer assumed to be the last 29 bytes, and the result looks like
//! a corrupt core. So the reader scans backwards for the magic and takes the
//! LAST candidate whose digest validates. A candidate whose digest fails is
//! *skipped*, not fatal: that is what makes a coincidental magic in appended
//! bytes harmless, and it is sound only because the Go writer refuses to
//! configure an already-configured image, so a digest-failing candidate cannot be
//! the real blob. A candidate whose digest passes and whose JSON does not IS the
//! real blob, and is malformed.
//!
//! # Absent, malformed and incomplete are all fatal
//!
//! There is no default configuration. The three errors are separate because the
//! operator's action differs (configure it / fetch it again / fix the blob), and
//! none of them may be turned into a default by a caller: a core that started
//! without its operator key would verify nothing and run anything.
//!
//! # The identify string cannot default either
//!
//! `identify_agent` is optional to *parse* -- the vectors' minimal image has none
//! and must read -- but not to *start*. A prebuilt Rust batch cannot track a
//! commit, so the string is configured on every build; a core that announced
//! `rust-libp2p/<version>` beside Go peers announcing `internal/sync-mesh@...`
//! would be an anomaly by contrast rather than by content. [`Config::for_startup`]
//! is the entry point that enforces this, so the check is not only as strong as a
//! caller's memory.
//!
//! # What is deliberately NOT ported
//!
//! * `Append` and `Strip`: writing and re-configuring a core is the Go build
//!   tooling's job; a core only ever reads itself.
//! * Reading the core's own file. [`Config::parse`] takes bytes, so it is testable
//!   against the vectors; locating and reading `/proc/self/exe` (or the platform
//!   equivalent) belongs to whoever starts the core.
//! * Go's reading of JSON `null` as empty. A `null` in a string field is refused
//!   here as malformed, where Go's decoder leaves the field empty. This is a
//!   deliberate divergence: it is the fail-closed direction (a blob Go would
//!   read, this core refuses; never the reverse), and the Go writer never emits
//!   `null`, so only a hand-edited blob can tell the two readers apart.

use std::fmt;

use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use base64::Engine;
use serde::Deserialize;
use sha2::{Digest, Sha256};

/// Ends the trailer. Attributable at rest, as the Go side records.
pub const MAGIC: &str = "RDCORECFG";

/// Bounds the blob so a hostile length cannot become a large allocation.
pub const MAX_CONFIG: usize = 64 << 10;

const DIGEST_LEN: usize = 16;

/// The fixed tail: digest, magic, length.
pub const TRAILER_LEN: usize = DIGEST_LEN + MAGIC.len() + 4;

/// How far back from the end the scan for [`MAGIC`] looks. Wide enough for a
/// maximal blob plus a few KiB appended after it.
pub const SCAN_WINDOW: usize = MAX_CONFIG + 4096;

/// What `rust-libp2p` announces when nothing is configured.
///
/// A BACKSTOP AGAINST THIS ONE VALUE, not the rule. Review E-M7: the two checks
/// that read this constant reject an empty string and this prefix, so any other
/// non-Go-looking value passes — including one that names the language. What
/// enforces the PROPERTY is `controller/buildengine.go`'s `checkIdentify`, at
/// the moment the string is chosen, and `scripts/rust_stage_contract_test.go`
/// over the demo's own value. This constant exists because the library's
/// default is the one value a core can end up announcing by ACCIDENT, with
/// nobody having chosen anything.
pub const FALLBACK_AGENT_PREFIX: &str = "rust-libp2p/";

const ED25519_PUBLIC_KEY_LEN: usize = 32;

/// Why a configuration could not be used. Every variant is fatal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The image carries no configuration. Separate from `Malformed` because the
    /// operator action differs: configure it, rather than fetch it again.
    NoConfig,
    /// A trailer was found but the blob is unusable: a bad length, a failed
    /// digest, or JSON that does not parse.
    Malformed(String),
    /// The blob parses but is missing something a core cannot start without.
    Incomplete(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NoConfig => f.write_str("corecfg: no configuration in this image"),
            Error::Malformed(why) => write!(f, "corecfg: the configuration is malformed: {why}"),
            Error::Incomplete(why) => write!(f, "corecfg: the configuration is incomplete: {why}"),
        }
    }
}

impl std::error::Error for Error {}

/// A core's build-time configuration. Field names are the JSON keys, which are
/// `pkg/corecfg`'s.
///
/// Not here, deliberately: the PSK, which arrives at runtime and is why an
/// appended blob is acceptable at all (it carries configuration and one PUBLIC
/// key), and `Stamp`, which feeds a compile-time predicate and would be dead
/// weight read at runtime.
///
/// # No `Default`, on purpose
///
/// `Config` does not implement `Default`. This module exists to make an absent,
/// malformed or incomplete configuration fatal, and a public `Default` hands
/// every caller a legal empty one: `for_startup(img).unwrap_or_default()` would
/// compile and yield a core with no operator key. serde still needs a value to
/// fill missing optional fields from, so it gets a private function
/// (`missing_fields`) that nothing outside this module can name.
///
/// ```no_run
/// # use core_rs::corecfg::Config;
/// // What a caller is allowed to do with a failure: handle it.
/// let _ = Config::for_startup(&[]).unwrap();
/// ```
///
/// ```compile_fail
/// # use core_rs::corecfg::Config;
/// // The same call, with the failure turned into a default. It must not compile.
/// let _ = Config::for_startup(&[]).unwrap_or_default();
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default = "missing_fields")]
pub struct Config {
    pub profile: String,
    pub caps: String,
    pub build_id: String,
    pub canary_tokens_b64: String,
    pub module_table_b64: String,
    pub module_source: String,
    pub deployment_salt: String,
    /// The operator's Ed25519 public key: the trust root for command and module
    /// verification. The only required field.
    pub public_key_b64: String,
    pub argv0: String,
    pub identify_agent: String,
    pub variant_index: i64,
    pub variant_checksum: String,
}

/// The values serde fills an ABSENT field from. Private so it is not a public
/// `Default` by another name; [`Config::validate`] still refuses what must not be
/// empty, so an absent operator key is still `Incomplete`.
fn missing_fields() -> Config {
    Config {
        profile: String::new(),
        caps: String::new(),
        build_id: String::new(),
        canary_tokens_b64: String::new(),
        module_table_b64: String::new(),
        module_source: String::new(),
        deployment_salt: String::new(),
        public_key_b64: String::new(),
        argv0: String::new(),
        identify_agent: String::new(),
        variant_index: 0,
        variant_checksum: String::new(),
    }
}

/// Go's `base64.StdEncoding` accepts non-zero trailing bits and (separately)
/// skips `\r` and `\n`; this engine and [`decode_key`] match it. A reader
/// stricter than Go would refuse a configuration Go built.
const STD_LIKE_GO: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_allow_trailing_bits(true)
        .with_decode_padding_mode(DecodePaddingMode::RequireCanonical),
);

fn decode_key(raw: &str) -> Result<Vec<u8>, base64::DecodeError> {
    decode_std_like_go(raw.trim().as_bytes())
}

/// Go's `base64.StdEncoding.DecodeString`, byte for byte: padding required,
/// non-zero trailing bits accepted, `\r` and `\n` skipped, anything else
/// (spaces included) refused. It does NOT trim: a configured key is trimmed by
/// its caller, as Go's `AddOperatorKey` does, and a signature never is.
pub(crate) fn decode_std_like_go(raw: &[u8]) -> Result<Vec<u8>, base64::DecodeError> {
    let cleaned: Vec<u8> = raw
        .iter()
        .copied()
        .filter(|c| !matches!(c, b'\r' | b'\n'))
        .collect();
    STD_LIKE_GO.decode(cleaned)
}

impl Config {
    /// Reads the configuration out of a core image.
    ///
    /// Everything a candidate trailer declares is untrusted: the length is bounded
    /// against both [`MAX_CONFIG`] and the bytes actually present before anything
    /// is sliced.
    pub fn parse(image: &[u8]) -> Result<Config, Error> {
        if image.len() < TRAILER_LEN {
            return Err(Error::NoConfig);
        }
        let from = image.len().saturating_sub(SCAN_WINDOW);
        let window = &image[from..];
        let magic = MAGIC.as_bytes();

        // `len >= TRAILER_LEN`, so this cannot underflow.
        let mut off = window.len() - magic.len() - 4;
        // DID THE SCAN SEE THE MAGIC ANYWHERE? This is what tells "there is a
        // trailer and it is broken" from "there is no trailer", and it used to
        // be asked of the LAST POSSIBLE OFFSET instead (review E-M4) — which
        // contradicted the reason this backward scan exists at all. The scan is
        // here because an appended certificate table DISPLACES the trailer, so
        // in exactly that case the magic is NOT at the fixed offset and a
        // damaged displaced trailer reported `NoConfig`: "this image was never
        // configured, stamp it", when the truth is "it was stamped and the
        // stamp is damaged, fetch it again". Two different things for the
        // operator to do, and the wrong one costs a rebuild.
        let mut saw_magic = false;
        loop {
            if &window[off..off + magic.len()] == magic {
                saw_magic = true;
                if let Some(blob) = candidate(window, off) {
                    return decode(blob);
                }
            }
            if off == 0 {
                break;
            }
            off -= 1;
        }

        // Nothing validated.
        if saw_magic {
            Err(Error::Malformed(
                "a trailer is present but no candidate had a usable length and a matching digest"
                    .into(),
            ))
        } else {
            Err(Error::NoConfig)
        }
    }

    /// [`Config::parse`], then the checks a core must pass to START rather than
    /// merely to be read. This is what the core calls.
    pub fn for_startup(image: &[u8]) -> Result<Config, Error> {
        let c = Config::parse(image)?;
        c.identify_agent()?;
        Ok(c)
    }

    /// The libp2p identify string this core announces, or a refusal.
    ///
    /// Empty is refused rather than defaulted, and so is the crate's own default:
    /// both announce a Rust peer by contrast with the Go peers around it.
    pub fn identify_agent(&self) -> Result<&str, Error> {
        let agent = self.identify_agent.trim();
        if agent.is_empty() {
            return Err(Error::Incomplete(
                "no identify agent is configured, and this core will not fall back to the \
                 library's own, which would announce it beside Go peers by contrast"
                    .into(),
            ));
        }
        if agent.starts_with(FALLBACK_AGENT_PREFIX) {
            return Err(Error::Incomplete(format!(
                "the identify agent {agent:?} is the library default, the very anomaly the \
                 field exists to avoid"
            )));
        }
        Ok(agent)
    }

    /// Refuses a configuration a core must not start with. Only the operator key
    /// is required, and "non-empty" is too weak a bar for it: a blank, short or
    /// non-base64 key would pass that check and then verify exactly as much as an
    /// empty one, which is nothing.
    fn validate(&self) -> Result<(), Error> {
        if self.public_key_b64.trim().is_empty() {
            return Err(Error::Incomplete(
                "no operator public key, so this core would verify nothing".into(),
            ));
        }
        // The value is not echoed: an operator who typed a secret into the wrong
        // field would not want it in a log.
        let raw = decode_key(&self.public_key_b64)
            .map_err(|_| Error::Incomplete("the operator public key is not valid base64".into()))?;
        if raw.len() != ED25519_PUBLIC_KEY_LEN {
            return Err(Error::Incomplete(format!(
                "the operator public key decodes to {} bytes, not the {ED25519_PUBLIC_KEY_LEN} an \
                 Ed25519 public key has, so it would verify nothing",
                raw.len()
            )));
        }
        Ok(())
    }
}

/// The blob a trailer at `off` (the start of the magic) points to, if it is
/// usable AND its digest matches. `None` means "not the real blob; keep
/// scanning".
fn candidate(window: &[u8], off: usize) -> Option<&[u8]> {
    let len_at = off + MAGIC.len();
    let n = u32::from_be_bytes(window[len_at..len_at + 4].try_into().unwrap()) as usize;
    if n == 0 || n > MAX_CONFIG {
        return None;
    }
    // The blob and its digest sit immediately before the magic. Checked
    // subtraction: a length past the start of the window is a candidate to skip,
    // not an out-of-range slice.
    let end = off.checked_sub(DIGEST_LEN)?;
    let start = end.checked_sub(n)?;
    let blob = &window[start..end];
    let want = &window[end..end + DIGEST_LEN];
    (&Sha256::digest(blob)[..DIGEST_LEN] == want).then_some(blob)
}

/// At this point the digest passed, so this IS the real blob and a problem with
/// it is malformed, not skipped.
fn decode(blob: &[u8]) -> Result<Config, Error> {
    let c: Config = serde_json::from_slice(blob).map_err(|e| Error::Malformed(e.to_string()))?;
    c.validate()?;
    Ok(c)
}
