//! Checks the Rust configuration reader against `testdata/corecfg-vectors.json`,
//! which the Go side emits (`go test ./pkg/corecfg/ -run TestVectorsFileAreCurrent
//! -update`) and which a Go test keeps byte-identical to the committed original.
//! The file is normative; the Go code is not read.

use core_rs::corecfg::{
    Config, Error, FALLBACK_AGENT_PREFIX, MAGIC, MAX_CONFIG, SCAN_WINDOW, TRAILER_LEN,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};

#[derive(Deserialize)]
struct Vectors {
    constants: Constants,
    round_trips: Vec<RoundTrip>,
    survivals: Vec<Survival>,
    rejections: Vec<Rejection>,
}

#[derive(Deserialize)]
struct Constants {
    magic: String,
    magic_hex: String,
    max_config: usize,
    digest_bytes: usize,
    trailer_bytes: usize,
    scan_window: usize,
    required_fields: Vec<String>,
}

#[derive(Deserialize)]
struct RoundTrip {
    name: String,
    image_hex: String,
    blob_json: String,
    digest_hex: String,
    appended_hex: String,
}

#[derive(Deserialize)]
struct Survival {
    name: String,
    hex: String,
    want_profile: String,
    why: String,
}

#[derive(Deserialize)]
struct Rejection {
    name: String,
    hex: String,
    error: String,
    why: String,
}

const TEST_KEY: &str = "QZjjJ6jUWDYurYUu3w1zfYgSDqFrAAnVZcMNXDa2gxo=";

fn load() -> Vectors {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/corecfg-vectors.json");
    let raw = std::fs::read_to_string(path).unwrap_or_else(|e| {
        panic!("{path} is unreadable ({e}); copy it from the Go side with: cp pkg/corecfg/testdata/vectors.json core-rs/testdata/corecfg-vectors.json")
    });
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("{path} does not parse: {e}"))
}

/// The Go side's error names are local to Go; what is normative is the class.
#[derive(Debug, PartialEq)]
enum Class {
    NoConfig,
    Malformed,
    Incomplete,
}

fn class_of(e: &Error) -> Class {
    match e {
        Error::NoConfig => Class::NoConfig,
        Error::Malformed(_) => Class::Malformed,
        Error::Incomplete(_) => Class::Incomplete,
    }
}

fn class_named(name: &str) -> Class {
    match name {
        "ErrNoConfig" => Class::NoConfig,
        "ErrMalformedConfig" => Class::Malformed,
        "ErrIncompleteConfig" => Class::Incomplete,
        other => panic!(
            "the vector file names an error class this test does not know: {other:?}; \
             it must be mapped rather than skipped, or those rejections go unchecked"
        ),
    }
}

/// Builds an image the way the wire layout says, from a JSON text that need not
/// be valid or sensible: the point is to hand the reader bytes Go's writer would
/// refuse to produce.
fn append(image: &[u8], blob: &[u8]) -> Vec<u8> {
    let mut out = image.to_vec();
    out.extend_from_slice(blob);
    out.extend_from_slice(&Sha256::digest(blob)[..16]);
    out.extend_from_slice(MAGIC.as_bytes());
    out.extend_from_slice(&(blob.len() as u32).to_be_bytes());
    out
}

fn with_key(key: &str) -> Vec<u8> {
    let blob = serde_json::json!({ "profile": "minimal", "public_key_b64": key }).to_string();
    append(b"MZ\x90\x00", blob.as_bytes())
}

fn with_identify(identify: Option<&str>) -> Config {
    let mut blob = serde_json::json!({ "public_key_b64": TEST_KEY });
    if let Some(a) = identify {
        blob["identify_agent"] = a.into();
    }
    Config::parse(&append(b"MZ\x90\x00", blob.to_string().as_bytes()))
        .expect("a configuration with a valid key parses; the identify check is a separate step")
}

/// All-empty, built by hand. `Config` has no `Default`, deliberately, so a test
/// that wants "only these fields set" spells the rest out here.
fn empty() -> Config {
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

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap_or_else(|e| panic!("bad hex in the vectors: {e}"))
}

#[test]
fn the_constants_in_the_file_are_the_ones_this_reader_uses() {
    let c = load().constants;
    assert_eq!(c.magic, MAGIC);
    assert_eq!(c.magic_hex, hex::encode(MAGIC));
    assert_eq!(
        c.max_config, MAX_CONFIG,
        "a different size bound accepts or refuses blobs the Go writer treats the other way"
    );
    assert_eq!(c.digest_bytes, 16);
    assert_eq!(c.trailer_bytes, TRAILER_LEN);
    assert_eq!(
        c.scan_window, SCAN_WINDOW,
        "a narrower window loses a maximal blob that has anything appended after it"
    );
    assert_eq!(c.required_fields, ["public_key_b64"]);
}

#[test]
fn parses_every_field_the_go_side_writes() {
    let v = load();
    assert_eq!(v.round_trips.len(), 2, "the vector file lost a round trip");

    // Written out by hand rather than decoded from `blob_json` with this
    // crate's own struct: a misspelled serde rename would drop a field in BOTH
    // the parse and the decode, and the two would still agree.
    let full = Config {
        profile: "minimal".into(),
        caps: "core,bof".into(),
        build_id: "a1b2c3d4e5f60718".into(),
        canary_tokens_b64: "dG9rZW4=".into(),
        module_table_b64: "eyJncm91cHMiOltdfQ==".into(),
        module_source: "12D3KooWJqSZ25d4QZY2uvq6MSqs6vRZGCKyxPN649FY3F8D5s1Q".into(),
        deployment_salt: "engagement-salt-7".into(),
        public_key_b64: TEST_KEY.into(),
        argv0: "worker".into(),
        identify_agent: "internal/sync-mesh@v0.5.2".into(),
        variant_index: 7,
        variant_checksum: "9f2c4e7b1d8a6530".into(),
    };
    let minimal = Config {
        public_key_b64: TEST_KEY.into(),
        ..empty()
    };

    for rt in &v.round_trips {
        let image = unhex(&rt.image_hex);
        let blob = rt.blob_json.as_bytes();
        let appended = unhex(&rt.appended_hex);

        // The file's own bytes against the layout, computed here: a digest or
        // length encoding that only the Go side believes in would otherwise be
        // read back by the Rust side and agree with it.
        let mut again = image.clone();
        again.extend_from_slice(blob);
        again.extend_from_slice(&Sha256::digest(blob)[..16]);
        again.extend_from_slice(MAGIC.as_bytes());
        again.extend_from_slice(&(blob.len() as u32).to_be_bytes());
        assert_eq!(again, appended, "{}: layout differs from the file", rt.name);
        assert_eq!(
            hex::encode(&Sha256::digest(blob)[..16]),
            rt.digest_hex,
            "{}",
            rt.name
        );

        let want = match rt.name.as_str() {
            "every_field_populated" => &full,
            "minimal_only_the_required_field" => &minimal,
            other => panic!("an unknown round trip {other:?}: give it an expected Config"),
        };
        let got = Config::parse(&appended).unwrap_or_else(|e| {
            panic!("{}: a correctly configured image was refused: {e}", rt.name)
        });
        assert_eq!(
            &got, want,
            "{}: a field is lost or misnamed, so the core would start with it silently empty",
            rt.name
        );
    }
}

#[test]
fn reads_an_image_with_a_bogus_trailer_appended_after_the_blob() {
    let v = load();
    assert_eq!(v.survivals.len(), 1, "the vector file lost its survival");
    for s in &v.survivals {
        let got = Config::parse(&unhex(&s.hex)).unwrap_or_else(|e| {
            panic!(
                "{}: refused an image the vectors say must be read ({e}); a core configured \
                 correctly and then appended to would not start.\n  {}",
                s.name, s.why
            )
        });
        assert_eq!(got.profile, s.want_profile, "{}", s.name);
    }
}

#[test]
fn refuses_what_the_vectors_say_to_refuse_as_the_class_they_say() {
    let v = load();
    assert_eq!(
        v.rejections.len(),
        9,
        "the vector file lost a rejection; a refusal is unchecked"
    );
    let mut seen = Vec::new();
    for r in &v.rejections {
        if r.name == "length_over_max_config" {
            assert_over_max_isolates_the_bound(&unhex(&r.hex));
        }
        let want = class_named(&r.error);
        let err = Config::parse(&unhex(&r.hex)).expect_err(&format!(
            "{}: accepted an image the vectors mark as {}.\n  {}",
            r.name, r.error, r.why
        ));
        assert_eq!(
            class_of(&err),
            want,
            "{}: refused as the wrong class ({err}); the operator is told to fix the wrong thing.\n  {}",
            r.name,
            r.why
        );
        seen.push(want);
    }
    for class in [Class::NoConfig, Class::Malformed, Class::Incomplete] {
        assert!(
            seen.contains(&class),
            "no rejection vector covers {class:?}"
        );
    }
}

/// The vector is only worth having if nothing but the `MAX_CONFIG` bound can be
/// refusing it. Checked from the file's bytes, with this test's own digest and
/// JSON, so regenerating the file with a smaller image (which still looks
/// "refused") goes red here rather than silently un-guarding the bound.
fn assert_over_max_isolates_the_bound(image: &[u8]) {
    let n = u32::from_be_bytes(image[image.len() - 4..].try_into().unwrap()) as usize;
    assert_eq!(n, MAX_CONFIG + 1, "the vector must sit just over the bound");
    let end = image
        .len()
        .checked_sub(TRAILER_LEN)
        .expect("a trailer fits");
    let start = end.checked_sub(n).expect(
        "the file holds fewer bytes than the declared length, so the file-size bound refuses \
         this vector first and a reader with no MAX_CONFIG check would pass it",
    );
    let blob = &image[start..end];
    assert_eq!(
        &Sha256::digest(blob)[..16],
        &image[end..end + 16],
        "the digest must match, or a reader with no bound skips it for that reason instead"
    );
    let c: Config = serde_json::from_slice(blob)
        .expect("the blob must be valid JSON, or a reader with no bound calls it malformed anyway");
    assert_eq!(c.public_key_b64, TEST_KEY, "the blob must carry a real key");
}

#[test]
fn refuses_a_config_without_the_operator_public_key() {
    // The one required field: the trust root for command and module
    // verification. The vectors carry empty, short and non-base64 keys; these
    // are the shapes they do not.
    let no_field = append(b"MZ", br#"{"profile":"minimal"}"#);
    let blank = with_key("   \t");
    let short = with_key(&base64_of(&[7u8; 31]));
    let long = with_key(&base64_of(&[7u8; 33]));
    for (what, image) in [
        ("absent", no_field),
        ("blank", blank),
        ("31 bytes", short),
        ("33 bytes", long),
    ] {
        match Config::parse(&image) {
            Err(Error::Incomplete(_)) => {}
            other => panic!(
                "an operator key that is {what} must be Incomplete, got {other:?}: \
                 the core would verify nothing and run anything"
            ),
        }
    }
    // The same key, valid, must start: otherwise the four refusals above are
    // what every config does.
    assert!(Config::parse(&with_key(TEST_KEY)).is_ok());
}

fn base64_of(raw: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(raw)
}

#[test]
fn an_empty_identify_agent_is_a_refusal_not_a_default() {
    // `identify_agent` is optional to PARSE, because the vectors' minimal image
    // has none and must read. It is not optional to START: falling back to
    // `rust-libp2p/<version>` is the anomaly-by-contrast the field exists to
    // prevent, so the core must stop rather than fill one in.
    for absent in [
        with_identify(None),
        with_identify(Some("")),
        with_identify(Some("  \t")),
    ] {
        match absent.identify_agent() {
            Err(Error::Incomplete(_)) => {}
            other => panic!(
                "an unset identify agent must stop the core, got {other:?}: it would announce \
                 the crate default beside Go peers announcing internal/sync-mesh@..."
            ),
        }
    }
    assert_eq!(
        with_identify(Some("internal/sync-mesh@v0.5.2"))
            .identify_agent()
            .unwrap(),
        "internal/sync-mesh@v0.5.2"
    );
}

#[test]
fn the_crate_default_identify_string_is_refused_even_when_set() {
    // "Set" is not the bar: a configuration that spells out what the crate would
    // have announced anyway is the same anomaly with the field filled in.
    assert_eq!(FALLBACK_AGENT_PREFIX, "rust-libp2p/");
    for agent in ["rust-libp2p/0.48.0", "  rust-libp2p/0.48.0"] {
        assert!(
            matches!(
                with_identify(Some(agent)).identify_agent(),
                Err(Error::Incomplete(_))
            ),
            "{agent:?} is the crate default and must be refused"
        );
    }
}

#[test]
fn the_startup_path_cannot_skip_the_identify_check() {
    // `for_startup` is what the core calls. Without it the check is only as
    // strong as the caller's memory.
    let without = append(
        b"MZ",
        br#"{"public_key_b64":"QZjjJ6jUWDYurYUu3w1zfYgSDqFrAAnVZcMNXDa2gxo="}"#,
    );
    assert!(Config::parse(&without).is_ok());
    assert!(matches!(
        Config::for_startup(&without),
        Err(Error::Incomplete(_))
    ));

    let with = append(
        b"MZ",
        br#"{"public_key_b64":"QZjjJ6jUWDYurYUu3w1zfYgSDqFrAAnVZcMNXDa2gxo=","identify_agent":"internal/sync-mesh@v0.5.2"}"#,
    );
    assert_eq!(
        Config::for_startup(&with)
            .unwrap()
            .identify_agent()
            .unwrap(),
        "internal/sync-mesh@v0.5.2"
    );

    // And no configuration at all stays fatal rather than defaulting.
    assert_eq!(
        class_of(&Config::for_startup(b"MZ\x90\x00 an unconfigured image").unwrap_err()),
        Class::NoConfig
    );
}

#[test]
fn a_maximal_blob_with_something_appended_after_it_still_reads() {
    // The scan window exists so that appended bytes (a certificate table, say)
    // do not displace the trailer. Sized so a reader whose window is only
    // MAX_CONFIG + TRAILER_LEN would miss the start of the blob.
    let head = format!(r#"{{"public_key_b64":"{TEST_KEY}","profile":"x"}}"#);
    let pad = MAX_CONFIG - head.len();
    let blob = format!("{head}{}", " ".repeat(pad));
    assert_eq!(blob.len(), MAX_CONFIG);

    let mut image = append(&[0xAA; 64], blob.as_bytes());
    image.extend_from_slice(&[0x5A; 4000]);
    let got = Config::parse(&image).expect(
        "a maximal blob followed by 4000 appended bytes must read: a window that is too narrow \
         refuses a correctly configured, later-signed image",
    );
    assert_eq!(got.profile, "x");

    // One byte over is refused rather than read.
    let over = format!("{head}{}", " ".repeat(pad + 1));
    assert!(Config::parse(&append(&[0xAA; 64], over.as_bytes())).is_err());
}

#[test]
fn a_key_with_line_breaks_or_stray_trailing_bits_reads_as_it_does_in_go() {
    // Go's StdEncoding drops \r and \n and does not insist trailing bits are
    // zero. A reader stricter than Go refuses a configuration Go built and Go
    // peers accept, for no gain: the key still has to decode to 32 bytes.
    let k = TEST_KEY;
    let wrapped = format!("{}\n{}", &k[..20], &k[20..]);
    assert!(Config::parse(&with_key(&wrapped)).is_ok());

    // 32 bytes encode to 43 chars + "=", whose last sextet carries 2 unused
    // bits. Flip them: Go decodes it to the same 32 bytes.
    let mut raw = k.trim_end_matches('=').to_string();
    let last = raw.pop().unwrap();
    let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let idx = alphabet.find(last).unwrap();
    let bumped = alphabet.chars().nth(idx | 0b11).unwrap();
    assert_ne!(
        bumped, last,
        "the fixture must actually change a padding bit"
    );
    assert!(Config::parse(&with_key(&format!("{raw}{bumped}="))).is_ok());
}

/// A DISPLACED, DAMAGED TRAILER IS `Malformed`, not `NoConfig`.
///
/// Review E-M4: the discrimination checked the magic at the LAST POSSIBLE
/// OFFSET, which contradicted the reason the backward scan exists — the scan is
/// there because an appended certificate table DISPLACES the trailer, so in
/// exactly that case the magic is not at the fixed offset and a damaged
/// displaced trailer reported "this image was never configured". The operator
/// then stamps an image that was already stamped, instead of fetching one whose
/// stamp is intact. Two different actions, and the wrong one costs a rebuild.
#[test]
fn a_displaced_but_damaged_trailer_is_malformed_rather_than_absent() {
    let magic = core_rs::corecfg::MAGIC.as_bytes();

    // A trailer whose declared length cannot be satisfied — the magic is there,
    // the rest is not usable — followed by bytes standing in for an appended
    // certificate table, so the trailer is no longer last.
    let mut image = vec![0u8; 4096];
    image.extend_from_slice(magic);
    image.extend_from_slice(&u32::MAX.to_be_bytes());
    let displaced_by = 512;
    image.extend_from_slice(&vec![0xABu8; displaced_by]);

    match core_rs::corecfg::Config::parse(&image) {
        Err(core_rs::corecfg::Error::Malformed(why)) => {
            assert!(
                why.contains("trailer is present"),
                "the refusal does not say a trailer was found: {why}"
            );
        }
        Err(core_rs::corecfg::Error::NoConfig) => panic!(
            "a DISPLACED damaged trailer was reported as no configuration at all. The operator \
             is then told to stamp an image that was already stamped, rather than to fetch one \
             whose stamp is intact"
        ),
        other => panic!("unexpected: {other:?}"),
    }

    // AND AN IMAGE WITH NO MAGIC ANYWHERE IS STILL `NoConfig`, or the fix above
    // would have turned every unstamped binary into a damaged one.
    let plain = vec![0u8; 4096];
    assert!(
        matches!(
            core_rs::corecfg::Config::parse(&plain),
            Err(core_rs::corecfg::Error::NoConfig)
        ),
        "an image that was never stamped must report NoConfig"
    );
}
