//! Checks instruction verification against `testdata/signed-vectors.json`, which
//! the Go side emits (`go test ./pkg/protocol/ -run TestSignedVectorsFileIsCurrent
//! -update`, then copy it here) and which a Go test keeps byte-identical to the
//! committed original. The file is normative; the Go code is not read.
//!
//! The file pins the signed bytes, the signature verdicts, the freshness window
//! and the replay guard separately. It does not pin the three composed, because Go
//! records an id before it verifies the signature and this core must not (see the
//! module docs). The composed behaviour is tested in the second half of this file,
//! and is Rust-defined: those tests say what the core does and why, not what Go does.

use core_rs::command_verify::{
    is_expired, signable_bytes, signature_valid, verify, Cause, Message, OperatorKey, SeenNonces,
    UnixInstant, DEDUP_MAX_SIZE, DEDUP_TTL_SECS, MAX_MESSAGE_AGE_SECS, PURGE_EVERY_SECS,
};
use ed25519_dalek::{Signer, SigningKey};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vectors {
    #[allow(dead_code)]
    note: String,
    constants: Constants,
    operator_public_key_b64: String,
    signatures: Vec<SignatureVec>,
    freshness: Vec<FreshnessVec>,
    guard: Vec<GuardVec>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Constants {
    separator: String,
    signed_fields: Vec<String>,
    unsigned_fields: Vec<String>,
    max_message_age_seconds: i64,
    dedup_ttl_seconds: i64,
    dedup_max_size: usize,
    purge_every_seconds: i64,
    guard_key: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VecMessage {
    #[serde(rename = "type")]
    msg_type: String,
    id: String,
    cmd_id: String,
    source: String,
    target: String,
    payload: String,
    #[serde(default)]
    payload_hex: String,
    timestamp: i64,
    // Carried by the file to show it is NOT signed. The Rust `Message` has no
    // such field, so there is nothing to pass it to.
    #[allow(dead_code)]
    visited: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignatureVec {
    name: String,
    why: String,
    message: VecMessage,
    signable_hex: String,
    signature: String,
    want_valid: bool,
    collides_with: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FreshnessVec {
    name: String,
    why: String,
    timestamp: i64,
    now_unix: i64,
    now_nanos: u32,
    want_expired: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GenSpec {
    prefix: String,
    count: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GuardStep {
    at_unix: i64,
    at_nanos: u32,
    #[serde(default)]
    ids: Vec<String>,
    gen: Option<GenSpec>,
    want_seen: bool,
    want_len: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GuardVec {
    name: String,
    why: String,
    steps: Vec<GuardStep>,
}

fn load() -> Vectors {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/signed-vectors.json");
    let raw = std::fs::read_to_string(path).unwrap_or_else(|e| {
        panic!(
            "{path} is unreadable ({e}); regenerate it with: go test ./pkg/protocol/ -run \
             TestSignedVectorsFileIsCurrent -update && cp pkg/protocol/testdata/signed-vectors.json \
             core-rs/testdata/signed-vectors.json"
        )
    });
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("{path} does not parse: {e}"))
}

fn payload_of(m: &VecMessage) -> Vec<u8> {
    if m.payload_hex.is_empty() {
        m.payload.clone().into_bytes()
    } else {
        hex::decode(&m.payload_hex).expect("payload_hex is hex")
    }
}

fn at(secs: i64, nanos: u32) -> UnixInstant {
    UnixInstant::new(secs, nanos).expect("nanos below a second")
}

/// Runs `f` with a `Message` built from the vector's fields.
fn with_message<R>(v: &SignatureVec, f: impl FnOnce(&Message<'_>) -> R) -> R {
    let payload = payload_of(&v.message);
    let m = Message {
        msg_type: v.message.msg_type.as_bytes(),
        id: v.message.id.as_bytes(),
        cmd_id: v.message.cmd_id.as_bytes(),
        source: v.message.source.as_bytes(),
        target: v.message.target.as_bytes(),
        payload: &payload,
        timestamp: v.message.timestamp,
        signature: v.signature.as_bytes(),
    };
    f(&m)
}

#[test]
fn the_constants_in_the_file_are_the_ones_this_crate_uses() {
    let c = load().constants;
    assert_eq!(c.separator, "|");
    assert_eq!(
        c.signed_fields,
        [
            "type",
            "id",
            "cmd_id",
            "source",
            "target",
            "payload",
            "timestamp"
        ],
        "the signed field list changed: signable_bytes must be rebuilt from the new list"
    );
    assert_eq!(c.unsigned_fields, ["visited", "signature"]);
    assert_eq!(c.guard_key, "message id");
    assert_eq!(
        c.max_message_age_seconds, MAX_MESSAGE_AGE_SECS,
        "the freshness window differs from Go's: messages Go refuses as stale are accepted here, or the reverse"
    );
    assert_eq!(
        c.dedup_ttl_seconds, DEDUP_TTL_SECS,
        "the replay guard holds ids for a different time than Go's: a replay Go catches is accepted here"
    );
    assert_eq!(
        c.dedup_max_size, DEDUP_MAX_SIZE,
        "the guard's flood cap differs from Go's"
    );
    assert_eq!(c.purge_every_seconds, PURGE_EVERY_SECS);
    assert_eq!(
        DEDUP_TTL_SECS, MAX_MESSAGE_AGE_SECS,
        "an id must be held exactly as long as a message stays fresh: shorter lets a fresh message be replayed, longer is memory for nothing"
    );
}

#[test]
fn the_signed_bytes_are_exactly_what_go_signs() {
    let v = load();
    // EXACT, AND THIS FLOOR HAD DRIFTED THE FURTHEST OF ANY FOUND: it asked
    // for 25 and the file emits 37, so TWELVE rows could have vanished from the
    // signature table under `-update` with every suite green. Signatures are
    // what decides whether a command runs at all. Measured off
    // `testdata/signed-vectors.json` 2026-12-03.
    assert_eq!(
        v.signatures.len(),
        37,
        "the vector file lost signature cases; the signed bytes go partly unchecked"
    );
    for s in &v.signatures {
        let got = with_message(s, |m| hex::encode(signable_bytes(m)));
        assert_eq!(
            got, s.signable_hex,
            "{}: the bytes this core signs over differ from Go's, so every signature Go makes fails here (or worse, \
             a different message verifies)\n  {}",
            s.name, s.why
        );
    }
}

#[test]
fn every_signature_verdict_matches_go() {
    let v = load();
    let key = OperatorKey::from_b64(&v.operator_public_key_b64).expect("the file's operator key");
    let mut valid = 0;
    let mut invalid = 0;
    for s in &v.signatures {
        let got = with_message(s, |m| signature_valid(&key, m));
        assert_eq!(
            got,
            s.want_valid,
            "{}: signature_valid = {got}, Go says {}. {}\n  {}",
            s.name,
            s.want_valid,
            if s.want_valid {
                "A valid operator instruction is refused: the mesh stops obeying its operator."
            } else {
                "An instruction Go refuses is accepted: anyone can command this core."
            },
            s.why
        );
        if s.want_valid {
            valid += 1
        } else {
            invalid += 1
        }
    }
    // Both verdicts must be present or a verifier that returns a constant passes.
    assert!(
        valid >= 10 && invalid >= 15,
        "{valid} valid / {invalid} invalid vectors"
    );
}

#[test]
fn every_signed_field_has_a_tamper_vector() {
    // "The id is signed" is only a vector if a changed id is in the file.
    let v = load();
    for f in &v.constants.signed_fields {
        let name = format!("tampered_{f}");
        let found = v.signatures.iter().find(|s| s.name == name);
        let s = found.unwrap_or_else(|| {
            panic!("no vector {name}: a verifier that left {f} out of the signed bytes would pass this file")
        });
        assert!(!s.want_valid, "{name} must be a refusal");
    }
}

#[test]
fn the_freshness_window_matches_go() {
    let v = load();
    let (mut expired, mut fresh) = (0, 0);
    for f in &v.freshness {
        let got = is_expired(f.timestamp, at(f.now_unix, f.now_nanos));
        assert_eq!(
            got, f.want_expired,
            "{}: is_expired = {got}, Go says {}. A wrong window accepts a pre-dated or held instruction, or refuses a live one.\n  {}",
            f.name, f.want_expired, f.why
        );
        if f.want_expired {
            expired += 1
        } else {
            fresh += 1
        }
    }
    assert!(
        expired >= 5 && fresh >= 4,
        "{expired} expired / {fresh} fresh vectors"
    );
}

#[test]
fn the_replay_guard_behaves_as_the_go_guard_does() {
    let v = load();
    // Also drifted: 10 asked, 14 emitted.
    assert_eq!(
        v.guard.len(),
        14,
        "the vector file carries {} guard cases; Go emits 14",
        v.guard.len()
    );
    for g in &v.guard {
        let mut seen = SeenNonces::new();
        for (i, step) in g.steps.iter().enumerate() {
            let now = at(step.at_unix, step.at_nanos);
            let ids: Vec<String> = match &step.gen {
                Some(spec) => (0..spec.count)
                    .map(|n| format!("{}{n}", spec.prefix))
                    .collect(),
                None => step.ids.clone(),
            };
            for id in &ids {
                let got = seen.seen_before(id.as_bytes(), now);
                assert_eq!(
                    got,
                    step.want_seen,
                    "{} step {i} id {id:?}: seen_before = {got}, Go says {}. {}\n  {}",
                    g.name,
                    step.want_seen,
                    if step.want_seen {
                        "A duplicate was not recognised, so a captured instruction can be replayed."
                    } else {
                        "A new id was refused as a duplicate, so a live instruction is dropped."
                    },
                    g.why
                );
            }
            if let Some(want) = step.want_len {
                assert_eq!(
                    seen.len(),
                    want,
                    "{} step {i}: the guard holds {} ids, Go holds {want}\n  {}",
                    g.name,
                    seen.len(),
                    g.why
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Composed behaviour. Rust-defined: Go checks duplicate, then freshness, then
// signature; this core checks unsigned, stale, signature, then records the id.
// ---------------------------------------------------------------------------

const T: i64 = 1_800_000_000;

fn signing_key(label: u8) -> SigningKey {
    SigningKey::from_bytes(&[label; 32])
}

fn operator_key() -> OperatorKey {
    use base64::Engine;
    let b64 =
        base64::engine::general_purpose::STANDARD.encode(signing_key(1).verifying_key().to_bytes());
    OperatorKey::from_b64(&b64).expect("a real key")
}

/// An owned message, signed by `signer` over the real signed bytes.
struct Owned {
    id: Vec<u8>,
    payload: Vec<u8>,
    timestamp: i64,
    signature: Vec<u8>,
}

impl Owned {
    fn signed(signer: &SigningKey, id: &str, payload: &str, timestamp: i64) -> Owned {
        use base64::Engine;
        let mut o = Owned {
            id: id.into(),
            payload: payload.into(),
            timestamp,
            signature: Vec::new(),
        };
        let sig = signer.sign(&signable_bytes(&o.msg()));
        o.signature = base64::engine::general_purpose::STANDARD
            .encode(sig.to_bytes())
            .into_bytes();
        o
    }

    fn msg(&self) -> Message<'_> {
        Message {
            msg_type: b"c",
            id: &self.id,
            cmd_id: b"",
            source: b"src",
            target: b"tgt",
            payload: &self.payload,
            timestamp: self.timestamp,
            signature: &self.signature,
        }
    }
}

fn cause_of(r: Result<(), core_rs::command_verify::Refusal>) -> Option<Cause> {
    r.err().map(|e| e.cause())
}

#[test]
fn accepts_a_command_signed_by_the_operator_key() {
    let key = operator_key();
    let mut seen = SeenNonces::new();
    let cmd = Owned::signed(&signing_key(1), "id-1", "whoami", T);
    assert_eq!(
        cause_of(verify(&key, &mut seen, &cmd.msg(), at(T, 0))),
        None,
        "an instruction the operator signed was refused: the mesh no longer obeys its operator"
    );
}

#[test]
fn refuses_a_command_signed_by_any_other_key() {
    let key = operator_key();
    for other in [0u8, 2, 3, 255] {
        let mut seen = SeenNonces::new();
        let cmd = Owned::signed(&signing_key(other), "id-1", "whoami", T);
        assert_eq!(
            cause_of(verify(&key, &mut seen, &cmd.msg(), at(T, 0))),
            Some(Cause::BadSignature),
            "an instruction signed by key {other}, which is not the operator's, was accepted: anyone with a key can command this core"
        );
        assert!(
            seen.is_empty(),
            "a refused instruction left its id in the guard"
        );
    }
}

#[test]
fn refuses_a_replayed_command_whose_signature_is_valid() {
    let key = operator_key();
    let mut seen = SeenNonces::new();
    let cmd = Owned::signed(&signing_key(1), "id-1", "whoami", T);

    assert!(
        signature_valid(&key, &cmd.msg()),
        "setup: the signature itself must be valid, or this proves nothing about replay"
    );
    assert_eq!(
        cause_of(verify(&key, &mut seen, &cmd.msg(), at(T, 0))),
        None
    );

    // The same bytes again, a second later, still inside the freshness window.
    assert!(
        signature_valid(&key, &cmd.msg()),
        "verification alone accepts the replay: that is why the guard lives here"
    );
    assert_eq!(
        cause_of(verify(&key, &mut seen, &cmd.msg(), at(T + 1, 0))),
        Some(Cause::Replayed),
        "a captured, validly signed instruction was accepted twice: anyone who saw it on the wire can re-run it for the whole freshness window"
    );
}

#[test]
fn refuses_a_command_whose_signature_is_absent_rather_than_wrong() {
    let key = operator_key();
    let mut seen = SeenNonces::new();
    let mut cmd = Owned::signed(&signing_key(1), "id-1", "whoami", T);

    cmd.signature.clear();
    assert_eq!(
        cause_of(verify(&key, &mut seen, &cmd.msg(), at(T, 0))),
        Some(Cause::Unsigned),
        "an unsigned instruction was not refused as unsigned"
    );

    cmd.signature = b"AAAA".to_vec();
    assert_eq!(
        cause_of(verify(&key, &mut seen, &cmd.msg(), at(T, 0))),
        Some(Cause::BadSignature),
        "a present-but-wrong signature must be told apart locally from an absent one"
    );
    assert!(
        seen.is_empty(),
        "a refused instruction left its id in the guard"
    );
}

#[test]
fn refuses_a_stale_or_future_command_even_when_genuinely_signed() {
    let key = operator_key();
    let w = MAX_MESSAGE_AGE_SECS;
    for (ts, what) in [(T - w - 1, "past"), (T + w + 1, "future")] {
        let mut seen = SeenNonces::new();
        let cmd = Owned::signed(&signing_key(1), "id-1", "whoami", ts);
        assert_eq!(
            cause_of(verify(&key, &mut seen, &cmd.msg(), at(T, 0))),
            Some(Cause::Stale),
            "a genuinely signed instruction from too far in the {what} was accepted: it can be held and used later"
        );
        assert!(
            seen.is_empty(),
            "a stale instruction left its id in the guard"
        );
    }
    // The edges are inside the window, so refusing them would drop live traffic.
    for ts in [T - w, T + w] {
        let mut seen = SeenNonces::new();
        let cmd = Owned::signed(&signing_key(1), "id-1", "whoami", ts);
        assert_eq!(
            cause_of(verify(&key, &mut seen, &cmd.msg(), at(T, 0))),
            None
        );
    }
}

#[test]
fn a_changed_id_does_not_make_a_captured_command_new() {
    // The dedup key is signed. If it were not, re-labelling a captured command
    // would pass it as a fresh instruction.
    let key = operator_key();
    let mut seen = SeenNonces::new();
    let cmd = Owned::signed(&signing_key(1), "id-1", "whoami", T);
    assert_eq!(
        cause_of(verify(&key, &mut seen, &cmd.msg(), at(T, 0))),
        None
    );

    let relabelled = Owned {
        id: b"id-2".to_vec(),
        payload: cmd.payload.clone(),
        timestamp: cmd.timestamp,
        signature: cmd.signature.clone(),
    };
    assert_eq!(
        cause_of(verify(&key, &mut seen, &relabelled.msg(), at(T + 1, 0))),
        Some(Cause::BadSignature),
        "a captured command with only its id changed was accepted as new"
    );
}

#[test]
fn a_forged_message_cannot_burn_the_id_of_a_genuine_one() {
    // Go records an id before it checks the signature, so junk sent under an id
    // seen in flight makes the genuine instruction arrive second and be dropped.
    let key = operator_key();
    let mut seen = SeenNonces::new();
    let genuine = Owned::signed(&signing_key(1), "id-1", "whoami", T);
    let forged = Owned {
        signature: Owned::signed(&signing_key(9), "id-1", "whoami", T).signature,
        ..Owned::signed(&signing_key(1), "id-1", "whoami", T)
    };

    assert_eq!(
        cause_of(verify(&key, &mut seen, &forged.msg(), at(T, 0))),
        Some(Cause::BadSignature)
    );
    assert_eq!(
        cause_of(verify(&key, &mut seen, &genuine.msg(), at(T, 1))),
        None,
        "a forged copy that arrived first used up the genuine instruction's id: anyone on the path can silence the operator"
    );
}

#[test]
fn a_flood_of_forged_ids_cannot_flush_a_genuine_one_out_of_the_guard() {
    // The guard drops fresh ids once a flood passes its cap. If forged messages
    // were recorded, an unauthenticated sender could push the genuine id out and
    // replay the captured instruction.
    let key = operator_key();
    let mut seen = SeenNonces::new();
    let genuine = Owned::signed(&signing_key(1), "id-genuine", "whoami", T);
    assert_eq!(
        cause_of(verify(&key, &mut seen, &genuine.msg(), at(T, 0))),
        None
    );

    let forger = signing_key(9);
    for n in 0..(DEDUP_MAX_SIZE * 2) {
        let junk = Owned::signed(&forger, &format!("junk-{n}"), "x", T);
        assert_eq!(
            cause_of(verify(&key, &mut seen, &junk.msg(), at(T, 0))),
            Some(Cause::BadSignature)
        );
    }
    assert_eq!(seen.len(), 1, "forged ids entered the guard");
    assert_eq!(seen.fresh_evictions(), 0);
    assert_eq!(
        cause_of(verify(&key, &mut seen, &genuine.msg(), at(T + 1, 0))),
        Some(Cause::Replayed),
        "an unauthenticated flood pushed a genuine id out of the guard and the captured instruction ran again"
    );
}

#[test]
fn an_accepted_command_is_never_accepted_twice_however_long_the_replayer_waits() {
    // The guard lets the id go after DEDUP_TTL_SECS, and the window is closed on
    // both sides: at exactly timestamp + window the message is still fresh. A
    // guard that lets go at that same second accepts the replay there.
    let key = operator_key();
    let mut seen = SeenNonces::new();
    let cmd = Owned::signed(&signing_key(1), "id-1", "whoami", T);
    assert_eq!(
        cause_of(verify(&key, &mut seen, &cmd.msg(), at(T, 0))),
        None
    );
    for later in [
        DEDUP_TTL_SECS - 1,
        DEDUP_TTL_SECS,
        DEDUP_TTL_SECS + 1,
        10_000,
    ] {
        assert!(
            cause_of(verify(&key, &mut seen, &cmd.msg(), at(T + later, 0))).is_some(),
            "the same instruction was accepted again {later} s later"
        );
    }
}

#[test]
fn a_command_dated_ahead_of_this_clock_cannot_be_replayed_once_the_receipt_ttl_has_passed() {
    // Go holds an id for the ttl counted from RECEIPT, but a message stays fresh
    // for a window around its TIMESTAMP. An operator whose clock is ahead of this
    // core's by 290 s signs T+290; it arrives at T and the Go guard lets the id go
    // at T+300, while the message is fresh until T+590. A replay at T+400 is a
    // window of its own. The core holds the id until the message cannot be fresh.
    let key = operator_key();
    let mut seen = SeenNonces::new();
    let ahead = Owned::signed(&signing_key(1), "id-ahead", "whoami", T + 290);
    assert_eq!(
        cause_of(verify(&key, &mut seen, &ahead.msg(), at(T, 0))),
        None
    );

    for later in [T + 300, T + 400, T + 590] {
        assert_eq!(
            cause_of(verify(&key, &mut seen, &ahead.msg(), at(later, 0))),
            Some(Cause::Replayed),
            "a validly signed instruction, dated ahead of this clock, was accepted again at T+{}: \
             skew between the operator's clock and this one opens a replay window as wide as the skew",
            later - T
        );
    }
    // And once it can no longer be fresh it is refused as stale, not forgotten.
    assert_eq!(
        cause_of(verify(&key, &mut seen, &ahead.msg(), at(T + 591, 0))),
        Some(Cause::Stale)
    );

    // The widest case: dated exactly as far ahead as the window allows. The last
    // instant it is still fresh is T+600.0, so the id must still be held then.
    let edge = Owned::signed(
        &signing_key(1),
        "id-edge",
        "whoami",
        T + MAX_MESSAGE_AGE_SECS,
    );
    assert_eq!(
        cause_of(verify(&key, &mut seen, &edge.msg(), at(T, 0))),
        None
    );
    assert_eq!(
        cause_of(verify(&key, &mut seen, &edge.msg(), at(T + 2 * MAX_MESSAGE_AGE_SECS, 0))),
        Some(Cause::Replayed),
        "an instruction dated at the far edge of the window was accepted again at the last instant it is still fresh: \
         the guard let go one second early"
    );
}

#[test]
fn every_refusal_reads_the_same_outside_the_process() {
    let key = operator_key();
    let mut seen = SeenNonces::new();
    let good = Owned::signed(&signing_key(1), "id-1", "whoami", T);
    let mut unsigned = Owned::signed(&signing_key(1), "id-2", "whoami", T);
    unsigned.signature.clear();
    let stale = Owned::signed(&signing_key(1), "id-3", "whoami", T - 10_000);
    let wrong = Owned::signed(&signing_key(2), "id-4", "whoami", T);
    verify(&key, &mut seen, &good.msg(), at(T, 0)).unwrap();

    let refusals: Vec<_> = [&good, &unsigned, &stale, &wrong]
        .iter()
        .map(|m| verify(&key, &mut seen, &m.msg(), at(T, 0)).unwrap_err())
        .collect();
    let causes: Vec<_> = refusals.iter().map(|r| r.cause()).collect();
    assert_eq!(
        causes,
        [
            Cause::Replayed,
            Cause::Unsigned,
            Cause::Stale,
            Cause::BadSignature
        ],
        "setup: the four refusals must have four different causes"
    );
    for r in &refusals[1..] {
        assert_eq!(
            (r.to_string(), format!("{r:?}")),
            (refusals[0].to_string(), format!("{:?}", refusals[0])),
            "two refusals read differently: a log line or a response built from them tells a prober which check it failed"
        );
    }
}

#[test]
fn a_key_that_would_verify_nothing_cannot_be_built() {
    use core_rs::command_verify::KeyError;
    assert_eq!(
        OperatorKey::from_b64("").unwrap_err(),
        KeyError::WrongLength
    );
    assert_eq!(
        OperatorKey::from_b64("not base64!!").unwrap_err(),
        KeyError::NotBase64
    );
    assert_eq!(
        OperatorKey::from_b64("AAAA").unwrap_err(),
        KeyError::WrongLength
    );
    // 32 bytes, but y = 2 is not the y of any curve point.
    let mut bad = [0u8; 32];
    bad[0] = 2;
    {
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode(bad);
        assert_eq!(
            OperatorKey::from_b64(&b64).unwrap_err(),
            KeyError::NotAPublicKey
        );
    }
    // Surrounding whitespace is trimmed, as Go's AddOperatorKey trims it.
    let vk = load().operator_public_key_b64;
    assert!(OperatorKey::from_b64(&format!("  {vk}\n")).is_ok());
}

#[test]
fn the_operator_key_comes_out_of_the_validated_configuration() {
    use core_rs::corecfg::Config;
    let v = load();
    let blob = format!(r#"{{"public_key_b64":"{}"}}"#, v.operator_public_key_b64);
    let config: Config = serde_json::from_str(&blob).unwrap();
    let key = OperatorKey::from_config(&config).expect("the key from the configuration");
    let valid: Vec<_> = v
        .signatures
        .iter()
        .filter(|s| s.name == "valid_command")
        .collect();
    // Exactly one: a rename would make the loop below run zero times and the
    // test pass having verified nothing.
    assert_eq!(
        valid.len(),
        1,
        "the vector file has no `valid_command`: this test would check nothing"
    );
    for s in valid {
        assert!(
            with_message(s, |m| signature_valid(&key, m)),
            "a key read from the configuration does not verify the operator's signature"
        );
    }
}

#[test]
fn the_separator_is_not_escaped_and_one_signature_verifies_two_different_messages() {
    // This is Go's behaviour and the file pins it: a core that escaped or refused
    // '|' would pass every other vector and silently diverge from Go.
    let v = load();
    let key = OperatorKey::from_b64(&v.operator_public_key_b64).unwrap();
    let mut pairs = 0;
    for a in v.signatures.iter().filter(|s| s.collides_with.is_some()) {
        let other = a.collides_with.as_ref().unwrap();
        let b = v
            .signatures
            .iter()
            .find(|s| &s.name == other)
            .unwrap_or_else(|| panic!("{} names {other}, which is not in the file", a.name));
        assert_eq!(b.collides_with.as_deref(), Some(a.name.as_str()));
        let (ha, hb) = (
            with_message(a, signable_bytes),
            with_message(b, signable_bytes),
        );
        assert_eq!(
            ha, hb,
            "{} and {} must sign as the same bytes",
            a.name, b.name
        );
        assert_ne!(
            (
                &a.message.id,
                &a.message.cmd_id,
                &a.message.target,
                &a.message.payload
            ),
            (
                &b.message.id,
                &b.message.cmd_id,
                &b.message.target,
                &b.message.payload
            ),
            "{} and {} are the same message, so the pair shows nothing",
            a.name,
            b.name
        );
        assert_eq!(a.signature, b.signature);
        for s in [a, b] {
            assert!(
                with_message(s, |m| signature_valid(&key, m)),
                "{}: one half of a collision pair is refused; Go accepts both. A stricter rule may be \
                 right, but it is a divergence and has to be written into the vectors first",
                s.name
            );
        }
        pairs += 1;
    }
    assert!(
        pairs >= 4,
        "{pairs} collision vectors: the ambiguity is no longer pinned"
    );
    for name in [
        "valid_pipe_in_id",
        "valid_pipe_in_cmd_id",
        "valid_pipe_in_source",
        "valid_pipe_in_target",
    ] {
        let s = v.signatures.iter().find(|s| s.name == name);
        let s = s.unwrap_or_else(|| panic!("vector {name} is missing"));
        assert!(
            with_message(s, |m| signature_valid(&key, m)),
            "{name} is refused"
        );
    }
}

#[test]
fn a_flood_past_the_cap_is_counted_and_drops_what_expires_soonest() {
    // Which fresh ids go is NOT in the Go contract (map-iteration order). This is
    // this core's choice, and what it buys: an id that is about to stop being
    // replayable anyway goes before one that has a full window left. One old id
    // among DEDUP_MAX_SIZE newer ones makes the choice checkable: a drop that
    // picked any other id would lose a newer one.
    let mut seen = SeenNonces::new();
    seen.seen_before(b"oldest", at(T, 0));
    for n in 0..DEDUP_MAX_SIZE {
        seen.seen_before(format!("newer-{n}").as_bytes(), at(T + 100, 0));
    }
    assert_eq!(seen.len(), DEDUP_MAX_SIZE + 1);
    assert_eq!(seen.fresh_evictions(), 0);

    seen.seen_before(b"newest", at(T + 101, 0));
    assert_eq!(
        seen.fresh_evictions(),
        1,
        "a fresh id was dropped without being counted"
    );
    assert_eq!(seen.len(), DEDUP_MAX_SIZE + 1);

    // Every probe below is of an id that is held, which records nothing, until
    // the last one, which is the dropped id and is the only one that may differ.
    for n in 0..DEDUP_MAX_SIZE {
        assert!(
            seen.seen_before(format!("newer-{n}").as_bytes(), at(T + 101, 0)),
            "newer-{n} was dropped while an id that expires sooner was kept"
        );
    }
    assert!(
        seen.seen_before(b"newest", at(T + 101, 0)),
        "the id just recorded is not held"
    );
    assert!(
        !seen.seen_before(b"oldest", at(T + 101, 0)),
        "the id that expires soonest survived a drop"
    );
}

#[test]
fn a_tie_on_expiry_is_broken_by_id_so_the_drop_is_reproducible() {
    // Rust-defined, like the rest of the drop policy. Every id below expires at
    // the same second; HashMap iteration order is random per process, so only an
    // explicit tie-break makes the victim the same every run.
    for _ in 0..3 {
        let mut seen = SeenNonces::new();
        for n in 0..=DEDUP_MAX_SIZE {
            seen.seen_before(format!("id-{n:05}").as_bytes(), at(T, 0));
        }
        seen.seen_before(b"newcomer", at(T + 1, 0));
        assert!(
            !seen.seen_before(b"id-00000", at(T + 1, 0)),
            "the dropped id differs from the smallest id among equals: which id a flood drops is not reproducible"
        );
    }
}

#[test]
fn a_sustained_flood_counts_every_fresh_id_it_forces_out() {
    let mut seen = SeenNonces::new();
    let n = 6000;
    for i in 0..n {
        seen.seen_before(format!("flood-{i}").as_bytes(), at(T, 0));
    }
    assert_eq!(seen.len(), DEDUP_MAX_SIZE + 1);
    assert_eq!(
        seen.fresh_evictions(),
        (n - (DEDUP_MAX_SIZE + 1)) as u64,
        "the eviction counter does not match the ids actually dropped: a flood that widened the replay window goes unreported"
    );
}

#[test]
fn a_stale_command_is_refused_as_stale_without_its_signature_being_looked_at() {
    // Stale is checked before the signature: it costs nothing, and a message that
    // is too old or too new is refused without spending a curve operation on it.
    let key = operator_key();
    let mut seen = SeenNonces::new();
    let mut cmd = Owned::signed(&signing_key(1), "id-1", "whoami", T - 10_000);
    cmd.signature = b"!!! not base64 !!!".to_vec();
    assert_eq!(
        cause_of(verify(&key, &mut seen, &cmd.msg(), at(T, 0))),
        Some(Cause::Stale),
        "the signature is checked before the freshness window: every stale message costs a signature verification"
    );
}

#[test]
fn a_clock_with_a_sub_second_part_must_be_a_real_instant() {
    assert!(UnixInstant::new(T, 999_999_999).is_some());
    assert!(
        UnixInstant::new(T, 1_000_000_000).is_none(),
        "a nanosecond count of a full second or more is not a sub-second part and would move the freshness edge"
    );
    let before = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let now = UnixInstant::now().expect("the test host clock is after 1970");
    let after = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    assert!(
        (before..=after).contains(&now.unix_secs()),
        "UnixInstant::now() reads {} when the system clock reads {before}..={after}: a skewed clock moves the freshness window with it",
        now.unix_secs()
    );
}

#[test]
fn a_lost_clock_cannot_yield_an_instant_any_message_is_fresh_against() {
    // A system clock before 1970 used to collapse to the epoch itself. That is
    // "too far in the future" for a timestamp from this decade and exactly right
    // for one dated 0..=window, which is the message a holder of the operator
    // key would mint. A lost clock must produce no instant at all; if it ever
    // produces one, no timestamp may be fresh against it.
    for ago in [1u64, 10, 300, 86_400, 50 * 365 * 86_400] {
        let before = std::time::UNIX_EPOCH - std::time::Duration::from_secs(ago);
        if let Ok(now) = UnixInstant::from_system_time(before) {
            for ts in (0..=MAX_MESSAGE_AGE_SECS).step_by(30) {
                assert!(
                    is_expired(ts, now),
                    "a clock {ago}s before 1970 gave an instant against which timestamp {ts} is fresh: \
                     a lost clock authenticates whatever is dated near the epoch"
                );
            }
        }
        assert!(
            UnixInstant::from_system_time(before).is_err(),
            "a clock {ago}s before 1970 produced an instant: the information that the clock is lost was thrown away"
        );
    }
    assert!(UnixInstant::from_system_time(std::time::UNIX_EPOCH).is_ok());
}
