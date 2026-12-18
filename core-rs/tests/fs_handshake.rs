//! Checks the per-stream ephemeral key agreement against `testdata/fs-vectors.json`,
//! which the Go side emits (`go test ./pkg/protocol/ -run TestFSVectorsFileIsCurrent
//! -update`, then copy it here) and which a Go test keeps byte-identical to the
//! committed original. The file is normative; the Go code is not read.
//!
//! A key agreement is symmetric, so this test never lets one of OUR ends talk to
//! the other and call that agreement: every frame a side is handed, and every byte
//! it must produce, comes from the file. A round trip through our own `initiate`
//! and `respond` is at the bottom and is labelled for what it can and cannot show.

use core_rs::fs_handshake::{
    derive_session_key, initiate, initiate_with, is_handshake, nonce, respond, respond_with,
    EphemeralSecret, FsSession, HandshakeError, RefusalCause, SessionError, HANDSHAKE_LEN,
    INFO_LABEL, KEY_LEN, MAGIC, NONCE_LEN, PUBLIC_KEY_LEN, ROLE_INITIATOR, ROLE_RESPONDER,
    SALT_LABEL, TAG_LEN, VERSION,
};
use core_rs::keyderiv::key32;
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vectors {
    note: String,
    constants: Constants,
    handshakes: Vec<Handshake>,
    nonces: Vec<NonceVec>,
    cases: Vec<Case>,
    recognition: Vec<Recognition>,
    sequences: Vec<Sequence>,
    frame_divergences: Vec<FrameDivergence>,
    counter_divergence: CounterDivergence,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Constants {
    handshake_len: usize,
    magic_hex: String,
    version: u8,
    role_initiator: u8,
    role_responder: u8,
    public_key_len: usize,
    salt_label: String,
    info_label: String,
    key_len: usize,
    nonce_len: usize,
    tag_len: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Message {
    from: String,
    counter: u64,
    plaintext_hex: String,
    nonce_hex: String,
    ciphertext_hex: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Handshake {
    name: String,
    why: String,
    psk: String,
    initiator_private_hex: String,
    responder_private_hex: String,
    initiator_public_hex: String,
    responder_public_hex: String,
    initiator_frame_hex: String,
    responder_frame_hex: String,
    salt_hex: String,
    dh_secret_hex: String,
    prk_hex: String,
    info_hex: String,
    session_key_hex: String,
    expand_only_key_hex: String,
    messages: Vec<Message>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NonceVec {
    direction: u8,
    counter: u64,
    nonce_hex: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    name: String,
    why: String,
    side: String,
    psk: String,
    private_hex: String,
    frame_hex: String,
    want: String,
    #[serde(default)]
    cause: String,
    #[serde(default)]
    answer_frame_hex: String,
    #[serde(default)]
    probe_plaintext_hex: String,
    #[serde(default)]
    probe_ciphertext_hex: String,
    #[serde(default)]
    session_key_hex: String,
    // What Go does before it refuses; carried so a reader sees the weakness, and
    // never followed: `respond_with` returns no frame for a refusal.
    #[serde(default)]
    go_wrote_frame_hex: String,
    #[allow(dead_code)]
    #[serde(default)]
    go_wrote_frame_why: String,
    #[serde(default)]
    requires_no_frame_emitted: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Recognition {
    name: String,
    why: String,
    data_hex: String,
    is_handshake: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SeqStep {
    ciphertext_hex: String,
    want: String,
    #[serde(default)]
    plaintext_hex: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Sequence {
    name: String,
    why: String,
    handshake: String,
    side: String,
    steps: Vec<SeqStep>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FrameDivergence {
    name: String,
    why: String,
    side: String,
    psk: String,
    private_hex: String,
    frame_hex: String,
    go: String,
    want: String,
    cause: String,
    go_probe_ciphertext_hex: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CounterDivergence {
    why: String,
    handshake: String,
    side: String,
    plaintext_hex: String,
    first_ciphertext_hex: String,
    go_wraps_to_counter: u64,
    go_ciphertext_after_the_last_counter_hex: String,
    want: String,
}

fn load() -> Vectors {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/fs-vectors.json");
    let raw = std::fs::read_to_string(path).unwrap_or_else(|e| {
        panic!(
            "{path} is unreadable ({e}); regenerate it with: go test ./pkg/protocol/ -run \
             TestFSVectorsFileIsCurrent -update && cp pkg/protocol/testdata/fs-vectors.json \
             core-rs/testdata/fs-vectors.json"
        )
    });
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("{path} does not parse: {e}"))
}

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).expect("the file's hex is hex")
}

fn arr<const N: usize>(s: &str) -> [u8; N] {
    unhex(s)
        .try_into()
        .unwrap_or_else(|_| panic!("{s} is not {N} bytes"))
}

fn secret(s: &str) -> EphemeralSecret {
    EphemeralSecret::from_bytes(arr(s))
}

fn cause_name(c: RefusalCause) -> &'static str {
    match c {
        RefusalCause::Length => "length",
        RefusalCause::Magic => "magic",
        RefusalCause::Version => "version",
        RefusalCause::ZeroKey => "zero_key",
        RefusalCause::Role => "role",
        RefusalCause::LowOrderPoint => "low_order_point",
    }
}

fn handshake<'a>(v: &'a Vectors, name: &str) -> &'a Handshake {
    v.handshakes
        .iter()
        .find(|h| h.name == name)
        .unwrap_or_else(|| panic!("the file has no handshake {name:?}"))
}

/// A side of a vector case, run through the real entry points with the side's
/// private key fixed. `Ok` carries the frame this side answers with (a responder)
/// or sends first (an initiator, which is the same frame the file's case implies).
fn run_case(
    side: &str,
    psk: &str,
    private_hex: &str,
    frame: &[u8],
) -> Result<(FsSession, Option<[u8; HANDSHAKE_LEN]>), core_rs::fs_handshake::Refusal> {
    match side {
        "responder" => respond_with(psk, frame, secret(private_hex)).map(|(s, f)| (s, Some(f))),
        "initiator" => {
            let (pending, _first) = initiate_with(psk, secret(private_hex));
            pending.complete(frame).map(|s| (s, None))
        }
        other => panic!("the file names a side {other:?} this test does not know"),
    }
}

#[test]
fn the_file_is_not_empty_and_carries_what_it_says_it_does_not_define() {
    let v = load();
    assert!(
        // EXACT, AND FOUR OF THESE SIX FLOORS HAD DRIFTED BELOW THE COUNT —
        // `nonces` at 12 against 16, `cases` at 20 against 27, `recognition` at
        // 6 against 8, `sequences` at 6 against 7. So four rows could have
        // vanished from each under `-update` and nothing would have said so,
        // which is exactly what the ledger's C1 ruling describes: "the file HAD
        // six and one was wrong, so a floor could not see it." Measured off
        // `testdata/fs-vectors.json` 2026-12-03.
        (
            v.handshakes.len(),
            v.nonces.len(),
            v.cases.len(),
            v.recognition.len(),
            v.sequences.len(),
            v.frame_divergences.len(),
        ) == (3, 16, 27, 8, 7, 2),
        "the file is thinner than its emitter makes it: a replay of an empty section passes"
    );
    for needle in [
        "THE TRAP",
        "Extract THEN Expand",
        "WHAT THE FILE DELIBERATELY DOES NOT DEFINE",
        "unauthenticated",
        "WHERE GO IS NOT THE REQUIREMENT",
    ] {
        assert!(
            v.note.contains(needle),
            "the file's note lost {needle:?}: a third implementation would follow the pieces without the caveats"
        );
    }
    for h in &v.handshakes {
        assert!(!h.why.is_empty(), "handshake {} has no why", h.name);
    }
}

#[test]
fn the_constants_are_the_files() {
    let c = load().constants;
    assert_eq!(c.handshake_len, HANDSHAKE_LEN);
    assert_eq!(unhex(&c.magic_hex), MAGIC);
    assert_eq!(c.version, VERSION);
    assert_eq!(c.role_initiator, ROLE_INITIATOR);
    assert_eq!(c.role_responder, ROLE_RESPONDER);
    assert_eq!(c.public_key_len, PUBLIC_KEY_LEN);
    assert_eq!(c.salt_label, SALT_LABEL);
    assert_eq!(c.info_label, INFO_LABEL);
    assert_eq!(c.key_len, KEY_LEN);
    assert_eq!(c.nonce_len, NONCE_LEN);
    assert_eq!(c.tag_len, TAG_LEN);
}

/// The headline: a handshake Go initiates completes here. The responder is handed
/// the frame Go sent, the initiator is handed the frame Go answered with, and each
/// must produce what Go's side produced, byte for byte, in both directions.
#[test]
fn a_handshake_go_runs_completes_here_from_either_side() {
    let v = load();
    for h in &v.handshakes {
        // The salt is the PSK schedule's, under this module's label.
        assert_eq!(
            hex::encode(key32(&h.psk, SALT_LABEL)),
            h.salt_hex,
            "handshake {}: the salt is not keyderiv(psk, \"fs-handshake\")",
            h.name
        );

        let (mut responder, answer) = respond_with(
            &h.psk,
            &unhex(&h.initiator_frame_hex),
            secret(&h.responder_private_hex),
        )
        .unwrap_or_else(|e| {
            panic!(
                "handshake {}: the responder refused Go's frame: {e}",
                h.name
            )
        });
        assert_eq!(
            hex::encode(answer),
            h.responder_frame_hex,
            "handshake {}: the responder answers with a frame Go's initiator would not accept",
            h.name
        );

        let (pending, first) = initiate_with(&h.psk, secret(&h.initiator_private_hex));
        assert_eq!(
            hex::encode(first),
            h.initiator_frame_hex,
            "handshake {}: the initiator opens with a frame Go's responder would not accept",
            h.name
        );
        let mut initiator = pending
            .complete(&unhex(&h.responder_frame_hex))
            .unwrap_or_else(|e| {
                panic!(
                    "handshake {}: the initiator refused Go's answer: {e}",
                    h.name
                )
            });

        // The messages are Go's bytes: each side must seal exactly them, at the
        // counter the file names, and the other side must open them.
        for m in &h.messages {
            let (sender, receiver) = match m.from.as_str() {
                "initiator" => (&mut initiator, &mut responder),
                "responder" => (&mut responder, &mut initiator),
                other => panic!("unknown sender {other:?}"),
            };
            let plaintext = unhex(&m.plaintext_hex);
            let sealed = sender.seal(&plaintext).expect("sealing cannot fail here");
            assert_eq!(
                hex::encode(&sealed),
                m.ciphertext_hex,
                "handshake {}: the {} seals message {} to bytes Go's other side cannot open: the key, \
                 the direction byte or the counter is not Go's",
                h.name,
                m.from,
                m.counter
            );
            assert_eq!(
                receiver.open(&unhex(&m.ciphertext_hex)).expect(
                    "the other side must open what Go sealed: the two sides derived different keys"
                ),
                plaintext,
                "handshake {}: {} message {} opened to the wrong bytes",
                h.name,
                m.from,
                m.counter
            );
            assert_eq!(
                m.nonce_hex,
                hex::encode(nonce(if m.from == "initiator" { 0 } else { 1 }, m.counter)),
                "handshake {}: the file's nonce for {} message {} is not nonce()'s",
                h.name,
                m.from,
                m.counter
            );
        }
    }
}

#[test]
fn the_session_key_is_extract_then_expand_with_the_initiator_first() {
    let v = load();
    for h in &v.handshakes {
        let key = derive_session_key(
            &h.psk,
            &arr(&h.dh_secret_hex),
            &arr(&h.initiator_public_hex),
            &arr(&h.responder_public_hex),
        );
        assert_eq!(
            hex::encode(key.as_bytes()),
            h.session_key_hex,
            "handshake {}: the session key is not Go's: the two sides would not agree",
            h.name
        );
        // The trap, pinned from both ends: the key is NOT what keyderiv's
        // Expand-only habit gives, and the file's own intermediates say why.
        assert_ne!(
            hex::encode(key.as_bytes()),
            h.expand_only_key_hex,
            "handshake {}: this is the Expand-only key: HKDF-Extract is missing, so the key matches nothing Go derives",
            h.name
        );
        assert_ne!(h.session_key_hex, h.expand_only_key_hex);
        assert_eq!(
            hex::encode(
                [
                    INFO_LABEL.as_bytes(),
                    &unhex(&h.initiator_public_hex),
                    &unhex(&h.responder_public_hex)
                ]
                .concat()
            ),
            h.info_hex,
            "handshake {}: the file's info is label || initiator || responder",
            h.name
        );
        assert_eq!(h.prk_hex.len(), 64);
    }

    // The swap and the PSK change the key and only the key: if they did not, the
    // transcripts would not isolate the info order and the PSK binding.
    let typical = handshake(&v, "typical");
    let swapped = handshake(&v, "private_keys_swapped");
    let other = handshake(&v, "other_psk_same_keys");
    assert_eq!(typical.dh_secret_hex, swapped.dh_secret_hex);
    assert_ne!(typical.session_key_hex, swapped.session_key_hex);
    assert_eq!(typical.dh_secret_hex, other.dh_secret_hex);
    assert_eq!(typical.initiator_frame_hex, other.initiator_frame_hex);
    assert_ne!(typical.session_key_hex, other.session_key_hex);
}

#[test]
fn nonces_are_direction_zero_zero_zero_then_a_big_endian_counter() {
    for n in &load().nonces {
        assert_eq!(
            hex::encode(nonce(n.direction, n.counter)),
            n.nonce_hex,
            "nonce(dir {}, ctr {}): the two directions would not be kept apart or a counter would be misplaced",
            n.direction,
            n.counter
        );
    }
}

#[test]
fn every_case_is_decided_the_way_the_file_says() {
    let v = load();
    let mut accepted = 0;
    for c in &v.cases {
        let frame = unhex(&c.frame_hex);
        let result = run_case(&c.side, &c.psk, &c.private_hex, &frame);
        match (c.want.as_str(), result) {
            ("accepted", Ok((mut session, answer))) => {
                accepted += 1;
                let probe = unhex(&c.probe_plaintext_hex);
                assert_eq!(
                    hex::encode(session.seal(&probe).unwrap()),
                    c.probe_ciphertext_hex,
                    "case {}: the session key is not the file's ({}): Go's peer could not open what this side seals",
                    c.name,
                    c.session_key_hex
                );
                if c.side == "responder" {
                    assert_eq!(
                        hex::encode(answer.expect("a responder answers")),
                        c.answer_frame_hex,
                        "case {}: the responder answers with another frame than Go's",
                        c.name
                    );
                }
            }
            ("accepted", Err(e)) => panic!(
                "case {}: refused ({:?}), the file says accepted: a peer Go talks to would be turned away. {}",
                c.name,
                e.cause(),
                c.why
            ),
            ("refused", Ok(_)) => panic!(
                "case {}: accepted, the file says refused ({}): {}",
                c.name, c.cause, c.why
            ),
            ("refused", Err(e)) => {
                assert_eq!(
                    cause_name(e.cause()),
                    c.cause,
                    "case {}: refused for another reason than the file's, so a check is missing or out of order: {}",
                    c.name,
                    c.why
                );
                // The type already says a refusal carries no frame; the file says
                // Go is the exception, and this is the line a reader sees.
                if !c.go_wrote_frame_hex.is_empty() {
                    assert!(
                        c.requires_no_frame_emitted,
                        "case {}: the file records Go writing a frame before refusing without requiring this side not to",
                        c.name
                    );
                }
            }
            (other, _) => panic!("case {}: unknown want {other:?}", c.name),
        }
    }
    assert!(accepted >= 2, "the file's accepted cases vanished");
}

#[test]
fn recognition_is_the_magic_prefix_and_nothing_else() {
    for r in &load().recognition {
        assert_eq!(
            is_handshake(&unhex(&r.data_hex)),
            r.is_handshake,
            "recognition {}: a legacy peer would be treated as a handshake or a handshake handed to the message parser. {}",
            r.name,
            r.why
        );
    }
}

#[test]
fn sequences_of_ciphertexts_are_opened_or_refused_as_the_file_says() {
    let v = load();
    for s in &v.sequences {
        let h = handshake(&v, &s.handshake);
        // A fresh session for the named side, from the handshake's own frames.
        let mut session = match s.side.as_str() {
            "responder" => {
                respond_with(
                    &h.psk,
                    &unhex(&h.initiator_frame_hex),
                    secret(&h.responder_private_hex),
                )
                .unwrap()
                .0
            }
            "initiator" => initiate_with(&h.psk, secret(&h.initiator_private_hex))
                .0
                .complete(&unhex(&h.responder_frame_hex))
                .unwrap(),
            other => panic!("unknown side {other:?}"),
        };
        for (i, step) in s.steps.iter().enumerate() {
            let got = session.open(&unhex(&step.ciphertext_hex));
            match step.want.as_str() {
                "opened" => assert_eq!(
                    hex::encode(got.unwrap_or_else(|e| panic!(
                        "sequence {} step {i}: refused ({e}), the file says it opens. {}",
                        s.name, s.why
                    ))),
                    step.plaintext_hex,
                    "sequence {} step {i}",
                    s.name
                ),
                "refused" => assert!(
                    got.is_err(),
                    "sequence {} step {i}: opened, the file says refused. {}",
                    s.name,
                    s.why
                ),
                other => panic!("unknown want {other:?}"),
            }
        }
    }
}

/// Where Go is not the requirement: a frame that is not exactly 37 bytes.
#[test]
fn a_frame_that_is_not_exactly_the_fixed_length_is_refused_though_go_accepts_it() {
    let v = load();
    for d in &v.frame_divergences {
        assert_eq!((d.go.as_str(), d.want.as_str()), ("accepted", "refused"));
        assert!(
            !d.go_probe_ciphertext_hex.is_empty(),
            "{}: {}",
            d.name,
            d.why
        );
        match run_case(&d.side, &d.psk, &d.private_hex, &unhex(&d.frame_hex)) {
            Err(e) => assert_eq!(cause_name(e.cause()), d.cause, "divergence {}", d.name),
            Ok(_) => panic!(
                "divergence {}: accepted. {} A byte after the 37th is unauthenticated and free.",
                d.name, d.why
            ),
        }
    }
}

/// Where Go is not the requirement: the counter. Go's wraps; the file shows that
/// it reuses a (key, nonce) pair, and the module's own unit test pins that this
/// side refuses instead (it needs a session at the end of the counter, which the
/// public API rightly cannot build).
#[test]
fn the_counter_divergence_is_the_one_the_unit_test_pins() {
    let v = load();
    let d = &v.counter_divergence;
    assert_eq!(
        d.first_ciphertext_hex, d.go_ciphertext_after_the_last_counter_hex,
        "the file claims Go reuses a nonce on wrap; its own bytes do not show it. {}",
        d.why
    );
    assert_eq!(d.go_wraps_to_counter, 0);
    assert!(d.want.contains("refuse"));
    assert!(!d.plaintext_hex.is_empty() && !d.side.is_empty());
    let h = handshake(&v, &d.handshake);
    assert!(
        !h.messages.is_empty(),
        "the divergence names a handshake with no messages"
    );
}

// ---- Rust-defined behaviour: what the file does not carry -------------------

/// Two Rust ends talking to each other. This proves the API is usable and that a
/// fresh key is drawn each time, and NOTHING about the wire: both ends are ours,
/// so a role swap or a reversed info would pass. The vectors above are the test.
#[test]
fn two_fresh_rust_ends_complete_and_draw_fresh_keys() {
    let run = || {
        let (pending, first) = initiate("psk").expect("entropy");
        let (mut responder, answer) = respond("psk", &first).expect("a valid first frame");
        let mut initiator = pending.complete(&answer).expect("a valid answer");
        let sealed = initiator.seal(b"hello").unwrap();
        assert_eq!(responder.open(&sealed).unwrap(), b"hello");
        let back = responder.seal(b"world").unwrap();
        assert_eq!(initiator.open(&back).unwrap(), b"world");
        (first, answer, sealed)
    };
    let (f1, a1, s1) = run();
    let (f2, a2, s2) = run();
    assert_ne!(
        f1, f2,
        "two streams opened with the same ephemeral public: the key is not per stream"
    );
    assert_ne!(a1, a2, "two answers carried the same ephemeral public");
    assert_ne!(
        s1, s2,
        "the same plaintext sealed identically on two streams: the session key repeats"
    );
}

/// Across a PSK rotation both sides still complete, and the first open fails. That
/// is Go's documented behaviour, not a bug to be fixed here by refusing early.
#[test]
fn a_different_psk_completes_and_then_fails_to_open() {
    let (pending, first) = initiate("one").unwrap();
    let (mut responder, answer) = respond("two", &first).unwrap();
    let mut initiator = pending.complete(&answer).unwrap();
    let sealed = initiator.seal(b"x").unwrap();
    assert_eq!(responder.open(&sealed), Err(SessionError::Open));
}

#[test]
fn a_refusal_says_the_same_thing_whatever_the_cause() {
    let v = load();
    let mut seen = std::collections::BTreeSet::new();
    let mut displays = std::collections::BTreeSet::new();
    let mut debugs = std::collections::BTreeSet::new();
    for c in v.cases.iter().filter(|c| c.want == "refused") {
        let e = run_case(&c.side, &c.psk, &c.private_hex, &unhex(&c.frame_hex))
            .err()
            .unwrap();
        seen.insert(cause_name(e.cause()));
        displays.insert(format!("{e}"));
        debugs.insert(format!("{e:?}"));
        let he = HandshakeError::from(e);
        displays.insert(format!("{he}"));
        debugs.insert(format!("{he:?}"));
    }
    // EXACT, AND DRIFTED BY ONE: the floor asked for 5 where the file
    // exercises SIX causes — length, low_order_point, magic, role, version,
    // zero_key — so a whole failure cause could have stopped being exercised
    // with this test green.
    //
    // MEASURED, NOT COUNTED BY EYE: the set is built in a loop, so the number
    // was found by making the floor unsatisfiable and reading the set the
    // failure printed. Guessing it from the loop would have been the same
    // mistake as trusting the floor.
    assert_eq!(
        seen.len(),
        6,
        "the file no longer exercises all six causes: {seen:?}"
    );
    assert_eq!(
        displays.len(),
        1,
        "a Display that names the check tells a prober which one it passed: {displays:?}"
    );
    assert_eq!(
        debugs.len(),
        2,
        "Debug must not carry the cause either: {debugs:?}"
    );
    for d in displays.iter().chain(debugs.iter()) {
        for name in seen.iter() {
            assert!(
                !d.to_lowercase().contains(&name.replace('_', "")),
                "{d} names {name}"
            );
        }
    }
}

#[test]
fn nothing_secret_prints() {
    let v = load();
    let h = handshake(&v, "typical");
    let (pending, _) = initiate_with(&h.psk, secret(&h.initiator_private_hex));
    let session = pending.complete(&unhex(&h.responder_frame_hex)).unwrap();
    let key = derive_session_key(
        &h.psk,
        &arr(&h.dh_secret_hex),
        &arr(&h.initiator_public_hex),
        &arr(&h.responder_public_hex),
    );
    let private = EphemeralSecret::from_bytes(arr(&h.initiator_private_hex));
    for printed in [
        format!("{session:?}"),
        format!("{key:?}"),
        format!("{private:?}"),
    ] {
        for secret_hex in [
            &h.initiator_private_hex,
            &h.session_key_hex,
            &h.dh_secret_hex,
        ] {
            assert!(
                !printed.contains(secret_hex.as_str())
                    && !printed.contains(&format!("{:?}", unhex(secret_hex))),
                "{printed} prints a secret: a log line would carry it out of the process"
            );
        }
    }
}

#[test]
fn a_failed_open_leaves_a_session_usable_and_a_seal_never_fails_for_size_alone() {
    let v = load();
    let h = handshake(&v, "typical");
    let (mut responder, _) = respond_with(
        &h.psk,
        &unhex(&h.initiator_frame_hex),
        secret(&h.responder_private_hex),
    )
    .unwrap();
    assert_eq!(responder.open(&[0u8; 7]), Err(SessionError::Open));
    assert_eq!(responder.open(&[]), Err(SessionError::Open));
    let first = &h.messages[0];
    assert!(responder.open(&unhex(&first.ciphertext_hex)).is_ok());
    let big = vec![0xA5u8; 70_000];
    let sealed = responder.seal(&big).unwrap();
    assert_eq!(sealed.len(), big.len() + TAG_LEN);
}
