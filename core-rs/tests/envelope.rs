// The PSK mesh envelope, and the live PSK rotation it carries.
//
// The contract is `core-rs/testdata/envelope-vectors.json`, a byte-identical
// copy of `pkg/protocol/testdata/envelope-vectors.json`; a Go test compares the
// two.
//
// WHY THIS IS THE ONE WITH NO SYMPTOM. Every mesh message travels inside this
// envelope. A peer that seals it a byte differently is not on the mesh at all —
// and the failure looks like a dead host rather than a key mismatch, because
// nothing can report an error to anybody: the error would have to travel inside
// the envelope that does not work. A rotation notice makes it worse, since a
// peer that cannot open one keeps talking under the old key until the grace
// window closes and then goes quiet.
//
// BOTH DIRECTIONS ARE PINNED, which is why the vectors fix the nonce. Checked
// only on OPENING blobs Go sealed, this side could still produce blobs Go
// cannot read — tag first, say, or the version byte omitted — and every test
// would pass. Production seals draw a random nonce; a reused one under one key
// is a secretbox break, and [`seal_with_nonce`] exists for the vectors and says
// so.

use std::fs;

use core_rs::envelope::{self, Envelope, OpenError, RotatingEnvelope, RotationError};
use core_rs::keyderiv;
use serde_json::Value;

fn vectors() -> Value {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/envelope-vectors.json"
    );
    let raw = fs::read_to_string(p).unwrap_or_else(|e| {
        panic!(
            "reading {p}: {e}\nRefresh it with: cp pkg/protocol/testdata/envelope-vectors.json \
             core-rs/testdata/envelope-vectors.json"
        )
    });
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parsing {p}: {e}"))
}

fn hex_to_bytes(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digits"))
        .collect()
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn nonce_of(hex: &str) -> [u8; envelope::NONCE_BYTES] {
    hex_to_bytes(hex).try_into().expect("a nonce is 24 bytes")
}

#[test]
fn the_constants_in_the_file_are_the_ones_this_crate_uses() {
    let vf = vectors();
    let c = &vf["constants"];
    assert_eq!(
        c["version_byte"].as_u64(),
        Some(envelope::VERSION_BYTE as u64),
        "the version byte is the first byte of every mesh message; a different one is refused by \
         every Go peer before the key is even used"
    );
    assert_eq!(
        c["nonce_bytes"].as_u64(),
        Some(envelope::NONCE_BYTES as u64)
    );
    assert_eq!(c["key_bytes"].as_u64(), Some(32));
    assert_eq!(c["tag_bytes"].as_u64(), Some(envelope::TAG_BYTES as u64));
    assert_eq!(
        c["key_label"].as_str(),
        Some(envelope::KEY_LABEL),
        "the label is half the key's derivation, and a typo in it is the failure that looks like \
         a dead host"
    );
    assert_eq!(
        c["rotation_clock_skew_secs"].as_i64(),
        Some(envelope::ROTATION_CLOCK_SKEW_SECS),
        "the skew is deliberate: a receiver's clock is not the operator's"
    );
}

#[test]
fn the_envelope_key_is_derived_exactly_as_go_derives_it() {
    // Checked on its own, because when an open fails there is no way to tell a
    // wrong key from a wrong layout.
    let vf = vectors();
    for k in vf["keys"].as_array().expect("keys") {
        let psk = k["psk"].as_str().expect("psk");
        let label = k["label"].as_str().expect("label");
        assert_eq!(
            to_hex(&keyderiv::key32(psk, label)),
            k["key_hex"].as_str().expect("key_hex"),
            "the envelope key for psk {psk:?} differs from Go's"
        );
    }
}

#[test]
fn every_seal_vector_is_reproduced_byte_for_byte_and_opens_back() {
    let vf = vectors();
    let ss = vf["seals"].as_array().expect("seals is an array");
    assert_eq!(
        ss.len(),
        4,
        "the file carries {} seal vectors; Go emits 4",
        ss.len()
    );

    for s in ss {
        let name = s["name"].as_str().expect("name");
        let psk = s["psk"].as_str().expect("psk");
        let plaintext = hex_to_bytes(s["plaintext_hex"].as_str().unwrap_or(""));
        let want = s["blob_hex"].as_str().expect("blob_hex");

        let env = Envelope::new(psk).expect("a non-empty psk gives an envelope");
        let got = env.seal_with_nonce(
            &plaintext,
            &nonce_of(s["nonce_hex"].as_str().expect("nonce_hex")),
        );
        assert_eq!(
            to_hex(&got),
            want,
            "seal {name}: the bytes differ from Go's. This is the direction a port passes while \
             still producing blobs no Go peer can read"
        );

        // And it opens back, so a committed blob can never be one nobody reads.
        let back = env
            .open(&hex_to_bytes(want))
            .unwrap_or_else(|e| panic!("seal {name}: the committed blob does not open: {e:?}"));
        assert_eq!(to_hex(&back), s["plaintext_hex"].as_str().unwrap_or(""));
    }
}

#[test]
fn an_empty_message_is_legal_and_shows_the_overhead() {
    // The blob is 1 + 24 + 16 bytes, which is the only place the overhead is
    // visible on its own. A port that refused an empty plaintext would drop a
    // legal message, and one whose overhead differed would be caught here
    // rather than by a mysterious authentication failure later.
    let vf = vectors();
    let v = vf["seals"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"].as_str() == Some("empty-plaintext"))
        .expect("the empty-plaintext vector");
    let blob = hex_to_bytes(v["blob_hex"].as_str().unwrap());
    assert_eq!(
        blob.len(),
        1 + envelope::NONCE_BYTES + envelope::TAG_BYTES,
        "an empty message's blob is the version byte, the nonce and the tag"
    );
    let env = Envelope::new(v["psk"].as_str().unwrap()).expect("envelope");
    assert!(env.open(&blob).expect("it opens").is_empty());
}

#[test]
fn every_open_failure_is_the_class_the_file_names() {
    let vf = vectors();
    let os_ = vf["open_failures"]
        .as_array()
        .expect("open_failures is an array");
    assert_eq!(
        os_.len(),
        7,
        "the file carries {} open-failure vectors; Go emits 7",
        os_.len()
    );

    let mut classes = std::collections::BTreeSet::new();
    for o in os_ {
        let name = o["name"].as_str().expect("name");
        let env = Envelope::new(o["psk"].as_str().expect("psk")).expect("envelope");
        let blob = hex_to_bytes(o["blob_hex"].as_str().unwrap_or(""));
        let want = o["error"].as_str().expect("error");

        let token = match env.open(&blob) {
            Err(OpenError::TooShort) => "too-short",
            Err(OpenError::UnsupportedVersion) => "unsupported-version",
            Err(OpenError::AuthenticationFailed) => "authentication-failed",
            Ok(pt) => panic!(
                "open failure {name}: the file says this fails with {want:?} and it opened to {} \
                 bytes. An envelope that opens what Go refuses accepts messages from strangers",
                pt.len()
            ),
        };
        assert_eq!(
            token, want,
            "open failure {name}: refused as the wrong class. too-short is decided from the \
             LENGTH before any key is used, unsupported-version from the version byte before the \
             authentication, and everything else is one answer"
        );
        classes.insert(token);
    }
    assert_eq!(
        classes.len(),
        3,
        "only {classes:?} were exercised; all three classes must be, or one of them is unchecked"
    );
}

#[test]
fn a_wrong_key_and_tampering_are_indistinguishable() {
    // The same rule pkg/capmod's envelope follows, and the reason both say so
    // in their own notes: any difference tells a prober which half of the
    // secret they got right. Here it is checked as a property over a set of
    // mutations rather than one vector at a time.
    let vf = vectors();
    let good = vf["seals"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"].as_str() == Some("ascii"))
        .expect("the ascii vector");
    let blob = hex_to_bytes(good["blob_hex"].as_str().unwrap());
    let psk = good["psk"].as_str().unwrap();

    let mut cases: Vec<(&str, String, Vec<u8>)> = Vec::new();
    cases.push(("a wrong key", "totally wrong".into(), blob.clone()));
    cases.push(("a nearly-right key", format!("{psk} "), blob.clone()));
    for (what, i) in [
        ("the nonce", 1usize),
        ("the ciphertext", 1 + envelope::NONCE_BYTES),
        ("the tag", blob.len() - 1),
    ] {
        let mut b = blob.clone();
        b[i] ^= 0x01;
        cases.push((what, psk.to_string(), b));
    }

    for (what, key, b) in cases {
        match Envelope::new(&key).expect("envelope").open(&b) {
            Err(OpenError::AuthenticationFailed) => {}
            other => panic!(
                "a blob with {what} changed gave {other:?} rather than one indistinguishable \
                 answer"
            ),
        }
    }
}

#[test]
fn an_empty_psk_is_not_an_envelope_at_all() {
    // Go returns a nil *Envelope, and a caller that used it would panic. Here it
    // is an Option, so the absence has to be handled: there is no key to derive
    // and no honest way to seal.
    assert!(
        Envelope::new("").is_none(),
        "an empty psk must not produce a working envelope: it would seal every message under the \
         key of the empty string, which is a key anybody can derive"
    );
}

#[test]
fn every_rotation_notice_is_accepted_or_refused_as_the_file_says() {
    let vf = vectors();
    let ns = vf["rotation_notices"].as_array().expect("rotation_notices");
    assert_eq!(
        ns.len(),
        3,
        "the file carries {} notice vectors; Go emits 3",
        ns.len()
    );

    for n in ns {
        let name = n["name"].as_str().expect("name");
        let blob = hex_to_bytes(n["blob_hex"].as_str().expect("blob_hex"));
        let at = n["open_at_unix"].as_i64().expect("open_at_unix");
        let got =
            envelope::open_rotation_notice(n["old_psk"].as_str().expect("old_psk"), &blob, at);

        if n["valid"].as_bool().expect("valid") {
            let notice = got.unwrap_or_else(|e| {
                panic!(
                    "notice {name}: the file says it opens at {at} and this side refused it as \
                     {e:?}. A peer that cannot read a rotation goes silent when the grace window \
                     closes, which looks like a dead host"
                )
            });
            assert_eq!(notice.new_psk, n["new_psk"].as_str().expect("new_psk"));
            assert_eq!(notice.issued_at_unix, n["issued_at_unix"].as_i64().unwrap());
            assert_eq!(
                notice.grace_seconds,
                n["grace_seconds"].as_i64().unwrap() as i32
            );
        } else {
            match (got, n["error"].as_str()) {
                (Err(RotationError::Expired), Some("expired")) => {}
                (got, want) => panic!(
                    "notice {name}: the file says it is refused as {want:?} and this side gave \
                     {got:?}. A notice replayed long after its window must not move a peer onto a \
                     key the fleet has left behind"
                ),
            }
        }
    }
}

#[test]
fn a_notice_is_sealed_under_the_old_key_and_its_text_is_gos() {
    // Both halves matter to a port. The key, because the old one is the only key
    // every receiver still has — sealed under the new key, a notice would reach
    // exactly the peers that do not need it. The text, because the field names
    // are three-letter abbreviations a port would not guess.
    let vf = vectors();
    let n = &vf["rotation_notices"][0];
    let blob = hex_to_bytes(n["blob_hex"].as_str().unwrap());

    // Under the NEW key it must not open: that is what "sealed under the old
    // key" means, checked rather than assumed.
    let new_env = Envelope::new(n["new_psk"].as_str().unwrap()).expect("envelope");
    assert!(
        new_env.open(&blob).is_err(),
        "the notice opened under the NEW key, so it was sealed under the wrong one"
    );

    let old_env = Envelope::new(n["old_psk"].as_str().unwrap()).expect("envelope");
    let raw = old_env.open(&blob).expect("it opens under the old key");
    assert_eq!(
        String::from_utf8(raw).expect("the notice is UTF-8 JSON"),
        n["notice_json"].as_str().expect("notice_json"),
        "the notice's JSON text differs from Go's. The keys are npsk/iat/grace, which no port \
         would guess"
    );
}

#[test]
fn the_grace_window_is_what_the_file_says_in_all_four_corners() {
    let vf = vectors();
    let gs = vf["rotation_grace"].as_array().expect("rotation_grace");
    assert_eq!(
        gs.len(),
        4,
        "the file carries {} grace vectors; Go emits 4",
        gs.len()
    );

    for g in gs {
        let name = g["name"].as_str().expect("name");
        let old = g["old_psk"].as_str().expect("old_psk");
        let new = g["new_psk"].as_str().expect("new_psk");
        let issued = g["issued_at_unix"].as_i64().expect("issued_at_unix");
        let grace = g["grace_seconds"].as_i64().expect("grace_seconds");
        let at = g["at_unix"].as_i64().expect("at_unix");

        let mut r = RotatingEnvelope::new(old).expect("a non-empty psk");
        assert!(
            r.rotate(new, issued, grace),
            "the vector's new psk must be usable"
        );

        let under = if g["sealed_under"].as_str() == Some("old") {
            old
        } else {
            new
        };
        let blob = Envelope::new(under)
            .expect("envelope")
            .seal(b"a mesh message")
            .expect("sealing");

        assert_eq!(
            r.open(&blob, at).is_ok(),
            g["opens"].as_bool().expect("opens"),
            "grace {name}: this side disagrees with the file about whether this opens at {at}. \
             Accepting the outgoing key too long leaves a key alive that the operator retired; \
             too briefly splits the fleet at the moment of rotation"
        );
        assert_eq!(
            r.in_grace(at),
            g["in_grace"].as_bool().expect("in_grace"),
            "grace {name}: in_grace differs from the file's"
        );
    }
}

#[test]
fn sealing_always_uses_the_current_key_even_during_grace() {
    // The asymmetry is the point: a rotating receiver still READS the outgoing
    // key, but everything it writes is under the new one. A port that sealed
    // under the previous key during grace would keep the old key alive on the
    // wire for as long as the window lasts.
    let mut r = RotatingEnvelope::new("old key").expect("a non-empty psk");
    assert!(
        r.rotate("new key", 1_000, 600),
        "a non-empty new psk rotates"
    );

    let blob = r.seal(b"outgoing").expect("sealing");
    assert!(
        Envelope::new("new key").unwrap().open(&blob).is_ok(),
        "a message sealed during grace must open under the NEW key"
    );
    assert!(
        Envelope::new("old key").unwrap().open(&blob).is_err(),
        "it opened under the outgoing key, so this side is still writing under a key the operator \
         has retired"
    );
}

#[test]
fn expiring_the_grace_drops_the_outgoing_key_and_is_idempotent() {
    // Go's ExpireGrace is called from a ticker, so calling it twice, or before
    // the deadline, must not do anything surprising.
    let mut r = RotatingEnvelope::new("old key").expect("a non-empty psk");
    assert!(
        r.rotate("new key", 1_000, 600),
        "a non-empty new psk rotates"
    );
    let old_blob = Envelope::new("old key")
        .unwrap()
        .seal(b"x")
        .expect("sealing");

    r.expire_grace(1_100); // before the deadline: nothing happens
    assert!(
        r.open(&old_blob, 1_100).is_ok(),
        "the window is still open at 1100"
    );

    r.expire_grace(2_000); // past it
    assert!(
        r.open(&old_blob, 1_100).is_err(),
        "once the grace is expired the outgoing key is gone, even for a timestamp inside the old \
         window: the key was dropped, not merely time-checked"
    );
    r.expire_grace(2_000);
    r.expire_grace(3_000);
    assert!(
        r.seal(b"still working").is_ok(),
        "expiring twice must leave the envelope usable"
    );
}

#[test]
fn a_rotation_onto_the_key_already_in_use_is_recognisable() {
    // The idempotence the Go receiver relies on under re-broadcast: a notice
    // announcing the key this peer is already using must be detectable as such,
    // or every re-broadcast would push the current key into the previous slot
    // and eventually retire the only key that works.
    let r = RotatingEnvelope::new("current").expect("a non-empty psk");
    assert!(
        r.is_current("current"),
        "a peer must be able to tell that a notice names the key it already uses"
    );
    assert!(!r.is_current("something else"));
}

/// `rotate` REPORTS whether it happened, and an unusable key is a refusal
/// rather than a silent no-op.
///
/// IT USED TO RETURN `()`. `Envelope::new` gives `None` for an empty psk, and
/// the `if let Some(next)` around the whole body meant the function did nothing
/// at all while the caller went on believing it had rotated — and then kept
/// sealing under a key the rest of the mesh had retired. Nothing reaches it
/// today, because `open_rotation_notice` refuses an empty `new_psk` upstream;
/// that is exactly the kind of unreachable that stops being unreachable as soon
/// as a second caller appears, which S3's wiring is.
#[test]
fn rotating_onto_an_unusable_key_is_refused_and_says_so() {
    let mut r = RotatingEnvelope::new("old key").expect("a non-empty psk");
    assert!(
        !r.rotate("", 1_000, 600),
        "an empty psk cannot be rotated onto, and the caller must be told"
    );
    assert!(
        r.is_current("old key"),
        "a refused rotation must leave the current key exactly where it was"
    );
    assert!(
        !r.in_grace(1_000),
        "and must not open a grace window for a key that does not exist"
    );
}

/// `notice_keys` offers the current key first and the outgoing one second.
///
/// THE ORDER IS THE CONTRACT: `open_rotation_with_keys` returns the first that
/// authenticates, and Go passes `[]string{cur, prev}`
/// (pkg/protocol/protocol.go:526). Offering the outgoing key at all is what
/// keeps a peer from being left one key behind for good when a notice was
/// sealed before it rotated.
#[test]
fn the_notice_keys_are_current_then_outgoing() {
    let mut r = RotatingEnvelope::new("first").expect("a non-empty psk");
    assert_eq!(
        r.notice_keys(),
        vec!["first"],
        "before any rotation there is only one key to try"
    );

    assert!(r.rotate("second", 1_000, 600), "rotating onto a usable key");
    assert_eq!(
        r.notice_keys(),
        vec!["second", "first"],
        "current first, outgoing second"
    );

    r.expire_grace(2_000);
    assert_eq!(
        r.notice_keys(),
        vec!["second"],
        "once the window has closed the retired key is gone, not merely unused"
    );
}
