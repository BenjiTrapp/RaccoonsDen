// The module envelope: opening a sealed, signed capability module.
//
// WHY THERE IS NO SEALER ON THIS SIDE. Sealing signs with the OPERATOR's
// private key, which never reaches an agent — the Go reference says so on
// SealModule and keeps the nonce-choosing form unexported. This core is an
// agent, so it only opens. Nothing is lost from the contract by it: the vectors
// carry `key_hex` for the derived seal key, which is checked directly, and a
// committed blob that Go sealed opening HERE pins the key derivation, the label,
// the nonce prefix, the absence of additional data and the tag position exactly
// as re-sealing would.
//
// THE ERROR TAXONOMY IS A PSK-CORRECTNESS ORACLE. seal-open versus
// bad-signature tells whoever sees it which half they got right: a prober
// guessing the PSK with a key of their own gets seal-open for a wrong guess and
// bad-signature when the guess was right. The three values are distinct inside
// the process on purpose — seal-open means "not ours or corrupt",
// bad-signature means "someone holding the PSK signed this and is not trusted",
// and those lead an operator to different places — and MUST be collapsed before
// any of it reaches a peer. The refusal vectors are what a peer sees, and they
// carry one cause for all of it.

use std::fs;

use core_rs::capmod::{self, EnvelopeError};
use core_rs::keyderiv;
use serde_json::Value;

fn vectors() -> Value {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/capmod-vectors.json");
    serde_json::from_str(&fs::read_to_string(p).expect("the vectors file")).expect("valid JSON")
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

/// The published test keys. The file says it in its own note, and it is repeated
/// here because a reader of this test must not be tempted to reuse them: NO
/// REAL BUILD MAY TRUST THESE. The seeds are in a committed file.
fn trusted_key(vf: &Value) -> [u8; 32] {
    let hex = vf["constants"]["trusted_signer_public_hex"]
        .as_str()
        .expect("trusted_signer_public_hex");
    let b = hex_to_bytes(hex);
    b.try_into().expect("an ed25519 public key is 32 bytes")
}

fn untrusted_key(vf: &Value) -> [u8; 32] {
    let b = hex_to_bytes(
        vf["constants"]["untrusted_signer_public_hex"]
            .as_str()
            .expect("untrusted_signer_public_hex"),
    );
    b.try_into().expect("an ed25519 public key is 32 bytes")
}

#[test]
fn the_envelope_constants_in_the_file_are_the_ones_this_crate_uses() {
    let vf = vectors();
    let c = &vf["constants"];
    assert_eq!(
        c["module_magic_hex"].as_str().map(|s| s.to_string()),
        Some(to_hex(capmod::MODULE_MAGIC)),
        "the magic is a fixed, framework-attributing string; a different one makes every module \
         this core fetches 'not an envelope'"
    );
    assert_eq!(
        c["seal_key_label"].as_str(),
        Some(capmod::SEAL_KEY_LABEL),
        "the label is half the seal key's derivation: a different one derives a different key and \
         every module fails to open, reported as seal-open"
    );
    assert_eq!(c["nonce_bytes"].as_u64(), Some(capmod::NONCE_BYTES as u64));
    assert_eq!(c["tag_bytes"].as_u64(), Some(capmod::TAG_BYTES as u64));
    assert_eq!(
        c["signature_bytes"].as_u64(),
        Some(capmod::SIGNATURE_BYTES as u64)
    );
}

#[test]
fn the_seal_key_is_derived_exactly_as_go_derives_it() {
    // Checked directly rather than only through a successful open: when an open
    // fails there is no way to tell a wrong key from a wrong nonce or a wrong
    // tag position, and this is the one of the three that a label typo breaks.
    let vf = vectors();
    for v in vf["envelopes"].as_array().expect("envelopes") {
        let (psk, want) = match (v["psk"].as_str(), v["key_hex"].as_str()) {
            (Some(p), Some(k)) => (p, k),
            _ => continue,
        };
        assert_eq!(
            to_hex(&keyderiv::key32(psk, capmod::SEAL_KEY_LABEL)),
            want,
            "vector {}: the seal key derived from this psk differs from Go's",
            v["name"].as_str().unwrap_or("?")
        );
    }
}

#[test]
fn every_envelope_vector_opens_or_fails_exactly_as_the_file_says() {
    let vf = vectors();
    let es = vf["envelopes"].as_array().expect("envelopes is an array");
    assert_eq!(
        es.len(),
        13,
        "the file carries {} envelope vectors; Go emits 13",
        es.len()
    );
    let trusted = [trusted_key(&vf)];

    let mut opened = 0;
    let mut refused = 0;
    for v in es {
        let name = v["name"].as_str().expect("name");
        let psk = v["psk"].as_str().expect("psk");
        let blob = hex_to_bytes(v["blob_hex"].as_str().expect("blob_hex"));

        match v["error"].as_str() {
            // A vector that must open, and to exactly these payload bytes.
            None => {
                let want = hex_to_bytes(v["payload_hex"].as_str().unwrap_or(""));
                let got = capmod::open_module(&blob, psk, &trusted).unwrap_or_else(|e| {
                    panic!(
                        "{name}: the file says this opens and this side refused it as {e:?}. A \
                         module the operator signed and this core will not run is a capability \
                         silently missing from the build"
                    )
                });
                assert_eq!(
                    to_hex(&got),
                    to_hex(&want),
                    "{name}: the payload differs from the file's"
                );
                // The inner form, which the file also pins: magic, payload,
                // signature. Checked by construction rather than by re-sealing.
                if let Some(inner_hex) = v["inner_hex"].as_str() {
                    let inner = hex_to_bytes(inner_hex);
                    assert!(
                        inner.starts_with(capmod::MODULE_MAGIC),
                        "{name}: the file's own inner form does not start with the magic"
                    );
                    assert_eq!(
                        inner.len(),
                        capmod::MODULE_MAGIC.len() + want.len() + capmod::SIGNATURE_BYTES,
                        "{name}: inner = magic || payload || 64-byte signature"
                    );
                }
                opened += 1;
            }
            // A vector that must be refused, and as exactly this class.
            Some(want) => {
                let got = capmod::open_module(&blob, psk, &trusted);
                let token = match got {
                    Err(EnvelopeError::SealOpen) => "seal-open",
                    Err(EnvelopeError::NotEnveloped) => "not-enveloped",
                    Err(EnvelopeError::BadSignature) => "bad-signature",
                    Ok(p) => panic!(
                        "{name}: the file says this fails with {want:?} and this side returned {} \
                         payload bytes. Running an unverified module is the one outcome this \
                         whole layer exists to prevent",
                        p.len()
                    ),
                };
                assert_eq!(
                    token, want,
                    "{name}: refused as the wrong CLASS. seal-open means not ours or corrupt; \
                     bad-signature means someone holding the psk signed it and is not trusted; \
                     not-enveloped means it opened and is not a module. They send an operator to \
                     three different places"
                );
                refused += 1;
            }
        }
    }
    assert!(
        opened >= 4 && refused >= 9,
        "opened {opened} and refused {refused}; both directions must be covered, and a layer \
         tested only on what it accepts is a layer tested on nothing"
    );
}

#[test]
fn with_no_trusted_key_every_module_is_refused() {
    // The file says so, and it is the fail-closed direction: a build that trusts
    // nobody must run nothing, rather than treating "no key to check against"
    // as "nothing to check".
    let vf = vectors();
    for v in vf["envelopes"].as_array().expect("envelopes") {
        if v["error"].as_str().is_some() {
            continue; // already refused for its own reason
        }
        let name = v["name"].as_str().expect("name");
        let blob = hex_to_bytes(v["blob_hex"].as_str().expect("blob_hex"));
        match capmod::open_module(&blob, v["psk"].as_str().expect("psk"), &[]) {
            Err(EnvelopeError::BadSignature) => {}
            other => panic!(
                "{name}: with no trusted key this gave {other:?}. A build that trusts nobody must \
                 run nothing"
            ),
        }
    }
}

#[test]
fn a_module_signed_by_a_second_trusted_operator_opens_unless_it_is_pinned() {
    // Two things at once, both from the Go reference's own distinction between
    // OpenModule and OpenModuleBy: a host that trusts two operators accepts a
    // module signed by either, and a group whose baked entry names a signer_kid
    // accepts only that one.
    let vf = vectors();
    let trusted = trusted_key(&vf);
    let other = untrusted_key(&vf); // trusted here on purpose: a second operator
    let both = [other, trusted];

    let good = vf["envelopes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["error"].is_null() && v["psk"].as_str() == Some(""))
        .expect("a valid unsealed vector");
    let blob = hex_to_bytes(good["blob_hex"].as_str().unwrap());
    let psk = good["psk"].as_str().unwrap();

    capmod::open_module(&blob, psk, &both).expect("either trusted operator's signature is enough");

    // Pinned to the signer that DID sign it: opens.
    let kid = capmod::operator_kid(&trusted);
    capmod::open_module_by(&blob, psk, &both, &kid)
        .expect("pinned to the operator who signed it, it must open");

    // Pinned to the other trusted operator: refused, even though the signature
    // verifies under a key this host trusts.
    let other_kid = capmod::operator_kid(&other);
    match capmod::open_module_by(&blob, psk, &both, &other_kid) {
        Err(EnvelopeError::BadSignature) => {}
        other => panic!(
            "pinned to a DIFFERENT trusted operator, the module gave {other:?}. The pin is what \
             stops one operator's key from delivering another's capability group"
        ),
    }

    // An empty pin fails closed and never means "no pin": a baked entry with a
    // missing signer_kid must not silently widen to any trusted key.
    //
    // HONEST NOTE ON THIS ASSERTION's STRENGTH: deleting the early return in
    // open_module_by leaves this test green, because the KID filter matches no
    // key for an empty pin either. So this pins the BEHAVIOUR, which is what a
    // caller depends on, and not the particular guard that produces it.
    match capmod::open_module_by(&blob, psk, &both, "") {
        Err(EnvelopeError::BadSignature) => {}
        other => panic!("an empty signer pin gave {other:?} instead of failing closed"),
    }
}

#[test]
fn the_kid_is_the_go_operator_id() {
    // 16 hex characters, the first eight bytes of the SHA-256 of the public key.
    // A second core computing it differently cannot match a baked table's
    // signer_kid at all, and every deliverable group would refuse its module.
    let vf = vectors();
    let pub_ = trusted_key(&vf);
    let kid = capmod::operator_kid(&pub_);
    assert_eq!(kid.len(), 16, "a KID is 16 hex characters; got {kid:?}");
    assert!(
        kid.chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
        "a KID is LOWERCASE hex, as every *_hex field in the contract is: {kid:?}"
    );

    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(pub_);
    assert_eq!(
        kid,
        to_hex(&h.finalize()[..8]),
        "the KID is not Go's OperatorID"
    );
}

#[test]
fn a_truncated_or_tampered_seal_is_one_answer_and_not_three() {
    // The four shapes the file deliberately refuses to tell apart: wrong psk,
    // tamper, truncation, and never-sealed-at-all. Any difference between them
    // is a PSK oracle, and this is the test that would catch a port that got
    // helpful.
    let vf = vectors();
    let trusted = [trusted_key(&vf)];
    let sealed = vf["envelopes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"].as_str() == Some("sealed-under-psk"))
        .expect("the sealed vector");
    let psk = sealed["psk"].as_str().unwrap();
    let blob = hex_to_bytes(sealed["blob_hex"].as_str().unwrap());

    let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
    cases.push((
        "truncated to the nonce",
        blob[..capmod::NONCE_BYTES].to_vec(),
    ));
    cases.push(("empty", Vec::new()));
    cases.push(("one byte", vec![0x42]));
    let mut flipped = blob.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 0x01;
    cases.push(("last tag byte flipped", flipped));
    let mut mid = blob.clone();
    mid[capmod::NONCE_BYTES + 1] ^= 0x80;
    cases.push(("a ciphertext byte flipped", mid));
    cases.push(("never sealed at all", b"this was never a module".to_vec()));

    for (what, b) in cases {
        match capmod::open_module(&b, psk, &trusted) {
            Err(EnvelopeError::SealOpen) => {}
            other => panic!(
                "a blob {what} gave {other:?} rather than seal-open. Any distinction between \
                 these four tells a prober which half of the secret they got right"
            ),
        }
    }
}

#[test]
fn an_empty_payload_the_operator_signed_is_legitimate() {
    // The file spends a vector on it, and the frame codec carries an empty body
    // for the same reason: an operator-signed empty payload is a real thing, so
    // "no bytes" must not be the same answer as "no module".
    let vf = vectors();
    let trusted = [trusted_key(&vf)];
    let v = vf["envelopes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"].as_str() == Some("sealed-empty-payload"))
        .expect("the empty-payload vector");
    let got = capmod::open_module(
        &hex_to_bytes(v["blob_hex"].as_str().unwrap()),
        v["psk"].as_str().unwrap(),
        &trusted,
    )
    .expect("an operator-signed empty payload must open");
    assert!(got.is_empty(), "it opened to {} bytes, not none", got.len());
}
