// `morph` against the Go reference's own vectors.
//
// The contract is `core-rs/testdata/morph-vectors.json`, a byte-identical copy
// of `pkg/morph/testdata/morph-vectors.json`; a Go test compares the two.
//
// WHY THESE MATTER MORE THAN THE OTHER VECTOR TESTS: every other command answers
// a question and this one EXECUTES BYTES. A weaker signature check here does not
// produce a wrong string — it runs code the operator did not send. So the
// accepting direction is the dangerous one, and the test says so where it
// checks it.

use std::fs;

use core_rs::command_verify::OperatorKey;
use core_rs::morph;
use serde_json::Value;

fn vectors() -> Value {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/morph-vectors.json");
    let raw = fs::read_to_string(p).unwrap_or_else(|e| {
        panic!(
            "reading {p}: {e}\nRefresh it with: cp pkg/morph/testdata/morph-vectors.json \
             core-rs/testdata/morph-vectors.json"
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

/// The key the file's signatures were made with.
fn operator(v: &Value) -> OperatorKey {
    let b64 = v["constants"]["operator_public_key_b64"]
        .as_str()
        .expect("the file names its operator key");
    OperatorKey::from_b64(b64).expect("the file's operator key must parse")
}

#[test]
fn the_error_texts_match_the_reference() {
    let v = vectors();
    let c = &v["constants"];
    assert_eq!(
        c["err_empty"].as_str().unwrap(),
        morph::MorphError::Empty.text()
    );
    assert_eq!(
        c["err_bad_signature"].as_str().unwrap(),
        morph::MorphError::BadSignature.text()
    );
    assert_eq!(
        c["err_not_executable"].as_str().unwrap(),
        morph::MorphError::NotExecutable.text()
    );
    // The order itself is in the file, so a reordering of the reference is
    // visible here rather than only in a changed outcome.
    let order: Vec<&str> = c["check_order"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap())
        .collect();
    assert_eq!(order, vec!["empty", "signature", "executable-shape"]);
}

#[test]
fn every_magic_verdict_matches_the_reference() {
    let v = vectors();
    let rows = v["magic"].as_array().expect("magic");
    assert_eq!(
        rows.len(),
        12,
        "{} magic vectors; the file emits 12",
        rows.len()
    );
    for row in rows {
        let name = row["name"].as_str().unwrap();
        let b = hex_to_bytes(row["hex"].as_str().unwrap_or(""));
        assert_eq!(
            morph::looks_executable(&b),
            row["is_executable"].as_bool().unwrap(),
            "magic/{name}: {}",
            row["why"].as_str().unwrap_or("")
        );
    }
}

#[test]
fn every_digest_matches_the_reference() {
    let v = vectors();
    for row in v["digests"].as_array().expect("digests") {
        let name = row["name"].as_str().unwrap();
        let b = hex_to_bytes(row["hex"].as_str().unwrap_or(""));
        assert_eq!(
            morph::digest(&b),
            row["sha256"].as_str().unwrap(),
            "digest/{name}"
        );
    }
}

#[test]
fn every_prepare_outcome_matches_the_reference() {
    let v = vectors();
    let key = operator(&v);
    let rows = v["prepare"].as_array().expect("prepare");
    assert_eq!(
        rows.len(),
        8,
        "{} prepare vectors; the file emits 8",
        rows.len()
    );

    for row in rows {
        let name = row["name"].as_str().unwrap();
        let payload = hex_to_bytes(row["payload_hex"].as_str().unwrap_or(""));
        let sig = row["signature_b64"].as_str().unwrap_or("");
        let want = row["error"].as_str().unwrap_or("");
        let why = row["why"].as_str().unwrap_or("");

        match morph::prepare(&key, &payload, sig) {
            Ok(()) => assert!(
                want.is_empty(),
                "prepare/{name}: ACCEPTED a payload the reference refuses with {want:?}. \
                 This command EXECS what it accepts, so this is the dangerous direction. {why}"
            ),
            Err(e) => {
                assert!(
                    !want.is_empty(),
                    "prepare/{name}: refused with {e} and the reference accepts it. {why}"
                );
                assert_eq!(e.text(), want, "prepare/{name}: wrong error. {why}");
            }
        }
    }
}

#[test]
fn both_operator_lines_match_the_reference() {
    let v = vectors();
    for row in v["lines"].as_array().expect("lines") {
        let name = row["name"].as_str().unwrap();
        let size = row["size"].as_u64().unwrap() as usize;
        let d = row["digest"].as_str().unwrap();
        let got = match name {
            "verify-dry-run" => morph::verified_line(row["path"].as_str().unwrap(), size, d),
            "swap-notice" => morph::swap_notice(size, d),
            other => panic!("the file carries a line vector {other:?} this test does not know"),
        };
        assert_eq!(
            got,
            row["text"].as_str().unwrap(),
            "lines/{name}: an operator greps this string, so it is compared whole. {}",
            row["why"].as_str().unwrap_or("")
        );
    }
}

// THE ORDERING, on its own: a payload that fails both the signature and the
// shape check must be refused with the signature's answer, or a port reports on
// bytes nobody authenticated.
#[test]
fn the_signature_is_checked_before_the_shape() {
    let v = vectors();
    let key = operator(&v);
    let err = morph::prepare(&key, b"#!/bin/sh\n", "").expect_err("an unsigned script is refused");
    assert_eq!(
        err,
        morph::MorphError::BadSignature,
        "an unsigned script was refused as {err}; it fails both checks and the signature's \
         must speak first"
    );
}

#[test]
fn an_empty_payload_is_refused_before_its_signature_is_even_considered() {
    // The file's `empty-payload` row carries a VALID signature over the empty
    // message, so this cannot be confused with a signature failure.
    let v = vectors();
    let key = operator(&v);
    let row = v["prepare"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "empty-payload")
        .expect("the file carries the empty-payload row");
    let sig = row["signature_b64"].as_str().unwrap();
    assert!(
        key.verify_bytes(b"", sig),
        "the row's signature is supposed to be VALID over the empty message; without that \
         this test proves nothing about the ordering"
    );
    assert_eq!(
        morph::prepare(&key, b"", sig),
        Err(morph::MorphError::Empty)
    );
}

#[test]
fn a_signature_over_different_bytes_is_refused() {
    // The payload is what is signed. Stated separately from the table because a
    // port that verified a DIGEST instead would refuse everything and look like
    // a key problem — and this is the test whose failure says which it is.
    let v = vectors();
    let key = operator(&v);
    let row = v["prepare"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "signed-elf-is-accepted")
        .expect("the accepting row");
    let elf = hex_to_bytes(row["payload_hex"].as_str().unwrap());
    let sig = row["signature_b64"].as_str().unwrap();

    assert!(
        morph::prepare(&key, &elf, sig).is_ok(),
        "the accepting row does not verify, which means the signature is being computed over \
         something other than the raw payload bytes"
    );
    let mut tampered = elf.clone();
    *tampered.last_mut().unwrap() ^= 0xFF;
    assert_eq!(
        morph::prepare(&key, &tampered, sig),
        Err(morph::MorphError::BadSignature),
        "one flipped byte in the payload must break the signature"
    );
}

// ── install_variant, against a real directory ────────────────────────────────

#[test]
fn install_variant_replaces_the_file_and_leaves_no_litter() {
    let dir = tempfile::tempdir().expect("a scratch directory");
    let exe = dir.path().join("implant");
    fs::write(&exe, b"old image").expect("write the original");

    morph::install_variant(&exe, b"new image").expect("the install must succeed");

    assert_eq!(
        fs::read(&exe).expect("the executable still exists"),
        b"new image",
        "the new bytes are not in place"
    );
    // NEITHER the staged file NOR the aside copy may survive: `.implant.new` is
    // a hidden binary beside the implant and `implant.old` is a second copy of
    // the burned image, which is exactly the indicator a morph exists to shed.
    let left: Vec<String> = fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        left,
        vec!["implant".to_string()],
        "the directory still holds {left:?}; a leftover .new or .old is an artefact the \
         operator did not ask for and a copy of the image they were shedding"
    );
}

#[cfg(unix)]
#[test]
fn a_failure_while_staging_leaves_the_original_running() {
    // A host left with no implant is worse than a host still running the old
    // one, so every failure path must preserve the original. This one provokes
    // the FIRST step by making the directory unwritable, which is the same
    // failure a full disk or a read-only mount produces.
    //
    // WHAT THIS DOES NOT ESTABLISH, and it is worth saying rather than
    // implying: the ROLLBACK after step 3 — the rename of the staged file into
    // place — cannot be provoked from a test. By then the directory is writable
    // and both paths are known-good, so there is no deterministic way to make
    // that one rename fail. The rollback is therefore unverified HERE and in
    // the Go reference, whose suite has the same single stage-failure test.
    // MEASURED while writing this: the obvious attempt, making the destination
    // a directory, does not fail at all — a directory renames aside happily and
    // the install succeeds.
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().expect("a scratch directory");
    let exe = dir.path().join("implant");
    fs::write(&exe, b"old image").expect("write the original");
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o500)).expect("chmod the dir");

    // THE PRECONDITION IS MEASURED, NOT ASSUMED, and this is why: `chmod 0500`
    // does not stop root, which ignores the directory's write bit entirely. Run
    // as root the staging SUCCEEDS and this test used to fail with
    // `staging must fail: ()` — a message that names neither root nor the mode,
    // in a test whose subject is a failure path. Measured 2026-11-26 by running
    // the linux test binary in a container, where the default user is root.
    //
    // A FILESYSTEM THAT IGNORES MODES does the same thing, so euid is the wrong
    // question: the right one is whether this process can still write there,
    // asked by trying.
    let probe = dir.path().join(".can-still-write");
    if fs::write(&probe, b"").is_ok() {
        let _ = fs::remove_file(&probe);
        let _ = fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700));
        eprintln!(
            "SKIPPED a_failure_while_staging_leaves_the_original_running: a directory at mode \
             0500 is still writable by this process, so the staging failure this test needs \
             cannot be provoked here. That is root (which ignores the write bit) or a \
             filesystem that does not enforce modes — not a defect in install_variant. Run the \
             suite as a non-root user to exercise it."
        );
        return;
    }

    let err = morph::install_variant(&exe, b"new image").expect_err(
        "staging must fail: the directory is at mode 0500 and a write probe into it was \
         refused, so install_variant should not have been able to stage anything",
    );
    assert!(
        err.starts_with("stage new image:"),
        "the failure is reported as {err:?}, which does not name the step that failed"
    );

    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).expect("restore the dir");
    assert_eq!(
        fs::read(&exe).expect("the original still exists"),
        b"old image",
        "the original image did not survive a staging failure: the host now runs nothing"
    );
}

#[cfg(unix)]
#[test]
fn the_installed_image_is_executable() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().expect("a scratch directory");
    let exe = dir.path().join("implant");
    fs::write(&exe, b"old").expect("write the original");
    // Deliberately NOT executable to begin with, so the mode must be set rather
    // than inherited: a re-exec of a non-executable file fails with EACCES and
    // the implant is gone.
    fs::set_permissions(&exe, fs::Permissions::from_mode(0o600)).expect("chmod");

    morph::install_variant(&exe, b"new").expect("install");
    let mode = fs::metadata(&exe).expect("stat").permissions().mode() & 0o777;
    assert_eq!(
        mode, 0o755,
        "the installed image is mode {mode:o}; the re-exec would fail with EACCES"
    );
}
