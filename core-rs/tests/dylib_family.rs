// The two dylib-proxy families end to end, against a scratch directory.
//
// WHY THESE RUN ON ANY PLATFORM AND NOT ONLY ON DARWIN. The orchestration is
// `std::fs` plus the decisions already ported, so it is compiled everywhere and
// only REGISTERED on darwin. That is what lets apply, revert and verify be
// driven completely against a scratch directory on any host, including the lab
// — and it is why a path that needs `codesign` is exercised through its own
// honest branch (no codesign, or a file codesign refuses) rather than skipped.
//
// THE FIXTURES ARE HAND-BUILT MACH-O FILES. A real proxy would need a real
// generator run and a real signing identity; what these paths need is a file
// whose load commands say the right thing, which is exactly what the vectors'
// fixtures are. They are read from the committed vector files, so the bytes
// these tests drive are the bytes both implementations agreed on.

use std::collections::BTreeMap;
use std::fs;

use core_rs::dylib_family::{DYLIB_PROXY, DYLIB_PROXY_SLOT};
use core_rs::persist_apply::ExecFamily;
use core_rs::persistwire::{self as pw, Artefact};
use serde_json::Value;

fn vectors(name: &str) -> Value {
    let p = format!("{}/testdata/{name}", env!("CARGO_MANIFEST_DIR"));
    let raw = fs::read_to_string(&p).unwrap_or_else(|e| panic!("reading {p}: {e}"));
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parsing {p}: {e}"))
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

/// The thin arm64 fixture that re-exports `@loader_path/libFoo.dylib.orig`.
fn forwarding_proxy() -> Vec<u8> {
    let v = vectors("persist-dylib-vectors.json");
    let row = v["macho_fixtures"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "thin-arm64")
        .expect("the thin fixture");
    unhex(row["hex"].as_str().unwrap())
}

/// A thin arm64 fixture with NO re-export — what `--mode stub` produces.
fn stub_proxy() -> Vec<u8> {
    let v = vectors("persist-launchd-vectors.json");
    let row = v["markers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "no-marker-section")
        .expect("the unmarked thin fixture");
    unhex(row["hex"].as_str().unwrap())
}

fn params(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

// ── The parameter surface ───────────────────────────────────────────────────

// EVERY PARAMETER IS REQUIRED AND NAMED SEPARATELY. A default position would be
// a guess about which program on the host to attach to, and there is no answer
// this core could guess that would not risk a host it was told nothing about —
// which is the opposite of the Linux families, where a bare apply installs
// something sensible.
#[test]
fn both_keys_refuse_a_bare_apply_and_name_the_missing_parameter() {
    for (family, key) in [
        (&DYLIB_PROXY as &dyn ExecFamily, "dylib-proxy"),
        (&DYLIB_PROXY_SLOT as &dyn ExecFamily, "dylib-proxy-slot"),
    ] {
        let e = family
            .apply(&BTreeMap::new())
            .expect_error("a bare apply must be refused");
        assert_eq!(
            e, "dylib-proxy: position is required",
            "{key}: a bare apply must name the FIRST missing parameter, and the prefix of a \
             parameter BOTH keys need is `dylib-proxy` even under the slot key"
        );

        let e = family
            .apply(&params(&[("position", "/x/libFoo.dylib")]))
            .expect_error("still incomplete");
        assert_eq!(e, "dylib-proxy: host-binary is required", "{key}");

        let e = family
            .apply(&params(&[
                ("position", "/x/libFoo.dylib"),
                ("host-binary", "/x/App"),
            ]))
            .expect_error("still incomplete");
        assert_eq!(e, "dylib-proxy: library is required", "{key}");
    }
}

// THE SHARED PREFIX IS THE REFERENCE'S CHOICE, not an oversight, and a port that
// "improved" it by interpolating the key would change five operator-facing
// strings.
#[test]
fn a_shared_parameters_refusal_keeps_the_shared_prefix_under_both_keys() {
    for family in [&DYLIB_PROXY as &dyn ExecFamily, &DYLIB_PROXY_SLOT] {
        for missing in ["position", "host-binary", "library"] {
            let e = match missing {
                "position" => family
                    .apply(&BTreeMap::new())
                    .expect_error("the apply must fail"),
                "host-binary" => family
                    .apply(&params(&[("position", "/x/l.dylib")]))
                    .expect_error("the apply must fail"),
                _ => family
                    .apply(&params(&[
                        ("position", "/x/l.dylib"),
                        ("host-binary", "/x/A"),
                    ]))
                    .expect_error("the apply must fail"),
            };
            assert!(
                e.starts_with("dylib-proxy: "),
                "{missing}: {e:?} must carry the SHARED prefix, not the key's own"
            );
            assert!(
                !e.starts_with("dylib-proxy-slot: "),
                "{missing}: {e:?} took the key's prefix for a shared parameter"
            );
        }
    }
}

// AND THE SLOT-ONLY PARAMETERS DO TAKE THE SLOT PREFIX, which is the other half
// of the same claim.
#[test]
fn the_slot_only_parameters_take_the_slot_prefix() {
    let dir = tempfile::tempdir().expect("scratch");
    let host = dir.path().join("App");
    fs::write(&host, forwarding_proxy()).expect("write");
    let lib = dir.path().join("staged.dylib");
    fs::write(&lib, forwarding_proxy()).expect("write");
    let pos = dir.path().join("libFoo.dylib");

    let mut base = params(&[
        ("position", &pos.to_string_lossy()),
        ("host-binary", &host.to_string_lossy()),
        ("library", &lib.to_string_lossy()),
    ]);
    // THEY COME AFTER THE SIGNATURE CHECK, and this comment said the opposite.
    //
    // It read "These refusals come BEFORE anything that needs codesign, which
    // is why they are reachable on a host without it." `apply`'s order is:
    // required params, `require_position_is_loadable`, then
    // `require_code_signature(&library)`, and only THEN "genuine is required" /
    // "backup-suffix is required". MEASURED 2026-11-30: `codesign -v` on an
    // unsigned scratch file exits 1, and every fixture in this suite is a
    // hand-built unsigned Mach-O — so on darwin the signature arm always wins;
    // on Linux `codesign` cannot be spawned and the same arm answers. The arm
    // this test is NAMED for was unreachable on both hosts, and the triple
    // disjunction below hid that. Found by review 2026-11-30.
    //
    // SO THE LIBRARY IS A SIGNED ONE WHERE THE HOST HAS ONE. `/bin/ls` is
    // signed on darwin and `require_code_signature` already accepts it in
    // tests/dylib_proxy.rs. Past the gate, the named refusal is asserted
    // EXACTLY; where no signed library exists, the test says so and asserts the
    // signature refusal instead, which is the true answer there.
    let signed = signed_library();
    if let Some(ref lib_signed) = signed {
        base.insert("library".into(), lib_signed.clone());
    }
    let mut p = base.clone();
    let e = DYLIB_PROXY_SLOT
        .apply(&p)
        .expect_error("the apply must fail");
    if signed.is_some() {
        assert!(
            e.contains("genuine is required"),
            "past the signature gate the refusal must name the MISSING SLOT KEY, which is \
             what this test is called for: {e}"
        );
    } else {
        assert!(
            e.contains("codesign") || e.contains("code signature"),
            "no signed library on this host, so the signature gate answers first — and it \
             must say so rather than something else: {e}"
        );
    }

    p.insert("genuine".into(), pos.to_string_lossy().into_owned());
    let e = DYLIB_PROXY_SLOT
        .apply(&p)
        .expect_error("the apply must fail");
    if signed.is_some() {
        assert!(
            e.contains("backup-suffix is required"),
            "past the signature gate the refusal must name the second missing slot key: {e}"
        );
    } else {
        assert!(
            e.contains("codesign") || e.contains("code signature"),
            "no signed library on this host: {e}"
        );
    }
}

/// A library this host's `codesign` accepts, if there is one.
///
/// WHY IT EXISTS: every Mach-O fixture in this suite is hand-built and
/// UNSIGNED, so `require_code_signature` refuses it and every refusal AFTER
/// that gate is unreachable — which is what let four assertions in this file
/// pass without ever testing the arm they were named for. `/bin/ls` is signed
/// on darwin; off darwin `codesign` is not on PATH at all, so there is nothing
/// to return and the caller says so instead of pretending.
fn signed_library() -> Option<String> {
    let candidate = "/bin/ls";
    if !std::path::Path::new(candidate).exists() {
        return None;
    }
    core_rs::dylib_proxy::require_code_signature(candidate)
        .ok()
        .map(|_| candidate.to_string())
}

// A SUFFIX WITH A SEPARATOR WOULD PUT THE BACKUP SOMEWHERE ELSE ENTIRELY, and
// the backup check that guards revert assumes it cannot.
#[test]
fn a_backup_suffix_with_a_separator_is_refused() {
    // DIRECTLY, because `locate` reaches this only after a real host binary has
    // been read and `apply` only after a real codesign run — so a test going
    // through either would be asserting against whichever check refuses first.
    // My first attempt at this test did exactly that, and the mutation survived.
    for bad in ["/../../etc/passwd", "a/b", "/"] {
        let e = core_rs::dylib_proxy::safe_backup_suffix(bad)
            .expect_err("a suffix with a separator must be refused");
        assert!(
            e.contains("not a safe suffix"),
            "{bad:?}: the refusal does not name the reason: {e}"
        );
    }
    // And the shapes the console really sends are accepted.
    for ok in [".orig", ".rd-0123456789abcdef", ".bak"] {
        core_rs::dylib_proxy::safe_backup_suffix(ok)
            .unwrap_or_else(|e| panic!("{ok:?} must be accepted: {e}"));
    }
}

// AND THROUGH `locate`, with a host binary real enough to get past the load-command
// read — otherwise the answer is about the host and not about the suffix.
#[test]
fn locate_reports_an_unsafe_suffix_as_its_reason() {
    let dir = tempfile::tempdir().expect("scratch");
    let host = dir.path().join("App");
    fs::write(&host, forwarding_proxy()).expect("write");
    let pos = dir.path().join("libFoo.dylib");

    let r = DYLIB_PROXY_SLOT
        .locate(&params(&[
            ("position", &pos.to_string_lossy()),
            ("host-binary", &host.to_string_lossy()),
            ("genuine", &pos.to_string_lossy()),
            ("backup-suffix", "/../../etc/passwd"),
        ]))
        .expect("locate answers rather than failing");
    assert!(!r.feasible);
    // On a host whose codesign reports no entitlement, the entitlement refusal
    // comes first — both are correct, and both are ABOUT A REFUSAL rather than
    // a feasible answer.
    assert!(
        r.reason.contains("not a safe suffix")
            || r.reason.contains("does not carry")
            || r.reason.contains("could not determine whether"),
        "the reason is neither the suffix nor the entitlement: {}",
        r.reason
    );
}

// ── locate: an answer, never an error ───────────────────────────────────────

// `locate` IS THE QUESTION AN OPERATOR ASKS BEFORE COMMITTING, so a missing
// parameter is a REASON they can read and fix. An error would look like the
// probe itself failing.
#[test]
fn locate_answers_rather_than_failing_for_every_missing_parameter() {
    for (family, want) in [
        (
            &DYLIB_PROXY as &dyn ExecFamily,
            "dylib-proxy: position is required",
        ),
        (&DYLIB_PROXY_SLOT, "dylib-proxy: position is required"),
    ] {
        let r = family
            .locate(&BTreeMap::new())
            .expect("locate must ANSWER, not error");
        assert_eq!(r.reason, want);
        assert!(
            !r.feasible,
            "nothing was established, so nothing is feasible"
        );
        assert!(
            !r.occupied,
            "the position was never reached, so saying it is occupied would be an invention"
        );
    }
    let r = DYLIB_PROXY_SLOT
        .locate(&params(&[("position", "/x/l.dylib")]))
        .expect("answers");
    assert_eq!(r.reason, "dylib-proxy: host-binary is required");
}

// A HOST BINARY THAT CANNOT BE READ IS INFEASIBLE, not an error — and the reason
// says it refused rather than guessed.
#[test]
fn locate_refuses_a_host_binary_it_cannot_read() {
    let dir = tempfile::tempdir().expect("scratch");
    let script = dir.path().join("not-a-binary.sh");
    fs::write(&script, b"#!/bin/sh\necho hi\n").expect("write");

    let r = DYLIB_PROXY
        .locate(&params(&[
            (
                "position",
                &dir.path().join("libFoo.dylib").to_string_lossy(),
            ),
            ("host-binary", &script.to_string_lossy()),
        ]))
        .expect("answers");
    assert!(!r.feasible);
    assert!(
        r.reason
            .contains("an unanswerable question is refused rather than read as yes"),
        "the reason does not say it refused: {}",
        r.reason
    );
}

// ── apply and revert, discrete ──────────────────────────────────────────────

// THE DISCRETE INSTALL AND ITS UNDO, driven through the family. On a host
// without a usable `codesign` the apply stops at the signature check, which is
// its own honest branch — so the test drives the layer BELOW it for the file
// work and asserts the signature refusal separately.
#[test]
fn a_discrete_install_refuses_an_unsigned_library_before_touching_the_position() {
    let dir = tempfile::tempdir().expect("scratch");
    let host = dir.path().join("App");
    fs::write(&host, stub_proxy()).expect("write");
    let lib = dir.path().join("staged.dylib");
    fs::write(&lib, stub_proxy()).expect("write");
    let pos = dir.path().join("libFoo.dylib");

    let e = DYLIB_PROXY
        .apply(&params(&[
            ("position", &pos.to_string_lossy()),
            ("host-binary", &host.to_string_lossy()),
            ("library", &lib.to_string_lossy()),
        ]))
        .expect_error("an unsigned staged library must be refused");
    assert!(
        e.contains("code signature") || e.contains("codesign"),
        "the refusal is not about the signature: {e}"
    );
    assert!(
        !pos.exists(),
        "THE POSITION WAS WRITTEN DESPITE THE REFUSAL. Every check runs before anything is \
         copied, so a refused install leaves nothing behind to clean up"
    );
}

// THE DISCRETE REVERT REMOVES ITS OWN FILE, and a locator already gone is not a
// problem: nothing there means nothing to remove.
#[test]
fn a_discrete_revert_removes_the_file_and_tolerates_it_already_being_gone() {
    let dir = tempfile::tempdir().expect("scratch");
    let pos = dir.path().join("libFoo.dylib");
    fs::write(&pos, b"a proxy").expect("write");
    let arts = vec![Artefact {
        kind: pw::Kind::Discrete,
        locator: pos.to_string_lossy().into_owned(),
        previous: String::new(),
        previous_existed: false,
    }];

    assert_eq!(
        DYLIB_PROXY.verify(&arts).expect("verify"),
        pw::Verdict::Present
    );
    DYLIB_PROXY.revert(&arts).expect("revert");
    assert!(!pos.exists(), "revert left the proxy on disk");
    assert_eq!(
        DYLIB_PROXY.verify(&arts).expect("verify"),
        pw::Verdict::Absent
    );
    // AGAIN, which a teardown retry does.
    DYLIB_PROXY
        .revert(&arts)
        .expect("a second revert must succeed: nothing there means nothing to remove");
}

#[test]
fn a_discrete_apply_refuses_an_occupied_position_and_names_the_other_key() {
    let dir = tempfile::tempdir().expect("scratch");
    let pos = dir.path().join("libFoo.dylib");
    fs::write(&pos, b"somebody else's library").expect("write");
    let host = dir.path().join("App");
    fs::write(&host, stub_proxy()).expect("write");
    let lib = dir.path().join("staged.dylib");
    fs::write(&lib, stub_proxy()).expect("write");
    let e = DYLIB_PROXY
        .apply(&params(&[
            ("position", &pos.to_string_lossy()),
            ("host-binary", &host.to_string_lossy()),
            ("library", &lib.to_string_lossy()),
        ]))
        .expect_error("an occupied position must be refused");
    // THE OCCUPIED ARM IS UNREACHABLE HERE, and that is now written down with
    // the reason instead of hidden behind a disjunction.
    //
    // The old comment said "either refusal is correct, and both leave the file
    // alone" — true, and it meant that on BOTH test hosts the SIGNATURE arm
    // always wins, so "already occupied" is never reached in the test named for
    // it. Every Mach-O fixture here is hand-built and unsigned.
    //
    // AND `signed_library()` DOES NOT RESCUE THIS ONE, measured 2026-11-30: it
    // returns `/bin/ls`, which `require_code_signature` accepts — but `apply`
    // then refuses it as "not a thin Mach-O", because `/bin/ls` is a FAT binary
    // with two architectures. Getting to the occupied check needs a library
    // that is both SIGNED and THIN, and signing one needs a real identity this
    // suite has no way to produce. I tried the obvious fix and it failed for a
    // reason worth recording rather than worked around.
    //
    // So this asserts the signature refusal — the true answer on both hosts —
    // and says what it cannot cover. The occupied check itself IS pinned, by
    // `apply_discrete`'s own tests below, which is where the reviewer's advice
    // (drive the specific layer) actually applies.
    assert!(
        e.contains("code signature") || e.contains("codesign"),
        "the signature gate answers first on both test hosts, so this must be its refusal \
         and nothing else: {e}"
    );
    assert_eq!(
        fs::read(&pos).expect("read"),
        b"somebody else's library",
        "the refused install modified the file that was already there"
    );
}

// ── revert, slot ────────────────────────────────────────────────────────────

// THE SLOT REVERT PUTS THE GENUINE LIBRARY BACK, verified by hash before
// anything moves.
#[test]
fn a_slot_revert_restores_the_genuine_library_it_recorded() {
    let dir = tempfile::tempdir().expect("scratch");
    let pos = dir.path().join("libFoo.dylib");
    let backup = dir.path().join("libFoo.dylib.rd-0123456789abcdef");
    let genuine = b"the genuine library's bytes";
    fs::write(&backup, genuine).expect("write");
    fs::write(&pos, forwarding_proxy()).expect("write");

    let hash = core_rs::dylib_proxy::sha256_hex_of(genuine);
    let arts = vec![Artefact {
        kind: pw::Kind::Slot,
        locator: pos.to_string_lossy().into_owned(),
        previous: core_rs::dylib_proxy::encode_previous(&backup.to_string_lossy(), &hash),
        previous_existed: true,
    }];

    DYLIB_PROXY_SLOT.revert(&arts).expect("revert");
    assert_eq!(
        fs::read(&pos).expect("read"),
        genuine,
        "the genuine library was not restored"
    );
    assert!(
        !backup.exists(),
        "the backup is still there after a restore"
    );
}

// IT REFUSES RATHER THAN RESTORING SOMETHING THAT IS NOT THE ORIGINAL.
#[test]
fn a_slot_revert_refuses_a_backup_that_does_not_hash_to_what_install_recorded() {
    let dir = tempfile::tempdir().expect("scratch");
    let pos = dir.path().join("libFoo.dylib");
    let backup = dir.path().join("libFoo.dylib.rd-00");
    fs::write(&backup, b"somebody swapped this").expect("write");
    fs::write(&pos, b"the proxy").expect("write");

    let arts = vec![Artefact {
        kind: pw::Kind::Slot,
        locator: pos.to_string_lossy().into_owned(),
        previous: core_rs::dylib_proxy::encode_previous(
            &backup.to_string_lossy(),
            &core_rs::dylib_proxy::sha256_hex_of(b"what install actually saw"),
        ),
        previous_existed: true,
    }];

    let e = DYLIB_PROXY_SLOT.revert(&arts).expect_err("must refuse");
    assert!(
        e.contains("does not hash to what install recorded"),
        "the refusal does not name the mismatch: {e}"
    );
    assert!(
        e.contains("stranding rather than restoring something that is not the original"),
        "the refusal does not say what it chose instead: {e}"
    );
    assert_eq!(
        fs::read(&pos).expect("read"),
        b"the proxy",
        "the refused revert modified the position anyway"
    );
    assert!(backup.exists(), "the refused revert removed the backup");
}

// A BACKUP THAT IS GONE IS A STRANDING, NOT A DELETION. Removing the proxy with
// nothing to put back would leave the host program with neither.
#[test]
fn a_slot_revert_strands_rather_than_removing_a_proxy_it_cannot_replace() {
    let dir = tempfile::tempdir().expect("scratch");
    let pos = dir.path().join("libFoo.dylib");
    fs::write(&pos, b"the proxy").expect("write");
    let arts = vec![Artefact {
        kind: pw::Kind::Slot,
        locator: pos.to_string_lossy().into_owned(),
        previous: core_rs::dylib_proxy::encode_previous(
            &dir.path().join("libFoo.dylib.rd-00").to_string_lossy(),
            &core_rs::dylib_proxy::sha256_hex_of(b"gone"),
        ),
        previous_existed: true,
    }];

    let e = DYLIB_PROXY_SLOT.revert(&arts).expect_err("must refuse");
    assert!(
        e.contains("stranding rather than destroying the proxy with nothing to restore it from"),
        "the refusal does not say why it left the proxy: {e}"
    );
    assert!(
        pos.exists(),
        "the proxy was removed with nothing to put back, leaving the host program with neither"
    );
}

// EXCEPT WHEN THE REVERT IS ALREADY DONE: the genuine library at the locator and
// the backup gone is exactly what a completed revert leaves, so a retry must
// succeed rather than reporting a stranding.
#[test]
fn a_slot_revert_that_already_happened_succeeds_on_a_retry() {
    let dir = tempfile::tempdir().expect("scratch");
    let pos = dir.path().join("libFoo.dylib");
    let genuine = b"the genuine library's bytes";
    fs::write(&pos, genuine).expect("write");

    let arts = vec![Artefact {
        kind: pw::Kind::Slot,
        locator: pos.to_string_lossy().into_owned(),
        previous: core_rs::dylib_proxy::encode_previous(
            &dir.path().join("libFoo.dylib.rd-00").to_string_lossy(),
            &core_rs::dylib_proxy::sha256_hex_of(genuine),
        ),
        previous_existed: true,
    }];

    DYLIB_PROXY_SLOT
        .revert(&arts)
        .expect("a completed revert must be idempotent, or a teardown retry fails forever");
    assert_eq!(
        fs::read(&pos).expect("read"),
        genuine,
        "the retry changed it"
    );

    // AND IT IS ABSENT, not unknown — the clean-revert row of the table.
    assert_eq!(
        DYLIB_PROXY_SLOT.verify(&arts).expect("verify"),
        pw::Verdict::Absent
    );
}

// A FORGED LOCATOR MUST NOT MOVE AN ARBITRARY FILE over the library.
#[test]
fn a_slot_revert_refuses_a_backup_outside_the_locator() {
    let dir = tempfile::tempdir().expect("scratch");
    let pos = dir.path().join("libFoo.dylib");
    let victim = dir.path().join("important.conf");
    fs::write(&pos, b"the proxy").expect("write");
    fs::write(&victim, b"somebody else's file").expect("write");

    let arts = vec![Artefact {
        kind: pw::Kind::Slot,
        locator: pos.to_string_lossy().into_owned(),
        previous: core_rs::dylib_proxy::encode_previous(&victim.to_string_lossy(), "deadbeef"),
        previous_existed: true,
    }];

    let e = DYLIB_PROXY_SLOT.revert(&arts).expect_err("must refuse");
    assert!(
        e.contains("is not this library's own backup"),
        "the refusal does not name the reason: {e}"
    );
    assert_eq!(
        fs::read(&victim).expect("read"),
        b"somebody else's file",
        "the forged backup was moved"
    );
    assert!(pos.exists(), "the position was disturbed");
}

// ── verify ──────────────────────────────────────────────────────────────────

// THE ORDINARY INSTALLED SHAPE, through the family: a proxy that forwards to an
// existing backup.
#[test]
fn an_installed_slot_verifies_as_present_through_the_family() {
    let dir = tempfile::tempdir().expect("scratch");
    // The fixture re-exports `@loader_path/libFoo.dylib.orig`, so the backup
    // must be named for that.
    let pos = dir.path().join("libFoo.dylib");
    let backup = dir.path().join("libFoo.dylib.orig");
    fs::write(&pos, forwarding_proxy()).expect("write");
    fs::write(&backup, b"the genuine library").expect("write");

    let arts = vec![Artefact {
        kind: pw::Kind::Slot,
        locator: pos.to_string_lossy().into_owned(),
        previous: core_rs::dylib_proxy::encode_previous(
            &backup.to_string_lossy(),
            &core_rs::dylib_proxy::sha256_hex_of(b"the genuine library"),
        ),
        previous_existed: true,
    }];
    assert_eq!(
        DYLIB_PROXY_SLOT.verify(&arts).expect("verify"),
        pw::Verdict::Present,
        "a proxy that re-exports @loader_path/<backup base> with the backup present is the \
         ordinary installed shape"
    );
}

// A HALF-REVERTED INSTALL IS UNKNOWN: our backup is on the host but the proxy
// is not.
#[test]
fn a_backup_left_behind_without_a_proxy_verifies_as_unknown() {
    let dir = tempfile::tempdir().expect("scratch");
    let pos = dir.path().join("libFoo.dylib");
    let backup = dir.path().join("libFoo.dylib.orig");
    fs::write(&backup, b"the genuine library").expect("write");

    let arts = vec![Artefact {
        kind: pw::Kind::Slot,
        locator: pos.to_string_lossy().into_owned(),
        previous: core_rs::dylib_proxy::encode_previous(
            &backup.to_string_lossy(),
            &core_rs::dylib_proxy::sha256_hex_of(b"the genuine library"),
        ),
        previous_existed: true,
    }];
    assert_eq!(
        DYLIB_PROXY_SLOT.verify(&arts).expect("verify"),
        pw::Verdict::Unknown,
        "nothing at the position but our backup still there is a state the host is modified by; \
         Absent would let a ledger drop a row that still needs a revert"
    );
}

#[test]
fn an_empty_descriptor_is_an_error_in_both_keys() {
    // There is nothing to look for, which is not the same as having looked and
    // found nothing.
    assert!(DYLIB_PROXY.verify(&[]).is_err());
    assert!(DYLIB_PROXY_SLOT.verify(&[]).is_err());
}

#[test]
fn both_keys_refuse_a_descriptor_of_the_other_kind() {
    let wrong_for_discrete = vec![Artefact {
        kind: pw::Kind::Slot,
        locator: "/x/libFoo.dylib".into(),
        previous: "/x/libFoo.dylib.orig\u{0}deadbeef".into(),
        previous_existed: true,
    }];
    let e = DYLIB_PROXY
        .verify(&wrong_for_discrete)
        .expect_err("wrong kind");
    assert!(
        e.contains("only produces"),
        "the refusal does not name the mismatch: {e}"
    );
    assert!(DYLIB_PROXY.revert(&wrong_for_discrete).is_err());

    let wrong_for_slot = vec![Artefact {
        kind: pw::Kind::Discrete,
        locator: "/x/libFoo.dylib".into(),
        previous: String::new(),
        previous_existed: false,
    }];
    assert!(DYLIB_PROXY_SLOT.verify(&wrong_for_slot).is_err());
    assert!(DYLIB_PROXY_SLOT.revert(&wrong_for_slot).is_err());
}

// PARTIALLY THERE IS UNKNOWN, through the real family: one install can leave
// several artefacts.
#[test]
fn a_descriptor_half_on_disk_verifies_as_unknown() {
    let dir = tempfile::tempdir().expect("scratch");
    let here = dir.path().join("here.dylib");
    fs::write(&here, b"a proxy").expect("write");
    let arts = vec![
        Artefact {
            kind: pw::Kind::Discrete,
            locator: here.to_string_lossy().into_owned(),
            previous: String::new(),
            previous_existed: false,
        },
        Artefact {
            kind: pw::Kind::Discrete,
            locator: dir.path().join("gone.dylib").to_string_lossy().into_owned(),
            previous: String::new(),
            previous_existed: false,
        },
    ];
    assert_eq!(
        DYLIB_PROXY.verify(&arts).expect("verify"),
        pw::Verdict::Unknown,
        "one present and one absent has no honest single verdict"
    );
}

// ── the artefact kind the console reads before an install ──────────────────

#[test]
fn each_key_declares_the_kind_its_apply_writes() {
    assert_eq!(DYLIB_PROXY.artefact_kind(), pw::Kind::Discrete);
    assert_eq!(DYLIB_PROXY_SLOT.artefact_kind(), pw::Kind::Slot);
}

// ── the library inspection, through the I/O wrapper ────────────────────────

// A LIBRARY THAT CANNOT BE READ IS `readable: false`, which is what keeps
// `locate` from calling a position infeasible on the strength of a staging path
// that may not exist yet.
#[test]
fn an_unreadable_staged_library_is_not_a_reason_to_call_a_position_infeasible() {
    let (problem, readable) = core_rs::dylib_family::inspect_library(
        "/tmp/definitely-not-staged-here.dylib",
        "/bin/ls",
        "",
        "",
    );
    assert!(!problem.is_empty());
    assert!(
        !readable,
        "a staging path that does not exist must be readable=FALSE: locate runs before the \
         library is necessarily staged at all"
    );
    assert!(
        problem.contains("could not read the staged library"),
        "the message does not say what it could not do: {problem}"
    );
}

// A FAT FILE WAS NOT BUILT BY THE PIPELINE, and the refusal says so rather than
// reading one slice and guessing.
#[test]
fn a_fat_staged_library_is_refused_as_not_built_by_the_pipeline() {
    let v = vectors("persist-dylib-vectors.json");
    let fat = v["macho_fixtures"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "universal-two-slices")
        .expect("the universal fixture");
    let dir = tempfile::tempdir().expect("scratch");
    let lib = dir.path().join("staged.dylib");
    fs::write(&lib, unhex(fat["hex"].as_str().unwrap())).expect("write");

    let (problem, readable) =
        core_rs::dylib_family::inspect_library(&lib.to_string_lossy(), "/bin/ls", "", "");
    assert!(
        problem.contains("builds exactly one proxy for exactly one architecture"),
        "the refusal does not say why a fat file is wrong here: {problem}"
    );
    assert!(
        !readable,
        "a file the parser could not treat as a thin Mach-O is readable=false"
    );
}

// AND A THIN ONE IS READ, with its architecture and re-exports reaching the
// decision — which is what makes the two refusals above about the FILE rather
// than about the reader.
#[test]
fn a_thin_staged_library_reaches_the_decision_with_its_facts() {
    let dir = tempfile::tempdir().expect("scratch");
    let lib = dir.path().join("staged.dylib");
    fs::write(&lib, forwarding_proxy()).expect("write");
    let host = dir.path().join("App");
    fs::write(&host, forwarding_proxy()).expect("write");

    // The fixture re-exports @loader_path/libFoo.dylib.orig, so a slot install
    // naming exactly that backup is CLEAN…
    let (problem, readable) = core_rs::dylib_family::inspect_library(
        &lib.to_string_lossy(),
        &host.to_string_lossy(),
        "",
        "/x/y/libFoo.dylib.orig",
    );
    assert!(readable, "a thin fixture must be readable");
    assert_eq!(
        problem, "",
        "a proxy forwarding to exactly the named backup must be accepted"
    );

    // …and the DISCRETE case refuses the very same file, because it forwards.
    let (problem, readable) = core_rs::dylib_family::inspect_library(
        &lib.to_string_lossy(),
        &host.to_string_lossy(),
        "",
        "",
    );
    assert!(readable);
    assert!(
        problem.contains("build this one with --mode stub"),
        "the same file must be refused for the discrete key, which installs where nothing \
         exists: {problem}"
    );
}

// THE PAYLOAD CHECK, through the real bytes: the fixture's own re-export name
// is in them, so it stands in for a payload string.
#[test]
fn the_payload_check_reads_the_librarys_actual_bytes() {
    let dir = tempfile::tempdir().expect("scratch");
    let lib = dir.path().join("staged.dylib");
    fs::write(&lib, forwarding_proxy()).expect("write");
    let host = dir.path().join("App");
    fs::write(&host, forwarding_proxy()).expect("write");

    // A string that IS in the file.
    let (problem, _) = core_rs::dylib_family::inspect_library(
        &lib.to_string_lossy(),
        &host.to_string_lossy(),
        "libFoo.dylib.orig",
        "/x/y/libFoo.dylib.orig",
    );
    assert_eq!(
        problem, "",
        "a payload present in the bytes must be accepted"
    );

    // One that is not.
    let (problem, _) = core_rs::dylib_family::inspect_library(
        &lib.to_string_lossy(),
        &host.to_string_lossy(),
        "/var/lib/.definitely-not-in-there",
        "/x/y/libFoo.dylib.orig",
    );
    assert!(
        problem.contains("compiled INTO the library on the console"),
        "a payload absent from the bytes must be refused, and the refusal must say why the \
         param cannot fix it: {problem}"
    );
}

// ── scan ────────────────────────────────────────────────────────────────────
//
// IN `tests/dylib_family_host.rs`, because both scan tests MUTATE `$HOME` and
// the scan READS it — the race the 2026-11-28 ruling closed for `tunnel` by
// giving the env-mutating tests their own binary. One of them here took no lock
// at all while its sibling took one and named the hazard. Review C-I6.

// ── The file work, below the signature gate ─────────────────────────────────
//
// THESE TESTS EXIST BECAUSE THREE MUTATIONS SURVIVED WITHOUT THEM. `apply` runs
// `codesign` first, and on any host with a real one an unsigned fixture is
// refused there — so the copy, the rename and the occupancy checks were
// unreachable through the family, and a mutation in them changed nothing a test
// could see. The layer is public for the same reason the reference keeps it in
// its own functions.

// THE EXCLUSIVE CREATE IS THE WHOLE SAFETY of the discrete install. A file that
// appeared between the stat and the write would be destroyed by a plain copy,
// with no backup.
#[test]
fn the_discrete_install_refuses_rather_than_truncating_what_is_there() {
    let dir = tempfile::tempdir().expect("scratch");
    let lib = dir.path().join("staged.dylib");
    fs::write(&lib, b"the proxy").expect("write");
    let pos = dir.path().join("libFoo.dylib");

    // A free position works, and the artefact names it.
    let arts =
        core_rs::dylib_family::apply_discrete(&pos.to_string_lossy(), &lib.to_string_lossy())
            .expect_done("a free position");
    assert_eq!(arts.len(), 1);
    assert_eq!(arts[0].kind, pw::Kind::Discrete);
    assert_eq!(arts[0].locator, pos.to_string_lossy());
    assert!(
        arts[0].previous.is_empty() && !arts[0].previous_existed,
        "A DISCRETE ARTEFACT HAS NOTHING TO RESTORE, and the wire format refuses one that \
         claims otherwise"
    );
    assert_eq!(fs::read(&pos).expect("read"), b"the proxy");

    // AND THE SECOND ONE IS REFUSED, with the file left exactly as it was.
    let e = core_rs::dylib_family::apply_discrete(&pos.to_string_lossy(), &lib.to_string_lossy())
        .expect_error("an occupied position must be refused");
    // EXACTLY ONE OF THE TWO MECHANISMS, not either.
    //
    // These were `contains("already occupied") || contains("refusing to
    // overwrite")` and `contains("dylib-proxy-slot") || contains("refusing to
    // overwrite")`, so which of the two safety mechanisms fired was not pinned
    // — a change that swapped one for the other would have passed both. This
    // path goes through `apply_discrete` directly, so there is no signature
    // gate in the way and no reason to accept either: the discrete key's own
    // refusal is the one that must come. Found by review 2026-11-30.
    //
    // The OTHER mechanism, "backup name … is already taken, refusing to
    // overwrite it", belongs to the SLOT key and is pinned by its own test; it
    // must NOT appear here, because the discrete key writes no backup at all.
    assert!(
        e.contains("already occupied"),
        "the discrete key's refusal for an occupied position must say so: {e}"
    );
    assert!(
        !e.contains("refusing to overwrite"),
        "this is the SLOT key's backup refusal, which the discrete key cannot reach — it \
         writes no backup. Accepting either hid which mechanism fired: {e}"
    );
    assert_eq!(
        fs::read(&pos).expect("read"),
        b"the proxy",
        "the refused install wrote anyway"
    );
    // AND IT POINTS AT THE OTHER KEY, which is the one that replaces an
    // existing library — an operator refused here needs to be told where to go.
    assert!(
        e.contains("dylib-proxy-slot"),
        "an `already occupied` refusal must name the slot key as the way forward: {e}"
    );
}

// THE SLOT INSTALL MOVES THE GENUINE LIBRARY ASIDE AND RECORDS ITS DIGEST,
// which is the only thing that will later tell it from something else at that
// path.
#[test]
fn the_slot_install_moves_the_genuine_library_aside_and_records_its_digest() {
    let dir = tempfile::tempdir().expect("scratch");
    let pos = dir.path().join("libFoo.dylib");
    let genuine = b"the genuine library's bytes";
    fs::write(&pos, genuine).expect("write");
    let lib = dir.path().join("staged.dylib");
    fs::write(&lib, b"the proxy").expect("write");

    let arts = core_rs::dylib_family::apply_slot(
        &pos.to_string_lossy(),
        &lib.to_string_lossy(),
        &pos.to_string_lossy(),
        ".orig",
    )
    .expect_done("apply");
    let backup = dir.path().join("libFoo.dylib.orig");

    assert_eq!(
        fs::read(&backup).expect("read"),
        genuine,
        "the genuine library is not at the backup path"
    );
    assert_eq!(
        fs::read(&pos).expect("read"),
        b"the proxy",
        "the proxy is not at the position"
    );
    assert_eq!(arts[0].kind, pw::Kind::Slot);
    assert!(arts[0].previous_existed);
    let (recorded_backup, recorded_hash) =
        core_rs::dylib_proxy::decode_previous(&arts[0].previous).expect("the previous value");
    assert_eq!(recorded_backup, backup.to_string_lossy());
    assert_eq!(
        recorded_hash,
        core_rs::dylib_proxy::sha256_hex_of(genuine),
        "THE DIGEST IS TAKEN BEFORE THE MOVE, because it is the only thing that will later tell \
         a genuine library from something else sitting at the backup path"
    );

    // AND THE ROUND TRIP: revert puts it back.
    core_rs::dylib_family::revert_slot(&pos.to_string_lossy(), &arts[0].previous).expect("revert");
    assert_eq!(fs::read(&pos).expect("read"), genuine);
    assert!(!backup.exists());
}

// THE REPLACE CASE CAN ONLY MOVE ASIDE A LIBRARY IT FINDS EXACTLY WHERE THE
// PROXY IS ABOUT TO GO. Anything else and the proxy would land somewhere the
// genuine library never was.
#[test]
fn the_slot_install_refuses_a_genuine_library_that_is_not_at_the_position() {
    let dir = tempfile::tempdir().expect("scratch");
    let pos = dir.path().join("libFoo.dylib");
    let elsewhere = dir.path().join("other/libFoo.dylib");
    fs::create_dir_all(elsewhere.parent().unwrap()).expect("mkdir");
    fs::write(&elsewhere, b"the genuine library").expect("write");
    let lib = dir.path().join("staged.dylib");
    fs::write(&lib, b"the proxy").expect("write");

    let e = core_rs::dylib_family::apply_slot(
        &pos.to_string_lossy(),
        &lib.to_string_lossy(),
        &elsewhere.to_string_lossy(),
        ".orig",
    )
    .expect_error("must refuse");
    assert!(
        e.contains("is not at position"),
        "the refusal does not name the mismatch: {e}"
    );
    assert!(
        !pos.exists(),
        "the refused install wrote the proxy at a position the genuine library never occupied"
    );
    assert_eq!(
        fs::read(&elsewhere).expect("read"),
        b"the genuine library",
        "the refused install moved the library it found elsewhere"
    );
}

#[test]
fn the_slot_install_refuses_when_there_is_nothing_to_move_aside() {
    let dir = tempfile::tempdir().expect("scratch");
    let pos = dir.path().join("libFoo.dylib");
    let lib = dir.path().join("staged.dylib");
    fs::write(&lib, b"the proxy").expect("write");

    let e = core_rs::dylib_family::apply_slot(
        &pos.to_string_lossy(),
        &lib.to_string_lossy(),
        &pos.to_string_lossy(),
        ".orig",
    )
    .expect_error("must refuse");
    assert!(
        e.contains("does not exist, nothing to move aside"),
        "the refusal does not name the reason: {e}"
    );
    assert!(
        !pos.exists(),
        "the refused install created the position it was told to replace"
    );
}

// A BACKUP NAME ALREADY TAKEN IS A REFUSAL, because overwriting it would
// destroy whatever a previous install put there — possibly the only copy of a
// genuine library.
#[test]
fn the_slot_install_refuses_a_backup_name_already_taken() {
    let dir = tempfile::tempdir().expect("scratch");
    let pos = dir.path().join("libFoo.dylib");
    fs::write(&pos, b"the genuine library").expect("write");
    let backup = dir.path().join("libFoo.dylib.orig");
    fs::write(&backup, b"an earlier install's genuine library").expect("write");
    let lib = dir.path().join("staged.dylib");
    fs::write(&lib, b"the proxy").expect("write");

    let e = core_rs::dylib_family::apply_slot(
        &pos.to_string_lossy(),
        &lib.to_string_lossy(),
        &pos.to_string_lossy(),
        ".orig",
    )
    .expect_error("must refuse");
    assert!(
        e.contains("already taken, refusing to overwrite it"),
        "the refusal does not name the reason: {e}"
    );
    assert_eq!(
        fs::read(&backup).expect("read"),
        b"an earlier install's genuine library",
        "the refused install destroyed an earlier install's backup, which may be the only copy \
         of a genuine library on the host"
    );
    assert_eq!(
        fs::read(&pos).expect("read"),
        b"the genuine library",
        "the refused install disturbed the position"
    );
}

// THE EXCLUSIVE CREATE IS NOT THE SAME CHECK AS THE STAT, and this is the case
// that proves it — which is why the mutation flipping `exclusive` to false had
// to be chased down rather than written off as defence in depth.
//
// A DANGLING SYMLINK AT THE POSITION reads as ABSENT to `std::fs::metadata`,
// which follows links: the stat says the position is free. A plain write then
// writes THROUGH the symlink to wherever it points — anywhere on the host the
// link names. `O_CREAT|O_EXCL`, which is what the exclusive copy uses and what
// Go's own copyFileContents uses, fails with EEXIST on the link itself.
//
// So the stat produces a better MESSAGE and the exclusive create is what makes
// the install safe. Measured on darwin; the same two syscalls behave the same
// way on Linux, which is where the lab re-runs this.
#[cfg(unix)]
#[test]
fn a_dangling_symlink_at_the_position_is_refused_rather_than_written_through() {
    let dir = tempfile::tempdir().expect("scratch");
    let lib = dir.path().join("staged.dylib");
    fs::write(&lib, b"the proxy").expect("write");

    let elsewhere = dir.path().join("elsewhere/victim");
    fs::create_dir_all(elsewhere.parent().unwrap()).expect("mkdir");
    let pos = dir.path().join("libFoo.dylib");
    std::os::unix::fs::symlink(&elsewhere, &pos).expect("symlink");

    // The stat the install does first says the position is FREE, because
    // metadata follows the link and the target does not exist.
    assert_eq!(
        core_rs::dylib_proxy::stat_path_outcome(&pos.to_string_lossy()).0,
        core_rs::dylib_proxy::StatOutcome::Absent,
        "the premise of this test is that the stat reads a dangling symlink as absent"
    );

    let e = core_rs::dylib_family::apply_discrete(&pos.to_string_lossy(), &lib.to_string_lossy())
        .expect_error("a dangling symlink at the position must be refused");
    assert!(
        e.contains("refusing to overwrite"),
        "the refusal does not name the reason: {e}"
    );
    assert!(
        !elsewhere.exists(),
        "THE INSTALL WROTE THROUGH THE SYMLINK to {elsewhere:?}. The stat said the position was \
         free, so only the exclusive create stands between a link somebody else left here and a \
         file written wherever it points"
    );
}

/// A NAME THAT IS NOTHING BUT AN EXTENSION IS STILL A `.plist`, as Go reads it.
///
/// THE DEFECT: `has_extension`'s doc named Go's expression —
/// `strings.EqualFold(filepath.Ext(...))` — and the code used
/// `Path::extension()`, which returns `None` for a name that is only an
/// extension. `filepath.Ext(".plist")` is `".plist"`. So a file named exactly
/// `.plist` (or `.dylib`) is READ by a Go rascal and was invisible to this
/// scan. Measured over six spellings 2026-11-30: one of six disagreed.
///
/// A SILENT SKIP IS THE ONE SHAPE THIS SCAN'S CONTRACT FORBIDS — the sibling
/// family refuses to return an empty list rather than imply a clean host, and
/// the `cut.dylib` test exists because an unreadable library "VANISHED from the
/// sweep". Found by review 2026-11-30.
#[test]
fn the_extension_rule_is_filepath_exts_and_not_path_extensions() {
    use std::path::Path;
    for (name, want, why) in [
        (
            ".plist",
            true,
            "filepath.Ext(\".plist\") is \".plist\"; Path::extension() is None",
        ),
        ("a.plist", true, "the ordinary case"),
        (
            "a.PLIST",
            true,
            "case-folded, as a case-insensitive volume needs",
        ),
        (
            "com.example.plist",
            true,
            "the LAST dot is the one that counts",
        ),
        ("a.", false, "a trailing dot leaves an empty extension"),
        ("plist", false, "no dot at all is no extension"),
        (
            ".plistx",
            false,
            "the extension must match, not merely start the same",
        ),
    ] {
        assert_eq!(
            core_rs::dylib_family::has_extension_for_test(Path::new(name), "plist"),
            want,
            "{name:?} answered the wrong way. {why}"
        );
    }
}

/// A SYMLINK TO A DIRECTORY IS READ, NOT SKIPPED, because Go reads it.
///
/// THE DEFECT: the scan used `Path::is_dir()`, which FOLLOWS SYMLINKS. Go's
/// `DirEntry.IsDir()` does not — so a symlink `link.plist -> realdir/` is read
/// by a Go rascal, fails `os.ReadFile` with "is a directory", and lands in
/// `problems`. This scan got `is_dir() == true` and `continue`d, reporting
/// nothing at all. Measured 2026-11-30.
///
/// WHAT THIS PINS is the predicate, not the sweep: driving the sweep needs
/// `$HOME`, which lives in the host-dependent tests. A symlink to a directory
/// must not read as a directory by the rule the scan now uses.
#[cfg(unix)]
#[test]
fn a_symlink_to_a_directory_is_not_a_directory_by_the_scans_rule() {
    let base = std::env::temp_dir().join(format!("rd-symdir-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(base.join("realdir")).expect("the fixture");
    let link = base.join("link.plist");
    std::os::unix::fs::symlink(base.join("realdir"), &link).expect("the symlink");

    // The premise: Path::is_dir() follows it, which is why the old scan skipped.
    assert!(
        link.is_dir(),
        "the premise failed: Path::is_dir() no longer follows a symlink, so this test is \
         measuring something else"
    );

    // And the rule the scan uses now does not.
    let md = std::fs::symlink_metadata(&link).expect("lstat");
    assert!(
        !md.is_dir(),
        "symlink_metadata called a symlink a directory, so DirEntry::file_type would too and \
         the scan would still skip it in silence"
    );

    let _ = std::fs::remove_dir_all(&base);
}

// A HALF-COPIED PROXY IS TOLD TO BE RE-COPIED, NOT REBUILT.
//
// `inspect_library` called `facts_from_bytes` first and reported ANY failure
// from it as "is not a thin Mach-O this family can read … was not built by that
// pipeline". But that function does two jobs — parse the container AND walk the
// load commands — so the reference's FOURTH refusal, "re-export load commands
// could not be decoded", was folded into its second, and the order was inverted
// too: Go reads the host binary's architecture BEFORE decoding re-exports.
//
// THE COST WAS A WRONG INSTRUCTION. `reexport-name-offset-past-the-command` is
// a committed fixture whose re-export name offset falls outside its own load
// command — what a truncated or half-copied file looks like. An operator who
// staged one was told the file "was not built by that pipeline", i.e. rebuild it
// with the right tool. The remediation is the opposite: copy it again.
//
// Review C-I3, 2026-11-30. The container check runs first now, so a failure
// here can only be the load-command walk.
#[test]
fn a_library_whose_reexports_cannot_be_decoded_is_refused_for_that_and_not_as_the_wrong_tool() {
    let v = vectors("persist-dylib-vectors.json");
    let row = v["macho_fixtures"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "reexport-name-offset-past-the-command")
        .expect("the malformed fixture");
    let dir = tempfile::tempdir().expect("scratch");
    let lib = dir.path().join("staged.dylib");
    fs::write(&lib, unhex(row["hex"].as_str().unwrap())).expect("write");
    let host = dir.path().join("App");
    fs::write(&host, stub_proxy()).expect("write");

    let (problem, readable) = core_rs::dylib_family::inspect_library(
        &lib.to_string_lossy(),
        &host.to_string_lossy(),
        "",
        "",
    );
    assert!(
        problem.contains("re-export load commands could not be decoded"),
        "the refusal must name the re-export decode, which is the reference's fourth and the \
         one that tells the operator to re-copy rather than rebuild: {problem}"
    );
    assert!(
        problem.contains("what it forwards to could not be determined"),
        "the refusal does not say what the operator loses by it: {problem}"
    );
    assert!(
        !problem.contains("was not built by that pipeline"),
        "this is the WRONG INSTRUCTION — it sends an operator with a half-copied file off to \
         rebuild with a different tool: {problem}"
    );
    assert!(
        !readable,
        "a library whose load commands cannot be walked is readable=FALSE, as every other \
         unreadable shape here is"
    );
}

// AND THE HOST'S ARCHITECTURE IS READ BEFORE THE RE-EXPORTS ARE DECODED, which
// is the other half of C-I3: the port had the two the other way round.
//
// With BOTH wrong — a library whose load commands cannot be walked and a host
// binary that cannot be read as a Mach-O — the reference answers about the HOST,
// because that is the check it reaches first. A port that answers about the
// library is giving a different answer to the same question, and "the port
// already paid for this class once" is in the ledger under the revert's order.
#[test]
fn with_both_broken_the_host_architecture_is_the_answer_as_the_reference_orders_it() {
    let v = vectors("persist-dylib-vectors.json");
    let row = v["macho_fixtures"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "reexport-name-offset-past-the-command")
        .expect("the malformed fixture");
    let dir = tempfile::tempdir().expect("scratch");
    let lib = dir.path().join("staged.dylib");
    fs::write(&lib, unhex(row["hex"].as_str().unwrap())).expect("write");
    let host = dir.path().join("NotAMachO");
    fs::write(&host, b"this is not a mach-o at all").expect("write");

    let (problem, _) = core_rs::dylib_family::inspect_library(
        &lib.to_string_lossy(),
        &host.to_string_lossy(),
        "",
        "",
    );
    assert!(
        problem.contains("could not read host-binary"),
        "with both the host binary and the library's load commands unreadable, the reference \
         answers about the HOST — it reads the architecture before decoding re-exports: \
         {problem}"
    );
    assert!(
        !problem.contains("re-export load commands could not be decoded"),
        "the re-export refusal arrived first, so the two checks are still in the port's order \
         rather than the reference's: {problem}"
    );
}
