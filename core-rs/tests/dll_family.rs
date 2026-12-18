// The two dll-proxy families end to end, against a scratch directory.
//
// WHY THESE RUN ON ANY PLATFORM AND NOT ONLY ON WINDOWS — and why that matters
// more here than for the dylib families. THERE IS NO WINDOWS HOST FOR THIS
// WORK. If the orchestration were behind a `cfg`, nothing about it would be
// established: `cargo check --target x86_64-pc-windows-gnu` says it compiles and
// nothing else. It is `std::fs` plus the decisions already ported, so it is
// compiled everywhere, driven END TO END here, and only REGISTERED on Windows.
//
// WHAT THESE TESTS DO NOT ESTABLISH, stated so it is not mistaken for coverage:
// whether a real Windows loader behaves as the install assumes, and whether the
// directory-writability probe agrees with the reference's
// `CreateFile(GENERIC_WRITE)` check. Both are named in the module's own docs.
//
// THE FIXTURES ARE PEs the Go reference built byte by byte and proved its own
// reader can read, taken from the committed vector file — so the bytes these
// paths are driven with are the bytes both implementations agreed on.

use std::collections::BTreeMap;
use std::fs;
use std::sync::Mutex;

use core_rs::dll_family::{DLL_PROXY, DLL_PROXY_SLOT};
use core_rs::persist_apply::ExecFamily;
use core_rs::persistwire::{self as pw, Artefact};
use serde_json::Value;

fn vectors() -> Value {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/persist-dll-vectors.json"
    );
    let raw = fs::read_to_string(p).unwrap_or_else(|e| panic!("reading {p}: {e}"));
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parsing {p}: {e}"))
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn fixture(name: &str) -> Vec<u8> {
    let v = vectors();
    let row = v["pe_fixtures"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == name)
        .unwrap_or_else(|| panic!("the {name} fixture"))
        .clone();
    unhex(row["hex"].as_str().unwrap())
}

/// A PE forwarding to `genuine.dll`, amd64.
fn forwarding_pe() -> Vec<u8> {
    fixture("amd64-named-and-ordinal-forwards")
}

/// A PE with no forwarders at all — what `--mode stub` produces.
fn stub_pe() -> Vec<u8> {
    fixture("no-forwarders")
}

/// The current directory is process-wide, so only one test may hold it.
static CWD_LOCK: Mutex<()> = Mutex::new(());

/// Restores the current directory when it goes out of scope — INCLUDING ON A
/// PANIC.
///
/// IT IS A GUARD AND NOT A PAIR OF CALLS BECAUSE THE FIRST VERSION WAS NOT, and
/// the consequence was a cascade: a test that failed inside the scratch
/// directory never restored the current directory, the `TempDir` was then
/// removed by the unwind, and the NEXT test's `current_dir()` failed with "No
/// such file or directory" — reporting a second failure that had nothing to do
/// with its own subject. One real failure became two, and the second one lied
/// about where the problem was.
struct CwdGuard(std::path::PathBuf);

impl Drop for CwdGuard {
    fn drop(&mut self) {
        let _ = std::env::set_current_dir(&self.0);
    }
}

/// Run `f` with the current directory set to a fresh scratch directory, and
/// address everything by BARE FILENAME.
///
/// THIS IS THE ONE PATH FORM THAT SURVIVES THE WINDOWS CLEANING UNCHANGED, and
/// finding that out is what made these tests possible at all. `dp::clean` is
/// Windows' — correctly, because the family runs there — so an absolute Unix
/// path like `/tmp/x/version.dll` comes out as `\tmp\x\version.dll`, which on
/// this host is one filename containing backslashes and names nothing. A bare
/// `version.dll` cleans to itself, its directory is `.`, and Windows accepts
/// exactly the same form.
///
/// So the orchestration is driven against a REAL filesystem here, through the
/// real family, with no path translation of any kind.
fn in_scratch_dir<T>(f: impl FnOnce() -> T) -> T {
    let _lock = CWD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().expect("a scratch directory");
    // THE DECLARATION ORDER IS THE DROP ORDER, REVERSED: the guard is declared
    // after `dir`, so it restores the current directory BEFORE the scratch
    // directory is removed. The other way round would leave the process inside
    // a directory that no longer exists.
    let _cwd = CwdGuard(std::env::current_dir().expect("a current directory"));
    std::env::set_current_dir(dir.path()).expect("enter the scratch directory");
    f()
}

fn params(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

// ── The parameter surface ───────────────────────────────────────────────────

#[test]
fn both_keys_refuse_a_bare_apply_and_name_the_missing_parameter() {
    for (family, key) in [
        (&DLL_PROXY as &dyn ExecFamily, "dll-proxy"),
        (&DLL_PROXY_SLOT as &dyn ExecFamily, "dll-proxy-slot"),
    ] {
        assert_eq!(
            family.apply(&BTreeMap::new()).expect_error("refused"),
            "dll-proxy: position is required",
            "{key}: a parameter BOTH keys need says `dll-proxy` even under the slot key"
        );
        assert_eq!(
            family
                .apply(&params(&[("position", r"C:\App\version.dll")]))
                .expect_error("refused"),
            "dll-proxy: host-binary is required",
            "{key}"
        );
        assert_eq!(
            family
                .apply(&params(&[
                    ("position", r"C:\App\version.dll"),
                    ("host-binary", r"C:\App\App.exe"),
                ]))
                .expect_error("refused"),
            "dll-proxy: library is required",
            "{key}"
        );
    }
}

// THE ONE STRUCTURAL DIFFERENCE FROM THE DYLIB FAMILY: Windows resolves a DLL
// next to the executable first, and there is no rpath to widen that. So unlike
// the dylib family — which asks the host what directories it searches — this one
// has exactly one answer and checks it.
#[test]
fn the_position_must_be_in_the_host_binarys_own_directory() {
    let base = params(&[
        ("position", r"C:\Other\version.dll"),
        ("host-binary", r"C:\App\App.exe"),
        ("library", r"C:\stage\proxy.dll"),
    ]);
    for family in [&DLL_PROXY as &dyn ExecFamily, &DLL_PROXY_SLOT] {
        let e = family
            .apply(&base)
            .expect_error("a position elsewhere must be refused");
        assert!(
            e.contains("is not in host-binary") && e.contains("own directory"),
            "the refusal does not name the reason: {e}"
        );
    }
    // AND THE SAME DIRECTORY IS ACCEPTED PAST THIS CHECK — it then fails on the
    // staged library, which is the next gate and a different message.
    let same = params(&[
        ("position", r"C:\App\version.dll"),
        ("host-binary", r"C:\App\App.exe"),
        ("library", r"C:\stage\proxy.dll"),
    ]);
    let e = DLL_PROXY
        .apply(&same)
        .expect_error("the library is not staged");
    assert!(
        e.contains("could not read the staged library"),
        "the position check must have passed, leaving the library check to refuse: {e}"
    );
}

// AND THE CASE RULE APPLIES TO THAT CHECK, which is the point of the whole path
// rewrite: an operator types one spelling and the registry holds another.
#[test]
fn the_directory_check_is_case_insensitive_and_takes_both_separators() {
    for (pos, host) in [
        (r"c:\app\version.dll", r"C:\App\App.exe"),
        (r"C:/App/version.dll", r"C:\App\App.exe"),
        (r"C:\APP\VERSION.DLL", r"c:/app/app.exe"),
    ] {
        let e = DLL_PROXY
            .apply(&params(&[
                ("position", pos),
                ("host-binary", host),
                ("library", r"C:\stage\proxy.dll"),
            ]))
            .expect_error("the library is not staged");
        assert!(
            e.contains("could not read the staged library"),
            "{pos:?} against {host:?} was refused as a different directory, which would block an \
             install that IS a replacement: {e}"
        );
    }
}

#[test]
fn the_slot_only_parameters_take_the_slot_prefix() {
    in_scratch_dir(|| {
        fs::write("App.exe", forwarding_pe()).expect("write");
        fs::write("staged.dll", forwarding_pe()).expect("write");

        let mut p = params(&[
            ("position", "version.dll"),
            ("host-binary", "App.exe"),
            ("library", "staged.dll"),
        ]);
        assert_eq!(
            DLL_PROXY_SLOT.apply(&p).expect_error("refused"),
            "dll-proxy-slot: genuine is required"
        );
        p.insert("genuine".into(), "version.dll".into());
        assert_eq!(
            DLL_PROXY_SLOT.apply(&p).expect_error("refused"),
            "dll-proxy-slot: backup-suffix is required"
        );
        // BOTH SPELLINGS of a separator, because a Windows path may use either
        // and the backup predicate that guards revert assumes neither can be in
        // a suffix.
        for bad in [r"\..\evil", "/../evil"] {
            p.insert("backup-suffix".into(), bad.into());
            let e = DLL_PROXY_SLOT.apply(&p).expect_error("refused");
            assert!(e.contains("not a safe suffix"), "{bad:?}: {e}");
        }
    });
}

// ── locate: an answer, never an error ───────────────────────────────────────

#[test]
fn locate_answers_rather_than_failing_for_every_missing_parameter() {
    for family in [&DLL_PROXY as &dyn ExecFamily, &DLL_PROXY_SLOT] {
        let r = family
            .locate(&BTreeMap::new())
            .expect("locate must ANSWER, not error");
        assert_eq!(r.reason, "dll-proxy: position is required");
        assert!(!r.feasible && !r.occupied);
    }
    let r = DLL_PROXY_SLOT
        .locate(&params(&[
            ("position", r"C:\App\version.dll"),
            ("host-binary", r"C:\App\App.exe"),
        ]))
        .expect("answers");
    assert_eq!(r.reason, "dll-proxy-slot: genuine is required");

    // AND A POSITION OUTSIDE THE HOST'S DIRECTORY IS AN INFEASIBLE ANSWER, not
    // an error.
    let r = DLL_PROXY
        .locate(&params(&[
            ("position", r"C:\Other\version.dll"),
            ("host-binary", r"C:\App\App.exe"),
        ]))
        .expect("answers");
    assert!(!r.feasible);
    assert!(r.reason.contains("own directory"), "{}", r.reason);
}

// A WRITABLE DIRECTORY WITH A FREE NAME IS FEASIBLE AND UNOCCUPIED, driven
// against a real scratch directory — which is what this layer being
// unconstrained buys.
#[test]
fn locate_reports_a_free_name_in_a_writable_directory_as_feasible() {
    in_scratch_dir(|| {
        fs::write("App.exe", forwarding_pe()).expect("write");

        let r = DLL_PROXY
            .locate(&params(&[
                ("position", "version.dll"),
                ("host-binary", "App.exe"),
            ]))
            .expect("answers");
        assert!(
            r.feasible,
            "a writable scratch directory must be feasible: {}",
            r.reason
        );
        assert!(!r.occupied, "nothing is at that name yet");
        assert_eq!(r.reason, "dll-proxy location writable");

        // AND AN OCCUPIED NAME IS OCCUPIED, with the locator in the reason.
        fs::write("version.dll", b"somebody else's library").expect("write");
        let r = DLL_PROXY
            .locate(&params(&[
                ("position", "version.dll"),
                ("host-binary", "App.exe"),
            ]))
            .expect("answers");
        assert!(r.occupied);
        assert!(
            r.reason.contains("version.dll"),
            "an occupied answer must name WHAT occupies it: {}",
            r.reason
        );
    });
}

// A STAGED LIBRARY THAT CANNOT WORK MAKES THE POSITION INFEASIBLE, and its
// problem becomes the WHOLE reason rather than being appended.
#[test]
fn locate_refuses_a_staged_library_it_read_and_found_wrong() {
    in_scratch_dir(|| {
        fs::write("App.exe", forwarding_pe()).expect("write");
        // The forwarding fixture is wrong for the DISCRETE key: nothing exists
        // at the position, so there is no renamed-aside original to forward to.
        fs::write("staged.dll", forwarding_pe()).expect("write");

        let r = DLL_PROXY
            .locate(&params(&[
                ("position", "version.dll"),
                ("host-binary", "App.exe"),
                ("library", "staged.dll"),
            ]))
            .expect("answers");
        assert!(!r.feasible);
        assert!(
            r.reason.contains("build this one with --mode stub"),
            "the library's problem must BE the reason: {}",
            r.reason
        );

        // A LIBRARY IT COULD NOT READ IS NOT A REASON TO CALL THE POSITION
        // INFEASIBLE: `locate` runs before the library is necessarily staged.
        let r = DLL_PROXY
            .locate(&params(&[
                ("position", "version.dll"),
                ("host-binary", "App.exe"),
                ("library", "not-staged.dll"),
            ]))
            .expect("answers");
        assert!(
            r.feasible,
            "an unstaged library must leave the POSITION's own answer standing: {}",
            r.reason
        );
    });
}

// ── apply and revert, discrete ──────────────────────────────────────────────

#[test]
fn a_discrete_install_lands_and_is_undone() {
    in_scratch_dir(|| {
        fs::write("App.exe", stub_pe()).expect("write");
        fs::write("staged.dll", stub_pe()).expect("write");

        let arts = DLL_PROXY
            .apply(&params(&[
                ("position", "version.dll"),
                ("host-binary", "App.exe"),
                ("library", "staged.dll"),
            ]))
            .expect_done("the stub fixture matches the host and forwards nothing");
        assert_eq!(arts.len(), 1);
        assert_eq!(arts[0].kind, pw::Kind::Discrete);
        assert!(
            arts[0].previous.is_empty() && !arts[0].previous_existed,
            "A DISCRETE ARTEFACT HAS NOTHING TO RESTORE, and the wire format refuses one that \
             claims otherwise"
        );
        assert_eq!(fs::read("version.dll").expect("read"), stub_pe());

        assert_eq!(
            DLL_PROXY.verify(&arts).expect("verify"),
            pw::Verdict::Present
        );
        DLL_PROXY.revert(&arts).expect("revert");
        assert!(
            !std::path::Path::new("version.dll").exists(),
            "revert left the proxy on disk"
        );
        assert_eq!(
            DLL_PROXY.verify(&arts).expect("verify"),
            pw::Verdict::Absent
        );
        DLL_PROXY
            .revert(&arts)
            .expect("a second revert must succeed: nothing there means nothing to remove");
    });
}

// THE EXCLUSIVE CREATE REFUSES RATHER THAN TRUNCATING, through the family this
// time — because unlike the dylib family there is no signature gate above it.
#[test]
fn a_discrete_install_refuses_an_occupied_position_and_names_the_other_key() {
    in_scratch_dir(|| {
        fs::write("App.exe", stub_pe()).expect("write");
        fs::write("staged.dll", stub_pe()).expect("write");
        fs::write("version.dll", b"somebody else's library").expect("write");

        let e = DLL_PROXY
            .apply(&params(&[
                ("position", "version.dll"),
                ("host-binary", "App.exe"),
                ("library", "staged.dll"),
            ]))
            .expect_error("an occupied position must be refused");
        assert!(
            e.contains("already occupied") && e.contains("dll-proxy-slot"),
            "the refusal must point at the key that DOES replace an existing library: {e}"
        );
        assert_eq!(
            fs::read("version.dll").expect("read"),
            b"somebody else's library",
            "the refused install modified what was already there"
        );
    });
}

// A DANGLING SYMLINK AT THE POSITION reads as absent to a stat, so only the
// exclusive create stands between a link somebody else left there and a file
// written wherever it points. The same property as on darwin; on Windows the
// equivalent is a junction or a symbolic link, which this cannot exercise.
#[cfg(unix)]
#[test]
fn a_dangling_link_at_the_position_is_refused_rather_than_written_through() {
    in_scratch_dir(|| {
        fs::write("staged.dll", stub_pe()).expect("write");
        fs::create_dir_all("elsewhere").expect("mkdir");
        std::os::unix::fs::symlink("elsewhere/victim", "version.dll").expect("symlink");

        let e = core_rs::dll_family::apply_discrete("version.dll", "staged.dll")
            .expect_error("a dangling link at the position must be refused");
        assert!(e.contains("refusing to overwrite"), "{e}");
        assert!(
            !std::path::Path::new("elsewhere/victim").exists(),
            "the install wrote THROUGH the link"
        );
    });
}

// ── apply and revert, slot ──────────────────────────────────────────────────

// THE WHOLE SLOT ROUND TRIP, through the family: the genuine library is moved
// aside, the proxy lands, verify says Present, and revert puts it back.
#[test]
fn a_slot_install_round_trips_through_the_family() {
    in_scratch_dir(|| {
        fs::write("App.exe", forwarding_pe()).expect("write");
        fs::write("staged.dll", forwarding_pe()).expect("write");
        // THE FIXTURE FORWARDS TO `genuine.dll`, so the install must rename the
        // genuine library to exactly that: `genuine` plus the suffix `.dll`.
        let original = b"the genuine library's bytes";
        fs::write("genuine", original).expect("write");

        let arts = DLL_PROXY_SLOT
            .apply(&params(&[
                ("position", "genuine"),
                ("host-binary", "App.exe"),
                ("library", "staged.dll"),
                ("genuine", "genuine"),
                ("backup-suffix", ".dll"),
            ]))
            .expect_done("the fixture forwards to the backup's base name");
        assert_eq!(fs::read("genuine.dll").expect("read"), original);
        assert_eq!(fs::read("genuine").expect("read"), forwarding_pe());

        assert_eq!(
            DLL_PROXY_SLOT.verify(&arts).expect("verify"),
            pw::Verdict::Present,
            "a proxy that forwards to an existing backup is the ordinary installed shape"
        );

        DLL_PROXY_SLOT.revert(&arts).expect("revert");
        assert_eq!(fs::read("genuine").expect("read"), original);
        assert!(!std::path::Path::new("genuine.dll").exists());
        assert_eq!(
            DLL_PROXY_SLOT.verify(&arts).expect("verify"),
            pw::Verdict::Absent,
            "the genuine library back and the backup gone is a CLEAN REVERT, which two blind \
             stats misread as the catch-all"
        );
    });
}

// AND THE INSTALL REFUSES A PROXY THAT FORWARDS TO THE WRONG MODULE, before
// anything moves — which is what makes the round trip above meaningful.
#[test]
fn a_slot_install_refuses_a_proxy_that_forwards_elsewhere_and_moves_nothing() {
    in_scratch_dir(|| {
        fs::write("App.exe", forwarding_pe()).expect("write");
        fs::write("staged.dll", forwarding_pe()).expect("write");
        fs::write("version.dll", b"the genuine library").expect("write");

        // The fixture forwards to `genuine.dll`, and this install would rename
        // the genuine library to `version.dll.orig` — so the forwarder names a
        // module nothing will ever create.
        let e = DLL_PROXY_SLOT
            .apply(&params(&[
                ("position", "version.dll"),
                ("host-binary", "App.exe"),
                ("library", "staged.dll"),
                ("genuine", "version.dll"),
                ("backup-suffix", ".orig"),
            ]))
            .expect_error("a forwarder naming the wrong module must be refused");
        assert!(
            e.contains("forwards to module") && e.contains("rebuild it with --forward-to"),
            "the refusal must name both what it forwards to and what to rebuild with: {e}"
        );
        assert_eq!(
            fs::read("version.dll").expect("read"),
            b"the genuine library",
            "THE REFUSED INSTALL MOVED THE GENUINE LIBRARY. Every check runs before anything is \
             renamed, so a refused install leaves the host exactly as it was"
        );
        assert!(
            !std::path::Path::new("version.dll.orig").exists(),
            "the refused install created a backup"
        );
    });
}

#[test]
fn a_slot_revert_refuses_a_backup_that_does_not_hash_to_what_install_recorded() {
    in_scratch_dir(|| {
        fs::write("version.dll", b"the proxy").expect("write");
        fs::write("version.dll.orig", b"somebody swapped this").expect("write");

        let arts = vec![Artefact {
            kind: pw::Kind::Slot,
            locator: "version.dll".into(),
            previous: core_rs::dylib_proxy::encode_previous(
                "version.dll.orig",
                &core_rs::dylib_proxy::sha256_hex_of(b"what install actually saw"),
            ),
            previous_existed: true,
        }];
        let e = DLL_PROXY_SLOT.revert(&arts).expect_err("must refuse");
        assert!(e.contains("does not hash to what install recorded"), "{e}");
        assert_eq!(fs::read("version.dll").expect("read"), b"the proxy");
        assert!(std::path::Path::new("version.dll.orig").exists());
    });
}

#[test]
fn a_slot_revert_strands_rather_than_removing_a_proxy_it_cannot_replace() {
    in_scratch_dir(|| {
        fs::write("version.dll", b"the proxy").expect("write");
        let arts = vec![Artefact {
            kind: pw::Kind::Slot,
            locator: "version.dll".into(),
            previous: core_rs::dylib_proxy::encode_previous(
                "version.dll.orig",
                &core_rs::dylib_proxy::sha256_hex_of(b"gone"),
            ),
            previous_existed: true,
        }];
        let e = DLL_PROXY_SLOT.revert(&arts).expect_err("must refuse");
        assert!(
            e.contains(
                "stranding rather than destroying the proxy with nothing to restore it from"
            ),
            "{e}"
        );
        assert!(
            std::path::Path::new("version.dll").exists(),
            "the proxy was removed with nothing to put back, leaving the host program with \
             neither"
        );
    });
}

#[test]
fn a_slot_revert_refuses_a_backup_outside_the_locator() {
    in_scratch_dir(|| {
        fs::write("version.dll", b"the proxy").expect("write");
        fs::write("important.conf", b"somebody else's file").expect("write");

        let arts = vec![Artefact {
            kind: pw::Kind::Slot,
            locator: "version.dll".into(),
            previous: core_rs::dylib_proxy::encode_previous("important.conf", "deadbeef"),
            previous_existed: true,
        }];
        let e = DLL_PROXY_SLOT.revert(&arts).expect_err("must refuse");
        assert!(e.contains("is not this library's own backup"), "{e}");
        assert_eq!(
            fs::read("important.conf").expect("read"),
            b"somebody else's file"
        );
    });
}

// ── verify ──────────────────────────────────────────────────────────────────

#[test]
fn an_empty_descriptor_is_an_error_and_a_wrong_kind_is_refused() {
    assert!(DLL_PROXY.verify(&[]).is_err());
    assert!(DLL_PROXY_SLOT.verify(&[]).is_err());

    let slot_art = vec![Artefact {
        kind: pw::Kind::Slot,
        locator: r"C:\App\version.dll".into(),
        previous: "x\u{0}y".into(),
        previous_existed: true,
    }];
    assert!(DLL_PROXY.verify(&slot_art).is_err());
    assert!(DLL_PROXY.revert(&slot_art).is_err());

    let discrete_art = vec![Artefact {
        kind: pw::Kind::Discrete,
        locator: r"C:\App\version.dll".into(),
        previous: String::new(),
        previous_existed: false,
    }];
    assert!(DLL_PROXY_SLOT.verify(&discrete_art).is_err());
    assert!(DLL_PROXY_SLOT.revert(&discrete_art).is_err());
}

#[test]
fn a_backup_left_behind_without_a_proxy_verifies_as_unknown() {
    in_scratch_dir(|| {
        fs::write("version.dll.orig", b"the genuine library").expect("write");

        let arts = vec![Artefact {
            kind: pw::Kind::Slot,
            locator: "version.dll".into(),
            previous: core_rs::dylib_proxy::encode_previous(
                "version.dll.orig",
                &core_rs::dylib_proxy::sha256_hex_of(b"the genuine library"),
            ),
            previous_existed: true,
        }];
        assert_eq!(
            DLL_PROXY_SLOT.verify(&arts).expect("verify"),
            pw::Verdict::Unknown,
            "our backup on the host with no proxy is a half-reverted install; Absent would let a \
             ledger drop a row that still needs a revert"
        );
    });
}

#[test]
fn a_descriptor_half_on_disk_verifies_as_unknown() {
    in_scratch_dir(|| {
        fs::write("here.dll", b"a proxy").expect("write");
        let arts = vec![
            Artefact {
                kind: pw::Kind::Discrete,
                locator: "here.dll".into(),
                previous: String::new(),
                previous_existed: false,
            },
            Artefact {
                kind: pw::Kind::Discrete,
                locator: "gone.dll".into(),
                previous: String::new(),
                previous_existed: false,
            },
        ];
        assert_eq!(
            DLL_PROXY.verify(&arts).expect("verify"),
            pw::Verdict::Unknown
        );
    });
}

#[test]
fn each_key_declares_the_kind_its_apply_writes() {
    assert_eq!(DLL_PROXY.artefact_kind(), pw::Kind::Discrete);
    assert_eq!(DLL_PROXY_SLOT.artefact_kind(), pw::Kind::Slot);
}

// ── scan: a named gap, not an invented answer ──────────────────────────────

// THE TRIGGER ENUMERATION IS NOT PORTED, AND THE SCAN SAYS SO. The reference
// derives its directories from the services and scheduled tasks on the host,
// through Windows APIs this core does not carry — 1,666 lines in another
// package.
//
// A PARTIAL REBUILD WOULD BE WORSE THAN NONE: it would find fewer directories
// and report that as a complete answer, which is the one shape a scan must never
// have. An operator reading an empty hit list would take it for a clean host.
#[test]
fn the_scan_reports_its_gap_and_says_unknown_rather_than_clean() {
    for (family, key) in [
        (&DLL_PROXY as &dyn ExecFamily, "dll-proxy"),
        (&DLL_PROXY_SLOT as &dyn ExecFamily, "dll-proxy-slot"),
    ] {
        let e = family
            .scan()
            .expect_problem("the scan must report its gap rather than returning an empty list");
        assert!(
            e.contains("READ THIS AS UNKNOWN, NOT AS CLEAN"),
            "{key}: the gap must say how to read an empty answer, in the same words dllhunt \
             itself uses off Windows: {e}"
        );
        assert!(
            e.contains("not ported"),
            "{key}: the gap must say WHAT is missing, so nobody reads it as a host fact: {e}"
        );
        assert!(
            e.contains(key),
            "{key}: the gap must name the key it is about: {e}"
        );
        assert!(
            e.contains("marker reading is ported"),
            "{key}: the gap must say what DOES work, or an operator writes the whole verb off: \
             {e}"
        );
    }
}

// AND IT IS AN ERROR AND NOT AN EMPTY LIST, which is the distinction that
// matters: `persist scan` turns an error into a message the operator sees and an
// empty list into "no locators found".
#[test]
fn an_empty_hit_list_would_have_been_the_wrong_shape() {
    let swept = DLL_PROXY.scan();
    assert!(
        !swept.problems.is_empty(),
        "a sweep with no problems here would reach the console as `no locators found`, which \
         is a CLAIM about the host — and nothing was looked at"
    );
    assert!(
        swept.hits.is_empty(),
        "and it must claim no hits either: it did not look, so it found nothing and says so"
    );
}

// THE REPLACE CASE CAN ONLY MOVE ASIDE A LIBRARY IT FINDS EXACTLY WHERE THE
// PROXY IS ABOUT TO GO. Anything else and the proxy lands somewhere the genuine
// library never was, so the host program loads it and finds none of the symbols
// it resolved through the original.
//
// THIS TEST EXISTS BECAUSE A MUTATION SURVIVED WITHOUT IT: every other test here
// passes the same path as both `position` and `genuine`, so the check only bites
// when they differ and nothing made them differ.
#[test]
fn the_slot_install_refuses_a_genuine_library_that_is_not_at_the_position() {
    in_scratch_dir(|| {
        fs::write("App.exe", forwarding_pe()).expect("write");
        fs::write("staged.dll", forwarding_pe()).expect("write");
        // The genuine library is beside the position, not AT it — and it is
        // named so that genuine + suffix is `genuine.dll`, which is what the
        // fixture forwards to. Otherwise the LIBRARY check refuses first and
        // this test would be about the forwarder instead.
        fs::write("genuine", b"the genuine library").expect("write");

        let e = DLL_PROXY_SLOT
            .apply(&params(&[
                ("position", "version.dll"),
                ("host-binary", "App.exe"),
                ("library", "staged.dll"),
                ("genuine", "genuine"),
                ("backup-suffix", ".dll"),
            ]))
            .expect_error("a genuine library elsewhere must be refused");
        assert!(
            e.contains("is not at position"),
            "the refusal does not name the mismatch: {e}"
        );
        assert!(
            !std::path::Path::new("version.dll").exists(),
            "the refused install wrote the proxy at a position the genuine library never \
             occupied"
        );
        assert_eq!(
            fs::read("genuine").expect("read"),
            b"the genuine library",
            "the refused install moved the library it found elsewhere"
        );
        assert!(
            !std::path::Path::new("genuine.dll").exists(),
            "the refused install created a backup"
        );
    });
}

// AND `locate` ANSWERS THE SAME WAY, as an infeasible reason rather than an
// error — the same check, on the path an operator takes before committing.
#[test]
fn locate_reports_a_genuine_library_that_is_not_at_the_position() {
    in_scratch_dir(|| {
        fs::write("App.exe", forwarding_pe()).expect("write");
        fs::write("genuine", b"the genuine library").expect("write");

        let r = DLL_PROXY_SLOT
            .locate(&params(&[
                ("position", "version.dll"),
                ("host-binary", "App.exe"),
                ("genuine", "genuine"),
                ("backup-suffix", ".dll"),
            ]))
            .expect("locate must ANSWER, not error");
        assert!(!r.feasible);
        assert!(
            r.reason.contains("is not at position"),
            "the reason does not name the mismatch: {}",
            r.reason
        );
    });
}

/// A POSITION THAT CANNOT HOLD A FILE IS NOT "CREATABLE", which is what the
/// reference answers and what this used to get wrong.
///
/// THE DEFECT: `dir_creatable`'s doc said it "uses the create-and-remove probe
/// the rest of this core uses". It does not — it is `access(2)` plus a walk to
/// the nearest existing ancestor, whose own doc says "READ-ONLY: it never
/// creates anything". Claiming `locate` WRITES, when `locate`'s contract is
/// that it writes nothing, is a false claim in the dangerous direction:
/// somebody could avoid running it on a production host, or "fix" it.
///
/// AND THE REAL MECHANISM ANSWERED `true` IN TWO CASES THE REFERENCE ANSWERS
/// `false` — `windowsDirCreatable` stats first and returns false unless the
/// path exists and is a directory, "because a file can never hold another file
/// inside it, regardless of which account is asking". Both are reachable from
/// an ordinary typo in `position`, both are the direction the module's own
/// comment says must be avoided ("usable when it is not — the latter being the
/// direction that costs them an attempt"), and both were checkable on unix and
/// were not checked. Found by review 2026-11-30.
///
/// WHAT THIS CANNOT SETTLE, and the module says so too: whether `access(2)` and
/// `CreateFile(GENERIC_WRITE)` agree on a real ACL. That needs a Windows host.
#[test]
fn a_missing_directory_and_a_plain_file_are_not_creatable_positions() {
    let base = std::env::temp_dir().join(format!("rd-dircreat-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).expect("the fixture root");

    let missing = base.join("no/such/dir");
    assert!(
        !core_rs::dll_family::dir_creatable_for_test(&missing.to_string_lossy()),
        "a directory that does not exist answered creatable. The reference says false, \
         because nothing has been created there for `apply` to use either — and an operator \
         told a position is usable pays an attempt to find out otherwise"
    );

    let as_file = base.join("afile");
    std::fs::write(&as_file, b"x").expect("a plain file");
    assert!(
        !core_rs::dll_family::dir_creatable_for_test(&as_file.to_string_lossy()),
        "a plain FILE where a directory is expected answered creatable. A file can never hold \
         another file inside it, regardless of which account is asking"
    );

    // AND A REAL, WRITABLE DIRECTORY STILL DOES, or the stat would have turned
    // the probe into a blanket refusal.
    assert!(
        core_rs::dll_family::dir_creatable_for_test(&base.to_string_lossy()),
        "a directory this process just created answered NOT creatable, so the new stat is \
         refusing everything rather than refusing the two impossible shapes"
    );

    let _ = std::fs::remove_dir_all(&base);
}
