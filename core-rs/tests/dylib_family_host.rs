//! The dylib family's SCAN, in a binary of its own.
//!
//! WHY A SEPARATE BINARY, and it is not tidiness: these tests MUTATE `$HOME`,
//! and the dylib scan READS it. Cargo runs the tests inside one binary on
//! several threads, so a test that sets `$HOME` and a test that reads it race —
//! and that is not a hypothesis. The 2026-11-28 ledger entry records exactly
//! this for `tests/tunnel.rs` and closed it by moving the env-mutating tests
//! into `tests/tunnel_host.rs`. THAT RULING WAS NOT APPLIED HERE, and review
//! C-I6 found the gap: the scan test took no lock at all while its sibling took
//! one with a comment naming the hazard — "a test that forgot would read the
//! developer's own LaunchAgents."
//!
//! AND THE NAME WAS FALSE ON THIS HOST. `the_scan_answers_on_a_host_with_no
//! _launchd_directories` ran against the developer's real directories:
//! MEASURED 2026-12-08 on Hackepeter-2.local, 28 plists across
//! `~/Library/LaunchAgents` (4), `/Library/LaunchAgents` (15) and
//! `/Library/LaunchDaemons` (9). So the one shape it was written for — a host
//! with NONE, which is every Linux host and the shape the lab runs in — was the
//! one shape it never drove. It points `$HOME` at an empty scratch tree now, and
//! that is only safe because this binary owns the variable.
//!
//! ONE `#[test]` CALLING PHASES, as `tunnel_host.rs` does: separate `#[test]`s
//! in one binary would race each other just as surely.

use std::fs;

use core_rs::dylib_family::DYLIB_PROXY;
use core_rs::persist_apply::ExecFamily;
use core_rs::persistwire as pw;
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

fn marked_proxy() -> Vec<u8> {
    let v = vectors("persist-launchd-vectors.json");
    let row = v["markers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "marked")
        .expect("the marked fixture");
    unhex(row["hex"].as_str().unwrap())
}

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

#[test]
fn the_scan_answers_as_the_reference_does_with_home_under_this_binarys_control() {
    phase_the_sibling_binary_mutates_no_environment();
    phase_the_scan_answers_on_a_host_with_no_launchd_directories();
    phase_a_marked_library_beside_a_launchd_program_is_a_scan_hit();
}

/// THE SIBLING BINARY MUTATES NOTHING, which is the property this split exists
/// for and the only half of it a test can check.
///
/// A RACE CANNOT BE PLANTED RELIABLY — it is timing — so what is pinned is the
/// structure instead: `tests/dylib_family.rs` runs its tests on several threads
/// and the dylib scan READS `$HOME`, so one `set_var` anywhere in that file puts
/// the race back. The 2026-11-28 ruling for `tunnel` says where such a test
/// belongs, and C-I6 found that the ruling had not been applied here.
///
/// A TOKEN SEARCH AND NOT A PROSE ONE, so no normalisation is needed: these are
/// identifiers, not sentences. (The prose guards in this tree have twice fired
/// on correct text because a formatter wrapped a line or a module shouted a
/// word.)
fn phase_the_sibling_binary_mutates_no_environment() {
    let sibling = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/dylib_family.rs");
    let src = std::fs::read_to_string(sibling).expect("reading the sibling binary");
    for forbidden in ["set_var", "remove_var"] {
        assert!(
            !src.contains(forbidden),
            "tests/dylib_family.rs calls `{forbidden}`. Its tests run on several threads and \
             the dylib scan reads $HOME, so this puts back the cross-test race the 2026-11-28 \
             ruling closed for `tunnel` by giving the env-mutating tests their own binary — \
             which is this one. Move the test here instead of taking a lock: a lock only works \
             if every reader takes it, and the reader that forgot is how C-I6 was found."
        );
    }
}

// THE SCAN ANSWERS RATHER THAN FAILING, whatever this host carries.
//
// THE OLD NAME WAS `..._on_a_host_with_no_launchd_directories` AND IT WAS FALSE
// HERE. `dylib_proxy`'s directory list pushes `$HOME/Library/LaunchAgents` only
// when `$HOME` is set, and then pushes `/Library/LaunchAgents` and
// `/Library/LaunchDaemons` UNCONDITIONALLY — both system-wide, neither movable
// by a test. MEASURED 2026-12-08 on Hackepeter-2.local: 4, 15 and 9 plists, so
// 28 in total. The shape the name promised — none at all, which is every Linux
// host and the shape the lab runs in — is unreachable on a Mac.
//
// SO THE NAME SAYS WHAT THE BODY CHECKS: that the scan ANSWERS. Problems are
// named, hits are marked and are dylibs, and the list is sorted, on whatever
// this host happens to have. Both halves are checked whether or not there were
// problems, which is why it can see the defect it was written for: the family's
// scan dropped its problems whenever it had any hit at all, so an operator whose
// `/Library/LaunchDaemons` was unreadable read a partial sweep as complete.
//
// AND THE ONE THIRD A TEST CAN CONTROL IS DRIVEN: with `$HOME` unset the home
// directory is skipped entirely, which is asserted below. Review C-I6.
fn phase_the_scan_answers_on_a_host_with_no_launchd_directories() {
    // BOTH HALVES, AND THE HITS ARE CHECKED WHETHER OR NOT THERE WERE PROBLEMS.
    // This used to `match` on one outcome or the other, which is why it could
    // not see the defect: the family's scan dropped its problems whenever it had
    // any hit at all, so an operator whose /Library/LaunchDaemons was unreadable
    // read a partial sweep as complete.
    // $HOME UNSET: the home LaunchAgents directory is not even in the list, so
    // whatever comes back is the system directories alone. This binary owns the
    // variable, which is the whole reason it exists.
    let saved = std::env::var("HOME").ok();
    std::env::remove_var("HOME");
    let without_home = DYLIB_PROXY.scan();
    match &saved {
        Some(v) => std::env::set_var("HOME", v),
        None => std::env::remove_var("HOME"),
    }
    for p in &without_home.problems {
        assert!(
            !p.contains("/Library/LaunchAgents") || p.starts_with("dylib-proxy scan: /Library/"),
            "with $HOME unset the only LaunchAgents directory in the sweep must be the \
             system-wide one; a problem naming a home-derived path means the list was built \
             from a home that is not there: {p}"
        );
    }

    let swept = DYLIB_PROXY.scan();
    for p in &swept.problems {
        assert!(
            p.starts_with("dylib-proxy scan: "),
            "a scan problem must name itself: {p}"
        );
    }
    // The two bare blocks that used to wrap this are gone (review C-M8): they
    // were left by the refactor that moved these phases into their own binary
    // and scoped nothing.
    let hits = swept.hits;
    for h in &hits {
        assert!(
            !h.marker.is_empty(),
            "AN UNMARKED DYLIB IS NOT A HIT: a directory beside a launchd program holds dozens \
             of legitimate libraries, and a dylib's mere presence is not a place this family \
             would install. Got {h:?}"
        );
        assert!(
            h.locator.ends_with(".dylib"),
            "a hit that is not a dylib: {h:?}"
        );
    }
    // SORTED, because it is reported to an operator.
    let mut sorted: Vec<&String> = hits.iter().map(|h| &h.locator).collect();
    let original = sorted.clone();
    sorted.sort();
    assert_eq!(original, sorted, "the hits must be sorted");
}
// AND A MARKED LIBRARY IN A DIRECTORY A PLIST POINTS AT *IS* ONE — the two
// phases driven together, with $HOME pointed at a scratch tree.
//
// $HOME IS PROCESS-WIDE, so this takes the same lock the Linux families' tests
// take; a test that forgot would read the developer's own LaunchAgents.
fn phase_a_marked_library_beside_a_launchd_program_is_a_scan_hit() {
    use std::sync::Mutex;
    static HOME_LOCK: Mutex<()> = Mutex::new(());
    let guard = HOME_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let dir = tempfile::tempdir().expect("scratch");
    let agents = dir.path().join("Library/LaunchAgents");
    let progdir = dir.path().join("Programs");
    fs::create_dir_all(&agents).expect("mkdir");
    fs::create_dir_all(&progdir).expect("mkdir");

    fs::write(
        agents.join("com.example.plist"),
        format!(
            "<?xml version=\"1.0\"?>\n<plist version=\"1.0\">\n<dict>\n\
             \t<key>Program</key>\n\t<string>{}/helper</string>\n</dict>\n</plist>\n",
            progdir.to_string_lossy()
        ),
    )
    .expect("write");
    fs::write(progdir.join("ours.dylib"), marked_proxy()).expect("write");
    fs::write(progdir.join("theirs.dylib"), stub_proxy()).expect("write");
    fs::write(progdir.join("notes.txt"), b"x").expect("write");
    // A TRUNCATED LIBRARY, which is what an interrupted copy leaves behind and
    // is precisely the half-installed state a scan exists to find. It pins both
    // K4 and M-P1: `marker_of` used to swallow an unreadable section and answer
    // "no marker", and an unmarked dylib is deliberately NOT a hit — so this
    // file was neither a hit nor a problem and VANISHED from the sweep.
    fs::write(progdir.join("cut.dylib"), b"\xcf\xfa\xed\xfe").expect("write");

    let old = std::env::var_os("HOME");
    // SAFETY: the lock above is what makes this single-threaded.
    std::env::set_var("HOME", dir.path());
    let hits = DYLIB_PROXY.scan();
    match old {
        Some(v) => std::env::set_var("HOME", v),
        None => std::env::remove_var("HOME"),
    }
    drop(guard);

    // THE HITS, WHETHER OR NOT THERE WERE PROBLEMS. This read
    // `.expect("the scan must answer")` on a Result and passed only BECAUSE of
    // the defect: the family's scan discarded its problems whenever it had any
    // hit, so a sweep that could not read one of the system LaunchDaemons
    // directories looked clean. On this host it cannot read them, so the old
    // shape would now fail — which is the defect showing itself in a test.
    let problems = hits.problems.clone();
    let hits = hits.hits;
    let ours: Vec<&pw::ScanHit> = hits
        .iter()
        .filter(|h| h.locator.ends_with("ours.dylib"))
        .collect();
    assert_eq!(
        ours.len(),
        1,
        "the marked library beside the launchd program was not found: {hits:?}"
    );
    assert_eq!(ours[0].marker, "0123456789abcdef");

    // THE TRUNCATED ONE IS A PROBLEM AND NOT A HIT, and above all NOT SILENCE.
    assert!(
        !hits.iter().any(|h| h.locator.ends_with("cut.dylib")),
        "a library this probe could not read is not a hit: {hits:?}"
    );
    assert!(
        problems.iter().any(|p| p.contains("cut.dylib")),
        "THE TRUNCATED LIBRARY DISAPPEARED. It is neither in the hits nor in the problems, \
         which is the shape K4 was about: \"could not read\" became \"nothing there\", and \
         an unmarked dylib is not a hit — so the sweep reported a host as clean while a \
         half-installed proxy of ours sat in it. Problems were: {problems:?}"
    );
    assert!(
        !problems.iter().any(|p| p.contains("No such file")),
        "AND THE KIND, NOT THE TEXT (M-P1): a problem naming `No such file` here means the \
         scan is still matching on `io::Error`'s Display — which comes from the C library's \
         strerror and is not the question Go asks (`os.IsNotExist`). Problems: {problems:?}"
    );
    // And whatever it could not read is reported rather than swallowed.
    for p in &problems {
        assert!(
            p.starts_with("dylib-proxy scan: "),
            "a scan problem must name itself: {p}"
        );
    }
    assert!(
        !hits.iter().any(|h| h.locator.ends_with("theirs.dylib")),
        "AN UNMARKED DYLIB IS NOT A HIT — the opposite of the systemd-unit and shell-profile \
         families, because a directory beside a launchd program holds dozens of legitimate \
         libraries: {hits:?}"
    );
    assert!(
        !hits.iter().any(|h| h.locator.ends_with("notes.txt")),
        "a non-library file was reported: {hits:?}"
    );
}
