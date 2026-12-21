#![cfg(unix)]
// The Linux families' PERMISSION BITS, in a binary of their own because the
// test has to move the process umask.
//
// WHY UNIX ONLY, AND WHY THAT IS NOT SKIPPING WINDOWS COVERAGE: `umask(2)` and
// the Unix mode bits are what this file exists to assert, and neither exists
// on Windows; the Linux families are not registered there either, so their
// Windows-side stand-ins carry the coverage. Compiling this binary empty is
// what lets `cargo test --no-run` for `x86_64-pc-windows-gnu` stay green rather
// than failing on `std::os::unix` before any test can run.
//
// WHY A SEPARATE BINARY. `umask(2)` is per-PROCESS, like `$HOME`, and cargo
// runs the tests of one binary on several threads. A umask of 0 inside
// `tests/persist_linux_families.rs` would silently change the mode of every
// file every other test in that binary created while it was set. The ledger's
// 2026-11-28 ruling put env-mutating tests in their own binary for exactly this
// reason, and review C-I6 found the one place that ruling had not been applied:
// a lock only works if every reader takes it, and nothing can make an unrelated
// `File::create` take a umask lock. So the global is isolated by PROCESS, which
// is the only boundary that holds.
//
// WHY UMASK 0 AT ALL. Both numbers are REQUESTS. Under the usual 022 a 0755
// request and a 0777 request land on the same bits, so the assertion below
// could not fail — which is exactly how the divergence this file pins stayed
// invisible. MEASURED on Hackepeter-2.local (darwin/arm64) 2026-12-08 with two
// probe programs under `umask 0`:
//
//     Go   os.MkdirAll(dir, 0755)   -> 0755
//     Rust std::fs::create_dir_all  -> 0777
//
// `std::fs::create_dir_all` asks for `0o777` and offers no way to say
// otherwise, so a Rust peer created the systemd unit DIRECTORY world-writable
// where a Go peer did not: anyone on the box could replace the unit that runs
// our payload, and the mode itself is a difference a defender can see between
// two implants that claim to be the same tool. `persist_apply.rs` already calls
// a container and a `User=` systemd unit ordinary environments, and
// `UMask=0000` is a real unit setting, so this is not a contrived host.
//
// ONE #[test] WITH PHASES, not three tests: separate `#[test]`s in one binary
// would race each other over the same umask just as surely as they would race
// a sibling file.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;

use core_rs::persist_apply::ExecFamily;
use core_rs::persist_linux::{
    PROFILE_FILE_MODE, SHELL_PROFILE, SYSTEMD_UNIT, UNIT_DIR_MODE, UNIT_FILE_MODE,
};

/// Set the process umask to 0 and restore it when the guard drops.
struct NoUmask(u32);

impl NoUmask {
    fn set() -> Self {
        // SAFETY: a FFI call with no pointers. The isolation that makes it safe
        // for the rest of the suite is the separate test binary; see the header.
        let old = unsafe { libc::umask(0) };
        NoUmask(old as u32)
    }
}

impl Drop for NoUmask {
    fn drop(&mut self) {
        unsafe { libc::umask(self.0 as libc::mode_t) };
    }
}

fn mode_of(p: &std::path::Path) -> u32 {
    fs::metadata(p)
        .unwrap_or_else(|e| panic!("stat {}: {e}", p.display()))
        .permissions()
        .mode()
        & 0o7777
}

#[test]
fn the_two_linux_families_write_exactly_the_modes_the_vectors_name() {
    let _umask = NoUmask::set();
    let home = tempfile::tempdir().expect("a scratch home");
    // SAFETY: this binary has one test; see the header on why the isolation is
    // the process and not a lock.
    let old_home = std::env::var_os("HOME");
    std::env::set_var("HOME", home.path());

    // ── the systemd unit: the file AND the directory ────────────────────────
    let mut p = BTreeMap::new();
    p.insert("name".to_string(), "modesvc".to_string());
    p.insert("scope".to_string(), "user".to_string());
    p.insert("payload".to_string(), "/bin/true".to_string());
    let applied = SYSTEMD_UNIT.apply(&p);
    let unit = home.path().join(".config/systemd/user/modesvc.service");
    assert!(
        unit.exists(),
        "the unit file is not on disk, so there is nothing to stat: {applied:?}"
    );
    assert_eq!(
        mode_of(&unit),
        UNIT_FILE_MODE,
        "the unit file is {:04o}, want {UNIT_FILE_MODE:04o}",
        mode_of(&unit)
    );
    let dir = unit.parent().expect("the unit has a parent");
    assert_eq!(
        mode_of(dir),
        UNIT_DIR_MODE,
        "the unit DIRECTORY is {:04o}, want {UNIT_DIR_MODE:04o}. \
         std::fs::create_dir_all asks for 0o777 and the Go reference asks for 0755; under umask \
         0 the two land on different bits and a world-writable directory holding the unit that \
         runs our payload is a privilege-escalation hole a Go peer does not open",
        mode_of(dir)
    );

    // ── the shell profile, when this family CREATES it ──────────────────────
    let mut sp = BTreeMap::new();
    sp.insert("profile".to_string(), "bashrc".to_string());
    sp.insert("payload".to_string(), "/bin/true".to_string());
    let applied = SHELL_PROFILE.apply(&sp);
    let rc = home.path().join(".bashrc");
    assert!(rc.exists(), "the shell profile is not on disk: {applied:?}");
    assert_eq!(
        mode_of(&rc),
        PROFILE_FILE_MODE,
        "a profile this family created is {:04o}, want {PROFILE_FILE_MODE:04o}",
        mode_of(&rc)
    );

    // AND AN EXISTING FILE KEEPS ITS OWN BITS, on both sides: Go's
    // os.WriteFile perm argument and this crate's write_mode both apply only on
    // create, which is the common case for a dotfile the operator already has.
    let zsh = home.path().join(".zshrc");
    fs::write(&zsh, "# the operator's own\n").expect("write");
    fs::set_permissions(&zsh, fs::Permissions::from_mode(0o600)).expect("chmod");
    let mut zp = BTreeMap::new();
    zp.insert("profile".to_string(), "zshrc".to_string());
    zp.insert("payload".to_string(), "/bin/true".to_string());
    SHELL_PROFILE.apply(&zp);
    assert_eq!(
        mode_of(&zsh),
        0o600,
        "appending to an EXISTING profile changed its mode to {:04o}; the operator's own 0600 \
         dotfile becoming 0644 is a visible edit nobody asked for",
        mode_of(&zsh)
    );

    match old_home {
        Some(v) => std::env::set_var("HOME", v),
        None => std::env::remove_var("HOME"),
    }
}
