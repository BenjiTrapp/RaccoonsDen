//! `tunnel`'s host-dependent half, in a binary of its own.
//!
//! WHY A SEPARATE BINARY, and it is not tidiness: these tests MUTATE THE
//! PROCESS ENVIRONMENT. Cargo runs the tests inside one binary on several
//! threads, so two tests setting `HOME` race — and that is not a hypothesis.
//! `every_variable_in_the_path_tables_is_one_expand_knows` lived in
//! `tests/tunnel.rs` and set `HOME=/home/probe`; the moment `revert` began
//! reading the host, the neighbouring test failed with
//! `… not found at /home/probe/Library/…`, a path no part of it had asked for.
//! Measured 2026-11-28.
//!
//! AND THEY ARE ONE `#[test]`, for the same reason: two tests in THIS binary
//! would race each other just as happily. The phases run in order, in one
//! thread, and each says which host facts it forces.
//!
//! NORMATIVE: `core-rs/testdata/tunnel-vectors.json`, the same file the rest of
//! the port is held to.

use std::fs;

use serde_json::Value;

use core_rs::tunnel;

fn vectors() -> Value {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/tunnel-vectors.json");
    let raw = fs::read_to_string(p).unwrap_or_else(|e| {
        panic!(
            "reading {p}: {e}\nRefresh it with: \
             cp pkg/command/testdata/tunnel-vectors.json core-rs/testdata/tunnel-vectors.json"
        )
    });
    serde_json::from_str(&raw).expect("the tunnel vectors are JSON")
}

/// This host's user-data row from the file, unexpanded.
fn user_data_row(v: &Value) -> String {
    let here = if cfg!(windows) {
        "windows"
    } else if cfg!(target_os = "macos") {
        "darwin"
    } else {
        "linux"
    };
    v["user_data_dirs"]
        .as_array()
        .expect("user_data_dirs")
        .iter()
        .find(|r| r["goos"].as_str() == Some(here))
        .map(|r| {
            r["candidates"][0]
                .as_str()
                .expect("one candidate")
                .to_string()
        })
        .unwrap_or_else(|| panic!("the file carries no user-data row for {here}"))
}

fn expand_row(row: &str, home: &str) -> String {
    row.replace("$HOME", home).replace("%LOCALAPPDATA%", home)
}

fn force_home(dir: &str) {
    for k in ["HOME", "USERPROFILE", "LOCALAPPDATA"] {
        std::env::set_var(k, dir);
    }
}

#[test]
fn the_host_dependent_half_answers_as_the_reference_does() {
    phase_revert_reads_the_host_before_the_options();
    phase_every_variable_in_the_path_tables_is_one_expand_knows();
    phase_the_path_scan_wants_an_executable_not_a_name_that_exists();
    phase_home_joins_the_way_filepath_join_joins();
}

/// `$HOME` JOINS, IT IS NOT SUBSTITUTED — and no test here could see the
/// difference before, because every one of them SET a home.
///
/// `force_home` points HOME, USERPROFILE and LOCALAPPDATA at the same directory
/// and the Go side `t.Setenv`s a real TempDir, so neither suite ever drove HOME
/// ABSENT or HOME=`/`. Those are the two inputs where a string replace and
/// `filepath.Join` disagree.
///
/// MEASURED AGAINST GO 2026-12-08, with `os.Unsetenv("HOME")` and the real
/// `filepath.Join`:
///
///   HOME unset -> "Library/Application Support/Google/Chrome"   (RELATIVE)
///   HOME=/     -> "/Library/Application Support/Google/Chrome"  (one separator)
///
/// The reference discards `UserHomeDir`'s error (`home, _ :=`) and Join drops an
/// empty element, so with no home its path is CWD-relative. This core made it
/// ABSOLUTE — and on macOS `/Library/Application Support/Google/Chrome` is a
/// real system-wide location, so `tunnel status` could report a path where a Go
/// peer reports not found. Review B-I3.
fn phase_home_joins_the_way_filepath_join_joins() {
    const DARWIN_ROW: &str = "$HOME/Library/Application Support/Google/Chrome";
    const LINUX_ROW: &str = "$HOME/.config/google-chrome";

    // AND USERPROFILE IS SET TO SOMETHING WRONG THROUGHOUT, because the fallback
    // that read it could only ever invent a home the reference would not use:
    // `os.UserHomeDir` reads USERPROFILE only on windows, and no windows row
    // contains `$HOME`.
    std::env::set_var("USERPROFILE", "/userprofile-must-not-be-consulted");

    std::env::remove_var("HOME");
    let absent_darwin = tunnel::expand_for_test(DARWIN_ROW);
    let absent_linux = tunnel::expand_for_test(LINUX_ROW);
    assert_eq!(
        absent_darwin, "Library/Application Support/Google/Chrome",
        "with HOME unset the reference's path is CWD-RELATIVE, because filepath.Join drops an          empty element. An absolute /Library/... is a real system-wide location on macOS, so          this core would report a path where a Go peer reports not found"
    );
    assert_eq!(
        absent_linux, ".config/google-chrome",
        "the same on linux: Join drops the empty element and the path stays relative"
    );
    assert!(
        !absent_darwin.contains("userprofile-must-not-be-consulted"),
        "USERPROFILE was consulted for $HOME. The reference reads it only on windows, and no          windows row carries $HOME, so this can only invent a home Go would not have used: {absent_darwin}"
    );

    // HOME=/ IS THE OTHER END: Join Cleans, so one separator and not two.
    std::env::set_var("HOME", "/");
    assert_eq!(
        tunnel::expand_for_test(DARWIN_ROW),
        "/Library/Application Support/Google/Chrome",
        "filepath.Join Cleans, so HOME=/ gives ONE separator. A replace gives //Library/...,          which is a different string in every message and every comparison"
    );

    // An ordinary home still behaves, so the fix is not a special case that
    // broke the common one.
    std::env::set_var("HOME", "/home/probe");
    assert_eq!(
        tunnel::expand_for_test(LINUX_ROW),
        "/home/probe/.config/google-chrome",
        "an ordinary home must still expand plainly"
    );
}

/// THE PATH SCAN ASKS FOR AN EXECUTABLE, which is what `exec.LookPath` asks.
///
/// THE DEFECT THIS PINS: the scan used `Path::exists()`. MEASURED against Go
/// 2026-11-30 — a DIRECTORY named `chromium` on `PATH`: LookPath says not found;
/// a mode-0644 FILE named `chromium`: not found; mode 0755: found. So a
/// directory or an unrunnable file anywhere on `PATH` made this core report it
/// as Chrome's path, and `tunnel status` named a binary that cannot be run while
/// a Go peer on the same host said not found. Found by review 2026-11-28.
///
/// THE RULE AND NOT THE SEARCH, because on darwin `find_chrome` tries the app
/// bundles BEFORE `$PATH`: on this very Mac a PATH-level assertion answered with
/// `/Applications/Google Chrome.app/...` and measured nothing. The rule is what
/// the port got wrong, so the rule is what this asks about — and it gives the
/// same answer on every unix.
#[cfg(unix)]
fn phase_the_path_scan_wants_an_executable_not_a_name_that_exists() {
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;

    let base = concat!(env!("CARGO_MANIFEST_DIR"), "/target/tunnel-path-scan");
    fs::remove_dir_all(base).ok();
    fs::create_dir_all(base).expect("the scan fixture");

    let as_dir = format!("{base}/chromium-dir");
    fs::create_dir_all(&as_dir).expect("a directory");
    assert!(
        !tunnel::is_executable_file_for_test(Path::new(&as_dir)),
        "a DIRECTORY was accepted as an executable; exec.LookPath rejects directories, so \
         `tunnel status` would name a path that cannot be run"
    );

    for (mode, want) in [
        (0o644, false),
        (0o600, false),
        (0o755, true),
        (0o711, true),
        (0o100, true),
    ] {
        let f = format!("{base}/f{mode:o}");
        fs::write(&f, "#!/bin/sh\n").expect("a file");
        fs::set_permissions(&f, fs::Permissions::from_mode(mode)).expect("the mode");
        assert_eq!(
            tunnel::is_executable_file_for_test(Path::new(&f)),
            want,
            "mode {mode:o}: exec.LookPath wants any of the three execute bits, and this \
             answered the other way"
        );
    }

    assert!(
        !tunnel::is_executable_file_for_test(Path::new(&format!("{base}/not-there"))),
        "a path that does not exist was accepted"
    );

    fs::remove_dir_all(base).ok();
}

/// Off unix there are no mode bits to ask about, so there is nothing to pin.
#[cfg(not(unix))]
fn phase_the_path_scan_wants_an_executable_not_a_name_that_exists() {}

/// REVERT READS THE HOST BEFORE IT READS THE OPTIONS.
///
/// THE DEFECT THIS PINS: this port was written to `deploy`'s shape — parse
/// everything, then refuse the work — and the module doc stated that as a single
/// rule for the module, with a sound reason attached. The reference does it the
/// other way round for `revert`: Chrome's user data is found FIRST. So
/// `revert colour=blue` on a host without Chrome answers about the user data
/// and never mentions the typo, while this core answered `unknown option
/// "colour"`. Two peers, the same line, the same host, different answers. A
/// good reason is not a measurement. Found by review 2026-11-28.
///
/// THE HOST IS FORCED, not observed: `HOME` points at a directory that does not
/// exist, so the answer is the same on every machine and this measures the code
/// rather than whether the developer has Chrome installed.
fn phase_revert_reads_the_host_before_the_options() {
    let v = vectors();
    let row = user_data_row(&v);
    let steps: Vec<&str> = v["verb_order"]
        .as_array()
        .expect("verb_order")
        .iter()
        .find(|r| r["verb"].as_str() == Some("revert"))
        .map(|r| {
            r["steps"]
                .as_array()
                .expect("steps")
                .iter()
                .filter_map(|x| x.as_str())
                .collect()
        })
        .expect("revert has an order row");
    assert_eq!(
        steps,
        vec!["find_user_data_dir", "parse_options", "chrome_work"],
        "the reference's order for `revert` changed; this phase drives the old one"
    );

    let absent = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/target/no-such-home-for-tunnel"
    );
    force_home(absent);
    let want = format!(
        "{}{}",
        v["constants"]["user_data_dir_error_prefix"]
            .as_str()
            .expect("user_data_dir_error_prefix"),
        v["constants"]["user_data_not_found"]
            .as_str()
            .expect("user_data_not_found")
            .replace("<path>", &expand_row(&row, absent))
    );

    // EVERY ONE OF THESE CARRIES A SECOND FAULT, and the host fault must win
    // each time, or the order is not the reference's.
    for line in [
        "revert",
        "revert colour=blue",
        "revert seed=0aZ",
        "revert profile",
    ] {
        let e = tunnel::verb(line).expect_err("there is no user data directory");
        assert_eq!(
            e, want,
            "tunnel {line:?} answered {e:?}. If the OPTION fault won, this core parses before \
             the host read and a Go peer would answer differently for the same line"
        );
    }

    // AND WITH THE DIRECTORY PRESENT the options ARE parsed: the host read is
    // first, not instead.
    let present = concat!(env!("CARGO_MANIFEST_DIR"), "/target/tunnel-host-home");
    let dir = expand_row(&row, present);
    fs::create_dir_all(&dir).expect("building a user data dir");
    force_home(present);

    let e = tunnel::verb("revert colour=blue").expect_err("the option is still bad");
    assert_eq!(
        e, "unknown option \"colour\"",
        "with the directory present the options must be parsed; got {e:?}"
    );

    // AND THEN THE WORK IS REFUSED BY NAME, which is the line `tests/tunnel.rs`
    // could not drive without depending on this machine.
    let e = tunnel::verb("revert profile=Work backupext=.bak")
        .expect_err("the Chrome work is not carried here");
    assert_eq!(
        e,
        format!("tunnel revert: {}", tunnel::REVERT_NOT_CARRIED),
        "with a legal line and a real user data directory, `revert` must refuse the WORK"
    );
    assert_eq!(
        tunnel::REVERT_NOT_CARRIED,
        v["constants"]["revert_not_carried"].as_str().unwrap(),
        "and the sentence is the reference's, byte for byte — REVERT'S OWN sentence. One shared \
         with `deploy` told an operator that `revert` installs an Isolated Web App"
    );

    fs::remove_dir_all(present).ok();
}

/// EVERY VARIABLE IN BOTH PATH TABLES IS ONE `expand` KNOWS.
///
/// THE DEFECT THIS PINS: `expand` substituted `$HOME` and `%LOCALAPPDATA%` and
/// nothing else, so `%PROGRAMFILES%` and `%PROGRAMFILES(X86)%` — two of the
/// three Windows Chrome candidates — could never match a path. `tunnel status`
/// on a Windows host reported `Chrome: not found` with Chrome installed where
/// Chrome installs itself, and `status` is the one verb this core answers.
///
/// `every_platforms_path_table_matches_the_reference` was green throughout,
/// because it compares the table's TEXT. A guard that looks like it covers the
/// behaviour and does not is this tree's named defect class; this is the one
/// that covers it.
fn phase_every_variable_in_the_path_tables_is_one_expand_knows() {
    // Set them all, so a row that expands correctly leaves no marker behind and
    // a row that does not is visible.
    for (k, v) in [
        ("HOME", "/home/probe"),
        ("LOCALAPPDATA", r"C:\Users\probe\AppData\Local"),
        ("PROGRAMFILES", r"C:\Program Files"),
        ("PROGRAMFILES(X86)", r"C:\Program Files (x86)"),
    ] {
        std::env::set_var(k, v);
    }

    let rows: Vec<&str> = tunnel::DARWIN_CHROME
        .iter()
        .chain(tunnel::PATH_CHROME.iter())
        .chain(tunnel::WINDOWS_CHROME.iter())
        .copied()
        .chain(tunnel::USER_DATA_DIRS.iter().map(|(_, p)| *p))
        .collect();

    for row in rows {
        let out = tunnel::expand_for_test(row);
        assert!(
            !out.contains('%'),
            "{row:?} expands to {out:?}, which still carries a %VARIABLE% — the path can then \
             never match and `tunnel status` reports Chrome as absent on a host that has it"
        );
        assert!(
            !out.contains('$'),
            "{row:?} expands to {out:?}, which still carries a $VARIABLE"
        );
    }

    // AND THE LONGER NAME WINS: replacing %PROGRAMFILES% first would leave
    // `(x86)%` behind in the other row, which the loop above would catch — this
    // names the trap so the next reader does not reorder them.
    let x86 = tunnel::expand_for_test(r"%PROGRAMFILES(X86)%\x");
    assert!(
        x86.starts_with(r"C:\Program Files (x86)"),
        "%PROGRAMFILES(X86)% expanded to {x86:?}: the longer name must be replaced first"
    );

    // AN UNSET WINDOWS VARIABLE DROPS ITS SEPARATOR, as `filepath.Join` does.
    //
    // Review B-M14, and it is the same defect B-I3 fixed for `$HOME` in the
    // three rows that fix did not touch. Go builds these as
    // `filepath.Join(os.Getenv("PROGRAMFILES"), "Google", …)` and Join DROPS an
    // empty element — so with the variable unset the reference's candidate is
    // RELATIVE while a plain replace leaves the backslash and makes it
    // ROOT-RELATIVE. On Windows `\Google\Chrome\Application\chrome.exe`
    // names a real location on the current drive, so one peer would report
    // Chrome present where the other reports it absent.
    //
    // WINDOWS BEHAVIOUR IS UNVERIFIED — no host is reachable — so what is
    // driven here is the STRING RULE, which is pure and the same everywhere.
    for k in ["PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA"] {
        std::env::remove_var(k);
    }
    for (row, want) in [
        (
            r"%PROGRAMFILES%\Google\Chrome\Application\chrome.exe",
            r"Google\Chrome\Application\chrome.exe",
        ),
        (
            r"%PROGRAMFILES(X86)%\Google\Chrome\Application\chrome.exe",
            r"Google\Chrome\Application\chrome.exe",
        ),
        (
            r"%LOCALAPPDATA%\Google\Chrome\User Data",
            r"Google\Chrome\User Data",
        ),
    ] {
        let got = tunnel::expand_for_test(row);
        assert_eq!(
            got, want,
            "with the variable unset, {row:?} expands to {got:?} and filepath.Join gives \
             {want:?}. A leading separator makes the candidate root-relative, which is a path \
             that exists on a Windows host — so this core would answer about Chrome where a Go \
             peer answers about nothing"
        );
    }
    // AND THE SET CASE IS UNCHANGED, so the rule above is not a blanket strip.
    std::env::set_var("PROGRAMFILES", r"C:\Program Files");
    assert_eq!(
        tunnel::expand_for_test(r"%PROGRAMFILES%\Google\chrome.exe"),
        r"C:\Program Files\Google\chrome.exe"
    );
}
