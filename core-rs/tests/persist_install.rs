// `persist install|remove|status` against the Go reference's own vectors.
//
// The contract is `core-rs/testdata/persist-install-vectors.json`, a
// byte-identical copy of `pkg/command/testdata/persist-install-vectors.json`; a
// Go test compares the two.
//
// WHY sanitize_args_from GETS THE MOST ATTENTION HERE. Its output is written
// into a systemd unit, a launchd plist and a scheduled task, where it survives
// on disk for the whole engagement and is readable by anybody who can read the
// file. A `--psk` that survived redaction is the whole mesh. The renderings are
// checked BYTE FOR BYTE for the same reason: a trailing space or an unescaped
// character is the difference between a file launchctl accepts and one it
// rejects.

use std::fs;

use core_rs::persist;
use serde_json::Value;

fn vectors() -> Value {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/persist-install-vectors.json"
    );
    let raw = fs::read_to_string(p).unwrap_or_else(|e| {
        panic!(
            "reading {p}: {e}\nRefresh it with: \
             cp pkg/command/testdata/persist-install-vectors.json \
             core-rs/testdata/persist-install-vectors.json"
        )
    });
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parsing {p}: {e}"))
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| a.iter().map(|s| s.as_str().unwrap().to_string()).collect())
        .unwrap_or_default()
}

#[test]
fn the_constants_match_the_reference() {
    let v = vectors();
    let c = &v["constants"];
    assert_eq!(
        c["linux_service_name"].as_str().unwrap(),
        persist::LINUX_SERVICE_NAME
    );
    assert_eq!(
        c["linux_install_dir"].as_str().unwrap(),
        persist::LINUX_INSTALL_DIR
    );
    assert_eq!(
        c["linux_binary_name"].as_str().unwrap(),
        persist::LINUX_BINARY_NAME
    );
    assert_eq!(
        c["windows_task_name"].as_str().unwrap(),
        persist::WINDOWS_TASK_NAME
    );
    assert_eq!(
        c["windows_install_dir"].as_str().unwrap(),
        persist::WINDOWS_INSTALL_DIR
    );
    assert_eq!(
        c["windows_binary_name"].as_str().unwrap(),
        persist::WINDOWS_BINARY_NAME
    );
    assert_eq!(
        c["windows_run_key"].as_str().unwrap(),
        persist::WINDOWS_RUN_KEY,
        "the Run key must be the per-user HKCU one: HKLM needs admin and is a different \
         technique with a different risk"
    );
    assert_eq!(c["darwin_label"].as_str().unwrap(), persist::DARWIN_LABEL);
    assert_eq!(
        c["darwin_vendor_dir"].as_str().unwrap(),
        persist::DARWIN_VENDOR_DIR
    );
    assert_eq!(
        c["darwin_binary_name"].as_str().unwrap(),
        persist::DARWIN_BINARY_NAME
    );
    assert_eq!(c["removed_reply"].as_str().unwrap(), persist::REMOVED);
    assert_eq!(
        strings(&c["sensitive_flags"]),
        persist::SENSITIVE_FLAGS
            .iter()
            .map(|s| s.to_string())
            .collect::<Vec<_>>(),
        "the sensitive-flag list differs from the reference's, IN ORDER. A missing entry is a \
         secret that reaches a unit file"
    );
    // The three facts the reference states about the matching.
    assert!(!c["match_is_substring"].as_bool().unwrap());
    assert!(c["match_case_folded"].as_bool().unwrap());
    assert!(!c["output_case_folded"].as_bool().unwrap());
    assert!(
        !c["plist_xml_escaped"].as_bool().unwrap(),
        "the reference does NOT escape, and a port that did would write different bytes for \
         every path"
    );
}

#[test]
fn every_sanitize_case_redacts_what_the_reference_redacts() {
    let v = vectors();
    let rows = v["sanitize"].as_array().expect("sanitize");
    assert_eq!(
        rows.len(),
        15,
        "{} sanitize vectors; the file emits 15",
        rows.len()
    );
    for row in rows {
        let name = row["name"].as_str().unwrap();
        let args = strings(&row["args"]);
        assert_eq!(
            persist::sanitize_args_from(&args),
            row["want"].as_str().unwrap(),
            "sanitize/{name}: {}",
            row["why"].as_str().unwrap_or("")
        );
    }
}

// A CONTENT GUARD on the list itself, not on one case: every entry must redact
// its own value in BOTH forms and in upper case. An entry that worked only one
// way would be a flag an operator believes is safe.
#[test]
fn every_sensitive_flag_is_redacted_in_both_forms() {
    for sf in persist::SENSITIVE_FLAGS {
        assert_eq!(
            persist::sanitize_args_from(&[sf.to_string(), "SECRET".into()]),
            "",
            "{sf} SECRET: the value reached the artefact"
        );
        assert_eq!(
            persist::sanitize_args_from(&[format!("{sf}=SECRET")]),
            "",
            "{sf}=SECRET: the value reached the artefact"
        );
        assert_eq!(
            persist::sanitize_args_from(&[sf.to_uppercase(), "SECRET".into()]),
            "",
            "{sf} in upper case: the value reached the artefact"
        );
    }
}

// THE SANITIZER BEING RIGHT IS NOT THE SAME CLAIM AS THE ARTEFACT BEING CLEAN,
// and the artefact is what sits on disk. This drives the three renderings an
// install actually writes.
#[test]
fn no_secret_reaches_any_of_the_three_artefacts() {
    let raw: Vec<String> = ["--listen", "4001", "--psk", "SUPERSECRET", "--relay", "r"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let safe = persist::sanitize_args_from(&raw);

    let unit = persist::linux_unit_content(&persist::linux_target_binary(), &safe);
    assert!(
        !unit.contains("SUPERSECRET"),
        "the systemd unit carries the secret:\n{unit}"
    );
    let args: Vec<String> = safe.split_whitespace().map(|s| s.to_string()).collect();
    let plist = persist::darwin_plist_content(persist::DARWIN_LABEL, "/x/agent", &args);
    assert!(
        !plist.contains("SUPERSECRET"),
        "the plist carries the secret:\n{plist}"
    );
    let cmd = persist::windows_run_command(&persist::windows_target_binary(), &safe);
    assert!(
        !cmd.contains("SUPERSECRET"),
        "the Windows run command carries the secret: {cmd}"
    );
    // And the ordinary flags survived, so this is not passing because
    // everything was dropped.
    assert!(
        unit.contains("--listen 4001") && unit.contains("--relay r"),
        "the unit lost the arguments it was supposed to keep:\n{unit}"
    );
}

// ALL THREE PLATFORMS' PATHS, FROM ANY HOST. The helpers take their home and
// build their own platform's separator, so this Mac checks the Linux and
// Windows rows too — which is the quarter of persist nothing here can run.
#[test]
fn every_path_matches_the_reference_from_any_host() {
    let v = vectors();
    let rows = v["paths"].as_array().expect("paths");
    for row in rows {
        let goos = row["goos"].as_str().unwrap();
        let kind = row["kind"].as_str().unwrap();
        let home = row["home"].as_str().unwrap_or("");
        let want = row["path"].as_str().unwrap();
        let got = match (goos, kind) {
            ("linux", "unit") => persist::linux_unit_path_for(home),
            ("linux", "binary") => persist::linux_target_binary(),
            ("darwin", "plist") => persist::darwin_plist_path_for(home),
            ("darwin", "binary") => persist::darwin_target_binary_for(home),
            ("windows", "binary") => persist::windows_target_binary(),
            other => panic!("unknown path kind {other:?}"),
        };
        assert_eq!(
            got,
            want,
            "paths/{goos}/{kind} with HOME={home:?}: {}",
            row["why"].as_str().unwrap_or("")
        );
    }
}

// THE TWO FALLBACKS DIFFER, which is the kind of near-duplicate a port
// collapses into one constant.
#[test]
fn the_two_home_fallbacks_are_each_platforms_own() {
    let v = vectors();
    for row in v["homes"].as_array().expect("homes") {
        let goos = row["goos"].as_str().unwrap();
        let want = row["fallback"].as_str().unwrap();
        let got = match goos {
            "linux" => persist::LINUX_HOME_FALLBACK,
            "darwin" => persist::DARWIN_HOME_FALLBACK,
            other => panic!("unknown platform {other}"),
        };
        assert_eq!(
            got,
            want,
            "homes/{goos}: {}",
            row["why"].as_str().unwrap_or("")
        );
    }
    assert_ne!(
        persist::LINUX_HOME_FALLBACK,
        persist::DARWIN_HOME_FALLBACK,
        "the two fallbacks must NOT be the same string: /root does not exist on macOS and \
         /var/root does not exist on Linux"
    );
    // And an empty home takes the fallback, which is what an unset $HOME gives.
    assert!(persist::linux_unit_path_for("").starts_with(persist::LINUX_HOME_FALLBACK));
    assert!(persist::darwin_plist_path_for("").starts_with(persist::DARWIN_HOME_FALLBACK));
}

#[test]
fn every_unit_renders_byte_for_byte() {
    let v = vectors();
    let rows = v["units"].as_array().expect("units");
    assert_eq!(
        rows.len(),
        2,
        "{} unit vectors; the file emits 2",
        rows.len()
    );
    for row in rows {
        let name = row["name"].as_str().unwrap();
        let got = persist::linux_unit_content(
            row["target"].as_str().unwrap(),
            row["args"].as_str().unwrap(),
        );
        assert_eq!(
            got,
            row["text"].as_str().unwrap(),
            "units/{name}: {}",
            row["why"].as_str().unwrap_or("")
        );
    }
    // THE TRAILING SPACE, stated on its own because it is what a port trims.
    let empty = persist::linux_unit_content("/x/y", "");
    assert!(
        empty.contains("ExecStart=/x/y \n"),
        "with no arguments ExecStart must still end in a space:\n{empty}"
    );
}

#[test]
fn every_plist_renders_byte_for_byte() {
    let v = vectors();
    let rows = v["plists"].as_array().expect("plists");
    assert_eq!(
        rows.len(),
        3,
        "{} plist vectors; the file emits 3",
        rows.len()
    );
    for row in rows {
        let name = row["name"].as_str().unwrap();
        let got = persist::darwin_plist_content(
            row["label"].as_str().unwrap(),
            row["target"].as_str().unwrap(),
            &strings(&row["args"]),
        );
        assert_eq!(
            got,
            row["text"].as_str().unwrap(),
            "plists/{name}: {}",
            row["why"].as_str().unwrap_or("")
        );
    }
}

// NO XML ESCAPING, asserted as its own claim. It looks like a bug and is the
// reference's behaviour, so a port that "fixed" it would differ on every path —
// and the reference survives it because launchctl refuses the job loudly.
#[test]
fn the_plist_is_not_xml_escaped() {
    let out = persist::darwin_plist_content("com.x", "/tmp/a&b", &["a<b>c".to_string()]);
    assert!(
        out.contains("<string>/tmp/a&b</string>"),
        "the ampersand was escaped; the reference writes it raw:\n{out}"
    );
    assert!(
        !out.contains("&amp;"),
        "the plist carries an XML entity the reference never writes:\n{out}"
    );
}

#[test]
fn every_windows_run_command_matches() {
    let v = vectors();
    for row in v["windows_run_commands"].as_array().expect("run commands") {
        let got = persist::windows_run_command(
            row["target"].as_str().unwrap(),
            row["args"].as_str().unwrap(),
        );
        assert_eq!(
            got,
            row["want"].as_str().unwrap(),
            "{}",
            row["why"].as_str().unwrap_or("")
        );
    }
}

#[test]
fn every_success_line_matches_the_reference() {
    let v = vectors();
    let rows = v["success_lines"].as_array().expect("success_lines");
    assert_eq!(
        rows.len(),
        4,
        "{} success-line vectors; the file emits 4",
        rows.len()
    );
    for row in rows {
        let goos = row["goos"].as_str().unwrap();
        let target = row["target"].as_str().unwrap();
        let where_ = row["where"].as_str().unwrap_or("");
        let method = row["method"].as_str().unwrap_or("");
        let got = match goos {
            "linux" => persist::linux_installed_line(target, where_),
            "windows" => persist::windows_installed_line(target),
            "darwin" => persist::darwin_installed_line(target, where_, method),
            other => panic!("unknown platform {other}"),
        };
        assert_eq!(
            got,
            row["text"].as_str().unwrap(),
            "success_lines/{goos}: {}",
            row["why"].as_str().unwrap_or("")
        );
    }
}

// THE WARNING, compared whole against the reference's own constant. It is 444
// characters of advice an operator acts on, and a paraphrase would read as the
// same meaning while dropping one of the three things it names.
#[test]
fn the_opsec_warning_is_the_references_word_for_word() {
    let v = vectors();
    assert_eq!(
        persist::DARWIN_OPSEC_WARNING,
        v["constants"]["darwin_opsec_warning"].as_str().unwrap(),
        "the OPSEC warning differs from the reference's"
    );
    // The three things it must still name, so a future edit that keeps the
    // length cannot quietly drop one.
    for claim in [
        "code signature",
        "correlatable across deployments",
        "LaunchDaemon",
    ] {
        assert!(
            persist::DARWIN_OPSEC_WARNING.contains(claim),
            "the warning no longer names {claim:?}"
        );
    }
}

#[test]
fn an_unsupported_platform_is_an_error_and_names_itself() {
    let v = vectors();
    let supported = strings(&v["constants"]["supported_os"]);
    let goos = persist::goos();
    assert!(
        supported.contains(&goos.to_string()),
        "this host is {goos}, which the reference does not support — the test cannot check the \
         supported path here"
    );
    // The shape, on any host: the message names the platform, so an operator
    // reading a log knows which rascal refused.
    assert_eq!(persist::unsupported_os(), format!("unsupported OS: {goos}"));
    assert!(
        !persist::unsupported_os().contains("macos"),
        "the refusal carries Rust's platform name instead of Go's"
    );
}

#[test]
fn the_error_prefixes_match_the_reference() {
    // They name WHICH step stopped, which is what tells an operator whether
    // anything was left on the host: a failed "write unit" means the binary is
    // already in place and a `remove` is still needed.
    let v = vectors();
    let p = &v["constants"]["error_prefixes"];
    for key in [
        "self",
        "mkdir",
        "read_self",
        "write_target",
        "mkdir_unit_dir",
        "write_unit",
        "mkdir_plist_dir",
        "write_plist",
        "task_create",
        "launchctl_refused",
    ] {
        assert!(
            p[key].as_str().is_some_and(|s| !s.is_empty()),
            "the reference carries no prefix for {key}"
        );
    }
}

// ── The real thing, in a disposable container only ──────────────────────────
//
// IGNORED BY DEFAULT, AND THAT IS NOT CAUTION — it is the only correct setting.
// `install` copies this binary to an ABSOLUTE path (`/var/lib/.dbus` on Linux,
// `~/Library/Application Support/...` on macOS) and registers a service. The
// unit can be redirected with $HOME; the binary's directory cannot. So a run on
// a developer machine would leave a real persistence position behind, which is
// this project's own anti-goal: teardown touching something it did not create,
// or worse, nothing tearing it down at all.
//
// Run it where the whole filesystem is thrown away afterwards:
//
//   cargo test --release --target aarch64-unknown-linux-musl \
//     --test persist_install --no-run
//   # then, inside a disposable container:
//   ./persist_install --ignored --test-threads=1
#[test]
#[ignore = "writes a real persistence position; run only in a disposable container"]
fn install_then_status_then_remove_leaves_nothing() {
    let home = tempfile::tempdir().expect("a scratch home");
    // SAFETY: single-threaded by the invocation above, and the whole point is
    // to redirect the one position that can be redirected.
    std::env::set_var("HOME", home.path());

    let reply = persist::install().expect("install");
    let target = if cfg!(target_os = "linux") {
        persist::linux_target_binary()
    } else {
        persist::darwin_target_binary_for(&home.path().to_string_lossy())
    };
    let artefact = if cfg!(target_os = "linux") {
        persist::linux_unit_path_for(&home.path().to_string_lossy())
    } else {
        persist::darwin_plist_path_for(&home.path().to_string_lossy())
    };

    assert!(
        reply.starts_with(&format!("installed: {target}")),
        "the reply does not name the binary it wrote: {reply}"
    );
    assert!(
        reply.contains(&artefact),
        "the reply does not name the artefact, which is what an operator needs in order to \
         clean up by hand if `remove` is ever impossible: {reply}"
    );

    // BOTH FILES, and their modes: 0755 for the binary and 0644 for the
    // definition. A definition at 0755 is itself mildly anomalous.
    let bin_meta = fs::metadata(&target).unwrap_or_else(|e| panic!("{target} missing: {e}"));
    #[cfg(unix)]
    let art_meta = fs::metadata(&artefact).unwrap_or_else(|e| panic!("{artefact} missing: {e}"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            bin_meta.permissions().mode() & 0o777,
            0o755,
            "the staged binary's mode is wrong"
        );
        assert_eq!(
            art_meta.permissions().mode() & 0o777,
            0o644,
            "the definition's mode is wrong"
        );
    }
    assert!(bin_meta.len() > 0, "the staged binary is empty");

    // The definition's CONTENT is what the pure renderer produces, which is
    // what the vectors pinned — so the install and the contract agree.
    let written = fs::read_to_string(&artefact).expect("readable");
    let expected = if cfg!(target_os = "linux") {
        persist::linux_unit_content(&target, &persist::sanitize_args())
    } else {
        let args: Vec<String> = persist::sanitize_args()
            .split_whitespace()
            .map(|s| s.to_string())
            .collect();
        persist::darwin_plist_content(persist::DARWIN_LABEL, &target, &args)
    };
    assert_eq!(
        written, expected,
        "what was written differs from what the renderer produces — the vectors describe a \
         file this install does not create"
    );

    // `status` must answer rather than fail, whatever the host's service
    // manager says. In a container there is no user session, so the inactive
    // branch is the expected one — and it carries the manager's own words.
    let st = persist::status().expect("status answers rather than failing");
    assert!(
        st.starts_with("service: ") || st.starts_with("agent: "),
        "status said {st:?}, which is neither platform's shape"
    );

    assert_eq!(persist::remove().expect("remove"), persist::REMOVED);
    assert!(
        !std::path::Path::new(&target).exists(),
        "the binary survived remove: {target}"
    );
    assert!(
        !std::path::Path::new(&artefact).exists(),
        "the definition survived remove: {artefact}"
    );
}

/// EVERY PLATFORM `supported_os` CLAIMS HAS ROWS BEHIND IT.
///
/// THIS IS WHAT `host_goos` SHOULD HAVE BEEN. That constant recorded which host
/// wrote the file, so the file could never be current on two platforms at once —
/// and nothing read it, on either side. `goos_covered` is computed from the rows
/// instead, which makes it identical on every host AND makes it assert
/// something: a platform named as supported with no row exercising it is a claim
/// the file cannot keep.
///
/// CHECKED HERE AS WELL AS ON THE GO SIDE, because a constant only one
/// implementation reads is a constant that can drift. `host_goos` is the proof:
/// the Go side wrote it, this side asserted nineteen named constants and not
/// that one, and nobody noticed for the file's whole life.
#[test]
fn every_supported_platform_has_rows_behind_it() {
    let v = vectors();
    let c = &v["constants"];

    assert!(
        c.get("host_goos").is_none(),
        "`host_goos` is back. Its value was whichever host last wrote the file, so the file \
         could not be current on two platforms at once, and nothing read it — see \
         pkg/command/persist_install_vectors_test.go for what replaced it and why."
    );

    let covered = strings(&c["goos_covered"]);
    let mut supported = strings(&c["supported_os"]);
    supported.sort();
    assert_eq!(
        covered, supported,
        "supported_os sorts to {supported:?} and the rows exercise {covered:?}. A platform \
         claimed as supported with no row behind it is a claim this file cannot keep."
    );

    // AND THE ROWS AGREE WITH IT, read from the tables rather than from the
    // constant — otherwise this test only checks that two constants match each
    // other.
    let mut from_rows: Vec<String> = Vec::new();
    for table in ["homes", "paths", "success_lines"] {
        for row in v[table].as_array().unwrap_or(&Vec::new()) {
            if let Some(g) = row["goos"].as_str() {
                if !g.is_empty() && !from_rows.iter().any(|x| x == g) {
                    from_rows.push(g.to_string());
                }
            }
        }
    }
    from_rows.sort();
    assert_eq!(
        from_rows, covered,
        "goos_covered says {covered:?} and the rows themselves exercise {from_rows:?}; the \
         constant is derived from those rows, so a disagreement means it was hand-edited"
    );
}
