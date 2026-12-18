// `info`: what a peer answers when the controller asks who it is.
//
// WHY THE LINES ARE A CONTRACT AND NOT A REPORT. The controller and the web UI
// read specific keys out of this text: `SelfSHA256` feeds the BlueCheck
// inventory that maps a running implant to a tracked hash, `Profile` and `Caps`
// badge the node and grey out commands a peer cannot run, `BOFLoader` decides
// whether an operator may dispatch a loader-only action, and `Elevated` paints
// the red node and the lightning badge. `controller/colorize.go` names those
// five as load-bearing, and `controller/bluecheck.go` cuts the prefix
// `SelfSHA256:` out of the text by hand.
//
// So a Rust peer that reported the same facts under different keys would look
// like a peer that has no capabilities, no hash and no privileges — and the
// operator would be greyed out of commands it can actually run.
//
// THE RULE FOR A FACT THIS CORE CANNOT ESTABLISH is the one `pkg/command/info.go`
// already states for its Domain line: the line is ABSENT, and absence means
// "could not tell" — never a default and never a guess.

use core_rs::commands;
use core_rs::corecfg::Config;

fn cfg(profile: &str, caps: &str, build: &str) -> Config {
    Config {
        profile: profile.into(),
        caps: caps.into(),
        build_id: build.into(),
        canary_tokens_b64: String::new(),
        module_table_b64: String::new(),
        module_source: String::new(),
        deployment_salt: String::new(),
        public_key_b64: String::new(),
        argv0: String::new(),
        identify_agent: "rd/1.0".into(),
        variant_index: 0,
        variant_checksum: String::new(),
    }
}

fn info_of(c: &Config) -> String {
    match commands::dispatch(c, "local", "info", "") {
        commands::Reply::Ok(s) => s,
        other => panic!("info did not answer: {other:?}"),
    }
}

/// The value of a `Key: value` line, or None when the line is absent.
fn line(info: &str, key: &str) -> Option<String> {
    info.lines()
        .find_map(|l| l.strip_prefix(&format!("{key}:")))
        .map(|v| v.trim().to_string())
}

#[test]
fn every_load_bearing_key_is_present_and_in_the_shape_the_controller_cuts() {
    let info = info_of(&cfg("minimal", "core,recon", "a1b2c3d4e5f6"));

    for key in [
        "OS/Arch",
        "Hostname",
        "Username",
        "Elevated",
        "PID",
        "CWD",
        "BOFLoader",
        "Profile",
        "Caps",
        "SelfMD5",
        "SelfSHA1",
        "SelfSHA256",
    ] {
        assert!(
            line(&info, key).is_some(),
            "info has no {key} line. The controller and the web UI cut these keys out of the text \
             by hand, so a missing one reads as a fact this peer does not have:\n{info}"
        );
    }

    // bluecheck.go cuts on the exact prefix "SelfSHA256:" after trimming the
    // line, and a hash it cannot parse makes the peer invisible to the
    // inventory an on-burn auto-morph targets.
    let sha = line(&info, "SelfSHA256").expect("checked above");
    assert_eq!(sha.len(), 64, "SelfSHA256 is a hex sha256: {sha:?}");
    assert!(
        sha.chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
        "SelfSHA256 must be lowercase hex: {sha:?}"
    );

    // colorize_test.go greps `Profile: *minimal`, so the value must sit after
    // the colon on the same line with only spaces between.
    assert!(
        regex_lite(&info, "Profile:", "minimal"),
        "the controller's own regex `Profile: *minimal` must match this text:\n{info}"
    );
}

#[test]
fn the_values_line_up_in_gos_two_columns() {
    // Go pads most keys so the value starts at column 11, and the three Self*
    // keys so it starts at column 12 — "SelfSHA256:" is itself 11 characters
    // wide. An operator reads two peers' answers one under the other, which is
    // the same reason `ls`'s column layout is pinned rather than approximated.
    let info = info_of(&cfg("minimal", "core", "a1b2c3d4e5f6"));
    for l in info.lines() {
        let Some(colon) = l.find(':') else { continue };
        // "OS/Arch:" contains no second colon; a path value might, so the key
        // is everything up to the FIRST one.
        let key = &l[..colon];
        let value_at = l.len() - l[colon + 1..].trim_start_matches(' ').len();
        let want = if key.starts_with("Self") { 12 } else { 11 };
        assert_eq!(
            value_at, want,
            "the value of {key:?} starts at column {value_at}, Go puts it at {want}:\n{info}"
        );
    }
}

#[test]
fn the_platform_is_named_as_go_names_it() {
    // Checked through the reply, not only in the unit test beside the mapping:
    // this is the line an operator compares with a Go peer's, and `macos/aarch64`
    // beside `darwin/arm64` reads as two different platforms.
    let info = info_of(&cfg("minimal", "core", "a1b2c3d4e5f6"));
    let v = line(&info, "OS/Arch").expect("an OS/Arch line");
    let (os, arch) = v.split_once('/').unwrap_or((v.as_str(), ""));
    assert!(
        ["darwin", "linux", "windows", "freebsd", "netbsd", "openbsd"].contains(&os),
        "OS/Arch reports {os:?}, which is not a GOOS name"
    );
    assert!(
        ["amd64", "arm64", "386", "arm", "riscv64"].contains(&arch),
        "OS/Arch reports {arch:?}, which is not a GOARCH name"
    );
}

/// `Key:` followed by spaces and then `value`, which is what the controller's
/// regex means. Written out rather than pulling in a regex crate for one check.
fn regex_lite(info: &str, key: &str, value: &str) -> bool {
    info.lines().any(|l| {
        l.strip_prefix(key)
            .map(|rest| rest.trim_start_matches(' ') == value)
            .unwrap_or(false)
    })
}

#[test]
fn an_unstamped_build_reports_core_rather_than_all() {
    // THE ONE PLACE THIS CORE MUST NOT COPY GO. pkg/command/info.go falls back
    // to "Caps: all" when nothing was stamped, which is true of an unstamped Go
    // build: it really does carry every group. For this core it would be a lie
    // — it carries the Tier A commands and refuses every capability group by
    // name — and the operator would be offered commands that cannot run.
    //
    // "core" is not invented here: it is the value Task 16's refusal note
    // already says a peer's own info reports, and the reason the not-carried
    // refusal names a TIER instead of a capability.
    let info = info_of(&cfg("", "", ""));
    assert_eq!(
        line(&info, "Caps").as_deref(),
        Some("core"),
        "an unstamped build of THIS core must report Caps: core:\n{info}"
    );
    assert_eq!(
        line(&info, "Profile").as_deref(),
        Some("full"),
        "an unstamped profile renders as full, the same word the refusal text uses"
    );
}

#[test]
fn the_stamped_profile_and_caps_are_reported_verbatim() {
    // The build's own facts, not a self-assessment. Which profile name a Rust
    // artifact is built under is the builder's decision (Task 13), and a core
    // that second-guessed the stamp would disagree with the manifest the
    // operator built from.
    let info = info_of(&cfg("standard", "core,recon,creds", "deadbeef1234"));
    assert_eq!(line(&info, "Profile").as_deref(), Some("standard"));
    assert_eq!(line(&info, "Caps").as_deref(), Some("core,recon,creds"));
}

#[test]
fn the_bof_loader_line_is_honestly_false() {
    // This core has no in-memory BOF loader, and the web UI keys the VNC-viewer
    // and other BOF actions off this line precisely so an operator cannot
    // silently dispatch a loader-only action to a peer that would answer
    // "loader not compiled" and never act.
    let info = info_of(&cfg("minimal", "core", "a1b2c3d4e5f6"));
    assert_eq!(
        line(&info, "BOFLoader").as_deref(),
        Some("false"),
        "BOFLoader must be false here, and spelled as Go spells a bool:\n{info}"
    );
}

#[test]
fn a_fact_this_core_cannot_establish_is_absent_rather_than_guessed() {
    // Domain is the passively-read AD domain. This core does not read it, and
    // pkg/command/info.go's own comment says an absent line means "could not
    // tell" and NEVER "not joined" — consumers must not infer anything from the
    // absence. Emitting "Domain: -" or "Domain: none" would be exactly the
    // inference the comment forbids.
    let info = info_of(&cfg("minimal", "core", "a1b2c3d4e5f6"));
    assert!(
        line(&info, "Domain").is_none(),
        "info emitted a Domain line for a fact this core does not read:\n{info}"
    );
    // The two link lines follow the same rule, and are absent for the same
    // reason: no node has reported in to this core.
    for key in ["Transport", "Links"] {
        assert!(
            line(&info, key).is_none(),
            "info emitted a {key} line, which must be absent until this core can tell:\n{info}"
        );
    }
}

#[test]
fn the_cwd_is_the_operators_directory_and_not_the_processs() {
    // Same reason pwd reports the session's: after a `cd` the process directory
    // is not where this operator is, and info is often the first thing an
    // operator runs after moving.
    let c = cfg("minimal", "core", "a1b2c3d4e5f6");
    let dir = std::env::temp_dir().join("rd-info-cwd-test");
    std::fs::create_dir_all(&dir).expect("scratch dir");

    match commands::dispatch(&c, "peer-info", "cd", &dir.to_string_lossy()) {
        commands::Reply::Ok(_) => {}
        other => panic!("cd: {other:?}"),
    }
    let info = match commands::dispatch(&c, "peer-info", "info", "") {
        commands::Reply::Ok(s) => s,
        other => panic!("info: {other:?}"),
    };
    assert_eq!(
        line(&info, "CWD").as_deref(),
        Some(dir.to_string_lossy().as_ref()),
        "info reported a directory other than the one this operator cd'd to:\n{info}"
    );
    commands::forget_session("peer-info");
    let _ = std::fs::remove_dir(&dir);
}

#[test]
fn info_carries_no_secret_from_the_configuration() {
    // The reply travels to the operator over the mesh and into a transcript.
    // The configuration this core was given carries a deployment salt, an
    // operator public key and a module source, and none of them is info's
    // business — the capability inventory is, the secrets are not.
    let mut c = cfg("minimal", "core", "a1b2c3d4e5f6");
    c.deployment_salt = "deadbeefdeadbeef".into();
    c.public_key_b64 = "AAAAC3NzaC1lZDI1NTE5AAAAIExample".into();
    c.module_source = "/var/lib/rd/modules".into();
    c.canary_tokens_b64 = "Y2FuYXJ5".into();
    c.module_table_b64 = "W10=".into();

    let info = info_of(&c);
    for secret in [
        "deadbeefdeadbeef",
        "AAAAC3NzaC1lZDI1NTE5",
        "/var/lib/rd/modules",
        "Y2FuYXJ5",
    ] {
        assert!(
            !info.contains(secret),
            "info carries {secret:?} from the configuration:\n{info}"
        );
    }
}

#[test]
fn info_is_one_of_the_two_carried_commands_that_are_not_tier_a() {
    // THE NAME SAID "THE ONE" AND THERE ARE TWO (review D-M4): `tunnel` was
    // carried on 2026-11-27 by the operator's decision, and
    // `tests/refusal.rs`'s NAMED_EXCEPTIONS has pinned the pair at exactly
    // {info, tunnel} since. The M1 sibling of this defect was corrected in
    // refusal.rs on 2026-11-30 and this copy was missed.
    //
    // The exception the contract itself names. refusal-vectors.json's note says
    // `info` is ungrouped and has NO not-carried vector, "because the second
    // core implements it, so it is never refused" — so this core must carry it
    // even though the tier table calls it Tier C.
    assert!(
        commands::carries("info"),
        "the contract says this core implements info and never refuses it"
    );
    assert_eq!(
        core_rs::refusal::classify("info").map(|(t, _)| t.as_str()),
        Some("C"),
        "info is Tier C in the table; this test exists so that the exception is deliberate rather \
         than a hole in the tier check"
    );

    // AND THE SET IS EXACTLY TWO, which is what makes the name above true. A
    // third carried Tier C name would inherit a licence nobody granted it;
    // tests/refusal.rs pins the same pair from the other side, with each
    // entry's reason beside it.
    let carried_not_tier_a: Vec<&str> = commands::carried()
        .iter()
        .filter(|n| core_rs::refusal::classify(n).map(|(t, _)| t.as_str()) != Some("A"))
        .copied()
        .collect();
    assert_eq!(
        carried_not_tier_a,
        vec!["info", "tunnel"],
        "the carried commands that are not Tier A are {carried_not_tier_a:?}. The approved \
         spec's non-goal is that no Tier B or C command is implemented in Rust, and these two \
         are its only named exceptions"
    );
}
