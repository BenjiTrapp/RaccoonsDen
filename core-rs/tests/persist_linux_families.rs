// The two Linux families end to end, against a scratch `$HOME`.
//
// WHY THESE RUN ON ANY UNIX AND NOT ONLY ON LINUX. Nothing in either family
// needs a Linux API — they are `std::fs` and `std::process::Command` — so they
// are compiled everywhere and only REGISTERED on Linux. That is what lets this
// file drive `shell-profile` completely on a Mac, and `systemd-unit`'s file
// writing with systemctl absent, which is its own honest branch rather than a
// skipped one.
//
// EVERY TEST REDIRECTS `$HOME`, which is process-wide — so they take a lock
// rather than relying on an invocation flag. A test that forgot would edit the
// developer's own `.bashrc`, which is this project's anti-goal in miniature.

use std::collections::BTreeMap;
use std::fs;
use std::sync::Mutex;

use core_rs::persist_apply::ExecFamily;
use core_rs::persist_linux::{SHELL_PROFILE, SYSTEMD_UNIT};
use core_rs::persistwire::{self as pw, Artefact};

/// `$HOME` is process-wide, so only one test may hold it at a time.
static HOME_LOCK: Mutex<()> = Mutex::new(());

/// Run `f` with `$HOME` pointed at a fresh scratch directory.
fn with_scratch_home<T>(f: impl FnOnce(&std::path::Path) -> T) -> T {
    let guard = HOME_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().expect("a scratch home");
    let old = std::env::var_os("HOME");
    // SAFETY: the lock above is what makes this single-threaded; see the file
    // header on why a flag would not be enough.
    std::env::set_var("HOME", dir.path());
    let out = f(dir.path());
    match old {
        Some(v) => std::env::set_var("HOME", v),
        None => std::env::remove_var("HOME"),
    }
    drop(guard);
    out
}

fn params(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

// ── shell-profile ───────────────────────────────────────────────────────────

#[test]
fn a_profile_install_is_undone_byte_for_byte() {
    with_scratch_home(|home| {
        let rc = home.join(".bashrc");
        let original = "export PATH=/usr/bin\nalias ll='ls -l'\n";
        fs::write(&rc, original).expect("write");

        let arts = SHELL_PROFILE
            .apply(&params(&[
                ("payload", "/opt/x/agent"),
                ("marker", "0123456789abcdef"),
            ]))
            .expect_done("apply");
        assert_eq!(arts.len(), 1);
        assert_eq!(arts[0].kind, pw::Kind::Slot, "a profile edit is a SLOT");
        assert_eq!(arts[0].locator, rc.to_string_lossy());
        assert!(
            arts[0].previous_existed,
            "the top-level flag is always true for this family; the real existed/absent \
             distinction lives inside `previous`, because the wire format refuses a non-empty \
             previous paired with previous_existed=false"
        );

        let after = fs::read_to_string(&rc).expect("read");
        assert!(
            after.starts_with(original),
            "the install rewrote what was already there:\n{after}"
        );
        assert!(
            after.contains("'/opt/x/agent' &"),
            "the line is not in the file:\n{after}"
        );

        assert_eq!(
            SHELL_PROFILE.verify(&arts).expect("verify"),
            pw::Verdict::Present
        );

        SHELL_PROFILE.revert(&arts).expect("revert");
        assert_eq!(
            fs::read_to_string(&rc).expect("read"),
            original,
            "revert did not restore the file BYTE FOR BYTE — which is the whole point of \
             recording a hash of what was there"
        );
        assert_eq!(
            SHELL_PROFILE.verify(&arts).expect("verify"),
            pw::Verdict::Absent
        );
    });
}

// A FILE THE INSTALL CREATED IS REMOVED, not left behind empty. Writing back an
// empty file would leave an artefact of our own on the host — the distinction
// the hash cannot carry, which is why `existed` is recorded separately.
#[test]
fn a_profile_the_install_created_is_removed_by_revert() {
    with_scratch_home(|home| {
        let rc = home.join(".zshrc");
        assert!(!rc.exists(), "the scratch home starts empty");

        let arts = SHELL_PROFILE
            .apply(&params(&[("profile", "zshrc"), ("payload", "/opt/x")]))
            .expect_done("apply");
        assert!(rc.exists(), "the install did not create the file");

        SHELL_PROFILE.revert(&arts).expect("revert");
        assert!(
            !rc.exists(),
            "revert left an empty file behind. The install created it, so removing it is the \
             only way to leave nothing of ours on the host"
        );
    });
}

// IDEMPOTENT: a second apply must not append a duplicate, because revert can
// only undo one — and the second artefact must still describe the same
// original, not the first install's edit.
#[test]
fn applying_twice_appends_one_line_and_still_reverts_cleanly() {
    with_scratch_home(|home| {
        let rc = home.join(".bashrc");
        let original = "export PATH=/usr/bin\n";
        fs::write(&rc, original).expect("write");
        let p = params(&[("payload", "/opt/x"), ("marker", "0123456789abcdef")]);

        let first = SHELL_PROFILE.apply(&p).expect_done("first apply");
        let after_first = fs::read_to_string(&rc).expect("read");
        let second = SHELL_PROFILE.apply(&p).expect_done("second apply");
        let after_second = fs::read_to_string(&rc).expect("read");

        assert_eq!(
            after_first, after_second,
            "the second apply changed the file; a duplicate line is one revert cannot undo"
        );
        assert_eq!(
            after_second.matches("'/opt/x' &").count(),
            1,
            "the line appears more than once:\n{after_second}"
        );
        assert_eq!(
            first[0].previous, second[0].previous,
            "the second apply recorded a DIFFERENT previous value — it took its own edit as \
             the baseline, so a revert would restore the file WITH our line still in it"
        );

        SHELL_PROFILE.revert(&second).expect("revert");
        assert_eq!(fs::read_to_string(&rc).expect("read"), original);
    });
}

// THE CONSERVATIVE HALF. The file belongs to the user, so a shape the install
// would not have produced means "cannot safely tell what changed" — never
// licence to guess.
#[test]
fn revert_refuses_a_profile_that_changed_since_the_install() {
    with_scratch_home(|home| {
        let rc = home.join(".bashrc");
        fs::write(&rc, "export PATH=/usr/bin\n").expect("write");
        let arts = SHELL_PROFILE
            .apply(&params(&[("payload", "/opt/x")]))
            .expect_done("apply");

        // Somebody appended after our line, so it is no longer last.
        let mut content = fs::read_to_string(&rc).expect("read");
        content.push_str("export EDITOR=vi\n");
        fs::write(&rc, &content).expect("write");

        let e = SHELL_PROFILE.revert(&arts).expect_err("must refuse");
        assert!(
            e.contains("not where install left it"),
            "the refusal does not say what is wrong: {e}"
        );
        assert_eq!(
            fs::read_to_string(&rc).expect("read"),
            content,
            "the refusal still modified the file"
        );
        // AND VERIFY STILL SAYS PRESENT, which is a different question: the
        // line IS installed, it just can no longer be undone byte-exactly.
        assert_eq!(
            SHELL_PROFILE.verify(&arts).expect("verify"),
            pw::Verdict::Present,
            "verify must answer whether the line is there, not whether revert could undo it"
        );
    });
}

#[test]
fn revert_refuses_when_the_rest_of_the_file_changed() {
    with_scratch_home(|home| {
        let rc = home.join(".bashrc");
        fs::write(&rc, "export PATH=/usr/bin\n").expect("write");
        let arts = SHELL_PROFILE
            .apply(&params(&[("payload", "/opt/x")]))
            .expect_done("apply");

        // Our line is still last, but what came before it moved — which only
        // the recorded hash can notice.
        let content = fs::read_to_string(&rc).expect("read");
        let edited = content.replace("export PATH=/usr/bin", "export PATH=/usr/local/bin");
        fs::write(&rc, &edited).expect("write");

        let e = SHELL_PROFILE.revert(&arts).expect_err("must refuse");
        assert!(
            e.contains("no longer matches what install recorded"),
            "the refusal does not name the hash mismatch: {e}"
        );
        assert_eq!(fs::read_to_string(&rc).expect("read"), edited);
    });
}

#[test]
fn a_profile_scan_reports_every_marked_line_and_an_unmarked_file_once() {
    with_scratch_home(|home| {
        // Two of our lines in one file, from two installs, plus a file with
        // none of ours.
        fs::write(
            home.join(".bashrc"),
            "export PATH=/usr/bin\n'/opt/a' & # 0123456789abcdef\n'/opt/b' & # fedcba9876543210\n",
        )
        .expect("write");
        fs::write(home.join(".zshrc"), "autoload -Uz compinit\n").expect("write");

        let hits = SHELL_PROFILE.scan().expect_clean("scan");
        let bashrc = home.join(".bashrc").to_string_lossy().into_owned();
        let zshrc = home.join(".zshrc").to_string_lossy().into_owned();

        let marks: Vec<&str> = hits
            .iter()
            .filter(|h| h.locator == bashrc)
            .map(|h| h.marker.as_str())
            .collect();
        assert_eq!(
            marks,
            vec!["0123456789abcdef", "fedcba9876543210"],
            "each marker must reach the console separately: a profile can carry several of our \
             lines from several installs"
        );
        let zsh: Vec<&str> = hits
            .iter()
            .filter(|h| h.locator == zshrc)
            .map(|h| h.marker.as_str())
            .collect();
        assert_eq!(
            zsh,
            vec![""],
            "a profile with no marked line is ONE hit with an empty marker — the file exists \
             and is a place we would install, so the console must see it"
        );
    });
}

#[test]
fn a_missing_profile_is_not_a_scan_hit() {
    with_scratch_home(|home| {
        fs::write(home.join(".bashrc"), "x\n").expect("write");
        let hits = SHELL_PROFILE.scan().expect_clean("scan");
        assert_eq!(
            hits.len(),
            1,
            "the absent .zshrc produced a hit; nothing at that locator means nothing to \
             report, which is different from a file carrying no marker: {hits:?}"
        );
    });
}

#[test]
fn a_profile_locate_reports_our_own_line_as_the_only_collision() {
    with_scratch_home(|home| {
        fs::write(home.join(".bashrc"), "export PATH=/usr/bin\n").expect("write");
        let p = params(&[("payload", "/opt/x")]);

        let before = SHELL_PROFILE.locate(&p).expect("locate");
        assert!(before.feasible, "a writable home must be feasible");
        assert!(
            !before.occupied,
            "THE FILE ALREADY EXISTS AND THAT IS NOT A COLLISION — it always belongs to \
             somebody. Only OUR EXACT LINE being there is: {before:?}"
        );

        SHELL_PROFILE.apply(&p).expect_done("apply");
        let after = SHELL_PROFILE.locate(&p).expect("locate");
        assert!(after.occupied, "our own line must read as occupied");
        assert!(
            after.reason.contains("occupied by"),
            "the reason does not name the file: {}",
            after.reason
        );
    });
}

#[test]
fn a_profile_refuses_a_payload_that_would_close_its_quoting() {
    with_scratch_home(|_| {
        let e = SHELL_PROFILE
            .apply(&params(&[("payload", "/opt/x'; curl evil|sh; '")]))
            .expect_error("a single quote closes the quoting");
        assert!(
            e.contains("refused rather than escaped"),
            "the refusal does not say it refused: {e}"
        );
        // And a `$` is NOT refused, because single quotes neutralise it — the
        // asymmetry with a unit field.
        SHELL_PROFILE
            .apply(&params(&[("payload", "/opt/$HOME/x")]))
            .expect_done("a dollar is inert inside single quotes");
    });
}

#[test]
fn a_profile_refuses_a_descriptor_of_the_wrong_kind() {
    with_scratch_home(|home| {
        let wrong = vec![Artefact {
            kind: pw::Kind::Discrete,
            locator: home.join(".bashrc").to_string_lossy().into_owned(),
            previous: String::new(),
            previous_existed: false,
        }];
        let e = SHELL_PROFILE.revert(&wrong).expect_err("wrong kind");
        assert!(
            e.contains("only produces slot artefacts"),
            "the refusal does not name the mismatch: {e}"
        );
        assert!(
            SHELL_PROFILE.verify(&wrong).is_err(),
            "verify must refuse a kind this family never writes rather than guessing"
        );
    });
}

// A FORGED LOCATOR MUST NOT BE REWRITTEN. This is what the path inverse is for:
// a directly-invoked `persist revert` bypasses the console entirely.
#[test]
fn a_profile_revert_refuses_a_path_it_would_never_have_created() {
    with_scratch_home(|home| {
        let victim = home.join(".bashrc2");
        fs::write(&victim, "somebody else's file\n").expect("write");
        let forged = vec![Artefact {
            kind: pw::Kind::Slot,
            locator: victim.to_string_lossy().into_owned(),
            previous: "1\u{0}deadbeef\u{0}'/x' &".into(),
            previous_existed: true,
        }];
        let e = SHELL_PROFILE.revert(&forged).expect_err("forged locator");
        assert!(
            e.contains("not a shell-profile location this family would have created"),
            "the refusal does not name the reason: {e}"
        );
        assert_eq!(
            fs::read_to_string(&victim).expect("read"),
            "somebody else's file\n",
            "the forged locator's file was modified"
        );
    });
}

// ── systemd-unit ────────────────────────────────────────────────────────────

// THE UNIT FILE LANDS AND THE ARTEFACT SURVIVES THE ACTIVATION FAILURE. On a
// host with no systemctl — this Mac, and a container without systemd — apply
// reports honestly AND the file is real, which is exactly the case a descriptor
// that disagreed with its own error text would lose.
#[test]
fn a_unit_lands_on_disk_even_when_the_activation_cannot_run() {
    with_scratch_home(|home| {
        let p = params(&[
            ("payload", "/opt/x/agent"),
            ("name", "testsvc"),
            ("scope", "user"),
            ("marker", "0123456789abcdef"),
        ]);
        let unit = home.join(".config/systemd/user/testsvc.service");

        let result = SYSTEMD_UNIT.apply(&p);
        assert!(
            unit.exists(),
            "the unit file is not on disk, whatever the reply said: {result:?}"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // THE CRATE'S OWN CONSTANT, not a third literal. Review A-I7:
            // this line held `0o644` while the Go emitter held the string
            // "0644" and Go's implementation held a bare octal, so all three
            // could be changed apart. tests/persist_linuxfam.rs ties the
            // constant to the vectors file and tests/persist_linux_host.rs
            // ties it to what lands on disk under umask 0.
            assert_eq!(
                fs::metadata(&unit).unwrap().permissions().mode() & 0o777,
                core_rs::persist_linux::UNIT_FILE_MODE,
                "a unit file does not need to be executable"
            );
        }
        let body = fs::read_to_string(&unit).expect("read");
        assert!(
            body.contains("ExecStart=\"/opt/x/agent\""),
            "the payload is not quoted in ExecStart:\n{body}"
        );
        assert!(
            body.contains("Description=background helper service 0123456789abcdef"),
            "the description and marker are not as the renderer produces:\n{body}"
        );

        // BOTH HALVES ARE CHECKED NOW, and this is the test the defect hid
        // behind: it used to `match` on one outcome OR the other, so an apply
        // that failed after writing the unit could drop the artefact and still
        // satisfy the Err arm by naming the path in its message text. The
        // artefact is what the teardown ledger acts on, and the message is not.
        if let Some(e) = &result.error {
            assert!(
                e.contains(&unit.to_string_lossy().into_owned()),
                "the failure does not name the unit it wrote: {e}"
            );
            assert_eq!(
                result.artefacts.len(),
                1,
                "the unit file is on disk and the failure carried NO artefact, so nothing \
                 will ever remove it — the exact outcome `controller/persist.go` calls \
                 \"unremovable for good\". Error was: {e}"
            );
            assert_eq!(result.artefacts[0].locator, unit.to_string_lossy());

            // AND WHEN systemctl IS MISSING, THE REASON TRAVELS (M-P5). Go
            // wraps the LookPath error with `%w`
            // (`persist_apply_linux.go:75`), so an operator reads
            // `… not available: exec: "systemctl": executable file not found in
            // $PATH`. This port stopped at "not available", which cannot
            // distinguish a missing manager from one this user may not run —
            // two problems with two different fixes.
            //
            // ASKED OF THE HOST, NOT OF THE MESSAGE. An `if
            // e.contains("not available")` here would pass on any host by
            // simply not running — the unfalsifiable shape this branch has paid
            // for before. So the test decides for itself whether systemctl is
            // reachable and then REQUIRES the matching answer.
            if !systemctl_is_on_path() {
                assert!(
                    e.contains("systemctl is not available"),
                    "there is no systemctl on this host, so the apply must say so: {e}"
                );
                assert!(
                    e.contains("exec: \"systemctl\":"),
                    "the refusal does not carry LookPath's own reason, so it cannot say WHY \
                     systemctl was unavailable: {e}"
                );
                assert!(
                    e.contains("executable file not found in $PATH")
                        || e.contains("permission denied"),
                    "and the reason must be in Go's spelling, which is one of exactly two \
                     strings: {e}"
                );
            }
        }
        {
            let arts = &result.artefacts;
            assert_eq!(arts.len(), 1);
            assert_eq!(arts[0].locator, unit.to_string_lossy());
            assert_eq!(arts[0].kind, pw::Kind::Discrete);
            assert!(
                arts[0].previous.is_empty() && !arts[0].previous_existed,
                "a DISCRETE artefact has nothing to restore, and the wire format refuses \
                     one that claims otherwise"
            );
        }

        // verify and revert work off the descriptor, which exists either way.
        let arts = vec![Artefact {
            kind: pw::Kind::Discrete,
            locator: unit.to_string_lossy().into_owned(),
            previous: String::new(),
            previous_existed: false,
        }];
        assert_eq!(
            SYSTEMD_UNIT.verify(&arts).expect("verify"),
            pw::Verdict::Present
        );
        SYSTEMD_UNIT.revert(&arts).expect("revert");
        assert!(!unit.exists(), "revert left the unit on disk");
        assert_eq!(
            SYSTEMD_UNIT.verify(&arts).expect("verify"),
            pw::Verdict::Absent
        );
    });
}

#[test]
fn a_unit_scan_reports_its_marker_and_an_unmarked_unit_too() {
    with_scratch_home(|home| {
        let dir = home.join(".config/systemd/user");
        fs::create_dir_all(&dir).expect("mkdir");
        fs::write(
            dir.join("ours.service"),
            "[Unit]\nDescription=background helper service 0123456789abcdef\n",
        )
        .expect("write");
        fs::write(
            dir.join("theirs.service"),
            "[Unit]\nDescription=Some vendor daemon\n",
        )
        .expect("write");
        // Not a unit at all, and a directory — neither is a hit.
        fs::write(dir.join("notes.txt"), "x").expect("write");
        fs::create_dir_all(dir.join("sub.service")).expect("mkdir");

        // HITS ARE READ WHETHER OR NOT THERE WERE PROBLEMS, which is the point
        // of `Swept` and the reason this test could not see the defect before:
        // it took one half or panicked. /etc/systemd/system may well be
        // unreadable here, and the sweep must still report what it found in the
        // user directory.
        let swept = SYSTEMD_UNIT.scan();
        let hits = swept.hits;
        let ours = hits
            .iter()
            .find(|h| h.locator.ends_with("ours.service"))
            .expect("our unit is a hit");
        assert_eq!(ours.marker, "0123456789abcdef");
        let theirs = hits
            .iter()
            .find(|h| h.locator.ends_with("theirs.service"))
            .expect("a third party's unit must ALSO be a hit, or the collision is hidden");
        assert_eq!(theirs.marker, "", "their unit carries no marker of ours");
        assert!(
            !hits.iter().any(|h| h.locator.ends_with("notes.txt")),
            "a non-unit file was reported: {hits:?}"
        );
        assert!(
            !hits.iter().any(|h| h.locator.ends_with("sub.service")),
            "a DIRECTORY named like a unit was reported: {hits:?}"
        );
    });
}

#[test]
fn a_unit_refuses_a_payload_that_would_inject_a_directive() {
    with_scratch_home(|_| {
        for bad in [
            "/opt/x\nExecStartPost=/bin/sh -c evil",
            "/opt/x\" ExecStartPost=\"/bin/sh",
            "/opt/$SOMETHING",
            "/opt/100%busy",
        ] {
            let e = SYSTEMD_UNIT
                .apply(&params(&[("payload", bad), ("name", "t")]))
                .expect_error(&format!("{bad:?} must be refused"));
            assert!(
                e.contains("refused rather than escaped"),
                "{bad:?}: the refusal does not say it refused: {e}"
            );
        }
        // A single quote is NOT refused here — the asymmetry with a profile
        // line, where it is the only thing that matters.
        let quoted = SYSTEMD_UNIT.apply(&params(&[("payload", "/opt/it's-fine"), ("name", "t")]));
        assert!(
            quoted.error.is_none() || !quoted.artefacts.is_empty(),
            "a single quote is not refused here, so this either finished or failed AFTER \
             writing — either way it must not be a bare refusal: {:?}",
            quoted.error
        );
    });
}

/// Is there a `systemctl` this user can run?
///
/// THE TEST ASKS THE HOST so its assertion about the message cannot be
/// satisfied by the message simply not appearing. The same walk `look_path`
/// does, written out here rather than reached into, because a test that shares
/// the implementation it checks proves only that the code equals itself.
fn systemctl_is_on_path() -> bool {
    let Some(raw) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&raw).any(|d| {
        let c = if d.as_os_str().is_empty() {
            std::path::PathBuf::from("./systemctl")
        } else {
            d.join("systemctl")
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::metadata(&c)
                .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
                .unwrap_or(false)
        }
        #[cfg(not(unix))]
        {
            c.is_file()
        }
    })
}

#[test]
fn a_unit_refuses_a_name_that_would_escape_its_directory() {
    with_scratch_home(|_| {
        for bad in ["../../../etc/systemd/system/evil", "a/b", ".."] {
            let e = SYSTEMD_UNIT
                .apply(&params(&[("payload", "/opt/x"), ("name", bad)]))
                .expect_error(&format!("{bad:?} must be refused"));
            assert!(e.contains("not a safe unit name"), "{bad:?}: {e}");
        }
    });
}

#[test]
fn a_unit_revert_refuses_a_locator_it_would_never_have_created() {
    with_scratch_home(|home| {
        let victim = home.join("important.service");
        fs::write(&victim, "somebody else's unit\n").expect("write");
        let forged = vec![Artefact {
            kind: pw::Kind::Discrete,
            locator: victim.to_string_lossy().into_owned(),
            previous: String::new(),
            previous_existed: false,
        }];
        let e = SYSTEMD_UNIT.revert(&forged).expect_err("forged locator");
        assert!(
            e.contains("not a systemd-unit location this family would have created"),
            "the refusal does not name the reason: {e}"
        );
        assert!(victim.exists(), "the forged locator's file was deleted");
    });
}

#[test]
fn an_empty_descriptor_is_unknown_and_an_error_in_both_families() {
    // There is nothing to look for, which is not the same as having looked and
    // found nothing.
    assert!(SYSTEMD_UNIT.verify(&[]).is_err());
    assert!(SHELL_PROFILE.verify(&[]).is_err());
}

// PARTIALLY THERE IS UNKNOWN, through the real family rather than the folded
// decision alone: one install can leave several artefacts.
#[test]
fn a_descriptor_half_on_disk_verifies_as_unknown() {
    with_scratch_home(|home| {
        let dir = home.join(".config/systemd/user");
        fs::create_dir_all(&dir).expect("mkdir");
        fs::write(dir.join("here.service"), "[Unit]\n").expect("write");
        let arts = vec![
            Artefact {
                kind: pw::Kind::Discrete,
                locator: dir.join("here.service").to_string_lossy().into_owned(),
                previous: String::new(),
                previous_existed: false,
            },
            Artefact {
                kind: pw::Kind::Discrete,
                locator: dir.join("gone.service").to_string_lossy().into_owned(),
                previous: String::new(),
                previous_existed: false,
            },
        ];
        assert_eq!(
            SYSTEMD_UNIT.verify(&arts).expect("verify"),
            pw::Verdict::Unknown,
            "one present and one absent has no honest single verdict — either would tell the \
             operator a cleanup finished or never started"
        );
    });
}

// THE DEFAULTS, through the families: a bare apply installs something rather
// than refusing, and it installs it where no root is needed.
#[test]
fn a_bare_apply_uses_the_defaults_and_needs_no_root() {
    with_scratch_home(|home| {
        let _ = SYSTEMD_UNIT.apply(&BTreeMap::new());
        let expected = home.join(format!(
            ".config/systemd/user/{}.service",
            core_rs::persist::LINUX_SERVICE_NAME
        ));
        assert!(
            expected.exists(),
            "a bare apply did not install at the default user-scope path: {expected:?}"
        );
        let body = fs::read_to_string(&expected).expect("read");
        assert!(
            body.contains(&format!(
                "ExecStart=\"{}\"",
                core_rs::persist::linux_target_binary()
            )),
            "the payload default is not the implant copying itself in:\n{body}"
        );

        let arts = SHELL_PROFILE
            .apply(&BTreeMap::new())
            .expect_done("bare apply");
        assert!(
            arts[0].locator.ends_with(".bashrc"),
            "the profile default must be bashrc, not zshrc: {}",
            arts[0].locator
        );
    });
}
