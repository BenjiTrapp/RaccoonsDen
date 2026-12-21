// The thin-tier commands, checked against the Go side's committed replies.
//
// The contract is `core-rs/testdata/thin-vectors.json`, a byte-identical copy of
// `pkg/command/testdata/thin-vectors.json`. A Go test compares the two, so they
// cannot drift silently; this side reads only the copy, because a Rust
// integration test cannot reach outside its crate root in a vendored build.
//
// Every reply in the file is a TEMPLATE: the Go emitter substituted the values
// it chose — a scratch directory, a wall-clock minute — out for `<DIR>` and
// `<MTIME>`. This side substitutes the same way and compares the WHOLE string.
// A prefix check would have let a port drift on column layout, field order and
// punctuation, which is most of what an operator reads.

use std::fs;
use std::path::Path;

use core_rs::commands::{self, Reply, LOCAL_SESSION};
use core_rs::corecfg::Config;
// The tier table, so the two guards that pin the exception set pin the SAME
// condition on it — see the comment on the extras check below.
use core_rs::refusal;
use serde_json::Value;

const PH_DIR: &str = "<DIR>";
const PH_MTIME: &str = "<MTIME>";
#[cfg(unix)]
const PH_LINK_MODE: &str = "<LINKMODE>";

fn vectors() -> Value {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/thin-vectors.json");
    let raw = fs::read_to_string(p).unwrap_or_else(|e| {
        panic!(
            "reading {p}: {e}\nRegenerate with: go test ./pkg/command/ -run TestThinVectorsFileIsCurrent -update\n\
             then copy it to core-rs/testdata/thin-vectors.json"
        )
    });
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parsing {p}: {e}"))
}

/// A configuration with nothing stamped. These tests are about the filesystem
/// commands; `info`, the one command that reads the configuration, is pinned in
/// tests/info.rs.
fn no_config() -> Config {
    Config {
        profile: String::new(),
        caps: String::new(),
        build_id: String::new(),
        canary_tokens_b64: String::new(),
        module_table_b64: String::new(),
        module_source: String::new(),
        deployment_salt: String::new(),
        public_key_b64: String::new(),
        argv0: String::new(),
        identify_agent: String::new(),
        variant_index: 0,
        variant_checksum: String::new(),
    }
}

/// Rebuild the scratch tree the Go emitter used: one five-byte file, one
/// directory, and the five entries whose MODE COLUMN is not `d` or `-`. The
/// sizes and contents are part of the contract — `hash`'s digests and `peek`'s
/// base64 are of this exact file.
///
/// # Why the extra five
///
/// The fixture was a.txt and sub/ alone, so every mode string in the contract
/// began with `d` or `-` and a port that rendered ONLY those two letters
/// reproduced every vector byte for byte. MEASURED LIVE on mesh A 2026-12-08,
/// `fld-a-rust` against `fld-a-r1`, one controller session, same command:
///
/// ```text
///     /etc/mtab   go Lrwxrwxrwx     this core -rwxrwxrwx
///     /tmp        go dtrwxrwxrwx    this core drwxrwxrwx
/// ```
///
/// A symlink read as a regular file, and a world-writable STICKY directory read
/// as a plain world-writable one — which is a different security finding. The
/// Go emitter grew the rows first and this replay then failed on its own.
fn scratch() -> tempfile::TempDir {
    let d = tempfile::tempdir().expect("scratch dir");
    fs::write(d.path().join("a.txt"), b"hello").expect("scratch file");
    fs::create_dir(d.path().join("sub")).expect("scratch subdir");
    #[cfg(unix)]
    {
        // A DANGLING SYMLINK on purpose: `read_dir` entries carry lstat data,
        // so a port that followed the link would fail to stat and fall back to
        // a type-only mode instead of rendering `L`. Its own size is the length
        // of the target string, which is part of the row too.
        std::os::unix::fs::symlink("a.txt", d.path().join("link")).expect("scratch symlink");
        fs::create_dir(d.path().join("stickydir")).expect("sticky scratch dir");
        fs::write(d.path().join("setuid.bin"), b"x").expect("setuid scratch file");
        fs::write(d.path().join("setgid.bin"), b"x").expect("setgid scratch file");
        let fifo = d.path().join("fifo");
        let c = std::ffi::CString::new(fifo.to_string_lossy().as_bytes()).expect("a c path");
        // SAFETY: an FFI call with one borrowed C string and no output buffer.
        // There is no std equivalent, and the alternative is dropping the one
        // row that pins `p`.
        let rc = unsafe { libc::mkfifo(c.as_ptr(), 0o644) };
        assert_eq!(rc, 0, "mkfifo({}) failed", fifo.display());
    }

    // THE MODE IS SET EXPLICITLY, as the Go emitter does, because the mode a
    // create uses is MASKED BY THE PROCESS UMASK and a chmod is not. Measured on
    // the Go side: under `umask 077` the emitter produced `-rw-------` and the
    // committed vectors no longer matched a correct tree. `ls`'s MODE column and
    // `lsjson`'s `permissions` are compared byte for byte, so without this the
    // replay disagrees with the file on any host whose umask is not 022 — for a
    // reason that has nothing to do with either implementation.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for (path, mode) in [
            (d.path().join("a.txt"), 0o644),
            (d.path().join("sub"), 0o755),
            // The three type-bit rows, with the same bits the Go emitter sets:
            // S_ISVTX, S_ISUID, S_ISGID over 0o755.
            (d.path().join("stickydir"), 0o1755),
            (d.path().join("setuid.bin"), 0o4755),
            (d.path().join("setgid.bin"), 0o2755),
            (d.path().join("fifo"), 0o644),
        ] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode))
                .unwrap_or_else(|e| panic!("fixing the mode of {}: {e}", path.display()));
        }
    }
    d
}

/// The mode string of the host's scratch symlink. Linux reports 0777 while
/// macOS reports 0755 for a symlink, so both sides substitute the whole mode
/// with `<LINKMODE>`; the L type letter and every other row stay pinned.
#[cfg(unix)]
fn symlink_mode_string(dir: &Path) -> Option<String> {
    use std::os::unix::fs::PermissionsExt;
    let md = fs::symlink_metadata(dir.join("link")).ok()?;
    let bits = md.permissions().mode() & 0o777;
    let mut s = String::from("L");
    for shift in [6, 3, 0] {
        let g = (bits >> shift) & 0o7;
        s.push(if g & 0o4 != 0 { 'r' } else { '-' });
        s.push(if g & 0o2 != 0 { 'w' } else { '-' });
        s.push(if g & 0o1 != 0 { 'x' } else { '-' });
    }
    Some(s)
}

/// Put the host's values back where the emitter took them out, so the reply can
/// be compared as a whole.
fn scrub(s: &str, dir: &Path) -> String {
    let mut s = s.replace(&dir.to_string_lossy().to_string(), PH_DIR);
    #[cfg(unix)]
    if let Some(link_mode) = symlink_mode_string(dir) {
        s = s.replace(&link_mode, PH_LINK_MODE);
    }
    // The same advance-past-each-match scan the Go emitter uses. Restarting from
    // the beginning replaces the placeholder with itself forever; the Go side
    // learned that the expensive way.
    const KEY: &str = "\"modified\":\"";
    let mut out = String::with_capacity(s.len());
    let mut rest = s.as_str();
    loop {
        match rest.find(KEY) {
            None => {
                out.push_str(rest);
                return out;
            }
            Some(i) => {
                let after = &rest[i + KEY.len()..];
                match after.find('"') {
                    None => {
                        out.push_str(rest);
                        return out;
                    }
                    Some(j) => {
                        out.push_str(&rest[..i + KEY.len()]);
                        out.push_str(PH_MTIME);
                        rest = &after[j..];
                    }
                }
            }
        }
    }
}

#[test]
fn every_vector_reply_is_reproduced_whole() {
    let vf = vectors();
    let vs = vf["vectors"].as_array().expect("vectors is an array");
    assert_eq!(
        vs.len(),
        9,
        "the file carries only {} vectors, which is too few to be the committed contract — it \
         looks truncated rather than changed",
        vs.len()
    );

    // THE MODE-BEARING VECTORS ARE UNIX-ONLY, and that is stated here rather
    // than left to fail. `ls`'s MODE column and `lsjson`'s `permissions` are
    // this crate's unix rendering of Go's `FileMode.String()`; on Windows BOTH
    // implementations answer `-rw-rw-rw-` or `-r--r--r--` from the read-only
    // flag, which is a different answer and not one these vectors can carry.
    // The file's own not_pinned note says so.
    //
    // Latent until now: nothing skipped them and nothing has ever RUN this
    // binary on Windows — the cross build only links it.
    const UNIX_ONLY: [&str; 2] = ["ls", "lsjson"];

    let dir = scratch();
    let mut checked = 0usize;
    let mut skipped = 0usize;

    for v in vs {
        let name = v["command"].as_str().expect("command");
        let args_t = v["args"].as_str().expect("args");
        let args = args_t.replace(PH_DIR, &dir.path().to_string_lossy());

        if cfg!(not(unix)) && UNIX_ONLY.contains(&name) {
            skipped += 1;
            continue;
        }

        let got = commands::dispatch(&no_config(), "vectors-session", name, &args);

        let want_err = v["err_text"].as_str().unwrap_or("");
        if !want_err.is_empty() {
            match got {
                Reply::Err(ref e) => assert_eq!(
                    e, want_err,
                    "{name} {args_t}: this side's error text differs from Go's. The operator reads \
                     this string, so a different wording is a different command as far as they can tell"
                ),
                Reply::Ok(ref out) => panic!(
                    "{name} {args_t}: the file says this is the error {want_err:?} and this side \
                     succeeded with {out:?} — a port that accepts what Go refuses is the dangerous \
                     direction"
                ),
                Reply::NotMine => panic!("{name}: the dispatch does not carry a command the file pins"),
                // No thin vector names a command that ends the process; if one
                // ever did, this test's scratch directory would go with it.
                Reply::OkThenShutdown(..) => panic!(
                    "{name}: a thin vector asked for a command that shuts the process down"
                ),
            }
            checked += 1;
            continue;
        }

        let want = v["reply"].as_str().expect("reply");
        match got {
            Reply::Ok(out) => {
                // pwd's expected value follows cd, which this loop performs in
                // the file's own order.
                let base = if name == "pwd" {
                    dir.path().join("sub")
                } else {
                    dir.path().to_path_buf()
                };
                assert_eq!(
                    scrub(&out, &base),
                    want,
                    "{name} {args_t}: the reply differs from Go's"
                );
            }
            Reply::Err(e) => {
                panic!("{name} {args_t}: the file says this succeeds and this side returned {e:?}")
            }
            Reply::NotMine => panic!("{name}: the dispatch does not carry a command the file pins"),
            Reply::OkThenShutdown(..) => {
                panic!("{name}: a thin vector asked for a command that shuts the process down")
            }
        }
        checked += 1;
    }

    // EVERY VECTOR IS EITHER COMPARED OR SKIPPED FOR A NAMED REASON, and the
    // two are counted separately so a skip cannot pass for a comparison.
    assert_eq!(
        checked + skipped,
        vs.len(),
        "{checked} compared and {skipped} skipped out of {} vectors; a vector that is neither \
         is a line of the contract nobody checks",
        vs.len()
    );
    #[cfg(unix)]
    assert_eq!(
        skipped, 0,
        "nothing may be skipped on unix, where every vector in the file is answerable"
    );
    #[cfg(not(unix))]
    assert_eq!(
        skipped,
        UNIX_ONLY.len(),
        "exactly the mode-bearing vectors are skipped off unix, no more and no fewer"
    );
}

#[test]
fn the_dispatch_carries_exactly_tier_a_plus_the_named_two() {
    let vf = vectors();
    let named: Vec<&str> = vf["commands"]
        .as_array()
        .expect("commands is an array")
        .iter()
        .map(|c| c.as_str().expect("a command name"))
        .collect();
    assert_eq!(
        named.len(),
        7,
        "the file names {} commands; this batch is seven, so the check below would be weaker than \
         the contract",
        named.len()
    );

    for name in &named {
        assert!(
            commands::carries(name),
            "the file names {name} and the dispatch does not carry it: an operator typing it against \
             a Rust peer would get \"not mine\" for a command this core is supposed to answer"
        );
    }

    // THE BOUNDARY IN THE OTHER DIRECTION, and it is no longer a list of
    // deferred names: every one of them has been ported. The list used to say
    // which names must NOT be answered yet, because a half-ported handler that
    // replies is worse than one that says it is absent, and it was the record of
    // the batch boundary moving. `persist` was the last to leave it — all six of
    // its pieces.
    //
    // THE SIZE FIGURE IS GONE, and the reason it is gone rather than updated is
    // review D-M5: it read "measured at 7,104 lines of Go reference against
    // 7,714 lines of Rust", named no host and no date, and no reading of the
    // glob gave either number — the comment was written during the pass that
    // closed I5, whose whole ruling is that an undated count in a comment is
    // worse than no count. For the record, measured on Hackepeter-2.local
    // 2026-12-09 over `core-rs/src/{persist,dylib,dll}*.rs` and
    // `pkg/command/{persist,*dylib*,*dll*}.go` without their tests:
    // 8,896 lines of Rust against 14,140 of Go. It is in this sentence with its
    // host and its date, and nothing reads it — which is the only honest home
    // for a figure that exists to give a reader a sense of scale.
    //
    // AN EMPTY LOOP WOULD HAVE COMPARED NOTHING, which is this tree's own
    // recorded trap, so the check changes shape rather than emptying out: the
    // dispatch must carry EXACTLY the Tier A set and nothing else beyond `info`.
    // That catches both directions at once — a Tier A name the dispatch lost,
    // and a name nobody decided to carry — and it cannot go vacuous, because the
    // tier table is 67 rows and a guard in tests/refusal.rs pins that count.
    let tier_a = tier_a_commands();
    assert_eq!(
        tier_a.len(),
        20,
        "the refusal table names {} Tier A commands; the committed classification is 20, and this          test is only as strong as that number",
        tier_a.len()
    );
    for name in &tier_a {
        assert!(
            commands::carries(name),
            "Tier A names {name} and the dispatch does not carry it: an operator typing it              against a Rust peer would get a REFUSAL for a command this core is supposed to              answer, and the refusal would name a capability group as the reason"
        );
    }

    // AND NOTHING BEYOND IT EXCEPT THE TWO NAMED ONES.
    //
    // `info` is this core's own identity reply. This comment used to add "so it
    // has no tier to be in", and that was simply false: the table classifies it
    // as an UNGROUPED TIER C, which is what `tests/refusal.rs` has always
    // asserted of it. Found 2026-11-30 by the tier check below, written from the
    // wrong premise this sentence supplied. What makes `info` special is that it
    // is never REFUSED, not that it is unclassified.
    //
    // `tunnel` IS THERE BY THE OPERATOR'S DECISION of 2026-11-27, which reverses
    // the spec's non-goal "Any Tier B or Tier C command implemented in Rust".
    // Only its pure layer is carried — the verbs, the options, the path tables,
    // the status rendering — all held to `testdata/tunnel-vectors.json`, and the
    // Chrome work refused BY NAME with its reason. The vectors are the whole
    // licence for the entry: without them this is exactly the "two
    // implementations that disagree" the sentence below warns about.
    //
    // THE LIST STAYS A LIST, so a third name still fails here and whoever adds
    // it has to say why.
    //
    // AND THE TIE TO `tests/refusal.rs` IS NOT WHAT THIS COMMENT CLAIMED. It
    // said "the two cannot drift: both read `commands::carried()`". Reading the
    // same function is not the mechanism — each list being independently
    // EXHAUSTIVE against it is. Worse, the claim denied a drift that was real:
    // `refusal.rs` requires every exception to be Tier C AND ungrouped, and this
    // test checked the extras' tier not at all, so reclassifying `tunnel` to
    // Tier B failed there and stayed green here. Found by review 2026-11-28.
    //
    // SO THE TIER IS PINNED HERE TOO, below, through the same `refusal::classify`
    // the other guard uses. That is the mechanism, and it is now the one the
    // comment names.
    let mut extra: Vec<&str> = commands::carried()
        .iter()
        .copied()
        .filter(|n| !tier_a.contains(n))
        .collect();
    extra.sort();
    // EACH EXTRA IS WHAT THE TIER TABLE SAYS IT IS, asked of the table rather
    // than assumed from the name. `info` is unclassified on purpose — it is this
    // core's own identity reply, not a Go command with a capability gate — and
    // `tunnel` must be an UNGROUPED TIER C, which is exactly the condition
    // `tests/refusal.rs` imposes on an exception.
    for name in &extra {
        assert_eq!(
            refusal::classify(name).map(|(t, g)| (t.as_str(), g)),
            Some(("C", None)),
            "the dispatch carries {name:?} beyond Tier A, and an exception must be an \
             UNGROUPED TIER C — the same condition tests/refusal.rs imposes on its \
             NAMED_EXCEPTIONS. A reclassification used to fail there and pass here, because \
             this test checked the extras' tier not at all"
        );
    }

    assert_eq!(
        extra,
        vec!["info", "tunnel"],
        "the dispatch carries {extra:?} beyond Tier A. TWO are expected: `info`, this core's \
         own identity reply, which is never refused because a peer that could not answer it \
         is a peer the controller cannot identify; and `tunnel`, carried by the operator's decision of 2026-11-27 against the \
         spec's non-goal, with its pure layer held to testdata/tunnel-vectors.json and its \
         Chrome work refused by name. Anything else is a name nobody decided to carry, and \
         scope creep in a port is how a command ends up answered by two implementations that \
         disagree"
    );
}

#[test]
fn env_reports_the_environment_and_redacts_what_looks_secret() {
    // env is deliberately not in the vectors — its reply is the host's whole
    // environment. Both halves of its contract still matter to a port: the line
    // shape, and that a value a reasonable person would call secret does not
    // travel to the operator in clear.
    std::env::set_var("RD_VECTOR_PLAIN", "visible-value");
    std::env::set_var("RD_VECTOR_TOKEN", "super-secret");

    let out = match commands::dispatch(&no_config(), LOCAL_SESSION, "env", "") {
        Reply::Ok(s) => s,
        other => panic!("env did not answer: {other:?}"),
    };

    let lines: Vec<&str> = out.lines().collect();
    // A FLOOR ON PURPOSE, and a different reason from every other kept one.
    //
    // The 2026-12-03 sweep made 72 floors exact. NOT THIS ONE: these are the
    // lines `env` printed on THIS HOST at THIS MOMENT, not rows in a vectors
    // file. The count depends on the machine's environment, so there is no
    // emitted number to compare against and an exact one would fail on a
    // different host for no fault of the code. What it guards is that `env`
    // answered with something to check at all.
    assert!(
        lines.len() >= 2,
        "env returned {} line(s); the checks below would prove nothing",
        lines.len()
    );
    for l in &lines {
        assert!(
            l.contains('='),
            "env line {l:?} has no '=': the reply is KEY=VALUE joined by newlines, and a consumer \
             splitting on the wrong separator would mangle every variable"
        );
    }
    assert!(
        out.contains("RD_VECTOR_PLAIN=visible-value"),
        "env dropped a plain variable it was given: reporting the environment is the whole command"
    );
    assert!(
        !out.contains("super-secret"),
        "env reported a TOKEN variable's value in clear — it travels to the operator over the mesh \
         and into a transcript, which is the reason this command redacts at all"
    );
}

#[test]
fn an_unknown_name_is_not_mine_rather_than_an_error() {
    // The distinction is load-bearing: a later task answers names this core does
    // not carry with a refusal that names the capability and points at --via.
    // That task consumes this dispatch, so "not mine" must be distinguishable
    // from "I tried and failed".
    match commands::dispatch(&no_config(), LOCAL_SESSION, "no-such-command", "") {
        Reply::NotMine => {}
        other => panic!(
            "an unknown name gave {other:?}; the refusal task cannot tell \"this core does not \
             carry it\" from \"it ran and failed\", and the operator gets the wrong next step"
        ),
    }
}

// ---------------------------------------------------------------------------
// What the vectors cannot see.
//
// The file above pins REPLIES. Three properties of this tier are not replies at
// all, and each of them is something the Go side got wrong once and fixed:
// whose directory a relative path resolves against, whether `cd` moves the
// process, and that `peek` reads a BOUNDED prefix rather than the file.
// ---------------------------------------------------------------------------

/// Two operators on one host must not share a working directory.
///
/// This is `pkg/command/sessioncwd.go`'s entire reason for existing: `cd` used
/// to call `os.Chdir` and move the whole implant, so one operator's `cd /tmp`
/// sent the other's next relative path somewhere nobody chose. Commands arrive
/// on libp2p's per-stream task, so they already run concurrently — the race is
/// live, not hypothetical, and on a victim host it is how you touch a file you
/// did not mean to touch.
#[test]
fn two_sessions_keep_separate_working_directories() {
    let root = scratch();
    let a = root.path().join("sub");
    fs::create_dir(root.path().join("other")).expect("second dir");
    let b = root.path().join("other");

    assert!(matches!(
        commands::dispatch(&no_config(), "peer-A", "cd", &a.to_string_lossy()),
        Reply::Ok(_)
    ));
    assert!(matches!(
        commands::dispatch(&no_config(), "peer-B", "cd", &b.to_string_lossy()),
        Reply::Ok(_)
    ));

    let pwd_a = match commands::dispatch(&no_config(), "peer-A", "pwd", "") {
        Reply::Ok(s) => s,
        other => panic!("pwd for peer-A: {other:?}"),
    };
    assert_eq!(
        pwd_a,
        a.to_string_lossy(),
        "peer-B's cd moved peer-A's directory: this is the implant-wide chdir race the Go side \
         removed, reintroduced in the port"
    );

    commands::forget_session("peer-A");
    commands::forget_session("peer-B");
}

/// `cd` must not move the process.
///
/// A port that reaches for `set_current_dir` passes every reply vector and still
/// has the bug, because the reply is the same either way. The only way to see it
/// is to ask the process where it is.
#[test]
fn cd_does_not_move_the_process() {
    let before = std::env::current_dir().expect("cwd");
    let root = scratch();

    match commands::dispatch(
        &no_config(),
        "peer-chdir",
        "cd",
        &root.path().join("sub").to_string_lossy(),
    ) {
        Reply::Ok(_) => {}
        other => panic!("cd: {other:?}"),
    }

    assert_eq!(
        std::env::current_dir().expect("cwd"),
        before,
        "cd moved the PROCESS working directory. Every other operator on this host, and every \
         command that builds a relative path of its own, just followed this operator somewhere \
         they did not ask to go"
    );
    commands::forget_session("peer-chdir");
}

/// A relative path resolves against the session's directory, for every command
/// in the tier that takes one.
///
/// Go has a test whose whole job is answering "did I miss one"
/// (TestEveryOperatorPathCommandResolvesAgainstTheSession). This is its
/// counterpart: a command that forgot to resolve would read the process
/// directory and quietly operate on the wrong file.
#[test]
fn relative_paths_resolve_against_the_sessions_directory() {
    let root = scratch();
    let key = "peer-relative";
    match commands::dispatch(&no_config(), key, "cd", &root.path().to_string_lossy()) {
        Reply::Ok(_) => {}
        other => panic!("cd: {other:?}"),
    }

    // ls of a relative subdirectory, named without a leading path.
    match commands::dispatch(&no_config(), key, "ls", "sub") {
        Reply::Ok(out) => assert!(
            out.starts_with("MODE"),
            "ls of a relative path did not list: {out:?}"
        ),
        other => panic!("ls sub: {other:?} — it resolved against the process directory"),
    }

    // hash of a relative file must be the hash of THIS file.
    match commands::dispatch(&no_config(), key, "hash", "a.txt") {
        Reply::Ok(out) => assert!(
            out.contains("5d41402abc4b2a76b9719d911017c592"),
            "hash of a relative path gave {out:?}"
        ),
        other => panic!("hash a.txt: {other:?} — it resolved against the process directory"),
    }

    // peek, mkdir and lsjson likewise, and lsjson's `path` field must report the
    // ABSOLUTE path it resolved to, because the operator reads it back.
    match commands::dispatch(&no_config(), key, "peek", "a.txt 2") {
        // Padded, because Go uses StdEncoding and a consumer decoding with the
        // unpadded alphabet would reject it.
        Reply::Ok(out) => assert!(out.contains("\"b64\":\"aGU=\""), "peek gave {out:?}"),
        other => panic!("peek a.txt 2: {other:?}"),
    }
    match commands::dispatch(&no_config(), key, "mkdir", "made/deeper") {
        Reply::Ok(out) => assert!(
            out.contains(&*root.path().join("made/deeper").to_string_lossy()),
            "mkdir echoed {out:?}, not the absolute path it created"
        ),
        other => panic!("mkdir made/deeper: {other:?}"),
    }
    match commands::dispatch(&no_config(), key, "lsjson", "sub") {
        Reply::Ok(out) => assert!(
            out.contains(&format!(
                "{{\"path\":\"{}\"",
                root.path().join("sub").to_string_lossy()
            )),
            "lsjson reported {out:?} rather than the absolute path it listed"
        ),
        other => panic!("lsjson sub: {other:?}"),
    }

    commands::forget_session(key);
}

/// `..` and `.` are resolved LEXICALLY, without asking the filesystem.
///
/// Go's `filepath.Clean` does this, and the difference is visible on macOS: the
/// scratch directory lives under `/var`, which is a symlink to `/private/var`.
/// A port that canonicalised through the filesystem would answer
/// `/private/var/...` to an operator who typed `/var/...` — a different path in
/// every reply, every log line and every follow-up command.
#[test]
fn dot_segments_are_cleaned_lexically_and_symlinks_are_left_alone() {
    let root = scratch();
    let key = "peer-lexical";
    let noisy = format!("{}/sub/../sub/.", root.path().to_string_lossy());

    match commands::dispatch(&no_config(), key, "cd", &noisy) {
        Reply::Ok(out) => assert_eq!(
            out,
            format!(
                "Changed directory to: {}/sub",
                root.path().to_string_lossy()
            ),
            "cd did not clean the path lexically. Either the dot segments survived, or it \
             canonicalised through the filesystem and answered a path the operator never typed"
        ),
        other => panic!("cd {noisy}: {other:?}"),
    }
    commands::forget_session(key);
}

/// `peek` returns a BOUNDED prefix, never the file.
///
/// The bound is the command's purpose twice over: it keeps a large file off the
/// mesh, and on a suspected canary file it keeps the read itself small. A port
/// that read the whole file and sliced it afterwards would pass every vector in
/// the file — the five-byte scratch file cannot tell the difference — and would
/// have thrown away both reasons the command exists.
#[test]
fn peek_is_bounded_and_takes_the_byte_count_as_the_last_token() {
    let root = scratch();
    let key = "peer-peek";
    let big = root.path().join("big with spaces.bin");
    fs::write(&big, vec![b'A'; 200 * 1024]).expect("big file");

    // The cap: 64 KiB, whatever was asked for. The path contains spaces, so the
    // byte count has to be read as the LAST token rather than the second.
    let out = match commands::dispatch(
        &no_config(),
        key,
        "peek",
        &format!("{} 200000", big.to_string_lossy()),
    ) {
        Reply::Ok(s) => s,
        other => panic!("peek of a path with spaces: {other:?} — the argument split is wrong"),
    };
    let v: Value = serde_json::from_str(&out).expect("peek returns JSON");
    assert_eq!(
        v["read"].as_u64(),
        Some(64 * 1024),
        "peek returned {} bytes for a 200 KiB file; the 64 KiB cap is what keeps a large file off \
         the mesh",
        v["read"]
    );
    assert_eq!(
        v["size"].as_u64(),
        Some(200 * 1024),
        "size is the file's, not the prefix's"
    );
    assert_eq!(
        v["eof"].as_bool(),
        Some(false),
        "a 64 KiB prefix of a 200 KiB file is not eof"
    );

    // A zero or negative count is a refusal, not an empty success: it is a typo,
    // and answering it with "here are no bytes" hides that.
    for bad in ["0", "-1", "abc"] {
        match commands::dispatch(
            &no_config(),
            key,
            "peek",
            &format!("{} {bad}", big.to_string_lossy()),
        ) {
            Reply::Err(e) => assert_eq!(e, "invalid maxbytes", "peek {bad}: wrong wording"),
            other => panic!("peek with a count of {bad} gave {other:?}"),
        }
    }
    commands::forget_session(key);
}

/// `hash` with no argument hashes the RUNNING IMAGE, and says so.
///
/// This is the form an operator uses to ask "is this build already in a
/// defender's feed", so the reply has to name what was hashed. The Go side
/// prefers `/proc/self/exe` on Linux because it still opens after the binary has
/// been unlinked from disk, which is the case that matters for a staged implant.
#[test]
fn hash_with_no_argument_hashes_the_running_image() {
    let out = match commands::dispatch(&no_config(), "peer-self", "hash", "") {
        Reply::Ok(s) => s,
        other => panic!("hash with no argument: {other:?}"),
    };
    assert!(
        out.starts_with("Target: running implant ("),
        "hash of the running image must name what it hashed; it said {:?}",
        out.lines().next().unwrap_or("")
    );
    for label in ["MD5:", "SHA1:", "SHA256:"] {
        assert!(
            out.contains(label),
            "hash of the running image omitted {label}"
        );
    }
    // The digest of the test binary itself, which is a real file: the point is
    // that the stream completed, not the value.
    let sha = out
        .lines()
        .find_map(|l| l.strip_prefix("SHA256: "))
        .expect("a SHA256 line");
    assert_eq!(sha.len(), 64, "SHA256 of the running image is {sha:?}");
    commands::forget_session("peer-self");
}

/// The Tier A commands, read from the refusal table rather than listed here.
///
/// FROM THE FILE, because a second list would be a second thing to forget: the
/// table is the committed classification and tests/refusal.rs pins its row count
/// at 67, so a name silently leaving Tier A fails there first.
fn tier_a_commands() -> Vec<&'static str> {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/refusal-vectors.json");
    let raw: &'static str = Box::leak(
        fs::read_to_string(p)
            .unwrap_or_else(|e| panic!("reading {p}: {e}"))
            .into_boxed_str(),
    );
    let v: Value = serde_json::from_str(raw).unwrap_or_else(|e| panic!("parsing {p}: {e}"));
    let mut out: Vec<&'static str> = v["complete_table"]
        .as_array()
        .expect("complete_table")
        .iter()
        .filter(|r| r["tier"].as_str() == Some("A"))
        .map(|r| {
            let name: &'static str = Box::leak(
                r["command"]
                    .as_str()
                    .expect("command")
                    .to_string()
                    .into_boxed_str(),
            );
            name
        })
        .collect();
    out.sort();
    out
}

/// THE MODULE DOCS THAT DESCRIBE THE DISPATCH ARE HELD TO THE DISPATCH.
///
/// WHY: three of them were false, and each had been true once.
/// `commands.rs` said seven Tier A names were ABSENT and that "a test pins
/// that" — all seven are carried, `carries` returns true for every one, and no
/// such test exists. `persist.rs` and `tests/persist.rs` said `persist` is "NOT
/// WIRED INTO THE DISPATCH" and that the core answers it with the not-carried
/// refusal — it is dispatched, and `tests/refusal.rs` now FORBIDS a
/// not-carried vector for a carried command, so that clause described
/// behaviour a guard rejects. All three drifted over roughly a hundred and
/// forty commits while the code moved under them. Found by review 2026-11-30.
///
/// A DOC COMMENT IS THE ONE PLACE NOTHING CHECKS, and that is why this class
/// keeps returning: correcting an instance adds no reader. So this reads the
/// files' own text.
///
/// IT IS A BLACKLIST, with the same limit the `tunnel` guard states: it catches
/// these sentences coming back, not the next false claim somebody writes. What
/// makes it worth having is that all three sat in the tree for months while
/// every carried command contradicted them.
#[test]
fn no_module_doc_claims_a_carried_command_is_absent() {
    let commands_rs = include_str!("../src/commands.rs");
    let persist_rs = include_str!("../src/persist.rs");

    // `commands.rs`: the seven-are-absent claim, and the test that does not exist.
    for retired in [
        "thin tier are absent",
        "reports false for all of\n//! them, and a test pins that",
        "reports false for all of them, and a test pins that",
    ] {
        assert!(
            !commands_rs.contains(retired),
            "src/commands.rs carries {retired:?} again. Every Tier A name is in CARRIED with a \
             dispatch arm and `carries` returns true for all of them; thin_commands.rs asserts \
             exactly that twenty times just above here"
        );
    }

    // `persist.rs` and its test file: the not-wired claim.
    for (what, src) in [
        ("src/persist.rs", persist_rs),
        ("tests/persist.rs", PERSIST_TEST_SRC),
    ] {
        for retired in [
            "NOT YET WIRED INTO THE DISPATCH",
            "IS NOT WIRED INTO THE DISPATCH",
        ] {
            assert!(
                !src.contains(retired),
                "{what} carries {retired:?} again. `persist` is in CARRIED and is routed to \
                 persist::persist, and tests/refusal.rs forbids a not-carried vector for a \
                 carried command — so the sentence describes behaviour a guard rejects"
            );
        }
    }

    // AND THE DISPATCH IS WHAT THE DOCS NOW SAY IT IS, asked of the dispatch
    // rather than of the prose — otherwise this is only a spell-checker.
    for name in [
        "ps", "run", "scan", "kill", "purge", "retime", "reident", "persist",
    ] {
        assert!(
            commands::carries(name),
            "{name} is not carried, so the corrected docs are wrong in the other direction. \
             Fix the doc, not this test"
        );
    }
}

const PERSIST_TEST_SRC: &str = include_str!("persist.rs");
