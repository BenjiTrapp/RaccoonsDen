// The binary, started as a program.
//
// Everything else in this crate tests a function. This file tests the three
// things that only exist once there is a process: that it reads its OWN image
// for its configuration, that it refuses to start when one of its inputs is
// missing, and that the mesh key is taken from the environment rather than from
// argv.
//
// A plain `cargo build` produces an image with NO appended configuration, which
// is exactly the case that must fail — so these tests get the refusals for free
// and the success path is the live-lab stage's job (the plan's Task 19), where
// `kitgen corecfg append` has run.

use std::process::Command;

/// The binary cargo just built. `CARGO_BIN_EXE_<name>` is set for integration
/// tests, so this is the real artifact rather than a rebuild with different
/// flags.
fn core_bin() -> &'static str {
    env!("CARGO_BIN_EXE_core-rs")
}

fn run(env: &[(&str, &str)], args: &[&str]) -> (i32, String, String) {
    let mut c = Command::new(core_bin());
    c.args(args);
    // A clean environment: an inherited MESH_PSK from the developer's shell
    // would make the "no key" case pass for the wrong reason.
    c.env_remove("MESH_PSK");
    c.env_remove("RD_DEBUG");
    for (k, v) in env {
        c.env(k, v);
    }
    let out = c.output().expect("the binary runs");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn an_image_with_no_configuration_does_not_start() {
    // THE POINT OF for_startup. An unconfigured core has no operator public
    // key, so it would verify no command's signature — and a core that runs
    // anything it is told is worse than one that does not run.
    let (code, out, err) = run(&[("MESH_PSK", "correct horse battery staple")], &[]);
    assert_ne!(
        code, 0,
        "an unconfigured core exited 0:\nstdout: {out}\nstderr: {err}"
    );
    assert!(
        !out.contains("peer "),
        "it announced a peer id before its configuration was checked, so it had already joined \
         something:\n{out}"
    );
    assert!(
        !err.is_empty(),
        "it failed silently; the operator cannot tell this from a crash"
    );
}

#[test]
fn the_configuration_is_checked_before_the_environment_is_even_read() {
    // The ORDER, which is the property worth pinning here. An unconfigured core
    // has no operator public key, so it must refuse before it looks at a mesh
    // key at all: a core that reported "no MESH_PSK" first would invite the
    // operator to supply one and try again, when the image itself is the
    // problem and no key would ever fix it.
    //
    // Both refusals are exercised: with no key in the environment and with one,
    // an unconfigured image gives the SAME answer.
    let (code_without, _, err_without) = run(&[], &[]);
    let (code_with, _, err_with) = run(&[("MESH_PSK", "correct horse battery staple")], &[]);

    assert_ne!(code_without, 0, "a core with no mesh key started");
    assert_ne!(code_with, 0, "an unconfigured core started");
    assert_eq!(
        err_without, err_with,
        "the refusal changed when a mesh key was supplied, so the environment was read before the \
         image was judged"
    );
    assert!(
        err_without.contains("corecfg") || err_without.contains("configuration"),
        "the refusal does not name the configuration, which is what is actually missing: \
         {err_without:?}"
    );
}

#[test]
fn the_mesh_key_is_never_taken_from_argv() {
    // A flag would put the key in /proc/<pid>/cmdline, where every local user
    // on the host can read it. cmd/stub states the rule for the Go side and
    // pkg/capmod makes the same choice for a module's key.
    //
    // THE EXIT CODE CANNOT CARRY THIS CLAIM, and it used to be asked to.
    // `assert_ne!(code, 0)` was written as "checked by behaviour rather than by
    // reading the source" — but an unconfigured image exits non-zero anyway,
    // which `an_image_with_no_configuration_does_not_start` above establishes,
    // so a core that DID read `--psk` would pass this unchanged.
    //
    // MEASURED 2026-12-08 on the built binary, all three identical:
    //
    //   env -i core-rs --psk <key>          core: corecfg: no configuration …
    //   env -i core-rs                      core: corecfg: no configuration …
    //   env -i MESH_PSK=<key> core-rs       core: corecfg: no configuration …
    //
    // The configuration gate fires first in every case, so no argument can be
    // distinguished behind it on a test binary — which has no appended blob and
    // never will. Review D-I8.
    //
    // SO WHAT IS CHECKED IS WHAT IS CHECKABLE, and the rest is pinned on the
    // source, said rather than dressed up as behaviour:
    let (code, _out, err) = run(&[], &["--psk", "correct horse battery staple"]);
    assert_ne!(
        code, 0,
        "the core started with no configuration. This assertion does NOT show that --psk was \
         refused — the config gate would stop it either way — it shows the flag did not become \
         a configuration source"
    );
    assert!(
        err.contains("corecfg") || err.contains("configuration"),
        "the refusal must still be the CONFIGURATION one: if `--psk` ever takes the core past \
         that gate, the flag has become a way in and this is where it shows: {err:?}"
    );
    // THE ONE THAT ACTUALLY FAILS ON THE DEFECT: the key must not appear in the
    // output, which a core that parsed and echoed it would.
    assert!(
        !err.contains("correct horse battery staple"),
        "it echoed the key it was given into its own error output: {err:?}"
    );

    // AND NO ARGV PARSING FOR THE KEY EXISTS AT ALL, which is the claim the exit
    // code was standing in for. A token search, not prose, so no normalisation
    // is needed.
    let main_rs = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/main.rs"))
        .expect("reading src/main.rs");
    let code_only: String = main_rs
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !code_only.contains("--psk"),
        "src/main.rs handles a `--psk` argument. The key would then sit in \
         /proc/<pid>/cmdline for every local user on the host, which is the whole reason \
         `$MESH_PSK` is the only way in"
    );
}

#[test]
fn a_refusal_names_what_is_missing_and_leaks_nothing_else() {
    // The error path of an implant is a place host detail escapes. One line,
    // and nothing that is not about the missing input.
    let (_code, _out, err) = run(&[("MESH_PSK", "x")], &[]);
    assert!(
        err.lines().count() <= 2,
        "the refusal is {} lines; an implant's failure is not a stack trace:\n{err}",
        err.lines().count()
    );
    for leak in [
        "/Users/",
        "/home/",
        "panicked",
        "RUST_BACKTRACE",
        "core_rs::",
    ] {
        assert!(
            !err.contains(leak),
            "the refusal carries {leak:?}, which says more about this host than the operator \
             asked for: {err:?}"
        );
    }
}

#[test]
fn the_identity_path_is_an_argument_and_the_key_still_is_not() {
    // THE ONE THING E-I4 ADDED TO ARGV, and the line that must not blur with
    // the rule above it: a PATH is not a secret, and the Go rascal puts the
    // same thing on its own command line (`rascal/main.go:311`,
    // `--identity <path>`). A PRIVATE KEY read FROM that path is a secret and
    // never touches argv, which is the distinction `--psk` is refused on.
    //
    // WHY A SOURCE READ. The config gate fires before any argument is looked
    // at, so a test binary — which has no appended blob and never will —
    // cannot be driven far enough to show the parse. The same reasoning as
    // review D-I8, and said rather than dressed up as behaviour.
    let main_rs = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/main.rs"))
        .expect("reading src/main.rs");
    let code_only: String = main_rs
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");

    assert!(
        code_only.contains("--identity="),
        "src/main.rs does not handle `--identity=`. Without it every restart arrives under a \
         new peer id, and a Go anchor already at its twelve-peer ceiling can never re-admit \
         this core: pkg/node/gater.go:53 refuses a peer its PeerManager does not know, and the \
         manager is keyed on the id the restart threw away"
    );
    // THE EQUALS FORM, because the unrecognised-argument message promises it and
    // `--peer` was already bitten by the space form being silently dropped.
    assert!(
        !code_only.contains("\"--identity\"") && !code_only.contains("'--identity'"),
        "src/main.rs looks for a bare `--identity`; the only form this core accepts is \
         `--identity=<path>`, which is what its own diagnostic tells the operator"
    );
    // AND THE DIAGNOSTIC NAMES BOTH FORMS. An operator who typed one of them
    // with a space gets a message that lists what IS accepted; a message that
    // still named only --peer would send them looking for a flag that exists.
    let prose = main_rs.replace('\n', " ");
    let squashed: String = prose
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
        .replace("// ", "")
        .replace("///", "");
    assert!(
        squashed.contains("--peer=<multiaddr> and --identity=<path>"),
        "the unrecognised-argument message does not list both accepted forms, so an operator \
         who wrote `--identity /tmp/k` is told only about --peer"
    );
    // AND THE KEY RULE IS UNCHANGED, asserted here too because this test is
    // where someone widening argv will be reading.
    assert!(
        !code_only.contains("--psk"),
        "src/main.rs handles a `--psk` argument"
    );
}
