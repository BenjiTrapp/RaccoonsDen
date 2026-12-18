// Running a child process, and the two commands that end this one, against the
// Go reference's own vectors.
//
// The contract is `core-rs/testdata/exec-vectors.json`, a byte-identical copy
// of `pkg/command/testdata/exec-vectors.json`; a Go test compares the two.
//
// WHY THE REPLY IS PINNED AND THE PROCESS HANDLING IS NOT: a process cannot be
// committed to a file, and the assembly is the part two implementations must
// agree on. The effects — the runtime cap, the output cap, what gets killed —
// are exercised here against real children instead.

use std::fs;
use std::time::Duration;

use core_rs::exec::{self, Shutdown, EXEC_TIMEOUT, MAX_OUTPUT_BYTES, SHUTDOWN_DELAY};
use serde_json::Value;

fn vectors() -> Value {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/exec-vectors.json");
    let raw = fs::read_to_string(p).unwrap_or_else(|e| {
        panic!(
            "reading {p}: {e}\nRefresh it with: cp pkg/command/testdata/exec-vectors.json \
             core-rs/testdata/exec-vectors.json"
        )
    });
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parsing {p}: {e}"))
}

#[test]
fn the_constants_match_the_reference() {
    let v = vectors();
    let c = &v["constants"];
    assert_eq!(
        c["exec_timeout_seconds"].as_u64().unwrap(),
        EXEC_TIMEOUT.as_secs(),
        "the runtime cap differs from Go's"
    );
    assert_eq!(
        c["max_output_bytes"].as_u64().unwrap() as usize,
        MAX_OUTPUT_BYTES,
        "the output cap differs from Go's"
    );
    assert_eq!(
        c["shutdown_delay_ms"].as_u64().unwrap(),
        SHUTDOWN_DELAY.as_millis() as u64,
        "the shutdown delay differs from Go's; too short and the reply does not leave, too \
         long and the operator waits"
    );
    // The two operator-facing literals, compared as whole strings: a near-miss
    // in either is a string an operator's eye reads as the same thing and a
    // transcript grep does not.
    assert_eq!(
        c["truncation_marker"].as_str().unwrap(),
        "\n[truncated: output exceeded 1MB limit]"
    );
    assert_eq!(
        c["kill_banner"].as_str().unwrap(),
        "[killed: exceeded 30s timeout]"
    );
}

#[test]
fn every_assembly_vector_is_reproduced_byte_for_byte() {
    let v = vectors();
    let rows = v["assembly"].as_array().expect("assembly");
    assert_eq!(
        rows.len(),
        13,
        "{} assembly vectors; the file emits 13",
        rows.len()
    );

    for row in rows {
        let name = row["name"].as_str().unwrap();
        let got = exec::assemble(
            row["stdout"].as_str().unwrap_or(""),
            row["stderr"].as_str().unwrap_or(""),
            row["truncated"].as_bool().unwrap_or(false),
            row["timed_out"].as_bool().unwrap_or(false),
            row["err_text"].as_str().unwrap_or(""),
        );
        assert_eq!(
            got,
            row["reply"].as_str().unwrap(),
            "assembly/{name}: wrong reply. {}",
            row["why"].as_str().unwrap_or("")
        );
    }
}

#[test]
fn the_shutdown_commands_answer_before_they_act() {
    // THE PROPERTY THAT MATTERS, and the reason kill/purge return a Shutdown
    // instead of calling exit: a handler that ended the process itself would be
    // correct about the effect and silent about it. The reply has not been sent
    // when the handler runs.
    let v = vectors();
    for row in v["lifecycle"].as_array().expect("lifecycle") {
        let cmd = row["command"].as_str().unwrap();
        let (reply, what) = match cmd {
            "kill" => exec::kill(),
            "purge" => exec::purge(),
            other => panic!("the file carries a lifecycle vector for {other:?}"),
        };
        assert_eq!(
            reply,
            row["reply"].as_str().unwrap(),
            "{cmd}: wrong reply text"
        );
        assert_eq!(
            row["delay_ms"].as_u64().unwrap(),
            SHUTDOWN_DELAY.as_millis() as u64,
            "{cmd}: the file's delay differs from this core's"
        );
        let want = match cmd {
            "kill" => Shutdown::Exit,
            _ => Shutdown::PurgeAndExit,
        };
        assert_eq!(what, want, "{cmd}: wrong action");
    }
}

// ── The effects, against real children ───────────────────────────────────────

#[test]
fn run_captures_stdout() {
    let out = exec::run("echo hello").expect("a successful command");
    assert_eq!(out, "hello", "the trailing newline must be trimmed");
}

#[test]
fn run_captures_stderr_and_reports_a_nonzero_exit() {
    // Both halves at once: the program's own words reach the operator AND the
    // non-zero exit is an error, exactly as Go's shell path reports it.
    let err = exec::run("echo oops 1>&2; exit 3").expect_err("a failing command");
    assert!(
        err.contains("oops"),
        "the program's own output is missing from {err:?}"
    );
    assert!(
        !err.contains("exit status"),
        "the exit status replaced output that existed: {err:?}. Only an EMPTY reply gets it"
    );
}

#[test]
fn run_reports_the_exit_status_when_the_program_said_nothing() {
    let err = exec::run("exit 127").expect_err("a failing command");
    assert_eq!(
        err, "exit status 127",
        "with no output, the status is the operator's only clue"
    );
}

#[test]
fn an_empty_command_line_is_silence_and_not_an_error() {
    assert_eq!(exec::run("").expect("empty is legal"), "");
    assert_eq!(exec::run("   \t ").expect("whitespace is legal"), "");
}

#[test]
fn run_does_not_wait_on_stdin() {
    // A reader with no input must see EOF at once, not block until the runtime
    // cap: without that, `run cat` hangs for 30 s and an operator reads it as a
    // dead implant.
    //
    // WHAT THIS TEST CANNOT ESTABLISH, measured by mutation: replacing
    // Stdio::null() with Stdio::inherit() keeps it green, because the test
    // harness's own stdin is already not a terminal. The guard matters in the
    // FIELD — a core started from a shell, or with an inherited pipe — and
    // nothing here can tell the two settings apart. Kept because it still
    // catches a `run` that waits on stdin for any OTHER reason, and recorded so
    // it is not mistaken for proof of the setting.
    let out = exec::run("cat").expect("cat with no stdin ends at once");
    assert_eq!(out, "");
}

#[test]
fn output_past_the_cap_is_truncated_and_says_so() {
    // Slightly over 1 MiB from a single write, so the cap is crossed mid-chunk.
    let line = "x".repeat(1024);
    let cmd = format!("i=0; while [ $i -lt 1100 ]; do printf '%s' '{line}'; i=$((i+1)); done");
    let out = exec::run(&cmd).expect("a successful command");
    assert!(
        out.ends_with("[truncated: output exceeded 1MB limit]"),
        "a {} byte reply does not carry the marker",
        out.len()
    );
    assert!(
        out.len() < MAX_OUTPUT_BYTES + 200,
        "the reply is {} bytes: more than the cap plus the marker was buffered, so the cap \
         bounds the MESSAGE and not the MEMORY",
        out.len()
    );
}

#[test]
fn a_command_that_outlives_the_cap_is_killed_and_the_banner_says_why() {
    // EXEC_TIMEOUT is 30 s, which is too long for a test, so this checks the
    // mechanism on the assembly instead and the real cap is left to the live
    // lab. What IS checked here: the banner wins over the truncation marker,
    // which is the ordering a reordered return would break.
    let both = exec::assemble("some output", "", true, true, "");
    assert_eq!(
        both, "[killed: exceeded 30s timeout]\nsome output",
        "a timed-out AND truncated command must carry the banner and NOT the marker"
    );
}

#[test]
fn a_child_that_fills_one_pipe_while_the_other_is_idle_does_not_deadlock() {
    // Each stream is read on its own thread. Reading them in sequence instead
    // deadlocks here: the child fills the stderr pipe's buffer and blocks,
    // while this side waits for stdout to end. The cap is well past a pipe
    // buffer, so this is reachable in practice and not a theoretical case.
    let line = "y".repeat(1024);
    let cmd = format!(
        "i=0; while [ $i -lt 400 ]; do printf '%s' '{line}' 1>&2; i=$((i+1)); done; echo done"
    );
    let out = std::thread::spawn(move || exec::run(&cmd))
        .join()
        .expect("the run thread must not hang");
    let out = out.expect("a successful command");
    assert!(
        out.contains("done"),
        "stdout is missing, so the streams were not read concurrently"
    );
}

#[test]
fn the_cap_constants_are_what_the_module_documents() {
    assert_eq!(EXEC_TIMEOUT, Duration::from_secs(30));
    assert_eq!(MAX_OUTPUT_BYTES, 1 << 20);
    assert_eq!(SHUTDOWN_DELAY, Duration::from_millis(500));
}

/// A shell command ending in `&` must not hold `run` open for the daemon's life.
///
/// THE DEFECT THIS PINS, measured on darwin/arm64 before the fix:
/// `run("sleep 5 & echo started")` returned after **5.011 s**. The shell exits
/// at once, so the 30-second cap never fires — it only runs while the child is
/// alive — and the backgrounded grandchild inherits the pipe's write end, so the
/// reader threads never see EOF. They were joined unconditionally, and
/// `JoinHandle::join` has no timeout, so `run` was held for as long as the
/// daemon lived. Four such commands hold all four COMMAND_WORKERS and the core
/// answers nothing, ever, with no diagnostic anywhere.
///
/// THE BOUND IS READER_GRACE, NOT ZERO, and that is parity rather than a
/// compromise: Go's `cmd.WaitDelay` is two seconds for this exact case ("a child
/// process that exits but leaves its I/O pipes unclosed"), so the reference also
/// takes about two seconds here. After the fix: 2.035 s.
/// UNIX ONLY, and by `cfg` rather than by an early return: `&` is not a
/// backgrounding operator for cmd.exe, so there is nothing to measure there.
#[cfg(unix)]
#[test]
fn a_backgrounded_child_cannot_hold_run_open() {
    let started = std::time::Instant::now();
    let got = exec::run("sleep 5 & echo started");
    let took = started.elapsed();

    // Generous on the upper side and still far below the daemon's own life: the
    // point is that `run` is bounded by READER_GRACE and not by `sleep 5`.
    let ceiling = exec::READER_GRACE + Duration::from_secs(2);
    assert!(
        took < ceiling,
        "run took {took:?}, which is past READER_GRACE ({:?}) plus a margin; the \
         reader wait is unbounded again and a daemon can hold a command worker",
        exec::READER_GRACE
    );
    assert!(
        took < Duration::from_secs(4),
        "run took {took:?}, which is long enough to be waiting on `sleep 5` itself"
    );
    assert_eq!(
        got.as_deref(),
        Ok("started"),
        "the output written before the shell exited must still be the answer"
    );
}

/// The child runs in its OWN process group, which is what lets a timeout reap
/// what the command spawned.
///
/// ASKED OF THE KERNEL, not of the code: the child reports its own process group
/// and it must differ from this test process's. `pkg/command/shell_unix.go:77`
/// sets `SysProcAttr{Setpgid: true}` for the same reason, and the comment that
/// used to stand in `exec.rs` recorded the absence of this as accepted — with a
/// stated reason ("a libc dependency this crate does not carry") that was false.
/// UNIX ONLY, and it has to be `cfg` and not a runtime check: `libc` lives
/// under `[target.'cfg(unix)'.dependencies]`, so a `cfg!(windows)` early return
/// still fails to COMPILE for the windows target. Caught by building the test
/// binaries for all three targets, which is the only thing that catches it.
#[cfg(unix)]
#[test]
fn the_child_runs_in_its_own_process_group() {
    // TWO MECHANISMS, because `ps -o pgid= -p` is not portable and the one that
    // failed is not a defect in this code.
    //
    // MEASURED 2026-11-26: on alpine, BusyBox's `ps` rejects `-p` outright
    // ("ps: unrecognized option: p"), so this test failed with a usage banner
    // where a pgid should have been — on a host where the process group is set
    // perfectly well. Linux has the number in `/proc/self/stat`, which no
    // utility has to support; darwin has no `/proc` and a real `ps`.
    //
    // `sed 's/.*) //'` FIRST, not `cut -f5`: field 2 of that line is the command
    // name in parentheses and may contain spaces, so counting fields from the
    // left is wrong for any process whose name has one. After the last `)` the
    // fields are state, ppid, pgrp — pgrp is the third.
    let out = exec::run(
        "if [ -r /proc/self/stat ]; then sed 's/.*) //' /proc/self/stat | cut -d' ' -f3; \
         else ps -o pgid= -p $$; fi",
    )
    .expect("neither /proc/self/stat nor ps could report the child's process group");
    let child_pgid: i64 = out
        .trim()
        .parse()
        .unwrap_or_else(|e| panic!("could not read a pgid out of {out:?}: {e}"));
    // SAFETY: getpgrp(2) takes no arguments and cannot fail.
    let own_pgid = unsafe { libc::getpgrp() } as i64;
    assert_ne!(
        child_pgid, own_pgid,
        "the child shares this process's group, so a timeout would kill only the \
         shell and leave whatever it spawned running"
    );
}
