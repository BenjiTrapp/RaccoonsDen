//! Running a child process, and the two commands that answer and then end this
//! one.
//!
//! The contract is `core-rs/testdata/exec-vectors.json`, a byte-identical copy
//! of `pkg/command/testdata/exec-vectors.json`; a Go test compares the two.
//!
//! # What is pinned here and what is not
//!
//! The REPLY is pinned: how two streams, a runtime cap, an output cap and an
//! exit status become the text an operator reads. Starting the child, putting it
//! in its own process group and killing the group on a timeout are EFFECTS, and
//! they are this module's problem but not the vectors'.
//!
//! # The order is the contract, and two steps of it are easy to get wrong
//!
//! - The TIMEOUT RETURNS EARLY. A command that both timed out and overflowed
//!   its output cap carries the kill banner and NO truncation marker. A port
//!   that applied both reports two faults where the reference reports one.
//! - The trim happens BEFORE the banner and the marker.
//!
//! # `kill` and `purge` answer first
//!
//! Without the delay the process stops being able to send before the reply
//! leaves, and an operator sees a timeout — which is exactly what a LOST
//! implant looks like. The two need telling apart.

use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The runtime cap, matching `pkg/command`'s `ExecTimeout`.
pub const EXEC_TIMEOUT: Duration = Duration::from_secs(30);

/// How long `run` waits for the output readers AFTER the child has settled.
///
/// GO'S `cmd.WaitDelay`, the same two seconds, and for the reason Go's own
/// documentation gives: "a child process that exits but leaves its I/O pipes
/// unclosed". A command ending in `&` is exactly that case.
pub const READER_GRACE: Duration = Duration::from_secs(2);

/// The output cap, matching `MaxOutputSize`. Per stream, as in Go.
pub const MAX_OUTPUT_BYTES: usize = 1 << 20;

/// How long `kill` and `purge` wait before acting.
pub const SHUTDOWN_DELAY: Duration = Duration::from_millis(500);

pub const KILL_REPLY: &str = "shutting down";
pub const PURGE_REPLY: &str = "purging";

/// Appended when either stream reached the output cap.
///
/// `1MB` IS A LITERAL and [`MAX_OUTPUT_BYTES`] is not rendered into it. The
/// reference does the same, and this is an operator-facing string: a port that
/// formatted the constant writes `1048576 bytes` and the two disagree.
const TRUNCATION_MARKER: &str = "\n[truncated: output exceeded 1MB limit]";

/// The kill banner, with the cap rendered as Go's `time.Duration` prints it.
fn kill_banner() -> String {
    // Go's %s on a 30s Duration is "30s". Written out rather than computed from
    // EXEC_TIMEOUT, because Rust's Debug for Duration prints "30s" too but for
    // 90s Go prints "1m30s" and Rust prints "90s" — so a computed banner would
    // agree only by coincidence at this one value.
    format!("[killed: exceeded {} timeout]", "30s")
}

/// Turn a finished child process into the reply an operator reads.
///
/// `err_text` is the runtime's own description of the failure, or empty when the
/// child succeeded. It becomes the reply ONLY when there is nothing else to say:
/// the program's own words always win, so a failed command does not leak this
/// core's implementation language into its answer.
pub fn assemble(
    stdout: &str,
    stderr: &str,
    truncated: bool,
    timed_out: bool,
    err_text: &str,
) -> String {
    let mut out = stdout.to_string();
    // One newline, and only when BOTH sides have something.
    //
    // REDUNDANT TODAY, and kept anyway for the reason the Go side gives: the
    // trim below removes a leading newline, so an unconditional join produces
    // the same bytes for every input, and no vector can catch the condition's
    // removal while the trim is what it is.
    if !stderr.is_empty() {
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(stderr);
    }
    let mut out = out.trim().to_string();

    if timed_out {
        return kill_banner() + "\n" + &out;
    }
    if truncated {
        out.push_str(TRUNCATION_MARKER);
    }
    if !err_text.is_empty() && out.is_empty() {
        out = err_text.to_string();
    }
    out
}

/// `run`: one shell command, bounded and capped.
///
/// ONE-SHOT BY DESIGN, as in Go: there is no interactive channel over the mesh,
/// so a bare interpreter blocks on absent stdin and is killed at the timeout.
///
/// BOUNDED IN BOTH THE WAYS GO BOUNDS IT, and neither was true before. The
/// comment that stood here recorded the process-group divergence as accepted and
/// gave a reason that was FALSE — "a libc dependency this crate does not carry"
/// — while `Cargo.toml` has carried `libc` on unix since the facts work needed
/// `geteuid`. Both halves are ported now:
///
///  1. THE CHILD GETS ITS OWN PROCESS GROUP (`setpgid` before `exec`) and a
///     timeout kills the GROUP, so a timed-out command reaps what it spawned.
///     The reference does this at `pkg/command/shell_unix.go:77,80`. Without it
///     the host slowly accumulated orphans.
///  2. THE OUTPUT READERS ARE WAITED ON FOR A BOUNDED TIME, which is Go's
///     `cmd.WaitDelay` (`shell_unix.go:85`) and matters far more. A shell
///     command ending in `&` exits AT ONCE while the backgrounded grandchild
///     inherits the pipe's write end, so the readers never see EOF — and
///     `JoinHandle::join` has no timeout. MEASURED: `run("sleep 5 & echo
///     started")` returned after 5.011 s, and the 30-second cap bounded nothing
///     at all because it only fires while the child is still alive. Four such
///     commands would have held all four `COMMAND_WORKERS` for the lifetime of
///     the daemons they started, after which this core answers no command ever
///     again — and `cmd_tx.send` keeps succeeding, so nothing reports it. An
///     operator sees timeouts, which is indistinguishable from a lost implant.
///
/// THE DAEMON STILL SURVIVES A SUCCESSFUL RUN, deliberately, because that is
/// what the reference does: `WaitDelay` bounds the wait and returns what was
/// read; it does not kill a group that exited cleanly.
pub fn run(line: &str) -> Result<String, String> {
    let line = line.trim();
    if line.is_empty() {
        // Go returns ("", nil) for an empty command line.
        return Ok(String::new());
    }

    let (program, flag) = if cfg!(windows) {
        ("cmd", "/C")
    } else {
        ("/bin/sh", "-c")
    };

    let mut cmd = Command::new(program);
    cmd.arg(flag)
        .arg(line)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    set_own_process_group(&mut cmd);
    let mut child = cmd.spawn().map_err(|e| format!("run: {e}"))?;

    // Each stream read on its own thread: a child that fills one pipe while this
    // side waits on the other deadlocks, and a 1 MiB cap is well past a pipe
    // buffer.
    //
    // INTO A SHARED SINK, NOT RETURNED, which is what makes the bounded wait
    // below possible at all: a reader blocked on a pipe a grandchild still holds
    // can only be ABANDONED, and abandoning it must not lose what it already
    // read.
    let mut out_pipe = child.stdout.take().expect("stdout was piped");
    let mut err_pipe = child.stderr.take().expect("stderr was piped");
    let out_sink = Arc::new(Mutex::new(Captured::default()));
    let err_sink = Arc::new(Mutex::new(Captured::default()));
    let (done_tx, done_rx) = mpsc::channel::<()>();
    let out_sink_t = Arc::clone(&out_sink);
    let err_sink_t = Arc::clone(&err_sink);
    let out_done = done_tx.clone();
    let err_done = done_tx;
    std::thread::spawn(move || {
        read_capped_into(&mut out_pipe, &out_sink_t);
        let _ = out_done.send(());
    });
    std::thread::spawn(move || {
        read_capped_into(&mut err_pipe, &err_sink_t);
        let _ = err_done.send(());
    });

    let started = Instant::now();
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) => {
                if started.elapsed() >= EXEC_TIMEOUT {
                    timed_out = true;
                    kill_process_group(&mut child);
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => return Err(format!("run: {e}")),
        }
    };

    // GO'S WaitDelay: wait for the readers, but only for so long. Both threads
    // are left running if the grace expires — they own their pipe and an Arc to
    // their sink, so abandoning them is safe, and they exit when the last writer
    // closes the pipe. What they captured up to this instant is the answer.
    let deadline = Instant::now() + READER_GRACE;
    let mut finished = 0;
    while finished < 2 {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() || done_rx.recv_timeout(left).is_err() {
            break;
        }
        finished += 1;
    }
    let (stdout, out_full) = out_sink.lock().map(|c| c.snapshot()).unwrap_or_default();
    let (stderr, err_full) = err_sink.lock().map(|c| c.snapshot()).unwrap_or_default();

    let err_text = match status {
        Some(s) if !s.success() => match s.code() {
            Some(c) => format!("exit status {c}"),
            None => "signal: killed".to_string(),
        },
        _ => String::new(),
    };

    let reply = assemble(&stdout, &stderr, out_full || err_full, timed_out, &err_text);
    if timed_out {
        // Go returns the banner AND the deadline error, so a caller can tell.
        // The operator sees the same text either way.
        return Err(reply);
    }
    if err_text.is_empty() {
        Ok(reply)
    } else {
        // A non-zero exit is an error on the Go side too, and the reply is the
        // same string: the output, or the exit status when there was none.
        Err(reply)
    }
}

/// What a reader thread has captured so far.
///
/// READABLE WITHOUT JOINING THE THREAD, which is the point: `JoinHandle::join`
/// has no timeout, so the only way to bound the wait is to be able to take what
/// is there and walk away.
#[derive(Default)]
struct Captured {
    buf: Vec<u8>,
    full: bool,
}

impl Captured {
    fn snapshot(&self) -> (String, bool) {
        (String::from_utf8_lossy(&self.buf).into_owned(), self.full)
    }
}

/// Read a stream up to the cap into a shared sink, recording whether the cap was
/// reached.
///
/// Everything past the cap is DISCARDED, not buffered: a command that produces
/// a gigabyte must not make the implant hold a gigabyte.
fn read_capped_into(r: &mut dyn Read, sink: &Mutex<Captured>) {
    let mut chunk = [0u8; 8 * 1024];
    loop {
        match r.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                // POISON IS NOT A REASON TO STOP READING: the only writer is
                // this function and the only other reader takes a snapshot, so
                // a poisoned lock means some unrelated thread panicked while
                // holding it. Dropping the output would be the worse answer.
                let mut c = sink.lock().unwrap_or_else(|e| e.into_inner());
                if c.buf.len() < MAX_OUTPUT_BYTES {
                    let room = MAX_OUTPUT_BYTES - c.buf.len();
                    c.buf.extend_from_slice(&chunk[..n.min(room)]);
                    if c.buf.len() >= MAX_OUTPUT_BYTES {
                        c.full = true;
                    }
                } else {
                    c.full = true;
                }
            }
        }
    }
}

/// Put the child in its own process group, so a timeout can kill the group.
///
/// `pkg/command/shell_unix.go:77` does this with `SysProcAttr{Setpgid: true}`.
#[cfg(unix)]
fn set_own_process_group(cmd: &mut Command) {
    use std::os::unix::process::CommandExt;
    // SAFETY: `setpgid(0, 0)` between fork and exec is async-signal-safe and
    // touches nothing this process owns; it is exactly what Setpgid does on the
    // Go side.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

#[cfg(not(unix))]
fn set_own_process_group(_cmd: &mut Command) {}

/// Kill the child AND everything it spawned.
///
/// `pkg/command/shell_unix.go:80` sends SIGKILL to `-pid`, the group. On a
/// platform without process groups this falls back to the child alone and says
/// so, rather than pretending the group was reaped.
#[cfg(unix)]
fn kill_process_group(child: &mut std::process::Child) {
    let pid = child.id() as libc::pid_t;
    // SAFETY: a plain kill(2) on a pid this process is the parent of. A failure
    // is ignored for the same reason Go ignores it: the group may already be
    // gone, which is the outcome being asked for.
    unsafe {
        libc::killpg(pid, libc::SIGKILL);
    }
    let _ = child.kill();
}

#[cfg(not(unix))]
fn kill_process_group(child: &mut std::process::Child) {
    let _ = child.kill();
}

/// What a shutdown command asks the node to do after it has answered.
///
/// RETURNED RATHER THAN DONE. The handler cannot end the process itself: the
/// reply has not been sent yet when it runs. So it says what to do and the
/// caller does it once the answer is on the wire.
#[derive(Debug, PartialEq, Eq)]
pub enum Shutdown {
    /// End the process.
    Exit,
    /// Delete this executable, then end the process.
    PurgeAndExit,
}

/// `kill`: answer, then let the caller end the process after [`SHUTDOWN_DELAY`].
pub fn kill() -> (String, Shutdown) {
    (KILL_REPLY.to_string(), Shutdown::Exit)
}

/// `purge`: answer, then let the caller delete the executable and end the
/// process.
pub fn purge() -> (String, Shutdown) {
    (PURGE_REPLY.to_string(), Shutdown::PurgeAndExit)
}

/// Carry out a shutdown, after the reply has been sent.
///
/// The delete is BEST EFFORT and its failure is ignored, as in the reference: a
/// running executable cannot be removed on Windows, and the reply never claimed
/// the file was gone. Reporting it is impossible anyway — the operator already
/// has the answer.
pub fn perform_shutdown(what: Shutdown) {
    if what == Shutdown::PurgeAndExit {
        if let Ok(exe) = std::env::current_exe() {
            let _ = std::fs::remove_file(exe);
        }
    }
    std::process::exit(0);
}
