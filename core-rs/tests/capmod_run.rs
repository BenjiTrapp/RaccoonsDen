// Running a Class II module: one process, one task, one result.
//
// The 10 invocation vectors, and then one REAL child process, because an
// abstraction tested only against its own fake is an abstraction tested against
// nothing.
//
// SORTING THE RESULT OUT FIRST IS THE WHOLE TRICK. The result and the host
// service traffic share the module's stdout, and a result has neither a `svc`
// nor a `dial` key — so an agent that applied the discrimination rule to every
// frame would call the module's LAST frame malformed, end the conversation and
// lose the result. Each frame is therefore sorted before that rule is applied:
// a JSON object with no svc, no dial, and an `output` or an `err` key is the
// result. `{}` and `{"hello":1}` are not, so a confused module still ends the
// conversation instead of "succeeding" with an empty result.

use std::fs;
use std::io::{self, Cursor, Read, Write};
use std::sync::{Arc, Mutex};

use core_rs::capmod::{self, Dial, Host, InvocationEnd, ModuleProcess, Task};
use serde_json::Value;

fn vectors() -> Value {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/capmod-vectors.json");
    serde_json::from_str(&fs::read_to_string(p).expect("the vectors file")).expect("valid JSON")
}

/// A host that records its calls and allows everything.
#[derive(Default)]
struct RecordingHost {
    calls: Arc<Mutex<Vec<String>>>,
}

impl Host for RecordingHost {
    fn scope_check(&mut self, target: &str) -> bool {
        self.calls
            .lock()
            .unwrap()
            .push(format!("scope.check {target}"));
        true
    }
    fn loot_write(&mut self, kind: &str, data: &[u8]) -> Result<(), String> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("loot.write {kind} {}", data.len()));
        Ok(())
    }
    fn mesh_dial(&mut self, hops: &[String], addr: &str) -> Result<Dial, String> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("mesh.dial {hops:?} {addr}"));
        Err("no peer in this test".into())
    }
    fn progress(&mut self, text: &str) {
        self.calls.lock().unwrap().push(format!("progress {text}"));
    }
}

/// A module whose whole behaviour is a script: the frames it writes and the
/// status it exits with.
///
/// It stands in for a child process so that every outcome — including the ones
/// that depend on an exit status, and the deadline — can be driven without
/// spawning anything. A real process is used in the last test of this file to
/// show the production path works.
struct ScriptedModule {
    stdout: Cursor<Vec<u8>>,
    stdin: Arc<Mutex<Vec<u8>>>,
    exit: i32,
    /// Set when the module is to be treated as still running at the deadline.
    never_exits: bool,
    killed: Arc<Mutex<bool>>,
}

struct SharedSink(Arc<Mutex<Vec<u8>>>);

impl Write for SharedSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl ModuleProcess for ScriptedModule {
    fn stdout(&mut self) -> Box<dyn Read + Send + '_> {
        Box::new(&mut self.stdout)
    }
    fn stdin(&mut self) -> Box<dyn Write + Send> {
        Box::new(SharedSink(self.stdin.clone()))
    }
    fn wait(&mut self) -> io::Result<Option<i32>> {
        if self.never_exits {
            return Ok(None);
        }
        Ok(Some(self.exit))
    }
    fn kill(&mut self) {
        *self.killed.lock().unwrap() = true;
    }
    fn stderr_tail(&self) -> String {
        String::new()
    }
}

fn framed(json: &str) -> Vec<u8> {
    let mut out = Vec::new();
    capmod::write_frame(&mut out, json.as_bytes()).expect("framing");
    out
}

#[test]
fn every_invocation_vector_ends_exactly_as_the_file_says() {
    let vf = vectors();
    let vs = vf["invocations"]
        .as_array()
        .expect("invocations is an array");
    assert_eq!(
        vs.len(),
        10,
        "the file carries {} invocation vectors; Go emits 10",
        vs.len()
    );

    let mut outcomes = std::collections::BTreeSet::new();
    for v in vs {
        let name = v["name"].as_str().expect("name");
        let steps = v["steps"].as_array().expect("steps");

        // The module's half of the script, in order.
        let stdout: Vec<u8> = steps
            .iter()
            .filter(|s| s["dir"].as_str() == Some("module->agent"))
            .map(|s| framed(s["json"].as_str().expect("json")))
            .collect::<Vec<_>>()
            .concat();

        // The task the agent is to send, taken from the script's own first step
        // rather than invented here.
        let task_step = steps
            .iter()
            .find(|s| s["kind"].as_str() == Some("task"))
            .expect("every invocation starts with a task");
        let task: Task =
            serde_json::from_str(task_step["json"].as_str().expect("json")).expect("the task");

        let stdin = Arc::new(Mutex::new(Vec::new()));
        let mut module = ScriptedModule {
            stdout: Cursor::new(stdout),
            stdin: stdin.clone(),
            exit: v["module_exit"].as_i64().unwrap_or(0) as i32,
            never_exits: false,
            killed: Arc::new(Mutex::new(false)),
        };
        let mut host = RecordingHost::default();
        let calls = host.calls.clone();

        let got = capmod::run_invocation(&mut module, &task, &mut host);
        let want = v["outcome"].as_str().expect("outcome");
        outcomes.insert(want.to_string());

        // THE TASK GOES FIRST, in every outcome: the agent sends nothing before
        // it, and a module reads it before doing anything else.
        let sent = stdin.lock().unwrap().clone();
        let mut r = Cursor::new(&sent);
        let first = capmod::read_frame(&mut r)
            .unwrap_or_else(|e| panic!("{name}: the agent sent no task frame at all: {e:?}"));
        assert_eq!(
            serde_json::from_slice::<Task>(&first).expect("the first frame is the task"),
            task,
            "{name}: the first frame on the module's stdin must be the task"
        );

        match (want, &got) {
            ("ok", Ok(res)) => {
                let w = &v["result"];
                assert_eq!(
                    res.output,
                    w["output"].as_str().unwrap_or(""),
                    "{name}: the result's output differs"
                );
                assert_eq!(
                    res.err,
                    w["err"].as_str().unwrap_or(""),
                    "{name}: the result's err differs. A result with err set is the module \
                     reporting a failed invocation, and the agent passes it on as the RESULT"
                );
            }
            ("no-result", Err(InvocationEnd::NoResult { .. })) => {}
            ("non-zero-exit", Err(InvocationEnd::NonZeroExit { .. })) => {}
            ("frame-after-result", Err(InvocationEnd::FrameAfterResult)) => {}
            ("unrecognised-frame", Err(InvocationEnd::UnrecognisedFrame(_))) => {}
            (want, got) => panic!(
                "{name}: the file says the outcome is {want:?} and this side ended with {got:?}. \
                 Each of these is reported to the operator differently, and 'the module failed' \
                 and 'the module said the task failed' are not the same sentence"
            ),
        }

        // The host calls the file pins, where it pins them.
        if let Some(want_calls) = v["host_calls"].as_array() {
            let got_calls = calls.lock().unwrap().clone();
            assert_eq!(
                got_calls.len(),
                want_calls.len(),
                "{name}: the host was called {got_calls:?}, the file says {want_calls:?}"
            );
        }
    }

    // EXACT, and this one was already the right number: the file carries five
    // distinct outcomes — frame-after-result, no-result, non-zero-exit, ok,
    // unrecognised-frame. A new one would reach the `(want, got) => panic!`
    // arm above as an unhandled pair, so growth is loud without this count.
    assert_eq!(
        outcomes.len(),
        5,
        "{} distinct outcomes were exercised, and the file carries five ({outcomes:?}); the runner's whole job is \
         telling them apart",
        outcomes.len()
    );
}

#[test]
fn a_result_is_sorted_out_before_the_discrimination_rule_sees_it() {
    // The caveat the contract spends a paragraph on. A result has neither a svc
    // nor a dial key, so an agent that judged every frame by the host-service
    // rule would call the module's last frame malformed and lose the result.
    for (json, is_result) in [
        (r#"{"output":"done"}"#, true),
        (r#"{"err":"boom"}"#, true),
        (r#"{"output":"","err":""}"#, true),
        (r#"{}"#, false),
        (r#"{"hello":1}"#, false),
        (r#"{"svc":"progress","arg":"x"}"#, false),
        (r#"{"dial":1,"close":true}"#, false),
    ] {
        let stdin = Arc::new(Mutex::new(Vec::new()));
        let mut module = ScriptedModule {
            stdout: Cursor::new(framed(json)),
            stdin,
            exit: 0,
            never_exits: false,
            killed: Arc::new(Mutex::new(false)),
        };
        let mut host = RecordingHost::default();
        let task = Task {
            command: "harvest".into(),
            args: String::new(),
        };
        let got = capmod::run_invocation(&mut module, &task, &mut host);
        if is_result {
            assert!(
                got.is_ok(),
                "{json} must be sorted out as the result and was not: {got:?}"
            );
        } else {
            assert!(
                got.is_err(),
                "{json} is not a result and was accepted as one: {got:?}. An empty object \
                 accepted as a result would report a successful invocation that produced nothing"
            );
        }
    }
}

#[test]
fn an_explicit_null_output_is_not_a_result() {
    // The contract's caveat for a non-Go implementation, spelled out: the Go
    // reference probes these keys with pointer fields, which treat an explicit
    // JSON null as an ABSENT key. So {"output":null} is not a result there, and
    // an implementation that told null-present from absent would disagree with
    // it — on whether an invocation produced a result at all.
    let mut module = ScriptedModule {
        stdout: Cursor::new(framed(r#"{"output":null}"#)),
        stdin: Arc::new(Mutex::new(Vec::new())),
        exit: 0,
        never_exits: false,
        killed: Arc::new(Mutex::new(false)),
    };
    let mut host = RecordingHost::default();
    let task = Task {
        command: "harvest".into(),
        args: String::new(),
    };
    match capmod::run_invocation(&mut module, &task, &mut host) {
        Err(InvocationEnd::UnrecognisedFrame(_)) => {}
        other => panic!(
            "{{\"output\":null}} gave {other:?}; the Go agent reads it as a frame with no output \
             key, and the two must agree"
        ),
    }
}

#[test]
/// WHAT THIS TEST DOES NOT ESTABLISH, and the gap is the point.
///
/// `ScriptedModule` hands out a `Cursor::new(Vec::new())` for stdout, so the
/// first `read_frame` sees EOF, and `ScriptedModule::wait` returns immediately.
/// So this exercises NEITHER the deadline clock NOR the blocking read it is
/// supposed to bound: it asserts the kill-and-name behaviour via a fake
/// arranged to be in the one state where the deadline is irrelevant.
///
/// The real defect it cannot see: `run_invocation` only reaches `wait` after
/// `serve_invocation`'s read loop has seen EOF, so a module that holds its
/// stdout open blocks forever and the deadline never starts. Driving that needs
/// a stdout that stays open and a watchdog that can interrupt it — see
/// `DEFAULT_MODULE_DEADLINE`'s note. Found by review 2026-11-30; recorded here
/// rather than left for the next reader to assume coverage.
fn a_module_still_running_at_the_deadline_is_killed_and_named() {
    let killed = Arc::new(Mutex::new(false));
    let mut module = ScriptedModule {
        // A result it never gets to send, because it never exits.
        stdout: Cursor::new(Vec::new()),
        stdin: Arc::new(Mutex::new(Vec::new())),
        exit: 0,
        never_exits: true,
        killed: killed.clone(),
    };
    let mut host = RecordingHost::default();
    let task = Task {
        command: "harvest".into(),
        args: String::new(),
    };
    match capmod::run_invocation(&mut module, &task, &mut host) {
        Err(InvocationEnd::NoResult { .. }) => {}
        other => panic!("a module that never exits gave {other:?}"),
    }
    assert!(
        *killed.lock().unwrap(),
        "a module that did not exit must be KILLED rather than left behind: an invocation that \
         ends while its process keeps running leaves the host with a process nobody is waiting for"
    );
}

#[test]
fn the_default_deadline_is_the_contracts_two_minutes() {
    assert_eq!(
        capmod::DEFAULT_MODULE_DEADLINE.as_secs(),
        120,
        "the contract says 120 seconds unless the agent is configured otherwise; a module cannot \
         extend it"
    );
}

/// A real child process, so the abstraction above is not tested only against
/// its own fake.
///
/// The module is `sh`, which reads the task frame off its stdin and writes a
/// framed result to its stdout — four bytes of big-endian length and then the
/// JSON, written with `printf`. That is the entire module contract: two byte
/// streams and frames on them, which is exactly why the contract is two streams
/// and not a platform-specific extra descriptor.
#[cfg(unix)]
#[test]
fn a_real_child_process_is_run_and_its_result_read() {
    let body = r#"{"output":"from a real process"}"#;
    let len = body.len();
    assert!(len < 256, "the one-byte length below assumes a short body");
    // Read the task frame (4-byte header + body) so the module behaves like one,
    // then emit the result frame.
    let script = format!(
        "head -c 4 >/dev/null; printf '\\000\\000\\000\\{:03o}'; printf '%s' '{}'",
        len, body
    );

    let mut module = capmod::spawn_module("/bin/sh", &["-c", &script], "the-psk")
        .expect("spawning /bin/sh as a module");
    let mut host = RecordingHost::default();
    let task = Task {
        command: "harvest".into(),
        args: "sam".into(),
    };
    let res = capmod::run_invocation(&mut module, &task, &mut host)
        .expect("a real module that sends a result and exits 0 succeeds");
    assert_eq!(res.output, "from a real process");
    assert_eq!(res.err, "");
}

/// The pre-shared key reaches a module through the environment and NEVER
/// through its argument vector, where every local user could read it from `ps`
/// or `/proc/<pid>/cmdline`.
#[cfg(unix)]
#[test]
fn the_psk_is_in_the_environment_and_not_in_the_argument_vector() {
    let psk = "a-very-recognisable-psk";
    // The module reports what it was given: its own environment variable, and
    // its whole command line.
    let script = "head -c 4 >/dev/null; \
                  body=$(printf '{\"output\":\"env=%s argv=%s\"}' \"$CAPMOD_PSK\" \"$0 $*\"); \
                  len=$(printf '%s' \"$body\" | wc -c | tr -d ' '); \
                  printf \"$(printf '\\\\%03o' 0 0 0 $len)\"; printf '%s' \"$body\"";

    let mut module =
        capmod::spawn_module("/bin/sh", &["-c", script], psk).expect("spawning the module");
    let mut host = RecordingHost::default();
    let task = Task {
        command: "harvest".into(),
        args: String::new(),
    };
    let res = capmod::run_invocation(&mut module, &task, &mut host).expect("the module ran");

    assert!(
        res.output.contains(&format!("env={psk}")),
        "the module did not receive the psk in {}: {:?}",
        capmod::PSK_ENV,
        res.output
    );
    let argv = res.output.split("argv=").nth(1).unwrap_or("");
    assert!(
        !argv.contains(psk),
        "the psk appeared in the module's argument vector, where every local user on this host \
         can read it: {argv:?}"
    );
}

#[test]
fn a_second_result_is_a_frame_after_the_result_and_not_an_update() {
    // NOT COVERED BY A VECTOR, and found by mutation: the file's
    // frame-after-the-result case sends a svc_request after the result, so a
    // runner that let a SECOND RESULT quietly replace the first passed every
    // vector. "Any frame after the result frame" is a failure, and a result is
    // a frame — a module must not be able to amend what it already reported,
    // because the agent may already have passed the first one on.
    let mut stdout = framed(r#"{"output":"3 hosts"}"#);
    stdout.extend_from_slice(&framed(r#"{"output":"actually 9 hosts"}"#));

    let mut module = ScriptedModule {
        stdout: Cursor::new(stdout),
        stdin: Arc::new(Mutex::new(Vec::new())),
        exit: 0,
        never_exits: false,
        killed: Arc::new(Mutex::new(false)),
    };
    let mut host = RecordingHost::default();
    let task = Task {
        command: "harvest".into(),
        args: String::new(),
    };
    match capmod::run_invocation(&mut module, &task, &mut host) {
        Err(InvocationEnd::FrameAfterResult) => {}
        other => panic!(
            "a module that sent two results gave {other:?}; the second must be refused rather \
             than taken as a correction"
        ),
    }
}
