// The four host services, the discrimination rule, and the dial.
//
// This is the AGENT side: what this core answers a module with. The module side
// (the Go reference's `Agent` and `DialConn`, which a module links against) is
// deliberately absent — modules are built by the Go toolchain, and a Rust
// module SDK is its own piece of work, not part of running one.
//
// TWO KINDS OF REFUSAL, AND THE DIFFERENCE IS THE WHOLE RULE. An argument the
// service does not accept is answered `ok:false` and the conversation CONTINUES:
// the module asked for something it may not have, and it can ask for something
// else. A frame that is neither a service request nor dial traffic ENDS the
// conversation, because the stream can no longer be trusted to be in step — if
// one side has lost count of frames, the next "answer" could be read as a reply
// to a request nobody made.

use std::collections::VecDeque;
use std::fs;
use std::io::{self, Cursor, Read, Write};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};

use core_rs::capmod::{self, Dial, Host, ServeEnd, MAX_DIAL_HOPS};
use serde_json::Value;

fn vectors() -> Value {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/capmod-vectors.json");
    serde_json::from_str(&fs::read_to_string(p).expect("the vectors file")).expect("valid JSON")
}

fn hex_to_bytes(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digits"))
        .collect()
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// What the host was asked to do, recorded in order. The vectors pin this as
/// well as the reply: a service that answers correctly and asks the host for
/// the wrong thing is the worse of the two failures, because the reply looks
/// right.
#[derive(Debug, Clone, PartialEq, Eq)]
enum HostCall {
    ScopeCheck { target: String },
    LootWrite { kind: String, data: Vec<u8> },
    MeshDial { hops: Vec<String>, addr: String },
    Progress { text: String },
}

/// A host that records what it was asked and answers as the vector says.
struct TestHost {
    calls: Arc<Mutex<Vec<HostCall>>>,
    scope_allow: bool,
    loot_err: Option<String>,
    dial_err: Option<String>,
    /// Bytes the peer sends as soon as it is connected (a banner).
    peer_sends: Vec<u8>,
    /// How many bytes the peer reads before hanging up. `None` = it stays open
    /// until the agent shuts it down.
    peer_hangs_up_after: Option<usize>,
    /// What the module sent to the peer, in order.
    peer_received: Arc<Mutex<Vec<u8>>>,
}

impl TestHost {
    fn new(scope_allow: bool) -> TestHost {
        TestHost {
            calls: Arc::new(Mutex::new(Vec::new())),
            scope_allow,
            loot_err: None,
            dial_err: None,
            peer_sends: Vec::new(),
            peer_hangs_up_after: None,
            peer_received: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

/// A PEER THAT BEHAVES LIKE A PEER, which is the whole reason this is not a
/// `Cursor`.
///
/// The first version of this test handed the agent an empty `Cursor` as the
/// peer's side. A cursor is at end-of-stream immediately, so every dial looked
/// like a peer that hung up the instant it was connected: the relay announced
/// the hang-up, and that close frame raced the main loop's next answer. Five
/// runs in twelve failed, and the fault was in the test — a real peer stays
/// connected until someone ends it.
///
/// So: the peer delivers its banner, then BLOCKS. It hangs up only when the
/// script says it does (after reading a stated number of bytes) or when the
/// agent shuts the dial down. Both are signalled by dropping the sender, which
/// is what unblocks the relay thread's read.
struct PeerReader {
    rx: Receiver<Vec<u8>>,
    buf: VecDeque<u8>,
}

impl Read for PeerReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.buf.is_empty() {
            match self.rx.recv() {
                Ok(b) => self.buf.extend(b),
                // Every sender gone: the peer is done. Queued bytes are still
                // delivered first, so a banner is never lost to a hang-up.
                Err(_) => return Ok(0),
            }
        }
        let n = out.len().min(self.buf.len());
        for slot in out.iter_mut().take(n) {
            *slot = self.buf.pop_front().expect("checked");
        }
        Ok(n)
    }
}

/// The peer's receiving side. It records what arrived and, if the script says
/// the peer hangs up after so many bytes, ends the connection at that point.
struct PeerWriter {
    got: Arc<Mutex<Vec<u8>>>,
    hang_up_after: Option<usize>,
    alive: Arc<Mutex<Option<Sender<Vec<u8>>>>>,
}

impl Write for PeerWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let total = {
            let mut got = self.got.lock().unwrap();
            got.extend_from_slice(buf);
            got.len()
        };
        if let Some(n) = self.hang_up_after {
            if total >= n {
                // Dropping the sender is the peer hanging up.
                *self.alive.lock().unwrap() = None;
            }
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Host for TestHost {
    fn scope_check(&mut self, target: &str) -> bool {
        self.calls.lock().unwrap().push(HostCall::ScopeCheck {
            target: target.to_string(),
        });
        self.scope_allow
    }

    fn loot_write(&mut self, kind: &str, data: &[u8]) -> Result<(), String> {
        self.calls.lock().unwrap().push(HostCall::LootWrite {
            kind: kind.to_string(),
            data: data.to_vec(),
        });
        match &self.loot_err {
            Some(e) => Err(e.clone()),
            None => Ok(()),
        }
    }

    fn mesh_dial(&mut self, hops: &[String], addr: &str) -> Result<Dial, String> {
        self.calls.lock().unwrap().push(HostCall::MeshDial {
            hops: hops.to_vec(),
            addr: addr.to_string(),
        });
        if let Some(e) = &self.dial_err {
            return Err(e.clone());
        }

        let (tx, rx) = mpsc::channel();
        if !self.peer_sends.is_empty() {
            tx.send(self.peer_sends.clone())
                .expect("the reader is alive");
        }
        let alive = Arc::new(Mutex::new(Some(tx)));
        let for_shutdown = alive.clone();
        Ok(Dial {
            from_peer: Box::new(PeerReader {
                rx,
                buf: VecDeque::new(),
            }),
            to_peer: Box::new(PeerWriter {
                got: self.peer_received.clone(),
                hang_up_after: self.peer_hangs_up_after,
                alive,
            }),
            // Must unblock the relay's read, and must be safe to call twice.
            shutdown: Box::new(move || {
                *for_shutdown.lock().unwrap() = None;
            }),
        })
    }

    fn progress(&mut self, text: &str) {
        self.calls.lock().unwrap().push(HostCall::Progress {
            text: text.to_string(),
        });
    }
}

#[derive(Clone)]
struct VecSink(Arc<Mutex<Vec<u8>>>);

impl Write for VecSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Frame a JSON text the way a module would put it on the wire.
fn framed(json: &str) -> Vec<u8> {
    let mut out = Vec::new();
    capmod::write_frame(&mut out, json.as_bytes()).expect("framing");
    out
}

/// Every frame the agent wrote, as JSON texts in order.
fn written(buf: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut r = Cursor::new(buf);
    while let Ok(b) = capmod::read_frame(&mut r) {
        out.push(String::from_utf8(b).expect("the agent writes UTF-8 JSON"));
    }
    out
}

#[test]
fn the_service_names_and_the_hop_cap_in_the_file_are_the_ones_this_crate_uses() {
    let vf = vectors();
    let c = &vf["constants"];
    let file_services: Vec<&str> = c["services"]
        .as_array()
        .expect("services")
        .iter()
        .map(|s| s.as_str().expect("a service name"))
        .collect();
    assert_eq!(
        capmod::SERVICES.to_vec(),
        file_services,
        "the services this crate answers differ from the file's. Four methods and no more: a \
         convenient fifth is a change to the module contract"
    );
    assert_eq!(
        c["max_dial_hops"].as_u64(),
        Some(MAX_DIAL_HOPS as u64),
        "the hop cap is pkg/via's own, written into the contract so the bound is not a property \
         of one implementation"
    );
}

#[test]
fn every_svc_vector_is_answered_exactly_as_the_file_says() {
    let vf = vectors();
    let vs = vf["svc"].as_array().expect("svc is an array");
    assert_eq!(
        vs.len(),
        29,
        "the file carries {} svc vectors; Go emits 29",
        vs.len()
    );

    let mut continued = 0;
    let mut ended = 0;
    for v in vs {
        let name = v["name"].as_str().expect("name");
        let request = v["request_json"].as_str().expect("request_json");
        let want = v["response_json"].as_str().expect("response_json");

        let mut host = TestHost::new(v["host"]["scope_allow"].as_bool().unwrap_or(false));
        // The two host refusals the vectors cover, taken from the expected
        // reply: the file does not carry a separate "make the host fail" knob.
        if want.contains("disk full") {
            host.loot_err = Some("disk full".into());
        }
        if want.contains("no route") {
            host.dial_err = Some("no route".into());
        }
        let calls = host.calls.clone();

        // One request, then end of stream: the module disconnects cleanly.
        let mut input = Cursor::new(framed(request));
        let output = Arc::new(Mutex::new(Vec::new()));
        let end = capmod::serve_host(&mut input, VecSink(output.clone()), &mut host);

        let frames = written(&output.lock().unwrap());
        assert!(
            !frames.is_empty(),
            "{name}: the agent answered nothing. Exactly one response per request: a module \
             waiting on an answer that never comes hangs until the deadline"
        );
        assert_eq!(
            frames[0], want,
            "{name}: the answer differs from Go's. 'ok' is false by absence on purpose, and \
             'unknown host service' and 'malformed request' are protocol rather than log lines"
        );

        // Whether the conversation survives it.
        // The file names the ending in `agent_ends`; its absence means the
        // conversation survives.
        if v["agent_ends"].as_str() == Some("malformed-request") {
            assert!(
                matches!(end, Err(ServeEnd::MalformedRequest(_))),
                "{name}: the file says this ENDS the conversation and the agent returned {end:?}. \
                 A stream whose frames are out of step cannot be served further"
            );
            ended += 1;
        } else if let Some(other) = v["agent_ends"].as_str() {
            panic!(
                "{name}: the file says the agent ends with {other:?}, which this test cannot check"
            );
        } else {
            assert!(
                matches!(end, Ok(())),
                "{name}: the file says the conversation continues and the agent ended it with \
                 {end:?}. An argument the service will not accept is the module's mistake to \
                 recover from, not a broken stream"
            );
            continued += 1;
        }

        // What the host was asked, which the vectors pin beside the reply.
        let got_calls = calls.lock().unwrap().clone();
        match v["host_call"].as_object() {
            None => assert!(
                got_calls.is_empty(),
                "{name}: the file says the host is NOT called and it was: {got_calls:?}. A \
                 refusal that still asked the host to act has already done the thing it refused"
            ),
            Some(hc) => {
                assert_eq!(
                    got_calls.len(),
                    1,
                    "{name}: the host was called {} times, the file says once: {got_calls:?}",
                    got_calls.len()
                );
                let args = &hc["args"];
                let want_call = match hc["svc"].as_str().expect("svc") {
                    "scope.check" => HostCall::ScopeCheck {
                        target: args["target"].as_str().expect("target").to_string(),
                    },
                    "loot.write" => HostCall::LootWrite {
                        kind: args["kind"].as_str().expect("kind").to_string(),
                        data: hex_to_bytes(args["data_hex"].as_str().expect("data_hex")),
                    },
                    "progress" => HostCall::Progress {
                        text: args["text"].as_str().expect("text").to_string(),
                    },
                    "mesh.dial" => HostCall::MeshDial {
                        hops: hc["hops"]
                            .as_array()
                            .expect("hops")
                            .iter()
                            .map(|h| h.as_str().expect("a hop").to_string())
                            .collect(),
                        addr: args["addr"].as_str().expect("addr").to_string(),
                    },
                    other => panic!("{name}: the file names host service {other:?}"),
                };
                assert_eq!(
                    got_calls[0], want_call,
                    "{name}: the host was asked for something other than what the file says. \
                     base64 data must reach it as BYTES, and hops in the order received"
                );
            }
        }
    }
    assert!(
        continued >= 23 && ended >= 3,
        "{continued} vectors continued and {ended} ended the conversation; both halves of the \
         discrimination rule must be covered"
    );
}

#[test]
fn a_denial_is_a_successful_answer_and_not_a_failure() {
    // The one distinction in scope.check that matters: ok:true with val:false.
    // A denial reported as ok:false would be indistinguishable from a transport
    // failure, and a module would retry it.
    let mut host = TestHost::new(false);
    let mut input = Cursor::new(framed(r#"{"svc":"scope.check","arg":"203.0.113.9"}"#));
    let output = Arc::new(Mutex::new(Vec::new()));
    capmod::serve_host(&mut input, VecSink(output.clone()), &mut host)
        .expect("the conversation continues");
    assert_eq!(
        written(&output.lock().unwrap())[0],
        r#"{"ok":true,"val":false}"#
    );
}

#[test]
fn hops_reach_the_host_in_the_order_the_module_sent_them() {
    // ["a","b"] and ["b","a"] are different routes: the connection is opened at
    // hops[0] and the LAST hop makes the real connection. An agent that sorted
    // or de-duplicated them would silently take a different path through the
    // mesh than the operator's --via asked for.
    let mut host = TestHost::new(true);
    let calls = host.calls.clone();
    let mut input = Cursor::new(framed(
        r#"{"svc":"mesh.dial","arg":{"hops":["relay-3","relay-1","relay-2"],"addr":"10.0.0.9:22"}}"#,
    ));
    let output = Arc::new(Mutex::new(Vec::new()));
    capmod::serve_host(&mut input, VecSink(output), &mut host).expect("the conversation continues");

    let seen = calls.lock().unwrap().clone();
    match &seen[0] {
        HostCall::MeshDial { hops, .. } => assert_eq!(
            hops,
            &["relay-3", "relay-1", "relay-2"],
            "the hops were reordered on the way to the host"
        ),
        other => panic!("the host was asked {other:?}"),
    }
}

#[test]
fn a_second_dial_while_one_is_open_is_refused_and_one_after_it_closes_is_served() {
    // One dial per invocation is all --via needs, and the ids count up and are
    // never reused: a module recognises a frame from a dial that is over by an
    // id lower than the one it is waiting on.
    let mut host = TestHost::new(true);
    let mut input = Cursor::new(
        [
            framed(r#"{"svc":"mesh.dial","arg":{"hops":["relay-1"],"addr":"10.0.0.9:22"}}"#),
            framed(r#"{"svc":"mesh.dial","arg":{"hops":["relay-2"],"addr":"10.0.0.7:445"}}"#),
            framed(r#"{"dial":1,"close":true}"#),
            framed(r#"{"svc":"mesh.dial","arg":{"hops":["relay-2"],"addr":"10.0.0.7:445"}}"#),
        ]
        .concat(),
    );
    let output = Arc::new(Mutex::new(Vec::new()));
    capmod::serve_host(&mut input, VecSink(output.clone()), &mut host)
        .expect("the conversation continues");

    let frames = written(&output.lock().unwrap());
    assert_eq!(
        frames[0], r#"{"ok":true,"val":1}"#,
        "the first dial gets id 1"
    );
    // Found by CONTENT rather than by position. The contract allows a frame
    // from a dial that is over to still be in flight toward the module, so the
    // position of an answer among dial frames is not fixed — and a test that
    // assumed it was would fail at random, which is how this one started.
    assert!(
        frames
            .iter()
            .any(|f| f.contains(r#""ok":false"#) && f.contains("already open")),
        "a second dial while one is open must be refused: {frames:?}"
    );
    let served_again = frames
        .iter()
        .any(|f| f.contains(r#""ok":true"#) && f.contains(r#""val":2"#));
    assert!(
        served_again,
        "after the first dial closed, the next one must be served and get the NEXT id, never a \
         reused one: {frames:?}"
    );
}

#[test]
fn a_frame_for_a_dial_that_is_not_open_is_answered_and_never_dropped() {
    // Dropped, the module would believe its bytes were delivered to the peer.
    let mut host = TestHost::new(true);
    let mut input = Cursor::new(framed(r#"{"dial":7,"data":"aGk="}"#));
    let output = Arc::new(Mutex::new(Vec::new()));
    let end = capmod::serve_host(&mut input, VecSink(output.clone()), &mut host);
    assert!(
        matches!(end, Ok(())),
        "dial traffic for a closed dial is not a protocol break: {end:?}"
    );
    assert_eq!(
        written(&output.lock().unwrap())[0],
        r#"{"dial":7,"close":true,"err":"no such open dial"}"#,
        "the answer carries the id it was asked about, so the module knows which dial is gone"
    );
}

#[test]
fn every_dial_vector_plays_out_as_the_file_scripts_it() {
    let vf = vectors();
    let ds = vf["dial"].as_array().expect("dial is an array");
    assert_eq!(
        ds.len(),
        4,
        "the file carries {} dial vectors; Go emits 4",
        ds.len()
    );

    for v in ds {
        let name = v["name"].as_str().expect("name");
        let steps = v["steps"].as_array().expect("steps");

        let mut host = TestHost::new(true);
        host.peer_sends = hex_to_bytes(v["peer_sends_hex"].as_str().unwrap_or(""));
        // `peer_receive_bytes` is the script saying the peer hangs up once it
        // has read that much. Without it the peer stays connected, which is
        // what makes the two vectors with no peer traffic deterministic.
        host.peer_hangs_up_after = v["peer_receive_bytes"].as_u64().map(|n| n as usize);
        let peer_received = host.peer_received.clone();

        // The module's half of the script, in order, as one stream.
        let module_input: Vec<u8> = steps
            .iter()
            .filter(|s| s["dir"].as_str() == Some("module->agent"))
            .map(|s| framed(s["json"].as_str().expect("json")))
            .collect::<Vec<_>>()
            .concat();
        let want_out: Vec<&str> = steps
            .iter()
            .filter(|s| s["dir"].as_str() == Some("agent->module"))
            .map(|s| s["json"].as_str().expect("json"))
            .collect();

        let mut input = Cursor::new(module_input);
        let output = Arc::new(Mutex::new(Vec::new()));
        capmod::serve_host(&mut input, VecSink(output.clone()), &mut host)
            .unwrap_or_else(|e| panic!("{name}: the agent ended the conversation: {e:?}"));

        let got = written(&output.lock().unwrap());
        assert_eq!(
            got, want_out,
            "{name}: the agent's half of the conversation differs from the file's, in content or \
             in ORDER. The order is load-bearing: the dial answer must be on the wire before any \
             peer byte, or a peer that speaks first overtakes it and the module reads a banner as \
             its dial id"
        );

        if let Some(want_hex) = v["peer_received_hex"].as_str() {
            assert_eq!(
                to_hex(&peer_received.lock().unwrap()),
                want_hex,
                "{name}: the bytes that reached the peer differ from the file's"
            );
        }
    }
}

#[test]
fn the_dial_answer_precedes_the_peers_first_byte() {
    // Stated once more as its own case, because it is the ordering rule a port
    // gets wrong by starting the relay inside the dial handler: an SSH or SMTP
    // banner would then reach the module before its dial id, and the module —
    // still waiting for the id — reads the banner as a malformed answer.
    //
    // HOW STRONG THIS IS: it pins that the answer comes first and that the
    // banner still arrives. It does NOT catch a relay started one line too
    // early — the main thread wins that race every time, so the wrong order
    // never shows. See the note at the call site in capmod.rs.
    let mut host = TestHost::new(true);
    host.peer_sends = b"SSH-2.0-OpenSSH_9.6".to_vec();
    // and then stays connected, as a real server does after its banner
    let mut input = Cursor::new(framed(
        r#"{"svc":"mesh.dial","arg":{"hops":["relay-1"],"addr":"10.0.0.9:22"}}"#,
    ));
    let output = Arc::new(Mutex::new(Vec::new()));
    capmod::serve_host(&mut input, VecSink(output.clone()), &mut host)
        .expect("the conversation continues");

    let frames = written(&output.lock().unwrap());
    assert_eq!(
        frames[0], r#"{"ok":true,"val":1}"#,
        "the FIRST frame after a dial is the answer, never the peer's banner: {frames:?}"
    );
    assert!(
        frames
            .iter()
            .skip(1)
            .any(|f| f.contains("U1NILTIuMC1PcGVuU1NIXzku")),
        "the peer's banner must still arrive, after the answer: {frames:?}"
    );
}

#[test]
fn a_truncated_frame_from_a_module_is_not_a_clean_disconnect() {
    // The runner reports these differently: a clean end between requests is an
    // ordinary end of conversation, and a module cut off mid-frame is a failure
    // the agent names the module for.
    let mut whole = framed(r#"{"svc":"progress","arg":"half a frame follows"}"#);
    whole.extend_from_slice(&[0, 0, 0, 20, 1, 2, 3]);
    let mut input = Cursor::new(whole);
    let mut host = TestHost::new(true);
    match capmod::serve_host(
        &mut input,
        VecSink(Arc::new(Mutex::new(Vec::new()))),
        &mut host,
    ) {
        Err(ServeEnd::Frame(_)) => {}
        other => panic!("a module cut off mid-frame gave {other:?}"),
    }
}

/// A duplex whose module half can be fed and read while the agent runs, so a
/// conversation can be driven step by step rather than scripted up front.
struct Chan {
    rx: Receiver<Vec<u8>>,
    buf: VecDeque<u8>,
}

impl Read for Chan {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.buf.is_empty() {
            match self.rx.recv() {
                Ok(b) => self.buf.extend(b),
                Err(_) => return Ok(0), // the far end hung up: end of stream
            }
        }
        let n = out.len().min(self.buf.len());
        for slot in out.iter_mut().take(n) {
            *slot = self.buf.pop_front().expect("checked");
        }
        Ok(n)
    }
}

#[test]
fn the_agent_keeps_serving_after_an_argument_it_refused() {
    // The other half of the discrimination rule, driven live: a module that
    // sends a bad argument, reads the refusal and then asks for something it
    // may have must be served. A port that ended the conversation on any
    // ok:false would make every module's first mistake fatal.
    let (tx, rx): (Sender<Vec<u8>>, Receiver<Vec<u8>>) = mpsc::channel();
    let mut input = Chan {
        rx,
        buf: VecDeque::new(),
    };
    let output = Arc::new(Mutex::new(Vec::new()));
    let mut host = TestHost::new(true);

    tx.send(framed(r#"{"svc":"scope.check","arg":7}"#)).unwrap();
    tx.send(framed(
        r#"{"svc":"loot.write","arg":{"kind":"k","data":null}}"#,
    ))
    .unwrap();
    tx.send(framed(r#"{"svc":"scope.check","arg":"10.0.0.5"}"#))
        .unwrap();
    drop(tx);

    capmod::serve_host(&mut input, VecSink(output.clone()), &mut host)
        .expect("the conversation continues");
    let frames = written(&output.lock().unwrap());
    assert_eq!(
        frames.len(),
        3,
        "one answer per request, in order: {frames:?}"
    );
    assert!(frames[0].contains("non-empty string"));
    assert!(frames[1].contains("data is required"));
    assert_eq!(
        frames[2], r#"{"ok":true,"val":true}"#,
        "after two refused arguments the module must still be served"
    );
}
