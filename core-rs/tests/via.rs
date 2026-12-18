// The via forward handler: this peer as the tunnel for somebody else's command.
//
// The contract is `core-rs/testdata/via-vectors.json`, a byte-identical copy of
// `pkg/via/testdata/via-vectors.json`.
//
// WHAT THIS PEER'S PART IS. A command on a Go peer that has no route to a
// target opens a `via` stream here; this core makes the real TCP connection and
// bridges the bytes. The demo asserts exactly that shape today for a Go
// minimal-profile peer — "the full peer's SMB dial went THROUGH the minimal
// peer and reached the sink" — and with the Rust core refusing Tier B by name,
// being the forwarder is its whole part in the BOF path.
//
// There is deliberately no INITIATOR here: every command that would need an
// outbound tunnel is Tier B or C, which this core refuses, so an initiator
// would be a capability with no caller.

use std::fs;
use std::io::{Cursor, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use core_rs::via::{self, ViaError, ViaOutcome};
use serde_json::Value;

fn vectors() -> Value {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/via-vectors.json");
    let raw = fs::read_to_string(p).unwrap_or_else(|e| {
        panic!(
            "reading {p}: {e}\nRefresh it with: cp pkg/via/testdata/via-vectors.json \
             core-rs/testdata/via-vectors.json"
        )
    });
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parsing {p}: {e}"))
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

#[test]
fn the_constants_in_the_file_are_the_ones_this_crate_uses() {
    let vf = vectors();
    let c = &vf["constants"];
    assert_eq!(c["max_hops"].as_u64(), Some(via::MAX_HOPS as u64));
    assert_eq!(
        c["max_target_len"].as_u64(),
        Some(via::MAX_TARGET_LEN as u64)
    );
    assert_eq!(c["max_hop_len"].as_u64(), Some(via::MAX_HOP_LEN as u64));
    assert_eq!(c["status_ok"].as_u64(), Some(via::STATUS_OK as u64));
    assert_eq!(
        c["status_dial_fail"].as_u64(),
        Some(via::STATUS_DIAL_FAIL as u64)
    );
    assert_eq!(
        c["protocol_label"].as_str(),
        Some("via"),
        "the stream protocol is derived from this label; a different one is a stream no Go peer \
         will ever open"
    );
}

#[test]
fn every_header_vector_is_written_and_read_exactly_as_go_does() {
    let vf = vectors();
    let hs = vf["headers"].as_array().expect("headers is an array");
    assert_eq!(
        hs.len(),
        6,
        "the file carries {} header vectors; Go emits 6",
        hs.len()
    );

    for h in hs {
        let name = h["name"].as_str().expect("name");
        let target = h["target"].as_str().expect("target");
        let hops: Vec<String> = h["hops"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|x| x.as_str().expect("a hop").to_string())
                    .collect()
            })
            .unwrap_or_default();
        let want = h["wire_hex"].as_str().expect("wire_hex");

        let mut out = Vec::new();
        via::write_header(&mut out, target, &hops)
            .unwrap_or_else(|e| panic!("{name}: writing: {e:?}"));
        assert_eq!(
            to_hex(&out),
            want,
            "{name}: the header bytes differ from Go's. A forwarder that writes a different header \
             sends the next hop somewhere nobody asked for"
        );

        let (got_target, got_hops) = via::read_header(&mut Cursor::new(hex_to_bytes(want)))
            .unwrap_or_else(|e| panic!("{name}: reading: {e:?}"));
        assert_eq!(got_target, target, "{name}: the target differs");
        assert_eq!(
            got_hops, hops,
            "{name}: the hops differ, in content or in ORDER — and the order is the route"
        );
    }
}

#[test]
fn a_target_over_255_bytes_survives_the_length_prefix() {
    // The vector exists because the prefixes are UVARINTS. A port using a single
    // byte reads a 304-byte target as 48 bytes and dials something nobody
    // asked for — which is worse than a failure, because it succeeds.
    let vf = vectors();
    let v = vf["headers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|h| h["name"].as_str() == Some("target-over-255-bytes"))
        .expect("the long-target vector");
    let target = v["target"].as_str().unwrap();
    assert!(
        target.len() > 255,
        "the fixture is longer than one byte can describe"
    );

    let (got, hops) = via::read_header(&mut Cursor::new(hex_to_bytes(
        v["wire_hex"].as_str().unwrap(),
    )))
    .expect("reading");
    assert_eq!(
        got.len(),
        target.len(),
        "the target came back {} bytes",
        got.len()
    );
    assert_eq!(got, target);
    assert!(hops.is_empty());
}

#[test]
fn every_header_failure_is_refused() {
    let vf = vectors();
    let fs_ = vf["header_failures"].as_array().expect("header_failures");
    assert_eq!(
        fs_.len(),
        5,
        "the file carries {} failures; Go emits 5",
        fs_.len()
    );

    for f in fs_ {
        let name = f["name"].as_str().expect("name");
        let bytes = hex_to_bytes(f["wire_hex"].as_str().unwrap_or(""));
        match via::read_header(&mut Cursor::new(bytes)) {
            Err(_) => {}
            Ok((target, hops)) => panic!(
                "{name}: the file says this header is refused and it read as target {target:?} \
                 with {} hops. A malformed header accepted is a dial nobody authorised",
                hops.len()
            ),
        }
    }
}

#[test]
fn a_hop_count_over_the_cap_is_refused_before_any_hop_is_read() {
    // The bound is what stops a malformed or looping header from making a
    // forwarder walk a long chain. Refused from the COUNT, so the hop strings
    // behind it are never even allocated.
    let mut bytes = Vec::new();
    // target "x:1", then a count of 200 — as a UVARINT, which is two bytes:
    // 200 is 0b1100_1000, so the low seven bits carry the continuation flag
    // (0xC8) and the next byte holds the rest (0x01). The first version of this
    // test pushed a bare 200 and got ShortHeader, because 0xC8 alone asks for
    // another byte that never came. The code was right; the fixture was not a
    // uvarint.
    bytes.push(3);
    bytes.extend_from_slice(b"x:1");
    bytes.extend_from_slice(&[0xC8, 0x01]);
    match via::read_header(&mut Cursor::new(bytes)) {
        Err(ViaError::TooManyHops(n)) => assert_eq!(n, 200),
        other => panic!("a count of 200 gave {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// The handler, against a real TCP target.
// ---------------------------------------------------------------------------

/// What the handler is allowed to do to the outside world, so a test can watch
/// it: the production implementation dials TCP.
struct RecordingDial {
    calls: Arc<Mutex<Vec<String>>>,
    /// The address the test's own listener is on, substituted for whatever the
    /// header asked for when `redirect` is set.
    redirect: Option<String>,
}

impl via::ViaDial for RecordingDial {
    fn dial(&self, target: &str) -> std::io::Result<TcpStream> {
        self.calls.lock().unwrap().push(target.to_string());
        let addr = self.redirect.clone().unwrap_or_else(|| target.to_string());
        TcpStream::connect(addr)
    }
}

/// A TCP echo server, as the thing on the far side of the tunnel.
fn echo_server() -> (String, std::thread::JoinHandle<()>) {
    let l = TcpListener::bind("127.0.0.1:0").expect("a listener");
    let addr = l.local_addr().expect("an address").to_string();
    let h = std::thread::spawn(move || {
        if let Ok((mut s, _)) = l.accept() {
            let mut buf = [0u8; 1024];
            while let Ok(n) = s.read(&mut buf) {
                if n == 0 {
                    return;
                }
                if s.write_all(&buf[..n]).is_err() {
                    return;
                }
            }
        }
    });
    (addr, h)
}

/// A duplex the test drives from the other side, standing in for the libp2p
/// stream: what the test writes, the handler reads, and vice versa.
struct TestStream {
    inbound: Cursor<Vec<u8>>,
    outbound: Arc<Mutex<Vec<u8>>>,
}

impl Read for TestStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.inbound.read(buf)
    }
}

impl Write for TestStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.outbound.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn the_exit_hop_dials_the_target_reports_ok_and_bridges_the_bytes() {
    let (addr, server) = echo_server();

    // The initiator's half of the conversation: the header, then a payload.
    let mut inbound = Vec::new();
    via::write_header(&mut inbound, &addr, &[]).expect("header");
    inbound.extend_from_slice(b"hello through the tunnel");

    let calls = Arc::new(Mutex::new(Vec::new()));
    let outbound = Arc::new(Mutex::new(Vec::new()));
    let dial = RecordingDial {
        calls: calls.clone(),
        redirect: None,
    };
    let stream = TestStream {
        inbound: Cursor::new(inbound),
        outbound: outbound.clone(),
    };

    let outcome = via::handle_stream(stream, &dial).expect("the handler ran");
    assert!(
        matches!(outcome, ViaOutcome::Bridged { .. }),
        "the exit hop reported {outcome:?}"
    );
    assert_eq!(
        calls.lock().unwrap().as_slice(),
        std::slice::from_ref(&addr),
        "the handler dialled something other than the header's target"
    );

    let back = outbound.lock().unwrap().clone();
    assert_eq!(
        back.first().copied(),
        Some(via::STATUS_OK),
        "the FIRST byte back must be the status; an initiator reads exactly one byte before it \
         starts sending payload"
    );
    assert_eq!(
        String::from_utf8_lossy(&back[1..]),
        "hello through the tunnel",
        "the echoed bytes did not come back through the bridge"
    );
    let _ = server.join();
}

#[test]
fn a_dial_that_fails_reports_one_and_a_reason_and_sends_no_payload() {
    // The status byte is how an initiator tells a tunnel that opened from one
    // that did not. A forwarder that stayed silent would hang the command until
    // its deadline; one that wrote OK would have the initiator send its request
    // into a closed stream.
    let mut inbound = Vec::new();
    // Port 1 on localhost: refused immediately, with no network wait.
    via::write_header(&mut inbound, "127.0.0.1:1", &[]).expect("header");
    inbound.extend_from_slice(b"payload that must never be forwarded");

    let calls = Arc::new(Mutex::new(Vec::new()));
    let outbound = Arc::new(Mutex::new(Vec::new()));
    let outcome = via::handle_stream(
        TestStream {
            inbound: Cursor::new(inbound),
            outbound: outbound.clone(),
        },
        &RecordingDial {
            calls: calls.clone(),
            redirect: None,
        },
    )
    .expect("the handler ran");

    assert!(
        matches!(outcome, ViaOutcome::DialFailed),
        "a refused dial reported {outcome:?}"
    );
    let back = outbound.lock().unwrap().clone();
    assert_eq!(back.first().copied(), Some(via::STATUS_DIAL_FAIL));
    assert!(
        back.len() > 1,
        "a failure must carry a short reason: without it a dial failure is indistinguishable from \
         a NAME-RESOLUTION failure, which is the confusion Go's own comment says cost real \
         debugging time"
    );
}

#[test]
fn the_reason_after_a_failed_dial_names_no_host_detail() {
    // The reason travels to a peer. It may say what kind of failure it was and
    // nothing about this host's filesystem, user or internals.
    let mut inbound = Vec::new();
    via::write_header(&mut inbound, "127.0.0.1:1", &[]).expect("header");
    let outbound = Arc::new(Mutex::new(Vec::new()));
    via::handle_stream(
        TestStream {
            inbound: Cursor::new(inbound),
            outbound: outbound.clone(),
        },
        &RecordingDial {
            calls: Arc::new(Mutex::new(Vec::new())),
            redirect: None,
        },
    )
    .expect("the handler ran");

    let back = outbound.lock().unwrap().clone();
    let reason = String::from_utf8_lossy(&back[1..]).into_owned();

    // A CLOSED SET, not a list of forbidden substrings. The first version of
    // this test banned paths and crate names, and a mutation that wrote the raw
    // io::Error passed it — `Os { code: 61, kind: ConnectionRefused, message:
    // "Connection refused" }` contains none of those words while carrying this
    // host's errno numbering and its libc's wording, which differ per platform
    // and say more than the peer asked for. Allowing only the phrases this core
    // chooses makes any raw rendering fail.
    const ALLOWED: &[&str] = &[
        "connection refused",
        "timed out",
        "network unreachable",
        "host unreachable",
        "permission denied",
        "not a host:port",
        "dial failed",
    ];
    assert!(
        ALLOWED.contains(&reason.as_str()),
        "the failure reason is {reason:?}, which is not one of the phrases this core may send. \
         Anything else is this host's internals travelling to a peer"
    );
}

#[test]
fn a_header_with_hops_left_is_not_dialled_here() {
    // An intermediate hop must forward, never dial the target itself. A
    // forwarder that dialled instead would silently shorten the operator's
    // route — the connection would appear to work, from the wrong host, and the
    // hops they chose for a reason would be skipped.
    let mut inbound = Vec::new();
    via::write_header(
        &mut inbound,
        "10.0.0.9:445",
        &["12D3KooWNextHop".to_string()],
    )
    .expect("header");

    let calls = Arc::new(Mutex::new(Vec::new()));
    let outcome = via::handle_stream(
        TestStream {
            inbound: Cursor::new(inbound),
            outbound: Arc::new(Mutex::new(Vec::new())),
        },
        &RecordingDial {
            calls: calls.clone(),
            redirect: None,
        },
    )
    .expect("the handler ran");

    match outcome {
        ViaOutcome::ForwardTo { next, target, rest } => {
            assert_eq!(next, "12D3KooWNextHop");
            assert_eq!(target, "10.0.0.9:445");
            assert!(rest.is_empty(), "one hop leaves no hops behind it");
        }
        other => panic!("an intermediate hop reported {other:?}"),
    }
    assert!(
        calls.lock().unwrap().is_empty(),
        "an intermediate hop dialled the target itself: {:?}",
        calls.lock().unwrap()
    );
}

#[test]
fn a_chain_hands_on_the_remaining_hops_in_order() {
    let mut inbound = Vec::new();
    let hops: Vec<String> = ["A", "B", "C"].iter().map(|s| s.to_string()).collect();
    via::write_header(&mut inbound, "10.0.0.9:22", &hops).expect("header");

    let outcome = via::handle_stream(
        TestStream {
            inbound: Cursor::new(inbound),
            outbound: Arc::new(Mutex::new(Vec::new())),
        },
        &RecordingDial {
            calls: Arc::new(Mutex::new(Vec::new())),
            redirect: None,
        },
    )
    .expect("the handler ran");

    match outcome {
        ViaOutcome::ForwardTo { next, rest, .. } => {
            assert_eq!(next, "A", "hops[0] is contacted next");
            assert_eq!(
                rest,
                vec!["B".to_string(), "C".to_string()],
                "and the rest keep their order"
            );
        }
        other => panic!("{outcome:?} is not a forward", outcome = other),
    }
}

#[test]
fn a_malformed_header_is_refused_without_dialling_anything() {
    // The ordering that matters: the header is judged before the outside world
    // is touched. A forwarder that dialled first and parsed afterwards would
    // make a connection on the strength of bytes it had not understood.
    let calls = Arc::new(Mutex::new(Vec::new()));
    for bad in [vec![], vec![10u8, b'a'], vec![3, b'x', b':', b'1', 200]] {
        let out = via::handle_stream(
            TestStream {
                inbound: Cursor::new(bad.clone()),
                outbound: Arc::new(Mutex::new(Vec::new())),
            },
            &RecordingDial {
                calls: calls.clone(),
                redirect: None,
            },
        );
        assert!(out.is_err(), "a malformed header of {bad:?} was accepted");
    }
    assert!(
        calls.lock().unwrap().is_empty(),
        "a malformed header still caused a dial: {:?}",
        calls.lock().unwrap()
    );
}

#[test]
fn an_empty_target_is_the_dials_refusal_and_not_the_headers() {
    // The file has a vector for an encodable empty target, with the reason: the
    // exit hop's dial refuses it, so a port must not reject it at the header.
    // Two implementations that disagree about WHERE a case is refused answer
    // the initiator differently — a reset stream versus a status byte.
    let mut inbound = Vec::new();
    via::write_header(&mut inbound, "", &[]).expect("an empty target is encodable");
    let (target, hops) = via::read_header(&mut Cursor::new(inbound.clone())).expect("it reads");
    assert_eq!(target, "");
    assert!(hops.is_empty());

    let outbound = Arc::new(Mutex::new(Vec::new()));
    let outcome = via::handle_stream(
        TestStream {
            inbound: Cursor::new(inbound),
            outbound: outbound.clone(),
        },
        &RecordingDial {
            calls: Arc::new(Mutex::new(Vec::new())),
            redirect: None,
        },
    )
    .expect("the handler ran");
    assert!(
        matches!(outcome, ViaOutcome::DialFailed),
        "an empty target must fail at the DIAL: {outcome:?}"
    );
    assert_eq!(
        outbound.lock().unwrap().first().copied(),
        Some(via::STATUS_DIAL_FAIL)
    );
}

/// `binary.ReadUvarint`'s bounds, against Go's own answers.
///
/// Review E-M5: the port checked `shift >= 64` BEFORE folding the byte in, so
/// at the tenth byte `shift` was 63 and the byte's high bits were shifted off
/// the top — it ACCEPTED a prefix Go refuses, with a value the sender did not
/// write, and the string length that follows is then wrong too.
///
/// MEASURED on Hackepeter-2.local 2026-12-09 against `binary.ReadUvarint`.
#[test]
fn the_length_prefix_has_the_references_bounds() {
    // A header is `target` then `hops`, both length-prefixed; feeding the
    // prefix alone is enough to reach take_uvarint through the parser.
    let ten_ending_two = [0x80u8, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02];
    let eleven = [
        0x80u8, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01,
    ];
    for (bytes, why) in [
        (
            &ten_ending_two[..],
            "the tenth byte is 2, which cannot fit in 64 bits: Go returns errOverflow and this \
             core used to accept it with the high bits shifted away",
        ),
        (
            &eleven[..],
            "eleven bytes: Go falls out of its MaxVarintLen64 loop and returns errOverflow",
        ),
    ] {
        assert!(
            core_rs::via::try_read_header(bytes).is_err(),
            "a length prefix of {bytes:02x?} was accepted. {why}"
        );
    }
}
