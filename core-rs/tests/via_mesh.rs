// `--via` over a real swarm: one node tunnels for another, to a real TCP
// service.
//
// `tests/via.rs` checks the protocol against Go's vectors over a pipe. This
// file checks the thing an operator actually gets: a stream opened on the mesh's
// own `via` protocol id, a header, a status byte, and bytes that reach a server
// and come back.
//
// It is the half that was missing when the handler was first written — the
// handler existed and nothing registered it, so a Go peer's `--via` would have
// been answered with `protocol not supported` and the operator would have seen
// "forward peer could not reach" with nothing saying the handler was simply
// absent.

use std::time::Duration;

use core_rs::node::{Node, NodeConfig, NodeEvent};
use core_rs::{via, via_service};
use futures::{AsyncReadExt, AsyncWriteExt};

const PSK: &str = "correct horse battery staple";

fn node(agent: &str) -> Node {
    Node::new(&NodeConfig {
        psk: PSK.into(),
        identify_agent: agent.into(),
        listen: vec!["/ip4/127.0.0.1/tcp/0".parse().expect("a listen address")],
        identity_path: String::new(),
    })
    .expect("a node")
}

/// A TCP server that answers a fixed banner and echoes afterwards — shaped like
/// the services a `--via` tunnel is actually used for (SMB, LDAP, SSH all speak
/// first).
fn banner_echo_server() -> String {
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("a listener");
    let addr = l.local_addr().expect("an address").to_string();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { return };
            std::thread::spawn(move || {
                use std::io::{Read, Write};
                if s.write_all(b"SERVICE-READY\n").is_err() {
                    return;
                }
                let mut buf = [0u8; 1024];
                while let Ok(n) = s.read(&mut buf) {
                    if n == 0 || s.write_all(&buf[..n]).is_err() {
                        return;
                    }
                }
            });
        }
    });
    addr
}

#[tokio::test]
async fn a_peer_tunnels_a_tcp_connection_through_this_core_to_a_real_service() {
    let service = banner_echo_server();

    // `forwarder` serves via streams. `initiator` stands in for the Go peer
    // whose command has no route to the service.
    let mut forwarder = node("rd/forwarder");
    let mut initiator = node("rd/initiator");

    let protocol = forwarder.via_protocol().expect("the via protocol id");
    let mut control = forwarder.stream_control();
    let incoming = control
        .accept(protocol.clone())
        .expect("nothing else registered this protocol");
    tokio::spawn(via_service::serve(incoming, control, protocol.clone()));

    // Connect them by explicit dial: there is no mDNS, deliberately.
    let addr = loop {
        if let Some(NodeEvent::Listening(a)) = forwarder.next_event().await {
            break a;
        }
    };
    initiator.dial(addr).expect("dialling the forwarder");
    let forwarder_id = forwarder.peer_id();

    // Both swarms have to keep turning for a stream to be negotiated at all.
    tokio::spawn(async move {
        loop {
            let _ = forwarder.next_event().await;
        }
    });

    let mut init_control = initiator.stream_control();
    tokio::spawn(async move {
        loop {
            let _ = initiator.next_event().await;
        }
    });

    // The command's side: open a via stream, send the header, read the status.
    let mut stream = tokio::time::timeout(
        Duration::from_secs(15),
        open_with_retry(&mut init_control, forwarder_id, protocol),
    )
    .await
    .expect("a via stream within the deadline");

    let mut header = Vec::new();
    via::write_header(&mut header, &service, &[]).expect("the header");
    stream.write_all(&header).await.expect("sending the header");

    let mut status = [0u8; 1];
    stream
        .read_exact(&mut status)
        .await
        .expect("the status byte");
    assert_eq!(
        status[0],
        via::STATUS_OK,
        "the forwarder reported {} rather than a successful dial; everything after this byte is \
         the service's own traffic, so an initiator that read a failure here would stop",
        status[0]
    );

    // The service speaks first, which is the case a naive bridge gets wrong.
    let mut banner = [0u8; 14];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut banner))
        .await
        .expect("the banner arrived within the deadline")
        .expect("reading the banner");
    assert_eq!(
        &banner, b"SERVICE-READY\n",
        "the service's banner did not come back through the tunnel: a bridge that waited for the \
         initiator to speak first would hang here, and so would every SMB, LDAP and SSH session"
    );

    // And a round trip the other way.
    stream
        .write_all(b"ping through the mesh")
        .await
        .expect("sending");
    let mut back = [0u8; 21];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut back))
        .await
        .expect("the echo arrived")
        .expect("reading the echo");
    assert_eq!(&back, b"ping through the mesh");
}

/// Opening a stream can lose the race against the connection being established,
/// so it is retried rather than slept on.
async fn open_with_retry(
    control: &mut libp2p_stream::Control,
    peer: libp2p::PeerId,
    protocol: libp2p::StreamProtocol,
) -> libp2p::Stream {
    loop {
        match control.open_stream(peer, protocol.clone()).await {
            Ok(s) => return s,
            Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
        }
    }
}

#[tokio::test]
async fn a_tunnel_to_a_dead_port_reports_the_failure_rather_than_hanging() {
    // The status byte's whole purpose, over the real transport this time. A
    // forwarder that stayed silent would hang the operator's command until its
    // deadline, and the operator would blame the target.
    let mut forwarder = node("rd/forwarder-2");
    let mut initiator = node("rd/initiator-2");

    let protocol = forwarder.via_protocol().expect("the via protocol id");
    let mut control = forwarder.stream_control();
    let incoming = control.accept(protocol.clone()).expect("registering");
    tokio::spawn(via_service::serve(incoming, control, protocol.clone()));

    let addr = loop {
        if let Some(NodeEvent::Listening(a)) = forwarder.next_event().await {
            break a;
        }
    };
    initiator.dial(addr).expect("dialling");
    let forwarder_id = forwarder.peer_id();
    tokio::spawn(async move {
        loop {
            let _ = forwarder.next_event().await;
        }
    });
    let mut init_control = initiator.stream_control();
    tokio::spawn(async move {
        loop {
            let _ = initiator.next_event().await;
        }
    });

    let mut stream = tokio::time::timeout(
        Duration::from_secs(15),
        open_with_retry(&mut init_control, forwarder_id, protocol),
    )
    .await
    .expect("a via stream");

    let mut header = Vec::new();
    // Port 1 on the forwarder's own loopback: refused at once, no network wait.
    via::write_header(&mut header, "127.0.0.1:1", &[]).expect("the header");
    stream.write_all(&header).await.expect("sending the header");

    let mut status = [0u8; 1];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut status))
        .await
        .expect("a status byte arrived rather than silence")
        .expect("reading it");
    assert_eq!(
        status[0],
        via::STATUS_DIAL_FAIL,
        "a refused dial was reported as {}",
        status[0]
    );

    // And the short reason the contract allows, from the same mapping the
    // pipe-level handler uses — an initiator must not be able to tell which
    // path served it.
    let mut rest = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut rest)).await;
    let reason = String::from_utf8_lossy(&rest).into_owned();
    assert_eq!(
        reason, "connection refused",
        "the reason was {reason:?}; without a reason a dial failure is indistinguishable from a \
         name-resolution failure, and with the wrong one it says more about this host than the \
         peer asked for"
    );
}

// WHAT THIS FILE DOES NOT ESTABLISH:
//
//   * Nothing about a GO initiator. Both ends are this implementation; the
//     header and status bytes are pinned against Go's committed vectors in
//     tests/via.rs, and that is what carries the interop claim.
//   * Nothing about a CHAIN. An intermediate hop is covered at the pipe level
//     (tests/via.rs) and in via_service's forward path, but a three-node chain
//     over the swarm is not built here.
//   * Nothing about long-lived or large transfers: these are a banner and
//     twenty-one bytes, not a file copy under load.

/// A HALF-OPEN VIA STREAM IS RESET, not parked for the life of the connection.
///
/// `pkg/via/via.go:56-58` names twenty seconds `handshakeTimeout` and says what
/// it covers — "the header exchange + exit dial + status byte, so a
/// dead/black-holing hop fails fast instead of hanging the command" — and the Go
/// forwarder sets ONE stream deadline before reading the header (`:93`).
///
/// THIS SIDE BOUNDED ONLY THE EXIT DIAL and quoted that same Go line while doing
/// a third of what it describes. `read_header_async` looped on `stream.read`
/// with no deadline, so a peer that sent ONE BYTE and then went quiet held a
/// task and a yamux stream (capped at 512 per connection) until the whole
/// connection died. Any mesh member could do it, cheaply, and a Go forwarder
/// resets the same stream after twenty seconds. Review E-I2, 2026-12-07.
///
/// THE BYTE-COUNT BOUND INSIDE THE LOOP DOES NOT COVER THIS, and the review
/// claimed it "never trips because buf never grows" — it does grow, one byte per
/// iteration, and the bound does trip. It guards against a VERBOSE peer; this
/// guards against a SLOW one, which is a different attack with a different fix.
///
/// The test sends one byte of a header that never completes and waits for the
/// forwarder to let go. It costs the real twenty seconds, which is the price of
/// driving the deadline rather than asserting the constant.
#[tokio::test]
async fn a_peer_that_sends_one_byte_and_stops_does_not_hold_the_forwarder_forever() {
    let mut forwarder = node("rd/forwarder-stall");
    let mut initiator = node("rd/initiator-stall");

    let protocol = forwarder.via_protocol().expect("the via protocol id");
    let mut control = forwarder.stream_control();
    let incoming = control.accept(protocol.clone()).expect("registering");
    tokio::spawn(via_service::serve(incoming, control, protocol.clone()));

    let addr = loop {
        if let Some(NodeEvent::Listening(a)) = forwarder.next_event().await {
            break a;
        }
    };
    initiator.dial(addr).expect("dialling");
    let forwarder_id = forwarder.peer_id();
    tokio::spawn(async move {
        loop {
            let _ = forwarder.next_event().await;
        }
    });
    let mut init_control = initiator.stream_control();
    tokio::spawn(async move {
        loop {
            let _ = initiator.next_event().await;
        }
    });

    let mut stream = tokio::time::timeout(
        Duration::from_secs(15),
        open_with_retry(&mut init_control, forwarder_id, protocol),
    )
    .await
    .expect("a via stream");

    // ONE BYTE OF A HEADER THAT NEVER COMPLETES, and then nothing. A real
    // initiator sends the whole header in one write; this is the shape a
    // squatter uses.
    stream.write_all(&[0x01]).await.expect("sending one byte");

    // THE FORWARDER MUST LET GO. Reading to end returns when it closes or
    // resets its side; under the defect this read never returns and the
    // enclosing timeout is what fails.
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(40), stream.read_to_end(&mut rest))
        .await
        .expect(
            "the forwarder never let go of a stream whose header never arrived. One byte buys \
             a task and a yamux stream until the connection dies, and 512 of them per \
             connection is the cap — a Go forwarder resets this after twenty seconds",
        )
        .ok();
}
