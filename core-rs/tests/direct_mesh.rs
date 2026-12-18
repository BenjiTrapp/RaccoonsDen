// The reply path, over the real transport.
//
// WHY THIS FILE EXISTS. `direct_service` and the fallback-to-topic hand-off are
// the most load-bearing transport addition on this branch, and they exist
// because of a measurement: with the GossipSub topic as the ONLY path, replies
// reached the operator 2 of 5 times in one console session and 0 of 4 in
// separate ones (main.rs records it). Until this file, that path was covered by
// `tests/direct.rs`'s framing vectors and by the live lab, and by nothing in
// between: `tests/mesh_roundtrip.rs` deliberately uses `rascal.publish` and
// `agent::handle_message`, so it exercises neither the direct sender nor the
// accept/answer split that `main` actually runs.
//
// WHAT IT PINS, in two shapes:
//   1. A reply handed to `send_one` reaches the operator's peer on a direct
//      stream and unseals to the bytes that were sealed.
//   2. With nobody accepting the protocol, `send_one` fails with
//      `SendError::Open` — which is the exact case `run` hands to the fallback,
//      and the reason the fallback exists at all. A test that only covered the
//      happy path would leave the measured failure uncovered.
//
// THE DEADLOCK THIS PATH WAS BUILT TO AVOID is not something a test can assert
// directly, so it is stated: opening a stream needs the swarm POLLED while the
// open is pending, which is why `main` sends replies through a task holding its
// own Control instead of awaiting an open inside the event loop. Both swarms are
// driven by their own task below for the same reason.

use std::time::Duration;

use core_rs::envelope::Envelope;
use core_rs::node::{Node, NodeConfig, NodeEvent};
use core_rs::{direct, direct_service};
use futures::AsyncReadExt;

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

#[tokio::test]
async fn a_reply_reaches_the_operator_on_a_direct_stream() {
    let mut rascal = node("rd/rascal");
    let mut operator = node("rd/operator");

    let protocol = rascal.sync_protocol().expect("the sync protocol id");

    // The OPERATOR accepts; the rascal is the one that opens. That direction is
    // the whole point — `main` deliberately does NOT register the inbound half,
    // because a Go sender with forward secrecy on would stall waiting for a
    // handshake this core does not answer.
    let mut op_control = operator.stream_control();
    let incoming = op_control
        .accept(protocol.clone())
        .expect("nothing else registered this protocol");

    let addr = loop {
        if let Some(NodeEvent::Listening(a)) = operator.next_event().await {
            break a;
        }
    };
    rascal.dial(addr).expect("dialling the operator");
    let operator_id = operator.peer_id();

    // Both swarms have to keep turning for a stream to be negotiated at all.
    tokio::spawn(async move {
        loop {
            let _ = operator.next_event().await;
        }
    });
    let mut rascal_control = rascal.stream_control();
    tokio::spawn(async move {
        loop {
            let _ = rascal.next_event().await;
        }
    });

    // A real sealed reply: whatever arrives must open under the mesh key, which
    // is what makes this a reply rather than an arbitrary frame.
    let env = Envelope::new(PSK).expect("a non-empty psk");
    let plaintext = b"Elevated: false\nPID: 1\nCWD: /\n";
    let sealed = env.seal(plaintext).expect("sealing the reply");

    // THE SENDER UNDER TEST. Retried on the open, because the dial and the
    // identify exchange have to land before a protocol can be negotiated — that
    // is the transport's own timing, not the sender's.
    let sent = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            match direct_service::send_one(
                &mut rascal_control,
                protocol.clone(),
                operator_id,
                &sealed,
            )
            .await
            {
                Ok(()) => return,
                Err(direct_service::SendError::Open(_)) => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Err(other) => {
                    panic!("the direct send failed for a reason retrying cannot fix: {other:?}")
                }
            }
        }
    })
    .await;
    assert!(
        sent.is_ok(),
        "the reply never left on a direct stream within the deadline"
    );

    // The operator's side: one stream, one frame, closed by the sender.
    let (_peer, mut stream) = tokio::time::timeout(Duration::from_secs(20), async {
        use futures::StreamExt;
        let mut incoming = incoming;
        incoming.next().await.expect("an inbound stream")
    })
    .await
    .expect("an inbound stream within the deadline");

    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(20), stream.read_to_end(&mut buf))
        .await
        .expect("reading the frame within the deadline")
        .expect("reading the frame");

    let body = direct::read_frame(&buf).expect("a complete, in-bounds frame");
    let opened = env
        .open(body)
        .expect("the frame must open under the mesh key");
    assert_eq!(
        opened, plaintext,
        "the bytes that arrived are not the bytes that were sealed"
    );
}

#[tokio::test]
async fn a_reply_with_nobody_listening_fails_the_way_the_fallback_needs() {
    // THE MEASURED CASE, and the reason the topic fallback exists. `run` hands
    // `SendError::Open` to the fallback; any other error would be handed on as
    // well but means something different, and `SendError`'s own doc calls Open
    // "the ordinary case when a peer does not speak this protocol, and the one
    // the fallback exists for".
    let mut rascal = node("rd/rascal-nolisten");
    let mut peer = node("rd/peer-nolisten");

    let protocol = rascal.sync_protocol().expect("the sync protocol id");
    // Deliberately NO accept() on the far side.

    let addr = loop {
        if let Some(NodeEvent::Listening(a)) = peer.next_event().await {
            break a;
        }
    };
    rascal.dial(addr).expect("dialling the peer");
    let peer_id = peer.peer_id();

    tokio::spawn(async move {
        loop {
            let _ = peer.next_event().await;
        }
    });
    let mut rascal_control = rascal.stream_control();
    tokio::spawn(async move {
        loop {
            let _ = rascal.next_event().await;
        }
    });

    let env = Envelope::new(PSK).expect("a non-empty psk");
    let sealed = env
        .seal(b"an answer nobody is listening for")
        .expect("sealing");

    let out = tokio::time::timeout(
        Duration::from_secs(40),
        direct_service::send_one(&mut rascal_control, protocol, peer_id, &sealed),
    )
    .await
    .expect(
        "send_one must return rather than hang: a sender that waited forever would \
             freeze a command worker, and the fallback would never be reached",
    );

    match out {
        Err(direct_service::SendError::Open(_)) => {}
        other => panic!(
            "a peer that does not accept this protocol gave {other:?}; the fallback is \
             triggered by SendError::Open, so anything else routes the reply differently"
        ),
    }
}

/// The frame cap is the sender's refusal, not the reader's surprise.
///
/// Stated here beside the two transport tests because it is the third way a
/// reply can fail to arrive, and it is the only one that needs no network:
/// `send_one` refuses a body past the cap before opening anything.
#[tokio::test]
async fn a_reply_past_the_frame_cap_is_refused_before_a_stream_is_opened() {
    let mut rascal = node("rd/rascal-toolarge");
    let protocol = rascal.sync_protocol().expect("the sync protocol id");
    let mut control = rascal.stream_control();
    let elsewhere = node("rd/nowhere").peer_id();

    let oversize = vec![0u8; direct::MAX_STREAM_MESSAGE + 1];
    let out = direct_service::send_one(&mut control, protocol, elsewhere, &oversize).await;
    match out {
        Err(direct_service::SendError::TooLarge) => {}
        other => panic!("an oversize reply gave {other:?}, not TooLarge"),
    }
}
