// The whole path, over a real swarm: a signed command in, a sealed reply back.
//
// Every other test in this crate checks one layer. This one puts them in a line
// and runs them over libp2p — two nodes, one PSK, GossipSub, the envelope, the
// wire codec, the signature, the replay guard, the dispatch — because each
// layer passing on its own is not the same claim as the layers fitting
// together.
//
// It is the closest thing to the live-lab gate (the plan's Task 19) that fits
// in `cargo test`: one process, no containers, no Go peer. What it therefore
// does NOT establish is written at the bottom of this file.

use std::time::Duration;

use core_rs::agent::{self, Handled};
use core_rs::command_verify::{OperatorKey, SeenNonces, UnixInstant};
use core_rs::corecfg::Config;
use core_rs::envelope::Envelope;
use core_rs::node::{Node, NodeConfig, NodeEvent};
use core_rs::shaper;
use core_rs::wire::{self, Message};

use ed25519_dalek::{Signer, SigningKey};

const PSK: &str = "correct horse battery staple";

fn base64_std(b: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(b)
}

fn operator() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

fn config() -> Config {
    Config {
        profile: "minimal".into(),
        caps: "core".into(),
        build_id: "a1b2c3d4e5f6".into(),
        canary_tokens_b64: String::new(),
        module_table_b64: String::new(),
        module_source: String::new(),
        deployment_salt: String::new(),
        public_key_b64: base64_std(operator().verifying_key().as_bytes()),
        argv0: String::new(),
        identify_agent: "rd/roundtrip".into(),
        variant_index: 0,
        variant_checksum: String::new(),
    }
}

fn node(agent_name: &str) -> Node {
    Node::new(&NodeConfig {
        psk: PSK.into(),
        identify_agent: agent_name.into(),
        listen: vec!["/ip4/127.0.0.1/tcp/0".parse().expect("a listen address")],
        identity_path: String::new(),
    })
    .expect("a node")
}

/// A command, signed by the operator, sealed under the mesh key.
fn sealed_command(id: &str, target: &str, from: &str, payload: &str, now: i64) -> Vec<u8> {
    let mut m = Message {
        msg_type: "c".into(),
        id: id.into(),
        cmd_id: String::new(),
        source: from.into(),
        target: target.into(),
        payload: payload.as_bytes().to_vec(),
        timestamp: now,
        ttl: 10,
        visited: vec![from.into()],
        signature: String::new(),
    };
    let sig = operator().sign(&core_rs::command_verify::signable_bytes(&wire::signable(
        &m,
    )));
    m.signature = base64_std(&sig.to_bytes());
    Envelope::new(PSK)
        .expect("envelope")
        .seal(&shaper::pad(&wire::marshal(&m).expect("marshalling")).expect("entropy"))
        .expect("sealing")
}

#[tokio::test]
async fn an_operator_command_crosses_the_mesh_and_the_answer_comes_back() {
    // `rascal` runs the agent loop. `console` stands in for the operator's
    // peer: it publishes the command and waits for the reply.
    let mut rascal = node("rd/rascal");
    let mut console = node("rd/console");

    let ctx = agent::Context {
        me: rascal.peer_id().to_string(),
        keys: std::sync::RwLock::new(
            core_rs::envelope::RotatingEnvelope::new(PSK).expect("a non-empty psk"),
        ),
        config: config(),
        operator: OperatorKey::from_config(&config()).expect("the operator key"),
    };
    let mut seen = SeenNonces::new();
    let console_id = console.peer_id().to_string();

    // Connect them by explicit dial — there is no mDNS, deliberately.
    let addr = wait_for_listen_addr(&mut rascal).await;
    console.dial(addr).expect("dialling the rascal");

    let now = UnixInstant::now().expect("a clock after the epoch");
    let cmd = sealed_command(
        "cmd-roundtrip",
        &ctx.me,
        &console_id,
        "info",
        now.unix_secs(),
    );

    // GossipSub needs its mesh before a publish reaches anybody, so the
    // command is re-sent until it lands. Each attempt is a NEW message id,
    // because the replay guard would refuse the same bytes twice — which is
    // itself a small proof that the guard is in the path.
    let mut reply: Option<String> = None;
    for attempt in 0..60 {
        let cmd = if attempt == 0 {
            cmd.clone()
        } else {
            sealed_command(
                &format!("cmd-roundtrip-{attempt}"),
                &ctx.me,
                &console_id,
                "info",
                UnixInstant::now().expect("a clock").unix_secs(),
            )
        };
        let _ = console.publish(&cmd);

        let deadline = tokio::time::Instant::now() + Duration::from_millis(300);
        loop {
            let step = tokio::select! {
                _ = tokio::time::sleep_until(deadline) => break,
                ev = rascal.next_event() => Step::Rascal(ev),
                ev = console.next_event() => Step::Console(ev),
            };
            match step {
                // The rascal's side: handle anything that arrives and publish
                // whatever the agent loop produced, exactly as main.rs does.
                Step::Rascal(Some(NodeEvent::Message { data, .. })) => {
                    if let Handled::Reply { blob, .. } = agent::handle_message(
                        &ctx,
                        &mut seen,
                        &data,
                        UnixInstant::now().expect("a clock"),
                    ) {
                        let _ = rascal.publish(&blob);
                    }
                }
                // The console's side: open what comes back and look for the
                // response to our command.
                Step::Console(Some(NodeEvent::Message { data, .. })) => {
                    if let Some(text) = response_text(&data, &console_id) {
                        reply = Some(text);
                        break;
                    }
                }
                Step::Rascal(None) | Step::Console(None) => break,
                _ => {}
            }
        }
        if reply.is_some() {
            break;
        }
    }

    let reply = reply.expect(
        "no reply crossed the mesh within the deadline. Every layer this path is made of has its \
         own green test, so the fault is in how they fit together: the topic, the envelope, the \
         address check, or the reply's target",
    );
    assert!(
        reply.contains("Profile:   minimal"),
        "the reply is not info's output: {reply:?}"
    );
    assert!(
        reply.contains("Caps:      core"),
        "the reply does not carry this build's capabilities: {reply:?}"
    );
}

enum Step {
    Rascal(Option<NodeEvent>),
    Console(Option<NodeEvent>),
}

async fn wait_for_listen_addr(n: &mut Node) -> libp2p::Multiaddr {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => panic!("the node never reported a listen address"),
            ev = n.next_event() => {
                if let Some(NodeEvent::Listening(addr)) = ev {
                    return addr;
                }
            }
        }
    }
}

/// The text of a response addressed to `me`, if that is what this blob is.
fn response_text(blob: &[u8], me: &str) -> Option<String> {
    let raw = Envelope::new(PSK)?.open(blob).ok()?;
    // The same three layers, in the same order, as a Go peer's receive path:
    // open, drop cover traffic, unpad, parse.
    if shaper::is_cover(&raw) {
        return None;
    }
    let m = wire::unmarshal(shaper::unpad(&raw).ok()?).ok()?;
    if m.msg_type != "r" || m.target != me {
        return None;
    }
    Some(String::from_utf8_lossy(&m.payload).into_owned())
}

#[tokio::test]
async fn a_command_signed_by_a_stranger_crosses_the_mesh_and_is_answered_with_silence() {
    // The same path, with one thing changed: the signature. It reaches the
    // rascal — same PSK, same topic, same address — and produces no reply.
    //
    // This is the test that would catch a core which verified on the way IN but
    // answered anyway, which no single-layer test sees: command_verify's own
    // tests prove the verdict, and this one proves the verdict is acted on.
    let mut rascal = node("rd/rascal-2");
    let mut console = node("rd/console-2");

    let ctx = agent::Context {
        me: rascal.peer_id().to_string(),
        keys: std::sync::RwLock::new(
            core_rs::envelope::RotatingEnvelope::new(PSK).expect("a non-empty psk"),
        ),
        config: config(),
        operator: OperatorKey::from_config(&config()).expect("the operator key"),
    };
    let mut seen = SeenNonces::new();
    let console_id = console.peer_id().to_string();

    let addr = wait_for_listen_addr(&mut rascal).await;
    console.dial(addr).expect("dialling the rascal");

    // Signed by a key this build does not trust.
    let stranger = SigningKey::from_bytes(&[9u8; 32]);
    let now = UnixInstant::now().expect("a clock").unix_secs();
    let mut m = Message {
        msg_type: "c".into(),
        id: "cmd-stranger".into(),
        cmd_id: String::new(),
        source: console_id.clone(),
        target: ctx.me.clone(),
        payload: b"info".to_vec(),
        timestamp: now,
        ttl: 10,
        visited: vec![console_id.clone()],
        signature: String::new(),
    };
    let sig = stranger.sign(&core_rs::command_verify::signable_bytes(&wire::signable(
        &m,
    )));
    m.signature = base64_std(&sig.to_bytes());
    let blob = Envelope::new(PSK)
        .unwrap()
        .seal(&shaper::pad(&wire::marshal(&m).unwrap()).unwrap())
        .unwrap();

    let mut delivered = false;
    let mut answered = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(12);
    // ONCE IT HAS ARRIVED, THE SILENCE NEEDS A GRACE PERIOD AND NOT THE WHOLE
    // DEADLINE. This loop used to run the full twelve seconds on every run,
    // including the ordinary one, because its only exit was the outer deadline
    // (review E-M8) — twelve seconds of a suite that otherwise finishes in
    // under a second per binary, paid on every `cargo test`.
    //
    // THE CLAIM IS UNCHANGED, and that is the part worth stating: what must
    // hold is that no answer comes AFTER the command was delivered, so the
    // window that matters starts at delivery. Two seconds is many gossipsub
    // rounds on a loopback mesh — the positive test above gets its reply in
    // well under one — and the outer twelve-second deadline still bounds the
    // case where delivery itself never happens, which is the failure the
    // `delivered` assertion names.
    let grace = Duration::from_secs(2);
    let mut silence_until: Option<tokio::time::Instant> = None;
    loop {
        let _ = console.publish(&blob);
        let round = tokio::time::Instant::now() + Duration::from_millis(300);
        loop {
            tokio::select! {
                _ = tokio::time::sleep_until(round) => break,
                ev = rascal.next_event() => {
                    if let Some(NodeEvent::Message { data, .. }) = ev {
                        delivered = true;
                        if let Handled::Reply { blob: b, .. } = agent::handle_message(
                            &ctx, &mut seen, &data, UnixInstant::now().expect("a clock")) {
                            let _ = rascal.publish(&b);
                        }
                    }
                }
                ev = console.next_event() => {
                    if let Some(NodeEvent::Message { data, .. }) = ev {
                        if response_text(&data, &console_id).is_some() {
                            answered = true;
                        }
                    }
                }
            }
        }
        if answered {
            // Nothing more to learn: the assertion below is about to fail, and
            // waiting out the deadline only delays the message.
            break;
        }
        if delivered && silence_until.is_none() {
            silence_until = Some(tokio::time::Instant::now() + grace);
        }
        if let Some(until) = silence_until {
            if tokio::time::Instant::now() >= until {
                break;
            }
        }
        if tokio::time::Instant::now() >= deadline {
            break;
        }
    }

    assert!(
        delivered,
        "the message never reached the rascal, so this test proves nothing about what it does \
         with an untrusted signature"
    );
    assert!(
        !answered,
        "a command signed by a key this build does not trust was ANSWERED. The verdict was \
         reached and then ignored"
    );
}

// WHAT THESE TWO TESTS DO NOT ESTABLISH, so nobody reads more into them:
//
//   * Nothing about a GO peer. Both ends here are this implementation, so an
//     agreement between them is not interoperability — the topic, the envelope
//     and the wire format are pinned against Go's committed vectors elsewhere,
//     and that is what carries the interop claim.
//   * Nothing about the transport beyond loopback TCP: no NAT, no relay, no
//     overlay, and no pnet failure path (tests/node.rs covers the wrong-key
//     refusal).
//   * Nothing about discovery. The nodes are connected by explicit dial,
//     because mDNS is deliberately absent and Kad is not bootstrapped here.
//   * Nothing about timing under load. GossipSub's mesh is given up to 18
//     seconds to form, which is generous on loopback and says nothing about a
//     busy host.
