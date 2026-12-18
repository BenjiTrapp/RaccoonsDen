// The node: a swarm that Go peers can actually see.
//
// Everything here is measured against the Go side's own construction
// (`pkg/node/node.go`), because every one of these values is a silent failure
// mode. A wrong private-network key is a connection that is closed during the
// handshake with nothing in either log that names the cause; a wrong GossipSub
// topic is a peer that joins and never hears anything; a wrong Kad protocol
// name is not an error at all — the spike measured `Failed to trigger
// bootstrap: No known peers` with ping, pubsub and identify all healthy.
//
// So these tests use TWO REAL NODES in one process, not a mock. A mock of a
// swarm proves that the mock agrees with itself.

use std::time::Duration;

use core_rs::corecfg::FALLBACK_AGENT_PREFIX;
use core_rs::node::{Node, NodeConfig, NodeError, NodeEvent};
use core_rs::{keyderiv, mesh};

const PSK: &str = "correct horse battery staple";

fn config(agent: &str) -> NodeConfig {
    NodeConfig {
        psk: PSK.to_string(),
        identify_agent: agent.to_string(),
        listen: vec!["/ip4/127.0.0.1/tcp/0"
            .parse()
            .expect("a valid listen address")],
        identity_path: String::new(),
    }
}

/// Drive both nodes until `done` says the test has what it waited for, or the
/// deadline passes.
///
/// A deadline rather than an unbounded wait: a test that hangs when the nodes
/// do not connect tells nobody anything, and this one is the first place a
/// wrong private-network key shows up.
async fn pump<F>(a: &mut Node, b: &mut Node, mut done: F) -> bool
where
    F: FnMut(&NodeEvent, bool) -> bool,
{
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let finished = tokio::select! {
            _ = tokio::time::sleep_until(deadline) => return false,
            ev = a.next_event() => match ev {
                Some(ev) => done(&ev, true),
                None => false,
            },
            ev = b.next_event() => match ev {
                Some(ev) => done(&ev, false),
                None => false,
            },
        };
        if finished {
            return true;
        }
    }
}

/// Start two nodes and connect them by explicit dial.
///
/// EXPLICIT DIAL, not discovery, and that is a decision rather than a shortcut:
/// `libp2p-mdns` hardcodes its service name, so a Rust peer cannot be found by
/// the Go mesh's PSK-derived mDNS tag. See `node.rs`'s module docs.
async fn connected_pair(agent_a: &str, agent_b: &str) -> (Node, Node) {
    let mut a = Node::new(&config(agent_a)).expect("node a");
    let mut b = Node::new(&config(agent_b)).expect("node b");

    // a's listen address, once the swarm has one.
    let mut addr = None;
    let got = pump(&mut a, &mut b, |ev, from_a| {
        if from_a {
            if let NodeEvent::Listening(ref m) = ev {
                addr = Some(m.clone());
                return true;
            }
        }
        false
    })
    .await;
    assert!(got, "node a never reported a listen address");

    let addr = addr.expect("checked");
    b.dial(addr.clone()).expect("dialling a's address");

    let connected = pump(&mut a, &mut b, |ev, _| {
        matches!(ev, NodeEvent::Connected(_))
    })
    .await;
    assert!(
        connected,
        "two nodes under ONE psk did not connect within the deadline. The private-network key is \
         the first suspect: a wrong one fails inside the handshake and names no cause"
    );
    (a, b)
}

#[tokio::test]
async fn two_nodes_under_one_psk_connect_and_exchange_a_gossipsub_message() {
    let (mut a, mut b) = connected_pair("rd/test-a", "rd/test-b").await;

    // GossipSub needs its mesh before a publish reaches anyone, so the test
    // retries the publish rather than asserting on the first one: a single
    // attempt would be a race, and a race that usually passes is worse than a
    // failure.
    let payload = b"a mesh message".to_vec();
    let mut got = false;
    for _ in 0..40 {
        let _ = a.publish(&payload);
        let heard = tokio::time::timeout(
            Duration::from_millis(250),
            pump(&mut a, &mut b, |ev, from_a| {
                !from_a && matches!(ev, NodeEvent::Message { .. })
            }),
        )
        .await;
        if matches!(heard, Ok(true)) {
            got = true;
            break;
        }
    }
    assert!(
        got,
        "node b never heard node a's message on the PSK-derived topic. A peer that joins and \
         hears nothing is the symptom of a wrong topic name, and nothing logs it"
    );
}

#[tokio::test]
async fn the_topic_is_the_psk_derived_one_go_uses() {
    // Checked directly as well as through the exchange above: when a message
    // does not arrive there is no way to tell a wrong topic from a mesh that
    // has not formed yet.
    let n = Node::new(&config("rd/test-topic")).expect("node");
    assert_eq!(
        n.topic_name(),
        keyderiv::derive_topic(PSK, "update/feed/1.0.0"),
        "the node subscribed to a topic other than the one Go derives from this psk"
    );
}

#[tokio::test]
async fn the_kad_protocol_name_is_the_psk_derived_one() {
    // THE SILENT ONE. The spike measured the whole failure: Rust computed
    // `/ipfs/<ext>/kad/1.0.0` and the Go probe advertised `/ipfs/kad/1.0.0`,
    // and the result was not an error — `Failed to trigger bootstrap: No known
    // peers` while ping, pubsub and identify were all healthy.
    //
    // WHAT THIS CHECKS AND WHAT IT DOES NOT. It compares the node's advertised
    // name to `mesh::kad_protocol(PSK)` — the same function the node was built
    // from — so it is the WIRING that is pinned here, not the name itself. The
    // tie to Go is `tests/mesh.rs`, which holds `mesh::kad_protocol` to the
    // committed vectors. The sentence here used to say "nothing but a direct
    // comparison catches it", which described that other test (review E-M2).
    //
    // EXACTLY ONE NAME, not `contains`: a node advertising BOTH the derived
    // name and the bare `/ipfs/kad/1.0.0` would satisfy a `contains` and would
    // be discoverable by strangers on the public DHT, which is the opposite of
    // what the derived name is for.
    let n = Node::new(&config("rd/test-kad")).expect("node");
    let want = mesh::kad_protocol(PSK);
    assert_eq!(
        n.kad_protocol_names(),
        vec![want.clone()],
        "the node advertises {:?} and the mesh's one name is {want:?}; a second name here is a \
         protocol a stranger can find this peer on",
        n.kad_protocol_names()
    );
}

#[tokio::test]
async fn each_peer_sees_the_others_configured_identify_agent() {
    // The agent string is the second trap the spike named: a Rust peer
    // announcing `rust-libp2p/0.48.0` beside Go peers announcing
    // `internal/sync-mesh@…` is an anomaly by contrast rather than by content.
    // It has to be the CONFIGURED string, and this is the only test that can
    // see what actually went on the wire.
    let (mut a, mut b) = connected_pair("rd/alpha-agent", "rd/beta-agent").await;

    let mut seen_by_a = None;
    let mut seen_by_b = None;
    let both = pump(&mut a, &mut b, |ev, from_a| {
        if let NodeEvent::Identified { ref agent, .. } = ev {
            if from_a {
                seen_by_a = Some(agent.clone());
            } else {
                seen_by_b = Some(agent.clone());
            }
        }
        seen_by_a.is_some() && seen_by_b.is_some()
    })
    .await;

    assert!(
        both,
        "identify did not complete both ways: a={seen_by_a:?} b={seen_by_b:?}"
    );
    assert_eq!(seen_by_a.as_deref(), Some("rd/beta-agent"));
    assert_eq!(seen_by_b.as_deref(), Some("rd/alpha-agent"));
    for seen in [seen_by_a, seen_by_b] {
        let seen = seen.expect("checked");
        assert!(
            !seen.starts_with(FALLBACK_AGENT_PREFIX),
            "a node announced the library's own agent string: {seen:?}"
        );
    }
}

#[tokio::test]
async fn a_node_will_not_start_with_the_library_default_agent_string() {
    // Task 4's rule, now at the place it actually matters. The check exists in
    // corecfg, but a node that re-implemented its own default would announce
    // the anomaly anyway — so the node refuses too.
    match Node::new(&config("rust-libp2p/0.56.0")) {
        Err(NodeError::IdentifyAgent(_)) => {}
        Err(other) => panic!("the library default was refused for the wrong reason: {other:?}"),
        Ok(_) => panic!(
            "a node started while asked to announce the library's own agent string, which is the \
             anomaly the field exists to avoid"
        ),
    }
    match Node::new(&config("   ")) {
        Err(NodeError::IdentifyAgent(_)) => {}
        Err(other) => panic!("an empty agent was refused for the wrong reason: {other:?}"),
        Ok(_) => panic!("a node started with no agent string at all"),
    }
}

#[tokio::test]
async fn a_node_without_a_psk_will_not_start() {
    // A node with no private-network key is on the PUBLIC libp2p network: it
    // would accept connections from anybody who finds it and announce itself to
    // strangers. Go's own fallback for an empty PSK exists for dev builds of a
    // tool that is not an implant; this core has no such mode.
    let mut c = config("rd/test-nopsk");
    c.psk = String::new();
    match Node::new(&c) {
        Err(NodeError::NoPsk) => {}
        Err(other) => panic!("an empty psk was refused for the wrong reason: {other:?}"),
        Ok(_) => panic!(
            "a node started with NO private-network key: it is on the public libp2p network, \
             reachable by anybody who finds it"
        ),
    }
}

#[tokio::test]
async fn a_peer_on_a_different_psk_cannot_connect() {
    // What the private network actually buys, and the only test that proves the
    // swarm key is applied at all rather than merely derived. A node that
    // skipped pnet would pass every other test in this file.
    let mut a = Node::new(&config("rd/test-right")).expect("node a");
    let mut stranger = Node::new(&NodeConfig {
        psk: "a completely different key".into(),
        identify_agent: "rd/test-stranger".into(),
        listen: vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()],
        identity_path: String::new(),
    })
    .expect("the stranger starts fine; it just cannot join");

    let mut addr = None;
    pump(&mut a, &mut stranger, |ev, from_a| {
        if from_a {
            if let NodeEvent::Listening(ref m) = ev {
                addr = Some(m.clone());
                return true;
            }
        }
        false
    })
    .await;
    let addr = addr.expect("a listen address");
    stranger
        .dial(addr)
        .expect("the dial itself is allowed to be attempted");

    let connected = tokio::time::timeout(
        Duration::from_secs(5),
        pump(&mut a, &mut stranger, |ev, _| {
            matches!(ev, NodeEvent::Connected(_))
        }),
    )
    .await;
    assert!(
        !matches!(connected, Ok(true)),
        "a peer holding a DIFFERENT private-network key connected. The swarm is not private, and \
         anybody who finds this node can talk to it"
    );
}

#[tokio::test]
async fn the_stream_protocol_names_are_the_psk_derived_ones() {
    // A Rust peer has to advertise the same eleven stream protocol ids, or a Go
    // peer asking for one gets `protocol not supported` — per feature, which is
    // the quiet kind of broken: ten features work and one does not.
    //
    // This task only PINS the names the node will advertise; registering a
    // handler for each belongs to whoever serves it (the agent loop, and
    // `--via` for the `via` id).
    let n = Node::new(&config("rd/test-streams")).expect("node");
    let want = mesh::stream_protocols(PSK);
    assert_eq!(
        want.len(),
        11,
        "the contract has eleven stream protocols; the node must be built against all of them"
    );
    for p in &want {
        assert!(
            n.stream_protocol_names().contains(&p.id),
            "the node does not carry the stream protocol {:?}",
            p.id
        );
    }
}

#[tokio::test]
async fn the_private_network_key_is_the_one_go_committed() {
    // FOUND BY MUTATION, and it is the most important test in this file.
    // Changing the derivation label from "swarm" to "swarms" left every other
    // test green: both nodes in an in-process pair derive the same wrong key,
    // agree with each other perfectly, and are invisible to every Go peer. An
    // in-process pair cannot see that by construction.
    //
    // So the key is compared against the GO SIDE'S committed vector for the
    // `swarm` label — the same file Task 3 pinned the key schedule with — which
    // is the only thing in reach that was not computed by this crate.
    let raw = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/keyderiv-vectors.json"
    ))
    .expect("the keyderiv vectors");
    let vf: serde_json::Value = serde_json::from_str(&raw).expect("valid JSON");

    let want = vf["keys"]
        .as_array()
        .expect("keys")
        .iter()
        .find(|k| k["label"] == "swarm" && k["psk"] == PSK)
        .map(|k| k["key32_hex"].as_str().expect("key32_hex").to_string())
        .expect("a swarm vector for this psk");

    let node = Node::new(&config("rd/test-swarmkey")).expect("node");
    let got: String = node
        .swarm_key_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(
        got, want,
        "the private-network key differs from the one Go derives for this psk. Every Go peer \
         would drop this node inside the handshake, and nothing in either log would say why"
    );
}

/// The GossipSub ceiling is the MESH's, not libp2p-gossipsub's default.
///
/// THE DEFECT THIS PINS: `gossipsub::Config::default()` leaves
/// `default_max_transmit_size` at 65536 (libp2p-gossipsub 0.50.1
/// `protocol.rs:100`), while the Go mesh uses `pubsub.DefaultMaxMessageSize`,
/// `1 << 20` (`vendor/github.com/libp2p/go-libp2p-pubsub/pubsub.go:29`), with no
/// override anywhere in `pkg/node` or `pkg/pubsub`. A 64 KiB ceiling inside a
/// 1 MiB mesh loses a large reply outbound AND errors the substream inbound, and
/// `ps` on a busy host clears 64 KiB easily.
///
/// IT ASSERTS THE WIRING, NOT THE CONSTANT — and until 2026-11-30 it did not,
/// while saying this in capitals.
///
/// The sentence was right about the hazard and wrong about the code. The config
/// was built INSIDE the behaviour closure and moved into `Behaviour::new`, so
/// the struct field the accessor reads was a COPY OF THE CONSTANT. This
/// comparison was therefore true by construction: swapping in
/// `gossipsub::Config::default()` reinstated the 64 KiB ceiling inside a 1 MiB
/// mesh and left this test GREEN. Three comments diagnosed that hazard
/// precisely — this one, the accessor's and the builder's — and none closed it,
/// which is how a diagnosis stops a reader checking. Found by review.
///
/// The config is built outside the closure now and its value read back off it,
/// so the node really does report what it was built with. Falsified by planting
/// `Config::default()`: this test fails with `left: 65536, right: 1048576`.
#[tokio::test]
async fn the_gossipsub_ceiling_is_the_meshs_and_not_the_rust_default() {
    assert_eq!(
        core_rs::node::GOSSIPSUB_MAX_TRANSMIT,
        1 << 20,
        "the ceiling must equal Go's pubsub.DefaultMaxMessageSize"
    );
    assert_ne!(
        core_rs::node::GOSSIPSUB_MAX_TRANSMIT,
        65536,
        "65536 is libp2p-gossipsub's own default, which is the value this test exists to \
         keep out of the mesh"
    );
    let n = Node::new(&config("rd/test-gossip-ceiling")).expect("node");
    assert_eq!(
        n.gossipsub_max_transmit(),
        core_rs::node::GOSSIPSUB_MAX_TRANSMIT,
        "the node was built with a different ceiling than the constant names, which is what \
         happens when the behaviour is handed gossipsub::Config::default()"
    );
}

// ── the peer identity across restarts (review E-I4) ─────────────────────────
//
// WHY THIS IS NOT COSMETIC. A Go rascal has `--identity <path>`
// (rascal/main.go:311, pkg/node/node.go:655) and a Rust core had
// `SwarmBuilder::with_new_identity()` and nothing else, so every restart
// arrived under a new peer id. Combined with the Go anchor's connection gater
// — pkg/node/gater.go:53 refuses a peer its PeerManager does not already know
// once it is at HighWater=12, and the manager is keyed on the PEER ID — a Rust
// core that joined, was counted and then restarted became permanently
// unadmittable at a full anchor. That mechanism was measured in the lab on
// 2026-11-30 and is what three sessions of identify debugging were chasing.
//
// EACH PHASE DRIVES Node::new, not a helper, because the finding is about what
// the constructor does: a test over a loader function would pass while
// `with_new_identity` was still in the builder.

#[tokio::test]
async fn a_named_identity_file_is_created_once_and_reused_on_the_next_start() {
    let dir = tempfile::tempdir().expect("a scratch dir");
    let path = dir.path().join("peer.key");
    let p = path.to_string_lossy().to_string();

    let first = Node::new(&NodeConfig {
        identity_path: p.clone(),
        ..config("rd/test-identity")
    })
    .expect("a node with a fresh identity file");
    let id1 = first.peer_id();
    assert!(
        path.exists(),
        "no identity file was written to {p}, so the next start gets a different peer id and a \
         full Go anchor can never re-admit this core"
    );

    // OWNER-ONLY, as Go's os.WriteFile(path, raw, 0600) is: the file holds a
    // PRIVATE KEY, and on a host where the implant shares a home with other
    // accounts 0644 hands the mesh identity to all of them.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).expect("stat").permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "the identity file is {mode:04o}; it carries a private key and Go writes 0600"
        );
    }

    // THE WHOLE POINT: a second node over the same path IS the same peer.
    let second = Node::new(&NodeConfig {
        identity_path: p.clone(),
        ..config("rd/test-identity")
    })
    .expect("a node reusing the identity file");
    assert_eq!(
        second.peer_id(),
        id1,
        "the second start came up as a different peer, so the file was written and not read"
    );

    // AND AN EMPTY PATH IS STILL EPHEMERAL, which is every build before
    // 2026-12-08 and stays the default: two nodes with no path are two peers.
    let e1 = Node::new(&config("rd/test-identity")).expect("an ephemeral node");
    let e2 = Node::new(&config("rd/test-identity")).expect("a second ephemeral node");
    assert_ne!(
        e1.peer_id(),
        e2.peer_id(),
        "two nodes with no identity path came up as the SAME peer, which would mean every core \
         built from one image shares one id"
    );
}

#[tokio::test]
async fn an_identity_file_that_is_not_a_key_is_refused_rather_than_replaced() {
    // GO'S POLARITY (node.go:664): a file that exists and does not parse is a
    // hard error. The alternative — generate a fresh identity and carry on — is
    // the one answer that cannot be right: the operator named a path precisely
    // to keep one id, and silently using another would be the failure the flag
    // exists to prevent, on a host nobody is watching.
    let dir = tempfile::tempdir().expect("a scratch dir");
    let path = dir.path().join("not-a-key");
    std::fs::write(&path, b"this is not a libp2p private key").expect("write");

    match Node::new(&NodeConfig {
        identity_path: path.to_string_lossy().to_string(),
        ..config("rd/test-identity")
    }) {
        Err(NodeError::Identity(why)) => {
            assert!(
                why.contains("invalid identity file"),
                "the refusal does not say what is wrong: {why}"
            );
            assert!(
                why.contains(&*path.to_string_lossy()),
                "the refusal does not name the path the operator gave: {why}"
            );
        }
        Err(other) => panic!("the wrong error: {other}"),
        Ok(n) => panic!(
            "a damaged identity file was replaced silently and the node came up as {}; the \
             operator asked for ONE peer id and got a new one with no word said",
            n.peer_id()
        ),
    }
}

#[tokio::test]
async fn an_unwritable_identity_path_warns_and_still_joins() {
    // GO'S POLARITY AGAIN (node.go:688): a save that fails is a WARNING and the
    // node starts anyway, "continuing with ephemeral key". A read-only
    // filesystem is a reason to lose the persistence, not a reason for the
    // implant not to join the mesh at all — and refusing to start would turn a
    // cosmetic flag into a way to brick a deployment.
    let dir = tempfile::tempdir().expect("a scratch dir");
    // A path whose PARENT does not exist, so the create fails rather than the
    // write: the same branch, and it needs no chmod and no root.
    let path = dir.path().join("no-such-dir").join("peer.key");
    let node = Node::new(&NodeConfig {
        identity_path: path.to_string_lossy().to_string(),
        ..config("rd/test-identity")
    })
    .expect("the node still starts when the identity cannot be saved");
    assert!(
        !path.exists(),
        "the file was written after all, so this phase is not exercising the failure"
    );
    // It has an id; it simply will not be the same one next time.
    assert!(!node.peer_id().to_string().is_empty());
}

#[tokio::test]
async fn the_identity_file_is_the_format_a_go_rascal_writes() {
    // MEASURED, NOT ASSUMED, on Hackepeter-2.local (darwin/arm64) 2026-12-08:
    // two throwaway programs exchanged files in both directions. Go's
    // crypto.MarshalPrivateKey wrote 68 bytes that
    // Keypair::from_protobuf_encoding read back to the same peer id, and this
    // crate's to_protobuf_encoding wrote 68 bytes that
    // crypto.UnmarshalPrivateKey read back to the same peer id.
    //
    // THE FIXTURE IS THE GO SIDE'S OWN BYTES, committed here as hex so the
    // measurement survives as a test rather than as a sentence in a commit
    // message. If the libp2p crate ever changes its envelope, THIS fails and
    // names what broke — which is the only thing that would tell anyone that
    // the two sides had stopped agreeing, since nothing on the wire carries it.
    //
    // THE BYTES BELOW ARE GO'S OWN OUTPUT, captured in that run:
    //   go: crypto.MarshalPrivateKey -> 68 bytes,
    //       peer id 12D3KooWMZqpMbr6rgQQfNEvkWFkZgY3QEFCc25jZ3CMBu9FP5v5
    // It is a THROWAWAY TEST KEY in a test file, like the operator keypair two
    // hundred lines above: the private half of a real identity never leaves the
    // host that generated it.
    const GO_WRITTEN_KEY_HEX: &str = concat!(
        "080112400e07ff7ba32445327b454a367ff869b858d627359e0a07834ccd3519892af7e3",
        "ae93cb0fd827b903fbbd27e2062c3741bdae7a3f2423022b67edc660bf714be6"
    );
    const GO_PEER_ID: &str = "12D3KooWMZqpMbr6rgQQfNEvkWFkZgY3QEFCc25jZ3CMBu9FP5v5";
    let raw = (0..GO_WRITTEN_KEY_HEX.len() / 2)
        .map(|i| u8::from_str_radix(&GO_WRITTEN_KEY_HEX[i * 2..i * 2 + 2], 16).expect("hex"))
        .collect::<Vec<u8>>();
    assert_eq!(
        raw.len(),
        68,
        "the Go side's marshalled ed25519 private key is 68 bytes: a two-byte protobuf header, \
         a two-byte length and the 64-byte seed+public pair"
    );

    let dir = tempfile::tempdir().expect("a scratch dir");
    let path = dir.path().join("go.key");
    std::fs::write(&path, &raw).expect("write");
    let node = Node::new(&NodeConfig {
        identity_path: path.to_string_lossy().to_string(),
        ..config("rd/test-identity")
    })
    .expect("a node from a Go-written identity file");

    // AND THE ID IS THE ONE THOSE BYTES MEAN, not merely "some id": the peer id
    // is the multihash of the PUBLIC key, so this pins the whole decode.
    let want_pub = &raw[raw.len() - 32..];
    let want = libp2p::identity::ed25519::PublicKey::try_from_bytes(want_pub)
        .map(|pk| libp2p::identity::PublicKey::from(pk).to_peer_id())
        .expect("the trailing 32 bytes are the public key");
    assert_eq!(
        node.peer_id(),
        want,
        "the node came up under a different peer id than the Go-written key names, so the two \
         sides would not recognise the same identity file"
    );
    // AND IT IS THE ID GO ITSELF PRINTED for these bytes, which is the half a
    // re-derivation inside this crate cannot give: the multihash, the base58
    // alphabet and the identity-vs-sha256 choice all have to agree too.
    assert_eq!(
        node.peer_id().to_string(),
        GO_PEER_ID,
        "Go printed {GO_PEER_ID} for this file and this core reads it as {}",
        node.peer_id()
    );

    // AND WHAT THIS CORE WRITES IS THE SAME SHAPE. Round-tripped through
    // Node::new rather than through the encoder, because the encoder agreeing
    // with itself is what this test must not settle for.
    let out = dir.path().join("ours.key");
    let ours = Node::new(&NodeConfig {
        identity_path: out.to_string_lossy().to_string(),
        ..config("rd/test-identity")
    })
    .expect("a node that saves a new identity");
    let written = std::fs::read(&out).expect("read back");
    assert_eq!(
        written.len(),
        raw.len(),
        "this core wrote {} bytes where Go writes {}; a Go rascal pointed at the file would \
         refuse it",
        written.len(),
        raw.len()
    );
    assert_eq!(
        &written[..4],
        &raw[..4],
        "the protobuf envelope differs from Go's: {:02x?} against {:02x?}",
        &written[..4],
        &raw[..4]
    );
    let ours_pub = &written[written.len() - 32..];
    let ours_want = libp2p::identity::ed25519::PublicKey::try_from_bytes(ours_pub)
        .map(|pk| libp2p::identity::PublicKey::from(pk).to_peer_id())
        .expect("our trailing 32 bytes are the public key");
    assert_eq!(
        ours.peer_id(),
        ours_want,
        "the file this core wrote does not name the peer id it is running under"
    );
}
