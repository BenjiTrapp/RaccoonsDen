//! The way back onto the mesh, after one lost connection.
//!
//! THE DEFECT THIS FILE EXISTS FOR, found by review 2026-11-30: a Rust core
//! dialled its `--peer=` arguments ONCE, at startup, and never again.
//! `bootstrap_via` was dead code, so Kad was built with the PSK-derived
//! protocol name and never bootstrapped; there is no mDNS, deliberately; and
//! `IDLE_TIMEOUT` is sixty seconds while `libp2p-swarm`'s
//! `connection_keep_alive` defaults to FALSE for every behaviour this node uses
//! except gossipsub — and gossipsub only holds a connection open while it is
//! grafted into the mesh.
//!
//! So one network blip, container restart, anchor restart or gossipsub re-mesh
//! ended the engagement for that host: permanently, with no log line, for the
//! life of the process, and the symptom was indistinguishable from a host that
//! had died. On a long engagement that is not an edge case, it is the expected
//! end state. Go has run `reconnectLoop` on a thirty-second ticker the whole
//! time, and its own comment says why: "this keeps the mesh stable across
//! transient network disruptions".
//!
//! WHY THE POLICY IS A TYPE: the loop lives in `main.rs`, which no integration
//! test can reach. `node::Redial` is the decision — the part that can be wrong
//! — so it can be driven here, and the second test drives a REAL node's dial
//! path through it so the "dials again" half is observed rather than asserted.

use std::time::Duration;

use core_rs::node::{Node, NodeConfig, NodeEvent, Redial, REDIAL_INTERVAL};
use libp2p::Multiaddr;

const PSK: &str = "redial-test-psk-0123456789abcdef";

fn addr(port: u16) -> Multiaddr {
    format!("/ip4/127.0.0.1/tcp/{port}")
        .parse()
        .expect("a multiaddr")
}

/// THE INTERVAL IS GO'S, read from Go's own constant rather than agreed by
/// coincidence.
///
/// Not a readback of the Rust constant by itself — that would be the tautology
/// this branch has paid for — but a comparison against the reference's value,
/// which is what a port has to match. `pkg/node/node.go:753` is
/// `reconnectInterval = 30 * time.Second`.
#[test]
fn the_redial_interval_is_the_references_thirty_seconds() {
    assert_eq!(
        REDIAL_INTERVAL,
        Duration::from_secs(30),
        "pkg/node/node.go's reconnectInterval is 30s; a core that waits longer leaves a \
         window where a Go peer is back and this one is not, and a core that waits less \
         adds dial noise to a host whose whole point is not to be noticed"
    );
}

/// NOTHING IS DUE WHILE ANYTHING IS CONNECTED.
///
/// Redialling a peer already connected is traffic a quiet implant does not
/// need, and Go's `attemptReconnects` skips a peer in its connected set for the
/// same reason.
#[test]
fn nothing_is_due_while_a_peer_is_connected() {
    let mut r = Redial::new(vec![addr(4001), addr(4002)]);
    for connected in [1usize, 2, 12, usize::MAX] {
        assert!(
            r.due(connected).is_empty(),
            "{connected} peers connected and a redial was still handed out"
        );
    }
    assert_eq!(
        r.attempts(),
        0,
        "a redial was counted although none was due"
    );
}

/// AND EVERYTHING IS DUE AT ZERO, every time the caller asks.
///
/// NOT ONCE. A core that redialled a single time and then gave up is the defect
/// with a longer fuse: the first blip is survived and the second is not.
#[test]
fn every_kept_address_is_due_at_zero_peers_and_stays_due() {
    let kept = vec![addr(4001), addr(4002)];
    let mut r = Redial::new(kept.clone());
    for round in 1..=5 {
        let due = r.due(0).to_vec();
        assert_eq!(
            due, kept,
            "round {round}: the redial list changed; every kept address is the way back"
        );
        assert_eq!(r.attempts(), round, "round {round}: attempts");
    }
}

/// A CORE WITH NO `--peer=` HAS NOTHING TO REDIAL, and must not say it does.
///
/// This is the common case, not an edge: a core reached by an INBOUND
/// connection was never given an address. A caller that logged "redialling"
/// unconditionally would print it every thirty seconds, forever, on every such
/// host — and an operator reading a console full of it learns to ignore the
/// line that matters.
#[test]
fn a_core_with_no_dial_addresses_is_never_due() {
    let mut r = Redial::new(Vec::new());
    assert!(r.is_empty());
    for connected in [0usize, 1, 12] {
        assert!(
            r.due(connected).is_empty(),
            "a core with no --peer= handed out a redial at {connected} peers"
        );
    }
    assert_eq!(r.attempts(), 0);
}

/// `addrs` AND `due` ANSWER DIFFERENT QUESTIONS, and the difference is a defect
/// I wrote and caught in the same session.
///
/// The first wiring of Kad's bootstrap asked `due(usize::MAX)` for "the
/// addresses I know" — and `due` is empty exactly when a peer IS connected,
/// which is the only moment an identify event arrives. The loop could never
/// run, on a line whose entire purpose was to stop `bootstrap_via` being dead
/// code. Two questions, two methods, and this pins them apart.
#[test]
fn addrs_answers_even_when_no_redial_is_due() {
    let kept = vec![addr(4001)];
    let mut r = Redial::new(kept.clone());
    assert!(
        r.due(1).is_empty(),
        "the premise: nothing is due while connected"
    );
    assert_eq!(
        r.addrs(),
        kept.as_slice(),
        "the kept addresses must be readable when no redial is due — Kad needs one to \
         bootstrap from, and that is exactly when a peer is connected"
    );
}

/// AND THE DIAL REALLY HAPPENS AGAIN, observed rather than asserted.
///
/// A closed port is the cheapest honest peer: every dial to it fails, and each
/// failure arrives as its own `NodeEvent::DialFailed`. So driving the policy
/// twice and counting two failures proves the loop re-dials — which no test of
/// the policy alone can establish, because the policy does not dial.
///
/// PORT 1 IS CHOSEN FOR THE SAME REASON `via_mesh.rs` chooses it: it is
/// reserved, nothing listens, and the kernel refuses rather than filters, so
/// the failure is immediate and the test does not wait on a timeout.
#[tokio::test]
async fn a_second_dial_is_actually_attempted_after_the_first_is_lost() {
    let mut node = Node::new(&NodeConfig {
        psk: PSK.into(),
        identify_agent: "internal/sync-mesh@redial-test".into(),
        listen: vec!["/ip4/127.0.0.1/tcp/0".parse().expect("a listen address")],
        identity_path: String::new(),
    })
    .expect("a node");

    let dead = addr(1);
    let mut redial = Redial::new(vec![dead.clone()]);

    let mut failures = 0usize;
    for round in 1..=2 {
        assert_eq!(
            node.connected_count(),
            0,
            "round {round}: nothing should be connected to a closed port"
        );
        let due = redial.due(node.connected_count()).to_vec();
        assert_eq!(
            due.len(),
            1,
            "round {round}: the policy withheld the only address there is"
        );
        node.dial(due[0].clone())
            .unwrap_or_else(|e| panic!("round {round}: the dial could not even be started: {e}"));

        // The failure for THIS dial, with a bound so a change that stops
        // reporting dial failures fails here rather than hanging.
        // THIRTY SECONDS, AND THE NUMBER IS MEASURED. The first version used
        // ten, and the whole test took 20.5s on this host (darwin/arm64,
        // 2026-11-30) — i.e. ~10s per dial, flush against its own bound. A test
        // that passes because this machine is fast enough is a test that
        // reports the machine; three times this session a loaded run has
        // produced a false red here. The bound exists so that a change which
        // stops reporting dial failures fails instead of hanging, and thirty
        // seconds serves that while leaving room.
        let got = tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                match node.next_event().await {
                    Some(NodeEvent::DialFailed { .. }) => return true,
                    Some(_) => continue,
                    None => return false,
                }
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "round {round}: no DialFailed within thirty seconds. A dial to a closed port \
                 must report, or falling off the mesh has no symptom at all"
            )
        });
        assert!(
            got,
            "round {round}: the event stream ended instead of reporting"
        );
        failures += 1;
    }

    assert_eq!(
        failures, 2,
        "the second dial was never attempted. The core dialled once at startup and never \
         again, so one lost connection ended the engagement for this host"
    );
    assert_eq!(redial.attempts(), 2, "the policy did not count both rounds");
}

/// A CLOSED CONNECTION REPORTS THE PEER, through the swarm and out of the
/// event stream.
///
/// THE DEFECT THIS PINS: `NodeEvent::Disconnected` was a tuple variant holding
/// only the peer id, and `SwarmEvent::ConnectionClosed` carries
/// `cause: Option<ConnectionError>`. The cause was thrown away, so a connection
/// a Go anchor's connection gater REFUSED — it runs after the noise handshake
/// and before the muxer upgrade, and therefore arrives as a reset rather than
/// as a dial failure — was indistinguishable from an ordinary idle close. Three
/// sessions of this branch worked from `connected` followed by `disconnected`
/// with nothing else, while this line had the reason in its hand.
///
/// WHAT THIS TEST CANNOT ESTABLISH, said rather than implied: that `why` is
/// POPULATED for a gater refusal. A clean local close gives libp2p no cause, so
/// `why` is `None` here and asserting `Some` would pin this machine's timing
/// rather than the code. Reproducing the refusal needs a Go anchor at its
/// `HighWater` of twelve, which is a lab, not a unit test. What is pinned is
/// that the field exists, travels, and names the right peer — the part a
/// refactor would silently drop again.
#[tokio::test]
async fn a_closed_connection_names_its_peer_and_carries_a_cause_slot() {
    let mut listener = Node::new(&NodeConfig {
        psk: PSK.into(),
        identify_agent: "internal/sync-mesh@redial-listener".into(),
        listen: vec!["/ip4/127.0.0.1/tcp/0".parse().expect("a listen address")],
        identity_path: String::new(),
    })
    .expect("a listener node");

    // Its real address, learnt from the swarm rather than guessed.
    let listen_addr = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(NodeEvent::Listening(a)) = listener.next_event().await {
                return a;
            }
        }
    })
    .await
    .expect("the listener published an address");
    let listener_id = listener.peer_id();

    let mut dialer = Node::new(&NodeConfig {
        psk: PSK.into(),
        identify_agent: "internal/sync-mesh@redial-dialer".into(),
        listen: vec!["/ip4/127.0.0.1/tcp/0".parse().expect("a listen address")],
        identity_path: String::new(),
    })
    .expect("a dialer node");
    dialer.dial(listen_addr).expect("the dial started");

    // Drive both until the dialer is connected.
    let connected = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            tokio::select! {
                ev = dialer.next_event() => {
                    if let Some(NodeEvent::Connected(p)) = ev {
                        if p == listener_id {
                            return true;
                        }
                    }
                }
                _ = listener.next_event() => {}
            }
        }
    })
    .await
    .expect("the two nodes connected");
    assert!(connected);
    assert_eq!(
        dialer.connected_count(),
        1,
        "connected_count must agree with the event stream, or the redial policy decides \
         on a number nothing authoritative produced"
    );

    // AND NOW THE OTHER SIDE GOES AWAY, which is the whole point.
    drop(listener);

    let (peer, _why) = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if let Some(NodeEvent::Disconnected { peer, why }) = dialer.next_event().await {
                return (peer, why);
            }
        }
    })
    .await
    .expect("the dialer noticed the peer go away");

    assert_eq!(
        peer, listener_id,
        "the disconnect named the wrong peer, so a redial would chase the wrong address"
    );
    assert_eq!(
        dialer.connected_count(),
        0,
        "connected_count still reports a peer that is gone — the redial policy would then \
         never fire, which is exactly the defect E-C1 fixed"
    );
}
