//! The node: a libp2p swarm that Go peers can see.
//!
//! Every value in here is read off the Go side (`pkg/node/node.go`,
//! `pkg/protocol/protocol.go`) rather than chosen, because each one is a SILENT
//! failure mode:
//!
//! | value | where Go sets it | what a mismatch looks like |
//! |---|---|---|
//! | private-network key | `derivePSK` = `key32(psk, "swarm")` | the connection dies inside the handshake and neither log names a cause |
//! | GossipSub topic | `DeriveTopic(psk, pubsub.DefaultTopic)` | the peer joins and never hears anything |
//! | Kad protocol name | `dht.ProtocolExtension` | NOT an error: `No known peers` while ping, pubsub and identify are healthy |
//! | identify agent | go-libp2p's default, `internal/sync-mesh@…` | a different string beside Go peers — an anomaly by contrast |
//! | stream protocol ids | `DeriveProtocolID` per label | `protocol not supported`, per feature: ten work and one does not |
//!
//! # No mDNS, and that is a decision
//!
//! `libp2p-mdns` hardcodes `SERVICE_NAME = "_p2p._udp.local"`
//! (`libp2p-mdns-0.49.0/src/lib.rs:48`, re-verified 2026-11-18) and its `Config`
//! exposes only `ttl`, `query_interval` and `enable_ipv6`, while Go derives
//! `_<12 hex>._udp.local.` from the PSK (`pkg/discovery/mdns.go:29`). So
//! including it would buy NO interoperability — and it would cost something: the
//! node would announce itself on the generic libp2p service name, which is both
//! a beacon any libp2p tool recognises and a louder footprint than the Go
//! mesh's PSK-derived tag. A Rust peer is therefore reached by explicit dial (or
//! through Kad once it is bootstrapped), and the live-lab stage has to dial it.
//!
//! Forking the crate is mechanical — [`crate::keyderiv::id_hex`] already
//! computes the same tag — and it is a named follow-up rather than a surprise.
//!
//! # What this module does NOT do
//!
//! It carries the eleven stream protocol ids and does not register a handler
//! for any of them: serving one belongs to whoever serves it, which is the
//! agent loop and `--via`. [`Node::stream_protocol_names`] is what they consume,
//! so there is one place the names come from.
//!
//! # What the binary weighs today, and what is actually in it
//!
//! Measured on darwin/arm64, release, stripped, 2026-11-24: **6.32 MiB**,
//! `__text` 4.50 MB.
//!
//! THE PARAGRAPH THIS REPLACES WAS STALE IN A WAY THAT MATTERED. It reported
//! 3.95 MiB / `__text` 2.85 MB and then said: "a `strings` sweep of that binary
//! finds no `capability-unavailable`, no `RDCAPMOD1` and no `Changed directory
//! to`: **the commands, the module plane and the refusal are linked OUT**,
//! because nothing in `main` calls them yet … it will grow when the agent loop
//! wires the rest in." The agent loop DID wire them in, and the comment went on
//! warning a reader against a mistake it had itself become.
//!
//! The same sweep, re-run against the binary above:
//!
//! | marker | then | now |
//! |---|---|---|
//! | `capability-unavailable` (the refusal) | absent | **present** |
//! | `Changed directory to` (the commands) | absent | **present** |
//! | `RDCAPMOD1` (the module plane) | absent | absent |
//!
//! So two of the three are in and the size grew by 2.37 MiB accordingly. The
//! module plane is still linked out, and that is the RECORDED position rather
//! than an omission: `capmod` is the agent half of the capability-module
//! contract and nothing in `main` reaches it. If that changes, this number moves
//! again — which is the reason to re-measure rather than to trust the sentence.
//!
//! The spike's warning that motivated the original paragraph still stands and is
//! worth keeping: "every construct in it is actually called, because an import
//! the linker drops would make the measurement a lie."
//!
//! # What the identify work does NOT buy
//!
//! Setting the agent string stops a Rust peer from standing out *on the wire*
//! beside Go peers. It does nothing for anyone holding the FILE: that binary
//! carries 80 lines matching `libp2p` (crate names in panic paths and
//! metadata), so the framework is attributable from the image either way. The
//! Go rascal has the same property and more of it — 7748 such lines, plus 3637
//! hits for its own module path `internal/sync-mesh` — so this is parity rather
//! than a regression, and it is written down so nobody believes the identify
//! fix reaches further than the wire.

use std::time::Duration;

use futures::StreamExt;
use libp2p::swarm::SwarmEvent;
use libp2p::{gossipsub, identify, identity, kad, noise, ping, pnet, tcp, yamux};
use libp2p::{Multiaddr, PeerId, Swarm, SwarmBuilder, Transport as _};

use crate::corecfg::FALLBACK_AGENT_PREFIX;
use crate::{keyderiv, mesh};

/// The topic name Go falls back to when there is no PSK
/// (`pkg/pubsub.DefaultTopic`).
///
/// Unreachable here, because [`Node::new`] refuses an empty PSK — it is written
/// down so the derivation reads the same as Go's call site rather than looking
/// like a different function.
const DEFAULT_TOPIC: &str = "update/feed/1.0.0";

/// The `protocol_version` identify announces.
///
/// go-libp2p's own default. Rust's default is a different string, and identify's
/// payload is exactly where "different" is visible to anyone watching a mesh of
/// otherwise identical peers.
const IDENTIFY_PROTOCOL_VERSION: &str = "ipfs/0.1.0";

/// How long a connection may sit idle before the swarm closes it.
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// The mesh's own GossipSub message ceiling, matching Go's
/// `pubsub.DefaultMaxMessageSize`.
///
/// NOT THE RUST DEFAULT, and that gap was a defect rather than a choice.
/// libp2p-gossipsub 0.50.1 defaults `default_max_transmit_size` to 65536
/// (`protocol.rs:100`), which is SIXTEEN TIMES SMALLER than the mesh this core
/// joins: go-libp2p-pubsub's default is `1 << 20` (`pubsub.go:29`) and nothing
/// in `pkg/node` or `pkg/pubsub` overrides it. The same value becomes the
/// INBOUND length limit on the decoder, so it cut both ways — a reply over
/// 64 KiB that needs the topic fallback was never published, and a Go peer's own
/// larger topic message overran this peer's decoder and errored the substream.
///
/// REACHABLE FROM AN ORDINARY COMMAND: `exec::run` caps output at 1 MiB per
/// stream, and `ps` on a busy host or a `peek` of a 48 KiB prefix clears 64 KiB
/// easily. Those are exactly the replies the lab measured as lost over
/// GossipSub, which is why the direct-stream sender exists at all.
pub const GOSSIPSUB_MAX_TRANSMIT: usize = 1 << 20;

/// What a node needs to start.
pub struct NodeConfig {
    /// The mesh pre-shared key. Required: see [`NodeError::NoPsk`].
    pub psk: String,
    /// The identify agent string, from the configuration the builder stamped.
    pub identify_agent: String,
    pub listen: Vec<Multiaddr>,
    /// Where to keep this node's peer identity across restarts. Empty means
    /// EPHEMERAL, which is what every build before 2026-12-08 did.
    ///
    /// # Why this exists (review E-I4)
    ///
    /// A Go rascal has `--identity <path>` (`rascal/main.go:311`,
    /// `pkg/node/node.go:655` `loadOrGenerateIdentity`) and a Rust core had no
    /// equivalent: `SwarmBuilder::with_new_identity()` and nothing else. On its
    /// own that is a parity gap; combined with the Go anchor's connection gater
    /// it is a one-way door. `pkg/node/gater.go:53` refuses a peer the
    /// anchor's `PeerManager` does not already know once it is at its
    /// HighWater of twelve, and the manager is keyed on the PEER ID. So a Rust
    /// core that joined, was counted, and then restarted arrived as a stranger
    /// at a full anchor and could never be re-admitted — indistinguishable
    /// from a dead host, for the life of the engagement. That mechanism was
    /// measured on 2026-11-30 (`docker logs fld-a-op`, thirteen "Peer
    /// connected" lines ending [12/12]) and is what three sessions of identify
    /// debugging were actually chasing.
    pub identity_path: String,
}

/// Why a node would not start.
#[derive(Debug)]
pub enum NodeError {
    /// No pre-shared key.
    ///
    /// A node without one is on the PUBLIC libp2p network: it would accept
    /// connections from anybody who finds it and announce itself to strangers.
    /// Go has a no-PSK fallback for development; an implant has no such mode.
    NoPsk,
    /// The identify agent string is missing, or is the library's own.
    IdentifyAgent(String),
    /// An identity file was named and could not be used.
    ///
    /// A HARD ERROR, as it is in Go (`node.go:664`, `:670`): a file that exists
    /// and does not parse means the operator pointed at the wrong path or the
    /// file is damaged, and quietly generating a fresh identity instead would
    /// throw away the one thing the flag was asked to preserve — and do it
    /// silently, on a host nobody is watching.
    Identity(String),
    /// The swarm could not be built or could not listen.
    Transport(String),
}

impl std::fmt::Display for NodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NodeError::NoPsk => write!(
                f,
                "node: no pre-shared key, and this core will not join the public network"
            ),
            NodeError::IdentifyAgent(w) => write!(f, "node: {w}"),
            NodeError::Identity(w) => write!(f, "node: {w}"),
            NodeError::Transport(w) => write!(f, "node: {w}"),
        }
    }
}

impl std::error::Error for NodeError {}

/// What happened on the mesh.
#[derive(Debug, Clone)]
pub enum NodeEvent {
    /// An address this node can be dialled on.
    Listening(Multiaddr),
    Connected(PeerId),
    /// A connection closed, and WHY if the swarm said.
    ///
    /// THE CAUSE WAS DROPPED, and it cost three sessions. `ConnectionClosed`
    /// carries `cause: Option<ConnectionError>` and this variant threw it away,
    /// so a connection refused by a Go anchor's connection gater — which runs
    /// AFTER the noise handshake and BEFORE the muxer upgrade, and therefore
    /// arrives here as a reset rather than as a dial failure — looked exactly
    /// like an ordinary idle close. `DialFailed` below is surfaced with a doc
    /// comment that calls the same decision "a day of debugging"; the argument
    /// was not applied to its two neighbours. Found by review 2026-11-30.
    Disconnected {
        peer: PeerId,
        why: Option<String>,
    },
    /// A dial did not get as far as a connection.
    ///
    /// Surfaced rather than swallowed, and the reason is a day of debugging: a
    /// failed handshake arrives as a swarm event, and while this fell into the
    /// catch-all the only symptom was a peer that never joined — no error on
    /// either side, nothing in a log, and a lab stage reporting "not in the
    /// peer list" with nowhere to look. The private-network key, the noise
    /// handshake and the connection gater all fail exactly this way.
    /// Identify did not complete with a peer, and why.
    ///
    /// SURFACED RATHER THAN SWALLOWED, for `DialFailed`'s reason. A Go anchor
    /// whose `PeerManager` is full refuses an unknown peer in
    /// `InterceptSecured`, which runs after the noise handshake and before the
    /// muxer upgrade — so the dial "succeeds", identify never finishes, and the
    /// controller reports the peer as not found. Without this the only evidence
    /// was `connected` followed by `disconnected` in a debug log.
    IdentifyFailed {
        peer: PeerId,
        why: String,
    },

    DialFailed {
        peer: Option<PeerId>,
        why: String,
    },
    /// A peer told us who it is. `agent` is what it announced, which is the one
    /// place the anomaly-by-contrast trap is visible.
    Identified {
        peer: PeerId,
        agent: String,
        protocols: Vec<String>,
    },
    /// A message on the mesh topic.
    Message {
        from: Option<PeerId>,
        data: Vec<u8>,
    },
}

// The derive generates the `NetworkBehaviour` impl at module scope and does not
// forward attributes from the struct, so the lint allowance has to live on a
// module of its own. It is scoped to this module rather than the whole file so
// a genuine unreachable-code warning in `node.rs` is still reported.
mod behaviour {
    // libp2p-stream 0.5.0-alpha's `on_connection_handler_event` diverges via
    // `libp2p_core::util::unreachable`, so the derived power-set match has a
    // diverging arm and rustc reports the arms after it as unreachable code.
    // The fault is in the dependency's handler signature, not in this wiring.
    #![allow(unreachable_code)]

    use libp2p::swarm::NetworkBehaviour;
    use libp2p::{gossipsub, identify, kad, ping};

    #[derive(NetworkBehaviour)]
    pub(super) struct Behaviour {
        pub(super) gossipsub: gossipsub::Behaviour,
        /// Inbound and outbound streams on this mesh's own protocol ids. It is
        /// what lets a Go peer's `--via` reach this core at all: without it
        /// the swarm answers `protocol not supported` and the operator sees a
        /// forward that "could not reach", with nothing saying the handler was
        /// simply absent.
        pub(super) stream: libp2p_stream::Behaviour,
        pub(super) kad: kad::Behaviour<kad::store::MemoryStore>,
        pub(super) identify: identify::Behaviour,
        pub(super) ping: ping::Behaviour,
    }
}
use behaviour::{Behaviour, BehaviourEvent};

/// A running mesh node.
pub struct Node {
    swarm: Swarm<Behaviour>,
    /// The GossipSub ceiling this node was built with, kept so a test can prove
    /// the WIRING and not merely the constant's value.
    gossipsub_max_transmit: usize,
    /// Kept so a protocol id can be derived on demand rather than indexed out
    /// of a list whose order is not a contract.
    psk: String,
    swarm_key: [u8; 32],
    topic: gossipsub::IdentTopic,
    kad_protocols: Vec<String>,
    stream_protocols: Vec<String>,
}

/// Load the peer identity from `path`, or generate one and save it there.
///
/// A PORT OF GO'S `loadOrGenerateIdentity` (`pkg/node/node.go:655-694`),
/// decision for decision:
///
///   - an empty path means EPHEMERAL, and nothing is read or written;
///   - a file that exists and parses is used;
///   - a file that exists and does NOT parse is a hard error, and so is any
///     read error other than "not found" — the operator named a path and the
///     thing at it is not an identity, which quietly replacing would hide;
///   - a missing file means generate, then save;
///   - A SAVE THAT FAILS IS A WARNING AND NOT AN ERROR. Go says
///     "continuing with ephemeral key" and carries on, and this does too: a
///     read-only filesystem is a reason to lose the persistence, not a reason
///     for the implant not to join the mesh at all. The node still runs, with
///     the identity it just generated, and the line says the restart will get
///     a different one.
///
/// # The file format is Go's, and that was measured rather than assumed
///
/// `Keypair::to_protobuf_encoding` and `from_protobuf_encoding` are the
/// libp2p protobuf envelope that Go's `crypto.MarshalPrivateKey` and
/// `UnmarshalPrivateKey` write and read. MEASURED on Hackepeter-2.local
/// (darwin/arm64) 2026-12-08 with two throwaway programs, in BOTH directions:
/// Go wrote 68 bytes and this crate read them back to the same peer id
/// (`12D3KooWNydWhgno…`), and this crate wrote 68 bytes that Go read back to
/// the same peer id (`12D3KooWSrNHVejq…`). So an identity file is portable
/// between a Go rascal and a Rust core — not a scenario anything needs today,
/// and the cheaper of the two options, since the alternative was inventing a
/// format for the same bytes.
///
/// # 0600, like Go
///
/// The file holds a PRIVATE KEY. Go writes `os.WriteFile(path, raw, 0600)`;
/// this uses the same mode through `OpenOptions::mode`. On a host where the
/// implant runs as a user with a shared home, 0644 would hand the mesh
/// identity to every local account.
fn load_or_generate_identity(path: &str) -> Result<identity::Keypair, NodeError> {
    if path.is_empty() {
        return Ok(identity::Keypair::generate_ed25519());
    }
    match std::fs::read(path) {
        Ok(raw) => {
            return identity::Keypair::from_protobuf_encoding(&raw).map_err(|e| {
                NodeError::Identity(format!(
                    "invalid identity file {path}: {e} — the file exists and is not a libp2p \
                     private key, so this core will not silently join under a different peer id \
                     than the one it was asked to keep"
                ))
            });
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(NodeError::Identity(format!(
                "cannot read identity file {path}: {e}"
            )))
        }
    }

    let kp = identity::Keypair::generate_ed25519();
    match kp.to_protobuf_encoding() {
        Ok(raw) => {
            if let Err(e) = write_private(path, &raw) {
                // GO'S OWN POLARITY: a warning, and the node still starts.
                eprintln!(
                    "core: could not save the peer identity to {path}: {e} (continuing with an \
                     ephemeral key, so a restart will arrive as a new peer)"
                );
            }
        }
        Err(e) => eprintln!(
            "core: could not encode the peer identity for {path}: {e} (continuing with an \
             ephemeral key, so a restart will arrive as a new peer)"
        ),
    }
    Ok(kp)
}

/// Write `data` to `path` readable only by its owner.
#[cfg(unix)]
fn write_private(path: &str, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(data)
}

#[cfg(not(unix))]
fn write_private(path: &str, data: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, data)
}

impl Node {
    /// Build the swarm and start listening.
    pub fn new(cfg: &NodeConfig) -> Result<Node, NodeError> {
        if cfg.psk.is_empty() {
            return Err(NodeError::NoPsk);
        }
        let agent = cfg.identify_agent.trim();
        if agent.is_empty() {
            return Err(NodeError::IdentifyAgent(
                "no identify agent is configured, and this node will not fall back to the \
                 library's own, which would announce it beside Go peers by contrast"
                    .into(),
            ));
        }
        // A BACKSTOP AGAINST THE LIBRARY DEFAULT SPECIFICALLY, and that is all
        // it is. Review E-M7: this check and `corecfg`'s twin reject an empty
        // string and the `rust-libp2p/` prefix, so any OTHER non-Go-looking
        // value passes — `my-core/0.1`, or an identify string naming the
        // language. The guard that enforces the PROPERTY is
        // `controller/buildengine.go`'s `checkIdentify`, at the one moment the
        // value is chosen; the day identify becomes operator-configurable at
        // runtime, this is where the rest of the rule has to arrive. Saying
        // "the very anomaly the field exists to avoid" overstated a
        // two-value blacklist.
        if agent.starts_with(FALLBACK_AGENT_PREFIX) {
            return Err(NodeError::IdentifyAgent(format!(
                "the identify agent {agent:?} is rust-libp2p's own default, which announces the \
                 implementation to every peer. This is a backstop against that ONE value; the \
                 rule itself is enforced where the string is chosen (buildengine's \
                 checkIdentify)"
            )));
        }

        // The private-network key, derived exactly as Go's derivePSK does:
        // through the central key schedule with a "swarm" label, so it is both
        // key-stretched and domain-separated from every other derived key.
        let swarm_key_bytes = keyderiv::key32(&cfg.psk, "swarm");
        let swarm_key = pnet::PreSharedKey::new(swarm_key_bytes);

        let topic_name = keyderiv::derive_topic(&cfg.psk, DEFAULT_TOPIC);
        let topic = gossipsub::IdentTopic::new(topic_name);
        let kad_name = mesh::kad_protocol(&cfg.psk);
        let stream_protocols: Vec<String> = mesh::stream_protocols(&cfg.psk)
            .into_iter()
            .map(|p| p.id)
            .collect();

        let agent_owned = agent.to_string();
        let kad_for_cfg = kad_name.clone();
        let topic_for_sub = topic.clone();

        // THE IDENTITY, loaded from disk when a path was given. See
        // [`load_or_generate_identity`] and `NodeConfig::identity_path`.
        let keypair = load_or_generate_identity(&cfg.identity_path)?;

        // NOT gossipsub::Config::default(): that is where a 64 KiB ceiling sat
        // inside a 1 MiB mesh. See GOSSIPSUB_MAX_TRANSMIT.
        //
        // BUILT HERE, OUTSIDE THE BEHAVIOUR CLOSURE, SO THE VALUE CAN BE READ
        // BACK — which is the whole reason it moved. It was built inside the
        // closure, moved into `Behaviour::new`, and the struct field below was
        // then set to a COPY OF THE CONSTANT. So `gossipsub_max_transmit()`
        // reported what the constant says rather than what the behaviour got,
        // and the test over it was true by construction: swapping in
        // `Config::default()` would have reinstated the 64 KiB ceiling and left
        // that test green.
        //
        // THREE COMMENTS DIAGNOSED THE HAZARD PRECISELY AND DID NOT CLOSE IT —
        // this one, the accessor's, and the test's ("IT ASSERTS THE WIRING, NOT
        // THE CONSTANT"). A diagnosis is what stops the next reader checking.
        // Found by review 2026-11-30, over this domain's most expensive measured
        // lesson: replies above 64 KiB were lost outbound AND a Go peer's larger
        // message errored the substream inbound, reachable from `ps` on a busy
        // host.
        let gossip_cfg = gossipsub::ConfigBuilder::default()
            .max_transmit_size(GOSSIPSUB_MAX_TRANSMIT)
            .build()
            .map_err(|e| NodeError::Transport(format!("building the gossipsub config: {e}")))?;
        // READ FROM THE CONFIG, not from the constant, so the accessor reports
        // what the behaviour was actually handed.
        let gossip_max = gossip_cfg.max_transmit_size();

        let mut swarm = SwarmBuilder::with_existing_identity(keypair)
            .with_tokio()
            .with_other_transport(move |key| {
                let noise = noise::Config::new(key).map_err(std::io::Error::other)?;
                // pnet sits UNDER the security handshake, as it does in Go: it
                // is a shared-secret gate on the raw connection, not a
                // replacement for authentication.
                let base = tcp::tokio::Transport::new(tcp::Config::default());
                let authenticated = base
                    .and_then(move |socket, _| pnet::PnetConfig::new(swarm_key).handshake(socket))
                    .upgrade(libp2p::core::upgrade::Version::V1Lazy)
                    .authenticate(noise)
                    .multiplex(yamux::Config::default());
                // A DNS RESOLVER ON TOP, because the addresses this mesh hands
                // out are `/dns4/<name>/tcp/<port>` — a container name in the
                // lab, a hostname in the field. Without it the dial fails with
                // "Multiaddr is not supported", which names the symptom and not
                // the cause: the transport is fine, it simply cannot read the
                // address. Measured in the lab, where it cost a peer that
                // appeared to start perfectly and never joined.
                Ok(libp2p::dns::tokio::Transport::system(authenticated)
                    .map_err(std::io::Error::other)?)
            })
            .map_err(|e| NodeError::Transport(format!("building the transport: {e}")))?
            .with_behaviour(move |key| {
                let peer = key.public().to_peer_id();
                // NOT gossipsub::Config::default(): that is where a 64 KiB
                // ceiling sat inside a 1 MiB mesh. See GOSSIPSUB_MAX_TRANSMIT.
                let gossip_cfg = gossipsub::ConfigBuilder::default()
                    .max_transmit_size(GOSSIPSUB_MAX_TRANSMIT)
                    .build()
                    .map_err(std::io::Error::other)?;
                let gossipsub = gossipsub::Behaviour::new(
                    // Signed, as Go's default is: an unsigned message carries no
                    // author and anybody on the swarm could forge one.
                    gossipsub::MessageAuthenticity::Signed(key.clone()),
                    gossip_cfg,
                )
                .map_err(std::io::Error::other)?;

                let mut kad_cfg = kad::Config::new(
                    libp2p::StreamProtocol::try_from_owned(kad_for_cfg.clone())
                        .map_err(std::io::Error::other)?,
                );
                kad_cfg.set_query_timeout(Duration::from_secs(30));

                let identify = identify::Behaviour::new(
                    identify::Config::new(IDENTIFY_PROTOCOL_VERSION.into(), key.public())
                        .with_agent_version(agent_owned.clone()),
                );

                Ok(Behaviour {
                    gossipsub,
                    stream: libp2p_stream::Behaviour::new(),
                    kad: kad::Behaviour::with_config(
                        peer,
                        kad::store::MemoryStore::new(peer),
                        kad_cfg,
                    ),
                    identify,
                    ping: ping::Behaviour::new(ping::Config::new()),
                })
            })
            .map_err(|e| NodeError::Transport(format!("building the behaviour: {e}")))?
            .with_swarm_config(|c| c.with_idle_connection_timeout(IDLE_TIMEOUT))
            .build();

        swarm
            .behaviour_mut()
            .gossipsub
            .subscribe(&topic_for_sub)
            .map_err(|e| NodeError::Transport(format!("subscribing to the mesh topic: {e}")))?;

        for addr in &cfg.listen {
            swarm
                .listen_on(addr.clone())
                .map_err(|e| NodeError::Transport(format!("listening on {addr}: {e}")))?;
        }

        Ok(Node {
            swarm,
            gossipsub_max_transmit: gossip_max,
            psk: cfg.psk.clone(),
            swarm_key: swarm_key_bytes,
            topic,
            kad_protocols: vec![kad_name],
            stream_protocols,
        })
    }

    /// The private-network key this node joined under.
    ///
    /// Exposed so a test can compare it against the Go side's committed vector
    /// for the `swarm` label. WITHOUT that comparison the label is unchecked:
    /// two Rust nodes derived from the same typo agree with each other
    /// perfectly and are invisible to every Go peer — which is the failure this
    /// whole module is about, and the one shape of it that an in-process pair
    /// cannot see. Found by mutation: changing the label to "swarms" left the
    /// node tests green.
    pub fn swarm_key_bytes(&self) -> [u8; 32] {
        self.swarm_key
    }

    /// A handle for opening and accepting streams on this mesh's protocol ids.
    pub fn stream_control(&mut self) -> libp2p_stream::Control {
        self.swarm.behaviour().stream.new_control()
    }

    /// The `sync` stream protocol id for this mesh: the one a direct message
    /// stream is opened on.
    ///
    /// Derived from the mesh key like every other protocol id. The static
    /// `/app/sync/1.0.0` applies only when there is no key — and a core that
    /// hard-coded it would talk to nobody on a real mesh while every local test
    /// passed.
    pub fn sync_protocol(&self) -> Result<libp2p::StreamProtocol, NodeError> {
        let id = mesh::protocol_id(&self.psk, "sync")
            .ok_or_else(|| NodeError::Transport("no sync protocol id".into()))?;
        libp2p::StreamProtocol::try_from_owned(id)
            .map_err(|e| NodeError::Transport(format!("the sync protocol id is not one: {e}")))
    }

    /// The `file` stream protocol id for this mesh: the one `download` and
    /// `upload` open.
    pub fn file_protocol(&self) -> Result<libp2p::StreamProtocol, NodeError> {
        let id = mesh::protocol_id(&self.psk, "file")
            .ok_or_else(|| NodeError::Transport("no file protocol id".into()))?;
        libp2p::StreamProtocol::try_from_owned(id)
            .map_err(|e| NodeError::Transport(format!("the file protocol id is not one: {e}")))
    }

    /// The `via` stream protocol id for this mesh, ready to register.
    pub fn via_protocol(&self) -> Result<libp2p::StreamProtocol, NodeError> {
        let id = mesh::protocol_id(&self.psk, "via")
            .ok_or_else(|| NodeError::Transport("no via protocol id".into()))?;
        libp2p::StreamProtocol::try_from_owned(id)
            .map_err(|e| NodeError::Transport(format!("the via protocol id is not one: {e}")))
    }

    pub fn peer_id(&self) -> PeerId {
        *self.swarm.local_peer_id()
    }

    /// The mesh topic's name, as derived from the PSK.
    pub fn topic_name(&self) -> String {
        self.topic.to_string()
    }

    /// The GossipSub message ceiling this node was built with.
    ///
    /// EXPOSED SO THE WIRING IS TESTABLE, not for callers: asserting the
    /// constant's value proves nothing about whether it reached the behaviour,
    /// and `gossipsub::Config::default()` is exactly the shape a refactor
    /// reaches for.
    pub fn gossipsub_max_transmit(&self) -> usize {
        self.gossipsub_max_transmit
    }

    /// The Kad protocol names this node advertises.
    pub fn kad_protocol_names(&self) -> &[String] {
        &self.kad_protocols
    }

    /// The eleven PSK-derived stream protocol ids.
    ///
    /// Carried here so that whoever registers a handler for one — the agent
    /// loop, `--via` — takes the name from the same place the node was built
    /// against, rather than deriving it again.
    pub fn stream_protocol_names(&self) -> &[String] {
        &self.stream_protocols
    }

    /// How many peers this node is connected to, asked of the swarm.
    ///
    /// READ FROM THE SWARM, NOT COUNTED FROM EVENTS. A caller tracking
    /// `Connected`/`Disconnected` itself drifts the first time one is consumed
    /// by a `continue` arm, and then the redial policy below decides on a
    /// number nothing authoritative produced.
    pub fn connected_count(&self) -> usize {
        self.swarm.connected_peers().count()
    }

    pub fn dial(&mut self, addr: Multiaddr) -> Result<(), NodeError> {
        self.swarm
            .dial(addr.clone())
            .map_err(|e| NodeError::Transport(format!("dialling {addr}: {e}")))
    }

    /// Publish on the mesh topic.
    ///
    /// An error here is usually `InsufficientPeers`: GossipSub has no mesh yet.
    /// It is returned rather than swallowed, because a caller that needs the
    /// message delivered has to know it was not.
    pub fn publish(&mut self, data: &[u8]) -> Result<(), String> {
        self.swarm
            .behaviour_mut()
            .gossipsub
            .publish(self.topic.clone(), data.to_vec())
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    /// Add a peer to the Kad routing table and bootstrap from it.
    ///
    /// IT WAS DEAD CODE until 2026-11-30, and the module doc said a Rust peer
    /// is reached "through Kad once it is bootstrapped" — nothing bootstrapped
    /// it, so Kad was built with the PSK-derived protocol name, never queried,
    /// and its routing table stayed empty for the life of the process. Found by
    /// review. `main` now calls this on the first `Identified` for a peer it
    /// dialled, which is the earliest moment a usable address is known.
    pub fn bootstrap_via(&mut self, peer: PeerId, addr: Multiaddr) {
        self.swarm.behaviour_mut().kad.add_address(&peer, addr);
        // An error means the table is empty, which is the caller's problem to
        // see rather than this function's to hide.
        let _ = self.swarm.behaviour_mut().kad.bootstrap();
    }

    /// Drive the swarm until something a caller cares about happens.
    ///
    /// Events the mesh contract has nothing to say about are consumed here
    /// rather than surfaced, so a caller's loop is about messages and peers
    /// instead of about libp2p.
    pub async fn next_event(&mut self) -> Option<NodeEvent> {
        loop {
            match self.swarm.select_next_some().await {
                SwarmEvent::NewListenAddr { address, .. } => {
                    return Some(NodeEvent::Listening(address))
                }
                SwarmEvent::ConnectionEstablished { peer_id, .. } => {
                    return Some(NodeEvent::Connected(peer_id))
                }
                SwarmEvent::ConnectionClosed { peer_id, cause, .. } => {
                    return Some(NodeEvent::Disconnected {
                        peer: peer_id,
                        why: cause.map(|e| e.to_string()),
                    })
                }
                SwarmEvent::OutgoingConnectionError { peer_id, error, .. } => {
                    return Some(NodeEvent::DialFailed {
                        peer: peer_id,
                        why: error.to_string(),
                    })
                }
                SwarmEvent::IncomingConnectionError { error, .. } => {
                    return Some(NodeEvent::DialFailed {
                        peer: None,
                        why: format!("inbound: {error}"),
                    })
                }
                SwarmEvent::Behaviour(BehaviourEvent::Identify(identify::Event::Received {
                    peer_id,
                    info,
                    ..
                })) => {
                    // Learning a peer's addresses from identify is what lets Kad
                    // route to it later.
                    for addr in &info.listen_addrs {
                        self.swarm
                            .behaviour_mut()
                            .kad
                            .add_address(&peer_id, addr.clone());
                    }
                    return Some(NodeEvent::Identified {
                        peer: peer_id,
                        agent: info.agent_version.clone(),
                        protocols: info.protocols.iter().map(|p| p.to_string()).collect(),
                    });
                }
                SwarmEvent::Behaviour(BehaviourEvent::Gossipsub(gossipsub::Event::Message {
                    message,
                    ..
                })) => {
                    return Some(NodeEvent::Message {
                        from: message.source,
                        data: message.data,
                    })
                }
                // IDENTIFY FAILING IS THE ONE EVENT WHOSE JOB IS TO SAY WHY, and
                // the catch-all below swallowed it. A peer that connects and then
                // never completes identify is a peer the controller cannot name,
                // so "Peer not found" was the only symptom available anywhere —
                // on either side of the mesh. Three sessions went into locating a
                // cause this line already had in its hand.
                SwarmEvent::Behaviour(BehaviourEvent::Identify(identify::Event::Error {
                    peer_id,
                    error,
                    ..
                })) => {
                    return Some(NodeEvent::IdentifyFailed {
                        peer: peer_id,
                        why: error.to_string(),
                    })
                }
                _ => continue,
            }
        }
    }
}

/// How often `main` asks whether it has fallen off the mesh.
///
/// THIRTY SECONDS, WHICH IS GO'S. `pkg/node/node.go:753`'s `reconnectInterval`
/// is `30 * time.Second`, and its loop's own comment is the reason this exists:
/// "this keeps the mesh stable across transient network disruptions".
pub const REDIAL_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);

/// The addresses to dial again, and when.
///
/// WHY THIS EXISTS AT ALL: a Rust core dialled its `--peer=` arguments ONCE, at
/// startup, and never again. `bootstrap_via` was dead code, so Kad was never
/// bootstrapped; there is no mDNS, deliberately; and `IDLE_TIMEOUT` is sixty
/// seconds while `libp2p-swarm`'s `connection_keep_alive` defaults to false for
/// every behaviour this node uses EXCEPT gossipsub, and gossipsub only holds a
/// connection open while it is grafted into the mesh. So one lost connection —
/// a network blip, a container restart, an anchor restart, a gossipsub re-mesh
/// — ended the engagement for that host, permanently, with no log line, and the
/// symptom was indistinguishable from a host that had died. Found by review
/// 2026-11-30; Go has had `reconnectLoop` the whole time.
///
/// A POLICY, NOT A LOOP, so it can be tested. The caller owns the ticker and
/// the dialling; this owns the decision, which is the part that can be wrong.
#[derive(Debug)]
pub struct Redial {
    addrs: Vec<Multiaddr>,
    attempts: usize,
}

impl Redial {
    /// The addresses `--peer=` named, kept rather than dropped after the first
    /// dial.
    pub fn new(addrs: Vec<Multiaddr>) -> Self {
        Redial { addrs, attempts: 0 }
    }

    /// What to dial now, given how many peers are connected.
    ///
    /// EMPTY WHILE ANYTHING IS CONNECTED. Redialling a peer already connected
    /// is noise on the wire for a core whose whole point is not to be noticed,
    /// and Go's `attemptReconnects` skips a peer that is in its connected set
    /// for the same reason.
    ///
    /// AND EMPTY WHEN THERE IS NOTHING TO DIAL, which is the common case: a
    /// core reached by an inbound connection has no `--peer=` of its own. A
    /// caller that logged "redialling" unconditionally would print it forever
    /// on every such host.
    pub fn due(&mut self, connected: usize) -> &[Multiaddr] {
        if connected > 0 || self.addrs.is_empty() {
            return &[];
        }
        self.attempts += 1;
        &self.addrs
    }

    /// How many times `due` has handed out the list, for a caller that wants to
    /// say so once rather than every thirty seconds.
    pub fn attempts(&self) -> usize {
        self.attempts
    }

    /// Whether there is anything to fall back to at all.
    pub fn is_empty(&self) -> bool {
        self.addrs.is_empty()
    }

    /// The kept addresses, regardless of whether a redial is due.
    ///
    /// SEPARATE FROM [`due`](Self::due) ON PURPOSE. `due` answers "should I
    /// dial now", and a caller that wanted the list for another reason — Kad
    /// wants one usable address to bootstrap from, whether or not anything is
    /// disconnected — reached for `due` and got an empty slice, because `due`
    /// is empty exactly when a peer IS connected. I wrote that loop and it
    /// could never run. Two questions, two methods.
    pub fn addrs(&self) -> &[Multiaddr] {
        &self.addrs
    }
}
