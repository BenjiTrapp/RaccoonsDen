//! The core, as a program.
//!
//! It reads its OWN IMAGE for its configuration, joins the mesh, and reports
//! what it sees. Three things are deliberate about how it starts:
//!
//! **The configuration comes from the image, not from argv.** `kitgen corecfg
//! append` puts it there, and [`corecfg::Config::for_startup`] refuses an image
//! that has no operator public key or no identify string — so a core that would
//! verify nothing, or announce the library's own agent beside Go peers, does not
//! start at all.
//!
//! **The pre-shared key comes from the environment, never from argv.** `cmd/stub`
//! states the rule for the Go side ("SECRETS ARE NEVER ON ARGV") and
//! `pkg/capmod` makes the same choice for a module's key: an argument vector is
//! readable by every local user through `ps` or `/proc/<pid>/cmdline`, an
//! environment by the owner and root. So `$MESH_PSK` and no `--psk` flag —
//! which means the live-lab stage has to pass `-e MESH_PSK=…`, as it already
//! does for its anchor containers.
//!
//! **It prints its peer id and listen addresses.** Not noise: with mDNS
//! deliberately absent (see [`core_rs::node`]'s module docs) a Rust peer is
//! reached by explicit dial, and this is how whoever started it learns where to
//! dial. Everything else is quiet unless `$RD_DEBUG` is set.
//!
//! # What this binary does NOT do yet
//!
//! It does not rename its own process. `corecfg`'s `argv0` is read and unused
//! here; `pkg/evasion`'s procname work is not ported.
//!
//! It does not forward a COMMAND it cannot answer to a peer that can, and it
//! never will: a command is operator-signed and the signature covers the target
//! field, so a relayed command would need re-signing — an implant with an
//! operator private key — or to travel unsigned, which a Go peer fails closed
//! on. The operator addresses the other peer themselves, which is what the
//! capability refusal tells them to do.
//!
//! What it DOES do is be the tunnel for somebody else's command: it serves the
//! mesh's `via` stream protocol, so a Go peer running `… --via <this peer>`
//! reaches a target through this host.

use std::process::ExitCode;

use core_rs::agent::{self, Handled};
use core_rs::command_verify::{OperatorKey, SeenNonces, UnixInstant};
use core_rs::corecfg::Config;
use core_rs::direct_service;
use core_rs::exec;
use core_rs::file_service;
use core_rs::node::{Node, NodeConfig, NodeEvent};
use core_rs::via_service;

/// The environment variable the mesh key arrives in.
const PSK_ENV: &str = "MESH_PSK";

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            // One line, on stderr, naming what is missing and nothing else: the
            // operator needs to know which of the three inputs was wrong, and a
            // stack trace or a config dump would be the detail an implant must
            // not leave behind.
            eprintln!("core: {why}");
            ExitCode::from(2)
        }
    }
}

async fn run() -> Result<(), String> {
    let image = read_own_image().map_err(|e| format!("cannot read my own image: {e}"))?;
    let cfg = Config::for_startup(&image).map_err(|e| e.to_string())?;
    let agent = cfg.identify_agent().map_err(|e| e.to_string())?;

    let psk = std::env::var(PSK_ENV).unwrap_or_default();
    if psk.trim().is_empty() {
        return Err(format!(
            "no mesh key in ${PSK_ENV}, and it is not taken from argv where every local user \
             could read it"
        ));
    }

    // The one key a command may be signed by. Read before the swarm starts, so
    // a build whose key does not parse never joins a mesh at all.
    let operator = OperatorKey::from_config(&cfg).map_err(|e| e.to_string())?;

    // ARGV IS READ BEFORE THE NODE IS BUILT, because the identity is one of the
    // node's constructor arguments. The dial addresses are collected in the
    // same pass and used after the handlers are registered, which is why they
    // come back as a list rather than being dialled here.
    let (peer_addrs, identity_path) = parse_argv(std::env::args().skip(1));

    let mut node = Node::new(&NodeConfig {
        psk: psk.clone(),
        identify_agent: agent.to_string(),
        // Every interface: a container's address is not known when it is built.
        listen: vec!["/ip4/0.0.0.0/tcp/0"
            .parse()
            .map_err(|e| format!("the listen address is not a multiaddr: {e}"))?],
        identity_path,
    })
    .map_err(|e| e.to_string())?;

    println!("peer {}", node.peer_id());

    // The via forward handler, before anything is dialled: a Go peer that
    // connects and immediately opens a via stream must not find the protocol
    // unregistered. Without this the swarm answers "protocol not supported" and
    // the operator sees "forward peer could not reach", with nothing saying the
    // handler was simply absent.
    let via_protocol = node.via_protocol().map_err(|e| e.to_string())?;
    let mut via_control = node.stream_control();
    match via_control.accept(via_protocol.clone()) {
        Ok(incoming) => {
            tokio::spawn(via_service::serve(incoming, via_control, via_protocol));
        }
        // Nothing else registers it, so this cannot happen — and if it ever
        // does, a core that joined without its forward handler is worth saying
        // out loud rather than discovering through a failed engagement.
        Err(e) => return Err(format!("the via protocol is already registered: {e}")),
    }

    // THE DIRECT SEND PATH, and the reason it is a task rather than a call.
    //
    // Opening a stream needs the swarm POLLED while the open is pending, and
    // this function's loop is what polls it: awaiting `open_stream` inside the
    // loop deadlocks until the timeout. So replies leave through `direct_tx` to
    // a task holding its own Control, and whatever it cannot deliver comes back
    // on `fallback_rx` for the loop to publish on the topic.
    //
    // MEASURED 2026-11-19: with the topic as the ONLY path, replies reached the
    // operator 2 of 5 times in one console session and 0 of 4 in separate ones.
    // GossipSub is best-effort and says nothing about it.
    let sync_protocol = node.sync_protocol().map_err(|e| e.to_string())?;
    let (direct_tx, direct_rx) = tokio::sync::mpsc::channel::<direct_service::Outgoing>(64);
    let (fallback_tx, mut fallback_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
    tokio::spawn(direct_service::run(
        direct_rx,
        node.stream_control(),
        sync_protocol,
        fallback_tx,
    ));

    // Shared, because the gates run on the event loop and the execution runs on
    // the worker thread.
    //
    // THE KEY IS ROTATING AND BEHIND A LOCK. A live `psk rotate` has to reach
    // the workers, and they hold their own `Arc<Context>` clones for the life of
    // the process — rebuilding this `Arc` would update nobody.
    let keys = core_rs::envelope::RotatingEnvelope::new(&psk)
        .ok_or_else(|| "the mesh key is empty; nothing can be opened".to_string())?;
    let ctx = std::sync::Arc::new(agent::Context {
        me: node.peer_id().to_string(),
        keys: std::sync::RwLock::new(keys),
        config: cfg,
        operator,
    });

    // THE FILE TRANSPORT, which `download` and `upload` reach through a hook.
    //
    // `commands::dispatch` is synchronous and holds no swarm handle, on purpose:
    // a command's job is to produce an answer, not to know about libp2p. Go has
    // the same separation and solves it the same way — `pkg/command` must not
    // import `pkg/polling`, so `retime` reaches a hook the rascal registers at
    // startup.
    //
    // The command's THREAD then blocks on a oneshot while this task works,
    // which is safe only because execution already lives off the event loop:
    // the swarm keeps being polled, so the stream can actually open. Before
    // that change this design would have deadlocked.
    let file_protocol = node.file_protocol().map_err(|e| e.to_string())?;
    let (file_tx, file_rx) = tokio::sync::mpsc::channel::<file_service::Request>(16);
    file_service::install(file_tx);
    tokio::spawn(file_service::serve(
        file_rx,
        node.stream_control(),
        file_protocol,
    ));

    // THE COMMAND WORKERS, and the two reasons there are several of them on
    // threads of their own.
    //
    // FIRST, `node.next_event()` IS the swarm's poll. Running a command on that
    // task freezes the whole node while it runs — no gossipsub heartbeats, no
    // replies, no connection handling — and commands here are not quick: `run`
    // waits up to 30 seconds and a `scan` sweep can take minutes. MEASURED
    // 2026-11-20 on the live lab, by counting the mesh frames the core
    // processed during a `run sleep 20`: ZERO before this split, four to six
    // after it.
    //
    // SECOND, A SLOW COMMAND MUST NOT BLOCK THE NEXT ONE. Measured on the same
    // lab: a GO rascal answers `pwd` four seconds into its own `run sleep 20`,
    // because libp2p hands each direct stream to its own goroutine. A single
    // worker here would be stricter than the reference, so there are several.
    //
    // THE POOL IS BOUNDED AND GO'S CONCURRENCY IS NOT — one goroutine per
    // stream, as many as arrive. A deliberate divergence in the safe direction:
    // an operator cannot make this core spawn threads without limit. The
    // consequence is stated rather than hidden — more than COMMAND_WORKERS slow
    // commands at once do queue.
    //
    // Threads rather than tokio tasks because the work is synchronous
    // throughout: file reads, a spawned child process, blocking TCP connects
    // and sleeps. On an async task that starves the runtime's workers.
    const COMMAND_WORKERS: usize = 4;
    let (cmd_tx, cmd_rx) = std::sync::mpsc::channel::<agent::Accepted>();
    let cmd_rx = std::sync::Arc::new(std::sync::Mutex::new(cmd_rx));
    let (answer_tx, mut answer_rx) =
        tokio::sync::mpsc::channel::<(String, Vec<u8>, Option<exec::Shutdown>)>(64);
    for i in 0..COMMAND_WORKERS {
        let ctx = ctx.clone();
        let rx = cmd_rx.clone();
        let answer_tx = answer_tx.clone();
        std::thread::Builder::new()
            .name(format!("command-{i}"))
            .spawn(move || {
                loop {
                    // The lock is held only for the receive, never across a
                    // command: holding it would make the pool a queue of one.
                    let next = {
                        let guard = match rx.lock() {
                            Ok(g) => g,
                            // A panicking worker must not take the others with
                            // it: the remaining threads keep serving.
                            Err(poisoned) => poisoned.into_inner(),
                        };
                        guard.recv()
                    };
                    let Ok(cmd) = next else { return };
                    // The clock is read per command, not per batch: a command
                    // that waited behind a slow one must be answered with the
                    // time it is answered at.
                    let Ok(now) = UnixInstant::now() else {
                        continue;
                    };
                    // RECOVERED, NOT RIDDEN OUT. A panic anywhere under
                    // `answer` used to unwind this whole thread: the worker was
                    // gone for good, nothing replaced it, and `cmd_tx.send`
                    // kept returning Ok because the receiver is kept alive by
                    // the Arc — so four panics and this core answers no command
                    // ever again, silently. The reference is LOUDER in that
                    // case, not quieter: a panicking goroutine takes the whole
                    // Go process down, and an operator sees the host die rather
                    // than one command time out.
                    //
                    // So: keep the worker, say what happened, and let the
                    // operator see a single timeout for the command that
                    // panicked. The panic payload is deliberately NOT printed —
                    // it is a Rust message about this core's internals and the
                    // id is what identifies the command.
                    let answered = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        agent::answer(&ctx, &cmd, now)
                    }));
                    let handled = match answered {
                        Ok(h) => h,
                        Err(_) => {
                            eprintln!(
                                "core: command worker {i} recovered from a panic while \
                                 answering {}; the worker is still serving",
                                cmd.id
                            );
                            continue;
                        }
                    };
                    if let Handled::Reply { to, blob, shutdown } = handled {
                        // blocking_send, because this thread is not async and
                        // the queue is bounded: if the loop is behind, waiting
                        // is right and dropping an answer is not.
                        if answer_tx.blocking_send((to, blob, shutdown)).is_err() {
                            return; // the node is gone
                        }
                    }
                }
            })
            .map_err(|e| format!("starting command worker {i}: {e}"))?;
    }
    // The loop's own clone is dropped so the workers' senders are the only ones
    // left: when they end, `answer_rx` closes rather than hanging forever.
    drop(answer_tx);

    // THE ADDRESSES WERE PARSED ABOVE AND ARE DIALLED HERE, after the via and
    // direct handlers are registered: a Go peer that connects and immediately
    // opens a via stream must not find the protocol missing.
    // KEPT, NOT DROPPED. They are the only way back onto the mesh if the
    // connection is lost — see `node::Redial`, and the thirty-second tick in the
    // loop below.
    for m in &peer_addrs {
        if let Err(e) = node.dial(m.clone()) {
            eprintln!("core: dialling {m}: {e}");
        }
    }

    // WHAT THIS CORE DOES NOT CARRY, said once at startup.
    //
    // FORWARD SECRECY IS THE ONE THAT CHANGES A SECURITY PROPERTY.
    // `pkg/protocol/fs.go` states what an operator buys with `--fs`: an
    // adversary who records ciphertext today and compromises the PSK later
    // cannot decrypt past direct-stream payloads. `fs_handshake` is ported and
    // held to 736 lines of vectors, and it has NO production caller — so for
    // any traffic involving this peer the guarantee is PSK-envelope only, in
    // BOTH directions: Go's `sendDirect` finds no `sync` handler and falls back
    // to the topic, and this core's own sends miss Go's
    // `p.fs && isFSHandshake(data)` gate and fall through.
    //
    // THE CORE CANNOT DETECT `--fs`: it is a runtime flag on the rascal
    // (`rascal/main.go:330`), carried in no blob and announced on no wire, and
    // `pkg/protocol/fs.go:36` says peers negotiate it per direct stream. So
    // this is unconditional rather than conditional — the alternative is
    // staying quiet on a property the operator may believe they have.
    //
    // AND THE DOC IS THE LOAD-BEARING HALF, which is why this is one line and
    // not a paragraph: an implant's stderr usually goes nowhere. The table in
    // `docs/BUILD_PROFILES_BLUEPRINT.md` is where an operator choosing `--fs`
    // actually reads it. This line is for whoever runs the core in a lab.
    eprintln!(
        "core: no forward secrecy in this core \u{2014} on a mesh started with --fs, traffic to \
         and from this peer has PSK-envelope protection only (see BUILD_PROFILES_BLUEPRINT.md)"
    );

    let debug = std::env::var("RD_DEBUG")
        .map(|v| !v.is_empty())
        .unwrap_or(false);

    // ONE guard for the life of the process, as Go keeps one per node: it is
    // what makes a replay a replay rather than a second command. A guard built
    // per message would remember nothing.
    let mut seen = SeenNonces::new();

    // THE WAY BACK ONTO THE MESH. A core dialled its arguments once and never
    // again, so one lost connection ended the engagement for this host —
    // permanently, silently, for the life of the process. Go has run
    // `reconnectLoop` on this same thirty seconds the whole time.
    let mut redial = core_rs::node::Redial::new(peer_addrs);
    let mut redial_tick = tokio::time::interval(core_rs::node::REDIAL_INTERVAL);
    // The first tick fires immediately; the startup dial above has just
    // happened, so this one is consumed rather than acted on.
    redial_tick.tick().await;
    // Said once, not every thirty seconds.
    let mut said_redialling = false;

    loop {
        let ev = tokio::select! {
            _ = redial_tick.tick() => {
                let connected = node.connected_count();
                let due: Vec<libp2p::Multiaddr> = redial.due(connected).to_vec();
                for addr in &due {
                    if !said_redialling {
                        // ALWAYS, not only under RD_DEBUG, and for the same
                        // reason a failed dial is always printed: the other
                        // symptom of falling off the mesh is a peer that simply
                        // stops existing, and an operator reading the console
                        // should be able to tell those apart.
                        eprintln!(
                            "core: no peers; redialling {} address(es) every {}s",
                            due.len(),
                            core_rs::node::REDIAL_INTERVAL.as_secs()
                        );
                        said_redialling = true;
                    }
                    if let Err(e) = node.dial(addr.clone()) {
                        eprintln!("core: redialling {addr}: {e}");
                    }
                }
                if connected > 0 {
                    // Back on; the next drop says so again.
                    said_redialling = false;
                }
                continue;
            },
            ev = node.next_event() => match ev {
                Some(ev) => ev,
                None => break,
            },
            // An answer the worker finished. Sent from here because the send
            // path and the node both live in this loop.
            Some((to, blob, shutdown)) = answer_rx.recv() => {
                let n = blob.len();
                match to.parse() {
                    Ok(peer) => {
                        if direct_tx
                            .try_send(direct_service::Outgoing { to: peer, blob })
                            .is_err()
                        {
                            // Not dropped silently: an answer nobody gets is the
                            // failure the whole send path exists for.
                            eprintln!("core: reply dropped, the send queue is full");
                        } else if debug {
                            println!("answered {to} ({n} bytes)");
                        }
                    }
                    // Unreachable in practice — the source came off a verified
                    // message — but a reply with nowhere to go must not look
                    // like a reply that was sent.
                    Err(e) => eprintln!("core: reply target {to} is not a peer id: {e}"),
                }
                // `kill` and `purge`. The wait is what lets the answer reach the
                // operator: the send path is a channel to a task, so returning
                // here does not mean the bytes are out yet.
                if let Some(what) = shutdown {
                    tokio::time::sleep(exec::SHUTDOWN_DELAY).await;
                    exec::perform_shutdown(what);
                }
                continue;
            }
            // A reply the direct path could not deliver. Published here because
            // publishing needs the node, and the node lives in this loop.
            Some(blob) = fallback_rx.recv() => {
                if let Err(e) = node.publish(&blob) {
                    // Now it is worth a line: BOTH ways out have failed and the
                    // operator is waiting for an answer that will never come.
                    eprintln!("core: reply delivered by neither a direct stream nor the topic: {e}");
                } else if debug {
                    println!("answered over the topic ({} bytes), the direct stream did not open", blob.len());
                }
                continue;
            }
        };
        match ev {
            // Printed always: this is how a dial target is learned.
            NodeEvent::Listening(addr) => println!("listening {addr}/p2p/{}", node.peer_id()),
            NodeEvent::Identified { peer, agent, .. } => {
                // AND KAD GETS BOOTSTRAPPED, which nothing did until
                // 2026-11-30. `bootstrap_via` was dead code while the node's
                // module doc said a Rust peer is reached "through Kad once it
                // is bootstrapped", so the routing table stayed empty for the
                // life of the process. The first identify is the earliest
                // moment a usable address for this peer is known.
                //
                // `addrs()` AND NOT `due()`: the first version of this asked
                // `due(usize::MAX)`, which is empty exactly when a peer is
                // connected — so the loop could never run, on a line whose
                // whole purpose was to stop Kad being dead. Two questions, two
                // methods.
                for addr in redial.addrs().to_vec() {
                    node.bootstrap_via(peer, addr);
                }
                if debug {
                    println!("peer {peer} agent={agent}")
                }
            }
            NodeEvent::Connected(peer) if debug => println!("connected {peer}"),
            // ALWAYS printed, not only under RD_DEBUG: a dial that fails is the
            // one thing an operator needs to see, because its other symptom is
            // a peer that simply never appears.
            NodeEvent::DialFailed { peer, why } => eprintln!(
                "core: dial failed{}: {why}",
                peer.map(|p| format!(" to {p}")).unwrap_or_default()
            ),
            NodeEvent::Disconnected { peer, why } => {
                // ALWAYS, like DialFailed and for the same reason. A connection
                // refused by a Go anchor's connection gater arrives here as a
                // reset, so without the cause an operator sees `connected` then
                // `disconnected` and has nothing to act on. That is exactly what
                // three sessions of this branch had to work from.
                match &why {
                    Some(w) => eprintln!("core: disconnected {peer}: {w}"),
                    None if debug => println!("disconnected {peer}"),
                    None => {}
                }
            }
            NodeEvent::IdentifyFailed { peer, why } => eprintln!(
                "core: identify failed with {peer}: {why} \u{2014} this peer cannot name us, \
                 so an operator's console will report us as not found"
            ),
            // `from` is deliberately ignored: a reply goes to the command's
            // SOURCE, which is not always the peer that forwarded it here.
            NodeEvent::Message { from: _, data } => {
                // The whole point of the program. A clock that is before the
                // epoch cannot produce a freshness judgement, so the message is
                // dropped rather than judged against a guess.
                let Ok(now) = UnixInstant::now() else {
                    if debug {
                        println!("message dropped: this host's clock is before the epoch");
                    }
                    continue;
                };
                // THE GATES RUN HERE AND THE COMMAND DOES NOT. The replay guard
                // must see messages in the order they arrived, and a refusal
                // should cost nothing; execution goes to the worker so a slow
                // command cannot freeze the swarm.
                match agent::accept(&ctx, &mut seen, &data, now) {
                    Ok(cmd) => {
                        if debug {
                            println!("accepted {} from {}", cmd.id, cmd.source);
                        }
                        if cmd_tx.send(cmd).is_err() {
                            eprintln!("core: the command worker is gone");
                            break;
                        }
                    }
                    // A ROTATION IS NOT A REFUSAL, and it is the one verdict on
                    // this arm that changed state. Named separately so an
                    // operator reading a debug log can tell "the key moved" from
                    // "something was ignored" — Go logs the same thing at Info
                    // (protocol.go:538); this core stays quieter by the same
                    // choice that makes a refusal silent.
                    Err(agent::Handled::Rotated {
                        ref from,
                        grace_seconds,
                    }) => {
                        if debug {
                            println!(
                                "applied a mesh PSK rotation from {from} (grace {grace_seconds}s)"
                            );
                        }
                    }
                    // Everything else is deliberately quiet: see agent.rs on why
                    // a refusal is silence.
                    Err(other) => {
                        if debug {
                            println!("message {other:?}");
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// This running image's bytes.
///
/// `/proc/self/exe` is preferred on Linux for the reason `pkg/command/hash.go`
/// gives: the kernel still serves it after the binary has been unlinked from
/// disk, which is the case that matters for a staged implant, where
/// `current_exe()` yields a "(deleted)" path that will not open.
/// The only two arguments this core takes, and what it does with everything
/// else.
///
/// NEITHER IS A SECRET, which is the whole rule for what may ride on argv here:
/// `/proc/<pid>/cmdline` is world-readable on Linux and `ps` shows it to every
/// local user, so the mesh key comes from the environment and nothing else
/// does (see the module docs, and `tests/binary.rs`).
///
///   - `--peer=<multiaddr>` — an address to dial. Repeatable.
///   - `--identity=<path>` — where to keep this peer's identity across
///     restarts. The Go rascal spells it `--identity <path>`
///     (`rascal/main.go:311`) with a space; this core uses the equals form for
///     the same reason `--peer=` does, and says so when it sees the other one.
///     LAST ONE WINS if it is given twice, which is what a flag library would
///     do and is better than silently using the first.
///
/// AN UNRECOGNISED ARGUMENT IS SAID OUT LOUD. An explicit dial is the ONLY way
/// to reach this core — there is no mDNS — so a silently dropped argument
/// yields a peer that joins nothing and reports nothing. `--peer <addr>` with a
/// space, or any typo, used to be ignored without a word.
fn parse_argv(args: impl Iterator<Item = String>) -> (Vec<libp2p::Multiaddr>, String) {
    let mut peers: Vec<libp2p::Multiaddr> = Vec::new();
    let mut identity = String::new();
    for arg in args {
        if let Some(addr) = arg.strip_prefix("--peer=") {
            match addr.parse::<libp2p::Multiaddr>() {
                Ok(m) => peers.push(m),
                Err(e) => eprintln!("core: --peer={addr} is not a multiaddr: {e}"),
            }
        } else if let Some(path) = arg.strip_prefix("--identity=") {
            if path.is_empty() {
                eprintln!(
                    "core: --identity= was given with no path; the identity stays EPHEMERAL, so \
                     a restart arrives as a new peer and a Go anchor at its peer ceiling will \
                     refuse it"
                );
            } else {
                identity = path.to_string();
            }
        } else {
            eprintln!(
                "core: ignoring unrecognised argument {arg:?}; the only forms are \
                 --peer=<multiaddr> and --identity=<path>, both with the equals sign"
            );
        }
    }
    (peers, identity)
}

fn read_own_image() -> std::io::Result<Vec<u8>> {
    #[cfg(target_os = "linux")]
    {
        let proc = std::path::Path::new("/proc/self/exe");
        if std::fs::metadata(proc).is_ok() {
            return std::fs::read(proc);
        }
    }
    std::fs::read(std::env::current_exe()?)
}
