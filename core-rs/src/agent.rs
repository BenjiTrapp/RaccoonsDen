//! The agent loop: from a sealed message on the wire to a sealed reply.
//!
//! This is the one place the pieces meet, and the ORDER IS THE CONTRACT:
//!
//! ```text
//! 1. open the envelope        -- is this message even ours?
//! 2. decode the wire bytes    -- is it a message?
//! 3. is it addressed to us?
//! 4. verify the signature     -- unsigned, stale, wrong key
//! 5. check the replay guard   -- same bytes, second time
//! 6. dispatch                 -- and only now does anything happen
//! 7. seal the reply
//! ```
//!
//! Each step before 6 is a gate, and the order between 5 and 6 is the one that
//! matters most: a replayed `purge` that runs and is *then* reported as a
//! replay has already happened. [`crate::command_verify::verify`] does 4 and 5
//! in that order internally, and records the id only after the signature
//! verifies — so a forged message can neither burn a genuine id nor push one
//! out of the guard.
//!
//! # Two of Go's own findings live here, and this port reproduces NEITHER
//!
//! `pkg/protocol` de-duplicates a message id BEFORE it verifies the signature
//! (`protocol.go:289`/`:669` against `:347`/`:688`), so a forged message can
//! burn a genuine id there. And its guard holds an id for 300 s from RECEIPT
//! while freshness is measured ±300 s from the message's own TIMESTAMP, which
//! leaves a window where a message is too old to be fresh but its id has
//! already been forgotten. Both are recorded in this plan's ledger as Go
//! findings 1 and 2; this side verifies first and keys the guard off the
//! message's timestamp.
//!
//! # Silence is an answer
//!
//! A message that is not ours, not for us, or not authentic gets NO reply. A
//! refusal would tell an unauthenticated sender that this peer exists, holds
//! their PSK, and is listening. The only refusal that travels is the capability
//! one — and that is for an operator who is already authenticated.

use base64::Engine as _;
use sha2::{Digest, Sha256};

use crate::command_verify::{self, OperatorKey, SeenNonces, UnixInstant};
use crate::commands;
use crate::corecfg::Config;
use crate::envelope::{self, RotatingEnvelope};
use crate::exec;
use crate::refusal::{self, Unclaimed};
use crate::shaper;
use crate::wire::{self, Message};

/// What this peer is, for the duration of a message.
pub struct Context {
    /// This peer's own id, as a command's `target`.
    pub me: String,
    /// The mesh key, and the OUTGOING one while a rotation's grace window is
    /// open.
    ///
    /// BEHIND A LOCK, and that is forced rather than preferred: a live PSK
    /// rotation has to reach the command workers, and they hold their own
    /// `Arc<Context>` clones for the life of the process (`main.rs`), so
    /// rebuilding the `Arc` would update nobody. Go keeps the same pair behind
    /// the same kind of lock — `p.rotMu`, pkg/protocol/protocol.go:522,562.
    pub keys: std::sync::RwLock<RotatingEnvelope>,
    /// What the builder stamped into this image.
    pub config: Config,
    /// The one key a command may be signed by.
    pub operator: OperatorKey,
}

/// What happened to a message.
#[derive(Debug)]
pub enum Handled {
    /// A sealed reply, the peer it is addressed to, and — for `kill` and
    /// `purge` — what to do once it is on the wire.
    ///
    /// THE SHUTDOWN TRAVELS WITH THE REPLY rather than happening in the handler,
    /// because the reply has not been sent when the handler runs. A `kill` that
    /// ended the process itself would be correct about the effect and silent
    /// about it: the operator would see a timeout, which is what a LOST implant
    /// looks like.
    ///
    /// THE TARGET IS CARRIED, because the reply has two ways out and only one of
    /// them is a broadcast. A direct stream needs a peer id, and the right one
    /// is the command's `source` — not whichever peer forwarded the message to
    /// us, which on a mesh is frequently somebody else.
    Reply {
        to: String,
        blob: Vec<u8>,
        shutdown: Option<exec::Shutdown>,
    },
    /// Not sealed under this mesh's key, or not a message at all. No answer.
    ///
    /// CARRIES ITS REASON, because the three ways to land here are three
    /// different faults with one symptom — and the symptom is silence. A core
    /// that logged "NotOurs" for a padding layer it did not implement looks
    /// exactly like one holding the wrong key. The reason is written to a local
    /// debug log and never put on the mesh, so it is not an oracle: a prober
    /// gets no answer in any of the three cases.
    NotOurs(&'static str),
    /// A PSK rotation notice that opened, verified and was applied.
    ///
    /// REPORTED RATHER THAN LOGGED HERE, for the reason every other verdict on
    /// this path is: the agent does not print. Go logs it at Info ("Applied live
    /// mesh PSK rotation from %s (grace %ds)", protocol.go:538) and this core is
    /// deliberately quieter — `main` shows it under `RD_DEBUG` with the rest.
    /// The facts travel in the variant so that choice stays the caller's.
    Rotated {
        /// The peer the notice came from.
        from: String,
        /// How long the outgoing key stays readable.
        grace_seconds: i64,
    },
    /// A message for a different peer. No answer.
    NotForUs,
    /// Ours, for us, and not authentic — or a replay. No answer, and no
    /// indication of which: see the module docs.
    Refused,
    /// Ours and for us, and nothing to say: a type this core does not answer.
    Ignored,
    /// A cover frame: padding with a marker and no message inside it. Dropped
    /// without being parsed.
    ///
    /// Its own verdict rather than `Ignored`, because on an idle mesh this is
    /// MOST of the traffic. Folding it into a fault would bury every real
    /// problem under noise, which is how the missing padding layer stayed
    /// hidden: the log said "not a message" thousands of times and meant two
    /// different things.
    Cover,
}

/// A command that passed every gate, owned so it can leave the event loop.
///
/// IT EXISTS BECAUSE EXECUTION MUST NOT RUN ON THE SWARM'S TASK. `next_event`
/// IS the swarm's poll, so a command that takes a while — `run` waits up to 30
/// seconds, a `scan` sweep can take minutes — freezes the whole node while it
/// runs: no gossipsub heartbeats, no replies, no connection handling.
/// MEASURED 2026-11-20 on the live lab: during `run sleep 20` a `pwd` to the
/// same peer timed out.
///
/// Go does not have this problem even though it also executes commands one at a
/// time: its subscription loop is a goroutine of its own and libp2p's event
/// loops are others, so a slow command queues the next COMMAND and nothing
/// else. In Rust the two are the same task unless they are separated, and this
/// type is the seam.
#[derive(Debug, Clone)]
pub struct Accepted {
    pub id: String,
    pub source: String,
    pub payload: Vec<u8>,
}

/// The fast half: every gate, and no execution.
///
/// Runs on the event loop, because the replay guard must see messages in the
/// order they arrived and because a refusal should cost nothing. What it does
/// NOT do is run the command — see [`Accepted`].
pub fn accept(
    ctx: &Context,
    seen: &mut SeenNonces,
    blob: &[u8],
    now: UnixInstant,
) -> Result<Accepted, Handled> {
    match gates(ctx, seen, blob, now) {
        Gate::Command(msg) => Ok(Accepted {
            id: msg.id,
            source: msg.source,
            payload: msg.payload,
        }),
        Gate::Verdict(v) => Err(v),
    }
}

/// The slow half: run the command and seal the answer.
///
/// Safe to run off the event loop: it touches no shared state. The envelope is
/// rebuilt here rather than carried across the seam, which costs one key
/// derivation and keeps [`Accepted`] free of anything borrowed.
pub fn answer(ctx: &Context, cmd: &Accepted, now: UnixInstant) -> Handled {
    let keys = keys_read(ctx);
    let msg = Message {
        msg_type: "c".into(),
        id: cmd.id.clone(),
        cmd_id: String::new(),
        source: cmd.source.clone(),
        target: ctx.me.clone(),
        payload: cmd.payload.clone(),
        timestamp: now.unix_secs(),
        ttl: 0,
        visited: Vec::new(),
        signature: String::new(),
    };
    let (reply, shutdown) = run(ctx, &msg);
    match seal_reply(ctx, &keys, &msg, &reply, now) {
        Some(blob) => Handled::Reply {
            to: cmd.source.clone(),
            blob,
            shutdown,
        },
        None => Handled::Ignored,
    }
}

/// What [`gates`] decided.
enum Gate {
    Command(Message),
    Verdict(Handled),
}

/// Handle one message from the mesh, gates and execution together.
///
/// Kept as the single entry point for tests and for any caller that does not
/// mind blocking; `main` uses [`accept`] and [`answer`] so a slow command
/// cannot freeze the swarm.
///
/// `now` is passed in rather than read from the clock so that freshness is the
/// caller's decision and the whole path is testable without waiting.
pub fn handle_message(
    ctx: &Context,
    seen: &mut SeenNonces,
    blob: &[u8],
    now: UnixInstant,
) -> Handled {
    match gates(ctx, seen, blob, now) {
        Gate::Verdict(v) => v,
        Gate::Command(msg) => {
            let keys = keys_read(ctx);
            let (reply, shutdown) = run(ctx, &msg);
            match seal_reply(ctx, &keys, &msg, &reply, now) {
                Some(blob) => Handled::Reply {
                    to: msg.source.clone(),
                    blob,
                    shutdown,
                },
                None => Handled::Ignored,
            }
        }
    }
}

fn gates(ctx: &Context, seen: &mut SeenNonces, blob: &[u8], now: UnixInstant) -> Gate {
    // 1. The envelope. The outermost gate, and the cheapest.
    //
    // UNDER EITHER KEY WHILE A GRACE WINDOW IS OPEN, which is the whole point of
    // the rotating envelope: a peer that has not rotated yet is still talking,
    // and dropping it would split the fleet at the moment of rotation.
    let Ok(raw) = keys_read(ctx).open(blob, now.unix_secs()) else {
        return Gate::Verdict(Handled::NotOurs("the envelope did not open"));
    };

    // 2. Cover traffic, BEFORE unpadding and before parsing.
    //
    // This order is Go's and it is not cosmetic: a cover frame has no data
    // section, so unpadding one reads its random bytes as a length and either
    // errors or hands up garbage. On an idle mesh most frames are these.
    if shaper::is_cover(&raw) {
        return Gate::Verdict(Handled::Cover);
    }

    // 3. The padding, which is applied to every frame on a mesh with a key.
    //
    // THE LAYER THAT WAS MISSING. In Go this sits two calls below `Send` and is
    // conditional on a traffic shaper that is enabled whenever a PSK is set, so
    // on a real mesh it is unconditional and easy to read past. Without it this
    // core opened every frame on the live lab and rejected all of them as "not
    // a message" — see core-rs/src/shaper.rs.
    let Ok(body) = shaper::unpad(&raw) else {
        return Gate::Verdict(Handled::NotOurs(
            "opened, but the padding frame is malformed",
        ));
    };

    // 4. The wire bytes.
    let Ok(msg) = wire::unmarshal(body) else {
        return Gate::Verdict(Handled::NotOurs(
            "opened and unpadded, but the plaintext is not a message",
        ));
    };

    // 4a. A ROTATION NOTICE IS APPLIED HERE, before the command gates, which is
    // Go's own order: pkg/protocol/protocol.go:337 handles MsgTypeRotate in the
    // message-type switch and returns, so it never reaches the target check.
    //
    // THIS CORE USED TO IGNORE IT ENTIRELY while carrying the whole mechanism
    // ported and vectored. envelope.rs's own opening paragraph states the cost:
    // "a peer that cannot open one keeps talking under the old key until the
    // grace window closes and then goes quiet, which looks like a host that died
    // later, for some other reason." So the first `psk rotate` of an engagement
    // dropped every Rust rascal, permanently, with no diagnostic anywhere.
    if msg.msg_type == "k" {
        return Gate::Verdict(apply_rotation(ctx, &msg, now));
    }

    // Only commands are answered here. A response or a ping belongs to somebody
    // else's path; answering a response would make two peers talk to each other
    // forever.
    if msg.msg_type != "c" {
        return Gate::Verdict(Handled::Ignored);
    }

    // 5. Addressed to us, EXACTLY? Every peer sees every GossipSub message, and
    // a rascal that ran its neighbours' commands would execute an operator's
    // whole session on every host at once.
    //
    // NO WILDCARD FOR A COMMAND, and the `msg.target != "*"` that used to stand
    // here widened the acceptance surface with no counterpart in the reference.
    // Go gates command handling on `msg.Target == p.node.ID().String()` at BOTH
    // sites (pkg/protocol/protocol.go:344 and :685), so one operator-signed
    // command would have run on every Rust peer and on no Go peer.
    //
    // THE REASON IS THE ORDER, NOT THE ABSENCE OF THE WILDCARD, and this comment
    // said the opposite as a measurement: "nothing in the Go tree outside its own
    // tests ever sets a target of `"*"` at all — measured by grepping pkg/,
    // controller/ and cmd/". THAT IS FALSE. The same grep finds three:
    //
    //	protocol.go:371  MsgTypePing    target "*"
    //	protocol.go:486  MsgTypeRotate  target "*"
    //	protocol.go:589  MsgTypeTopoReq target "*"
    //
    // and message.go:23-25 documents the wildcard as what a broadcast uses. The
    // conclusion still holds and the evidence was wrong: a broadcast here is
    // answered by message TYPE before this check — `"k"` twenty lines up, and
    // every non-`"c"` type at the arm between — which is a statement about where
    // the arms sit, not about what Go sends. Review D-I7, 2026-12-07.
    //
    // AND THAT ORDER IS PINNED NOW, by
    // `a_rotation_notice_addressed_to_the_wildcard_still_rotates_because_go_sends_it_that_way`.
    // Every rotation test addressed its notice to THIS peer, so the one shape Go
    // actually sends was the one shape nothing drove. Measured while planting the
    // defect: moving the `"k"` arm below this gate does not reach it at all — the
    // non-`"c"` arm answers `Ignored` first and FOUR tests fail — so the review's
    // own account of the consequence was wrong too. What was unpinned was the
    // wildcard, not the ordering.
    if msg.target != ctx.me {
        return Gate::Verdict(Handled::NotForUs);
    }

    // 6 and 7. Signed by the operator, fresh, and new — in that order, and the
    // id is recorded only after the signature verifies.
    if command_verify::verify(&ctx.operator, seen, &wire::signable(&msg), now).is_err() {
        return Gate::Verdict(Handled::Refused);
    }

    // 8. Accepted. NOTHING HAS RUN YET — the caller decides where execution
    // happens, and `main` deliberately puts it off the swarm's task.
    Gate::Command(msg)
}

/// Run one command and produce the operator-facing text, plus the shutdown it
/// asks for once that text has been sent.
fn run(ctx: &Context, msg: &Message) -> (String, Option<exec::Shutdown>) {
    let text = String::from_utf8_lossy(&msg.payload);
    let (name, args) = match text.trim().split_once(char::is_whitespace) {
        Some((n, a)) => (n, a.trim()),
        None => (text.trim(), ""),
    };
    // The session key is the SOURCE peer, which is what makes `cd` and relative
    // paths per-operator rather than per-process. Go keys its session table the
    // same way (`pkg/command/sessioncwd.go` reads "source_peer").
    let session = if msg.source.is_empty() {
        commands::LOCAL_SESSION
    } else {
        &msg.source
    };

    match commands::dispatch(&ctx.config, session, name, args) {
        commands::Reply::Ok(out) => (out, None),
        // THE HANDLER'S ERROR TEXT, BEHIND THE WIRE PREFIX A GO PEER ADDS.
        // `pkg/command/handler.go:115` sends ErrorReplyPrefix+err.Error() for
        // every command whose handler failed, and nine places in the
        // controller branch on `strings.HasPrefix(resp, "error:")` — so
        // without it a Rust peer's FAILURES are read as DATA. Measured live on
        // mesh A 2026-12-08 against a Go peer in the same session; see
        // refusal::ERROR_REPLY_PREFIX. It is added HERE and not in
        // `commands::dispatch`, because Go's Execute returns the bare text and
        // `thin-vectors.json`'s err_text rows are that bare text.
        commands::Reply::Err(e) => (format!("{}{e}", refusal::ERROR_REPLY_PREFIX), None),
        // `kill` and `purge`: the text now, the ending afterwards.
        commands::Reply::OkThenShutdown(out, what) => (out, Some(what)),
        // Not carried here: either a capability this build does not have, or a
        // name this core has never heard of.
        commands::Reply::NotMine => (
            {
                // THE TWO FACTS MEET IN EXACTLY ONE PLACE, and it is this one.
                // `commands::carries` says the dispatch claims a name;
                // `Reply::NotMine` says it did not. A name for which both are
                // true means a carried command fell through to the refusal
                // path — the shape of the Critical that escaped review on
                // 2026-11-28, where `tunnel` was both carried and carried a
                // not-carried vector. The reviewer proposed this line on
                // 2026-11-30 against my own ruling that the surrounding guard
                // pair was sufficient; D-I4 and D-I6 showed it was not, and the
                // ruling's closing sentence was withdrawn rather than the
                // scope decision.
                //
                // A debug_assert and not a refusal: in a release implant the
                // honest thing is still to answer, and the operator gets the
                // capability refusal rather than a panic on a live host.
                debug_assert!(
                    !commands::carries(name),
                    "{name:?} is carried by the dispatch and still reached the refusal path, so \
                     a peer would be told this core does not have a command it answers"
                );
                match refusal::dispatch_unclaimed(name, &ctx.config) {
                    // THE SAME WIRE PREFIX: a capability refusal is an ERROR on
                    // the Go side (capStub::Execute returns capRefusal), so
                    // what reaches the operator there is
                    // `error: capability-unavailable: …`. The refusal TEXT is
                    // byte-identical and pinned by the vectors; the prefix is
                    // the envelope the vectors do not cover, and this core was
                    // omitting it.
                    Unclaimed::Refused(text) => {
                        format!("{}{text}", refusal::ERROR_REPLY_PREFIX)
                    }
                    // THE ONE PLACE "unknown command" IS THE HONEST ANSWER — and
                    // it has to say more than that, because a Go peer does not
                    // answer it at all.
                    //
                    // `pkg/command/executor.go` ends with
                    // `return e.fallback.Execute(ctx, payload)`, and the fallback is
                    // `NewShellCommand()`. That is pinned Go behaviour, not an
                    // accident: `executor_test.go` asserts
                    // `echo 'hello world' | wc -w` returns "2" and that `$HOME`
                    // expands. And it is an everyday path — `controller/repl.go`
                    // sends the raw input line to the selected peer for anything the
                    // REPL does not claim. So `cat /etc/hosts`, `id`, `uname -a` and
                    // any pipeline work on a Go peer and used to answer
                    // `unknown command: cat` here, with no hint that `run` exists.
                    // Half an operator's muscle memory stopped working and the reply
                    // did not say why. Found by review 2026-11-30.
                    //
                    // THE SHELL IS DELIBERATELY NOT ADDED. An implicit `/bin/sh` on
                    // every typo is a process-creation event on an EDR-watched host,
                    // and this core declining to spawn one is defensible. What is
                    // not defensible is a refusal that reads as "never heard of it"
                    // when the way out is one word away — the spec's anti-goal is a
                    // SILENT `unknown command`, and this reply was silent about the
                    // remedy. The divergence is in `commands.rs`'s own
                    // "where this port does NOT match Go" section now, where it
                    // belonged from the start.
                    Unclaimed::Unknown => unknown_command_reply(name),
                }
            },
            None,
        ),
    }
}

/// What this core answers for a name it has never heard of.
///
/// IT HAS TO SAY MORE THAN "unknown command", because a Go peer does not answer
/// that at all. `pkg/command/executor.go` ends with
/// `return e.fallback.Execute(ctx, payload)` and the fallback is
/// `NewShellCommand()` — pinned Go behaviour, not an accident:
/// `executor_test.go` asserts that `echo 'hello world' | wc -w` returns `"2"`
/// and that `$HOME` expands. And it is an everyday path, because
/// `controller/repl.go` sends the raw input line to the selected peer for
/// anything the REPL does not claim. So `cat /etc/hosts`, `id`, `uname -a` and
/// any pipeline work on a Go peer, and this core used to answer
/// `unknown command: cat` with no hint that `run` exists. Half an operator's
/// muscle memory stopped working and the reply did not say why. Found by review
/// 2026-11-30.
///
/// THE SHELL IS DELIBERATELY NOT ADDED. An implicit `/bin/sh` on every typo is a
/// process-creation event on an EDR-watched host, and declining to spawn one is
/// defensible. A refusal that reads as "never heard of it" when the way out is
/// one word away is not: the spec's anti-goal is a SILENT `unknown command`,
/// and this was silent about the remedy.
///
/// AN EMPTY PAYLOAD ANSWERS NOTHING, as `pkg/command/executor.go` does. It used
/// to answer the literal `"unknown command: "` with a dangling colon, which
/// reads as a bug in the console rather than as nothing to do.
pub fn unknown_command_reply(name: &str) -> String {
    if name.is_empty() {
        return String::new();
    }
    format!(
        "unknown command: {name} — this core has no implicit shell; use `run {name} …` to run it"
    )
}

/// Build and seal the response.
/// Read the mesh keys, ignoring poison.
///
/// A POISONED LOCK IS NOT A REASON TO GO SILENT. The only writer is the rotation
/// path, so poison means some other thread panicked while holding the lock —
/// and refusing to open messages ever again would turn one panic into a lost
/// host, which is the outcome this whole module is organised to avoid.
fn keys_read(ctx: &Context) -> std::sync::RwLockReadGuard<'_, RotatingEnvelope> {
    ctx.keys.read().unwrap_or_else(|e| e.into_inner())
}

/// Apply an operator-signed, PSK-sealed rotation notice.
///
/// THE SIGNATURE IS CHECKED WITHOUT TOUCHING THE REPLAY LEDGER, because Go's
/// `handleRotation` does exactly that (`msg.VerifySignature()`,
/// protocol.go:516) and the idempotence a re-broadcast needs comes from
/// `is_current` instead. Recording a notice as a seen nonce would make the
/// SECOND copy of a legitimate broadcast look like a replay — and a broadcast is
/// re-sent by design.
fn apply_rotation(ctx: &Context, msg: &Message, now: UnixInstant) -> Handled {
    if !command_verify::signature_valid(&ctx.operator, &wire::signable(msg)) {
        return Handled::NotOurs("the rotation notice is not signed by the operator");
    }
    let Ok(blob) = base64::engine::general_purpose::STANDARD.decode(&msg.payload) else {
        return Handled::NotOurs("the rotation notice's payload is not base64");
    };

    let mut keys = ctx.keys.write().unwrap_or_else(|e| e.into_inner());
    // OWNED CANDIDATES, because `notice_keys` borrows the guard and `rotate`
    // needs it mutably a few lines down.
    let candidates: Vec<String> = keys.notice_keys().into_iter().map(str::to_owned).collect();
    let refs: Vec<&str> = candidates.iter().map(String::as_str).collect();
    let Ok(notice) = envelope::open_rotation_with_keys(&refs, &blob, now.unix_secs()) else {
        return Handled::NotOurs("the rotation notice did not open under either key");
    };
    if keys.is_current(&notice.new_psk) {
        // Already on this key. Without this, every re-broadcast would push the
        // working key into the previous slot and eventually retire the only one
        // that opens anything.
        return Handled::Ignored;
    }
    if !keys.rotate(
        &notice.new_psk,
        notice.issued_at_unix,
        i64::from(notice.grace_seconds),
    ) {
        return Handled::NotOurs("the rotation notice named a key this core cannot use");
    }
    Handled::Rotated {
        from: msg.source.clone(),
        grace_seconds: i64::from(notice.grace_seconds),
    }
}

fn seal_reply(
    ctx: &Context,
    env: &RotatingEnvelope,
    cmd: &Message,
    payload: &str,
    now: UnixInstant,
) -> Option<Vec<u8>> {
    let reply = Message {
        msg_type: "r".into(),
        // A fresh id, derived rather than random: this core has no rand beyond
        // the OS source, and an id has to be unique per reply only.
        id: reply_id(ctx, cmd, now),
        // The command this answers. Go sets it (SendResponseWithCmdID) and the
        // console matches on it; without it an operator driving three peers
        // cannot tell which answer belongs to which question.
        cmd_id: cmd.id.clone(),
        source: ctx.me.clone(),
        target: cmd.source.clone(),
        payload: payload.as_bytes().to_vec(),
        timestamp: now.unix_secs(),
        ttl: 10,
        visited: vec![ctx.me.clone()],
        // NOT SIGNED. Only commands are: a rascal holds no operator private
        // key, a signature it could produce would prove nothing, and inventing
        // one would mean an implant carrying a signing key.
        signature: String::new(),
    };
    let bytes = wire::marshal(&reply).ok()?;
    // PADDED BEFORE SEALING, because the receiver unpads after opening — and it
    // does so unconditionally on a mesh with a key. An unpadded reply is read as
    // a frame whose first four bytes are a length, so a Go peer either drops it
    // or hands its own parser four bytes of message header as a size. Both
    // directions or neither.
    let framed = shaper::pad(&bytes)?;
    env.seal(&framed).ok()
}

/// An id for a reply: the first sixteen hex characters of a digest over this
/// peer, the command's id and the second it was answered in.
///
/// Derived rather than random because it needs to be unique, not
/// unpredictable — and because a core that reached for the OS entropy source
/// once per reply would be making a syscall per message for a correlation
/// token.
fn reply_id(ctx: &Context, cmd: &Message, now: UnixInstant) -> String {
    // SHA-256, NOT THE KEY DERIVATION. This called `keyderiv::id_hex`, which
    // runs argon2id at 32 MiB over its first argument — and that argument is a
    // DIFFERENT string per reply (`me|cmd_id|secs`), so the master-key cache
    // that makes `keyderiv` cheap never hit once. Every answered command paid a
    // full password hash and left behind a cache entry that is never evicted, so
    // the map grew without bound in the number of commands ever answered.
    //
    // MEASURED on darwin/arm64: 45.1 ms per reply in release, 665 ms in debug,
    // and 17 µs when the exact string happened to be cached already — which is
    // the proof that the cache was missing every time rather than the cost being
    // inherent. With four command workers that is up to four 32 MiB scratch
    // allocations at once, on a host whose EDR watches for exactly that shape.
    //
    // AN ID NEEDS UNIQUENESS, NOT UNPREDICTABILITY, and the inputs settle it:
    // `me` is this peer's public id, `cmd.id` is the operator's own command id
    // and `secs` is the timestamp — all three are already on the wire, so a key
    // derivation over them hid nothing from anybody. The reference does not
    // derive at all: Go's `generateID` is
    // `time.Now().Format("20060102150405") + randStr(6)`
    // (pkg/protocol/message.go:122).
    //
    // COLLISION BEHAVIOUR IS UNCHANGED, which is worth saying because it is the
    // one property a reader might fear losing: argon2id over the same input gave
    // the same output too, so two replies to one command inside one second
    // collided before this and collide after it. Narrowing that would mean
    // following Go into a random suffix, which is its own decision.
    //
    // The label is kept as a domain-separating prefix so this hash cannot
    // collide with some other id derived from the same three fields.
    let mut h = Sha256::new();
    h.update(b"reply-id\0");
    h.update(ctx.me.as_bytes());
    h.update(b"|");
    h.update(cmd.id.as_bytes());
    h.update(b"|");
    h.update(now.unix_secs().to_string().as_bytes());
    hex::encode(h.finalize())[..16].to_string()
}
