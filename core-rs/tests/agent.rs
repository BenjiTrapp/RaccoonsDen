// The agent loop: from a sealed message on the wire to a sealed reply.
//
// This is where Tasks 6, 11, 12, 17, 20 and 21a meet, and the ORDER is the
// contract:
//
//     open the envelope -> verify the signature -> check the replay guard
//                       -> dispatch -> seal the reply
//
// Every step before `dispatch` is a gate, and a test here for each: an order
// that looks the same in a log can be wrong in a way only an attacker notices.
// Two of Go's own findings live in this area — `pkg/protocol` de-duplicates
// BEFORE it verifies, and its guard measures the TTL from receipt while
// freshness is measured from the timestamp — and this port reproduces NEITHER.

use core_rs::agent::{self, Handled};
use core_rs::command_verify::{OperatorKey, SeenNonces, UnixInstant};
use core_rs::corecfg::Config;
use core_rs::envelope::Envelope;
use core_rs::shaper;
use core_rs::wire::{self, Message};

use ed25519_dalek::{Signer, SigningKey};

const PSK: &str = "correct horse battery staple";

/// The operator's keypair. A test keypair, in a test file: the real one never
/// leaves the operator's machine.
fn operator() -> (SigningKey, OperatorKey) {
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let pub_b64 = base64_std(sk.verifying_key().as_bytes());
    let key = OperatorKey::from_b64(&pub_b64).expect("a valid operator key");
    (sk, key)
}

fn base64_std(b: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(b)
}

fn cfg() -> Config {
    Config {
        profile: "minimal".into(),
        caps: "core".into(),
        build_id: "a1b2c3d4e5f6".into(),
        canary_tokens_b64: String::new(),
        module_table_b64: String::new(),
        module_source: String::new(),
        deployment_salt: String::new(),
        public_key_b64: base64_std(operator().0.verifying_key().as_bytes()),
        argv0: String::new(),
        identify_agent: "rd/test".into(),
        variant_index: 0,
        variant_checksum: String::new(),
    }
}

/// A command message, signed by the operator unless `sign` is false.
fn command(id: &str, target: &str, payload: &str, now: i64, sign: bool) -> Message {
    let mut m = Message {
        msg_type: "c".into(),
        id: id.into(),
        cmd_id: String::new(),
        source: "12D3KooWOperator".into(),
        target: target.into(),
        payload: payload.as_bytes().to_vec(),
        timestamp: now,
        ttl: 10,
        visited: vec!["12D3KooWOperator".into()],
        signature: String::new(),
    };
    if sign {
        let (sk, _) = operator();
        let sig = sk.sign(&core_rs::command_verify::signable_bytes(&wire::signable(
            &m,
        )));
        m.signature = base64_std(&sig.to_bytes());
    }
    m
}

/// Seal a message the way a peer puts it on the mesh: marshal, PAD, seal.
///
/// The padding is not optional and these helpers used to skip it. That is the
/// defect this branch shipped to the lab: every test here passed against frames
/// no Go peer produces, and the core connected to a real mesh and understood
/// nothing. `core-rs/src/shaper.rs` has the long version.
fn sealed(m: &Message) -> Vec<u8> {
    let env = Envelope::new(PSK).expect("envelope");
    let framed = shaper::pad(&wire::marshal(m).expect("marshalling")).expect("entropy");
    env.seal(&framed).expect("sealing")
}

/// This peer's own id, as the target of a command.
const ME: &str = "12D3KooWThisPeer";

fn handle(blob: &[u8], seen: &mut SeenNonces, now: i64) -> Handled {
    let (_, key) = operator();
    agent::handle_message(
        &agent::Context {
            me: ME.into(),
            keys: std::sync::RwLock::new(
                core_rs::envelope::RotatingEnvelope::new(PSK).expect("a non-empty psk"),
            ),
            config: cfg(),
            operator: key,
        },
        seen,
        blob,
        UnixInstant::new(now, 0).expect("a valid instant"),
    )
}

/// A reply, opened and decoded the way the operator's console would: open the
/// envelope, unpad the frame, parse the message. ONE copy of that order, because
/// three copies of it is how a layer gets dropped from one of them.
fn open_reply(h: &Handled) -> Message {
    let blob = match h {
        Handled::Reply { blob, .. } => blob,
        other => panic!("expected a reply, got {other:?}"),
    };
    let env = Envelope::new(PSK).expect("envelope");
    let raw = env
        .open(blob)
        .expect("the reply is sealed under the mesh key");
    assert!(
        !shaper::is_cover(&raw),
        "the reply was marked as cover traffic, which a receiver drops unparsed"
    );
    let body =
        shaper::unpad(&raw).expect("the reply is a padded frame, like every frame on a mesh");
    wire::unmarshal(body).expect("the reply decodes")
}

/// The reply's payload, opened and decoded the way the operator's console would.
fn reply_payload(h: &Handled) -> String {
    let m = open_reply(h);
    assert_eq!(m.msg_type, "r", "a reply is a response message");
    String::from_utf8_lossy(&m.payload).into_owned()
}

#[test]
fn a_signed_command_for_this_peer_is_answered_with_a_sealed_reply() {
    let mut seen = SeenNonces::new();
    let now = 1_763_000_000;
    let h = handle(
        &sealed(&command("cmd-1", ME, "info", now, true)),
        &mut seen,
        now,
    );
    let out = reply_payload(&h);
    assert!(
        out.contains("Profile:   minimal"),
        "the reply is not info's output: {out:?}"
    );
}

#[test]
fn the_reply_carries_the_commands_id_so_the_operator_can_correlate_it() {
    // Go sets CmdID on a response (SendResponseWithCmdID) and the console
    // matches it. Without it an operator driving three peers cannot tell which
    // answer belongs to which question.
    let mut seen = SeenNonces::new();
    let now = 1_763_000_000;
    let h = handle(
        &sealed(&command("cmd-42", ME, "pwd", now, true)),
        &mut seen,
        now,
    );
    let m = open_reply(&h);
    assert_eq!(
        m.cmd_id, "cmd-42",
        "the reply does not name the command it answers"
    );
    assert_eq!(
        m.target, "12D3KooWOperator",
        "a reply goes back to whoever asked"
    );
    assert_eq!(m.source, ME, "and says who answered");
}

#[test]
fn the_reply_is_not_signed_because_only_commands_are() {
    // A rascal holds no operator private key; a signature it could produce
    // would prove nothing and inventing one would be a key an implant carries.
    let mut seen = SeenNonces::new();
    let now = 1_763_000_000;
    let h = handle(
        &sealed(&command("cmd-2", ME, "pwd", now, true)),
        &mut seen,
        now,
    );
    let m = open_reply(&h);
    assert!(
        m.signature.is_empty(),
        "the reply carries a signature {:?}; only commands are signed",
        m.signature
    );
}

#[test]
fn an_unsigned_command_is_not_dispatched_and_gets_no_answer() {
    // No answer at all, not a refusal: a reply would tell an unauthenticated
    // sender that this peer exists, is on their PSK, and is listening.
    let mut seen = SeenNonces::new();
    let now = 1_763_000_000;
    let h = handle(
        &sealed(&command("cmd-3", ME, "info", now, false)),
        &mut seen,
        now,
    );
    assert!(
        matches!(h, Handled::Refused),
        "an unsigned command gave {h:?}; it must be refused in silence"
    );
}

#[test]
fn a_command_signed_by_another_key_is_refused() {
    let mut seen = SeenNonces::new();
    let now = 1_763_000_000;
    let mut m = command("cmd-4", ME, "info", now, false);
    let other = SigningKey::from_bytes(&[9u8; 32]);
    let sig = other.sign(&core_rs::command_verify::signable_bytes(&wire::signable(
        &m,
    )));
    m.signature = base64_std(&sig.to_bytes());

    assert!(
        matches!(handle(&sealed(&m), &mut seen, now), Handled::Refused),
        "a command signed by a key this build does not trust was accepted"
    );
}

#[test]
fn a_replayed_command_is_refused_and_the_dispatch_never_runs_a_second_time() {
    // THE ORDER TEST, and the first version of it did not work: it replayed
    // `cd <dir>` and asserted the second answer was a refusal. Moving the
    // dispatch BEFORE the verification left that green, because running `cd`
    // into the same directory twice changes nothing — the side effect was
    // idempotent, so the extra run was invisible.
    //
    // This version makes the second run observable. The session's directory is
    // moved AFTER the first run, so a replayed `cd` that reached the dispatch
    // would move it back. The guard has to be consulted first, or a replayed
    // `purge` or `morph` has already happened by the time it is reported.
    let mut seen = SeenNonces::new();
    let now = 1_763_000_000;
    let first_dir = std::env::temp_dir().join("rd-agent-replay-a");
    let second_dir = std::env::temp_dir().join("rd-agent-replay-b");
    std::fs::create_dir_all(&first_dir).expect("scratch dir a");
    std::fs::create_dir_all(&second_dir).expect("scratch dir b");

    // The session is keyed by the command's SOURCE peer, so the test has to
    // speak for the same one.
    const OPERATOR: &str = "12D3KooWOperator";
    let blob = sealed(&command(
        "cmd-replay",
        ME,
        &format!("cd {}", first_dir.to_string_lossy()),
        now,
        true,
    ));

    assert!(
        matches!(handle(&blob, &mut seen, now), Handled::Reply { .. }),
        "the first run must be answered"
    );
    let after_first = match core_rs::commands::dispatch(&cfg(), OPERATOR, "pwd", "") {
        core_rs::commands::Reply::Ok(s) => s,
        other => panic!("pwd: {other:?}"),
    };
    assert_eq!(
        after_first,
        first_dir.to_string_lossy(),
        "the first run did not move the session's directory, so this test cannot see the second"
    );

    // Move the session elsewhere, then replay the identical bytes.
    match core_rs::commands::dispatch(&cfg(), OPERATOR, "cd", &second_dir.to_string_lossy()) {
        core_rs::commands::Reply::Ok(_) => {}
        other => panic!("moving the session: {other:?}"),
    }

    let second = handle(&blob, &mut seen, now);
    assert!(
        matches!(second, Handled::Refused),
        "the same bytes were accepted twice: {second:?}"
    );
    let after_replay = match core_rs::commands::dispatch(&cfg(), OPERATOR, "pwd", "") {
        core_rs::commands::Reply::Ok(s) => s,
        other => panic!("pwd: {other:?}"),
    };
    assert_eq!(
        after_replay,
        second_dir.to_string_lossy(),
        "the replayed command REACHED THE DISPATCH: it moved the session's directory back to \
         {first_dir:?} before the replay guard refused it. A replayed destructive command would \
         have run too"
    );

    core_rs::commands::forget_session(OPERATOR);
    let _ = std::fs::remove_dir(&first_dir);
    let _ = std::fs::remove_dir(&second_dir);
}

#[test]
fn a_stale_command_is_refused_without_its_signature_being_looked_at() {
    // Freshness is checked before the signature, which is free and touches
    // nothing. A genuinely signed command from last week must not run.
    let mut seen = SeenNonces::new();
    let now = 1_763_000_000;
    let long_ago = now - 86_400;
    let h = handle(
        &sealed(&command("cmd-old", ME, "info", long_ago, true)),
        &mut seen,
        now,
    );
    assert!(
        matches!(h, Handled::Refused),
        "a day-old command was accepted: {h:?}"
    );
}

#[test]
fn a_message_that_is_not_sealed_under_this_psk_is_ignored() {
    // The envelope is the outermost gate. A message sealed under a different
    // key is not ours, and the PSK-correctness oracle rule applies: one answer,
    // and in this case no answer at all.
    let mut seen = SeenNonces::new();
    let now = 1_763_000_000;
    let other = Envelope::new("a different mesh").expect("envelope");
    let blob = other
        .seal(&wire::marshal(&command("cmd-5", ME, "info", now, true)).unwrap())
        .expect("sealing");

    assert!(
        matches!(handle(&blob, &mut seen, now), Handled::NotOurs(_)),
        "a message sealed under another key was processed"
    );
}

#[test]
fn a_command_for_another_peer_is_not_executed_here() {
    // Every peer on the mesh sees every GossipSub message. A rascal that ran
    // commands addressed to its neighbours would execute an operator's whole
    // session on every host at once.
    let mut seen = SeenNonces::new();
    let now = 1_763_000_000;
    let h = handle(
        &sealed(&command("cmd-6", "12D3KooWSomebodyElse", "info", now, true)),
        &mut seen,
        now,
    );
    assert!(
        matches!(h, Handled::NotForUs),
        "a command addressed to another peer was handled here: {h:?}"
    );
}

/// A COMMAND ADDRESSED TO `"*"` IS NOT FOR US, which is the reference's rule.
///
/// THIS TEST ASSERTED THE OPPOSITE and gave a reason: "Target `*` is how Go
/// addresses every peer, and an operator asking the whole mesh for `info`
/// expects every peer to answer." Measured instead of believed: Go gates command
/// handling on `msg.Target == p.node.ID().String()` at both sites
/// (pkg/protocol/protocol.go:344 and :685), so a COMMAND addressed to the
/// wildcard is not for us.
///
/// THE SECOND HALF OF THAT REASON WAS FALSE, and it was stated as a measurement:
/// "a grep of pkg/, controller/ and cmd/ outside tests finds NO target of `"*"`
/// anywhere — the wildcard is not part of this protocol at all". The same grep
/// finds ping (protocol.go:371), ROTATE (:486) and the topology request (:589),
/// and message.go:23-25 documents the wildcard as what a broadcast uses. The
/// wildcard IS part of this protocol; what it is not part of is the COMMAND
/// path, because a broadcast is answered by message TYPE before this check.
/// Corrected 2026-12-07, review D-I7, together with the same sentence in
/// `src/agent.rs` — and the rotate half now has its own test below.
///
/// What the old behaviour meant: one operator-signed command would run on every
/// Rust peer in the mesh and on no Go peer, so the new core's acceptance surface
/// was wider than the reference's for no recorded reason.
#[test]
fn a_command_addressed_to_the_wildcard_is_not_for_us() {
    let mut seen = SeenNonces::new();
    let now = 1_763_000_000;
    let h = handle(
        &sealed(&command("cmd-7", "*", "pwd", now, true)),
        &mut seen,
        now,
    );
    assert!(
        matches!(h, Handled::NotForUs),
        "a command addressed to \"*\" was handled as {h:?}; Go requires an exact target \
         match and nothing in the Go tree ever sends this"
    );
}

#[test]
fn a_command_this_core_does_not_carry_comes_back_as_the_refusal_text() {
    // NOT an error, and not silence: the operator typed a real command and must
    // be told which capability is missing and that --via exists. This is Task
    // 17's text, travelling the path it was written for.
    let mut seen = SeenNonces::new();
    let now = 1_763_000_000;
    let h = handle(
        &sealed(&command("cmd-8", ME, "spray 10.0.0.0/24", now, true)),
        &mut seen,
        now,
    );
    let out = reply_payload(&h);
    // THE WIRE PREFIX FIRST, THEN THE REFUSAL. A Go peer answers a failed
    // command with `error: ` + the text (pkg/command/handler.go:115) and a
    // capability refusal is an error there, so `error: capability-unavailable:`
    // is what an operator actually receives. This core omitted the prefix until
    // 2026-12-08 and nine `HasPrefix(resp, "error:")` branches in the
    // controller read its failures as data; measured live on mesh A against a
    // Go peer in the same session.
    assert!(
        out.starts_with(core_rs::refusal::ERROR_REPLY_PREFIX),
        "a failed command's reply does not carry the wire error prefix a Go peer adds, so the \
         controller reads it as a successful result: {out:?}"
    );
    assert!(
        out.starts_with("error: capability-unavailable:"),
        "a Tier B command did not come back as a capability refusal: {out:?}"
    );
    assert!(
        out.contains("\"recon\""),
        "the refusal does not name the capability: {out:?}"
    );
    assert!(
        out.contains("(--via)"),
        "the refusal does not name the way out: {out:?}"
    );
    assert!(
        out.contains("profile=minimal build=a1b2c3d4e5f6"),
        "the refusal does not carry this build's stamps: {out:?}"
    );
}

// THE WIRE ERROR PREFIX, AGAINST THE GO SIDE'S OWN CONSTANT.
//
// WHAT WAS WRONG. `pkg/command/handler.go` replies with
// `ErrorReplyPrefix + err.Error()` for every command whose handler returned an
// error, and a capability refusal is an error there (`capRefusal`). This core
// sent the bare text. MEASURED LIVE on mesh A 2026-12-08, `fld-a-rust`,
// `fld-a-r1` and `fld-a-min` in one controller session:
//
//     go   retime    error: retime unavailable: this rascal has no HTTPS-polling …
//     rust retime           retime unavailable: this rascal has no HTTPS-polling …
//     go   harvest   error: capability-unavailable: not-baked-no-source: "harvest" …
//     rust bof-list         capability-unavailable: not-baked-no-source: "bof-list" …
//
// It is not cosmetic: controller/graph.go:1007, :1122, :1338 and :1652,
// adapi.go:415, intercept.go:78 and :248, logexplorer.go:518 and
// engagement.go:277 all branch on `strings.HasPrefix(resp, "error:")`, so a
// Rust peer's FAILURES were read as DATA.
//
// THE CONSTANT COMES FROM THE FILE, not from this crate: the Go emitter now
// carries `error_reply_prefix` in refusal-vectors.json, so a change on either
// side fails here rather than drifting.
//
// BOTH POLARITIES ARE CHECKED, because the prefix on a SUCCESS would be the
// opposite defect: the controller would then read every successful reply as a
// failure, which is louder but just as wrong.
#[test]
fn a_failed_command_carries_the_wire_error_prefix_and_a_successful_one_does_not() {
    let raw = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/refusal-vectors.json"
    ))
    .expect("reading refusal-vectors.json");
    let v: serde_json::Value = serde_json::from_str(&raw).expect("parsing refusal-vectors.json");
    let want = v["constants"]["error_reply_prefix"]
        .as_str()
        .expect("refusal-vectors.json carries no error_reply_prefix constant");
    assert_eq!(
        want,
        core_rs::refusal::ERROR_REPLY_PREFIX,
        "this crate's ERROR_REPLY_PREFIX and the Go side's differ, so one of the two cores \
         marks its failures differently from the other"
    );

    let now = 1_763_000_000;

    // A REFUSAL: an error on the Go side, so prefixed there.
    let mut seen = SeenNonces::new();
    let refused = reply_payload(&handle(
        &sealed(&command("cmd-pfx-1", ME, "spray 10.0.0.0/24", now, true)),
        &mut seen,
        now,
    ));
    assert!(
        refused.starts_with(want),
        "a capability refusal does not carry {want:?}: {refused:?}"
    );

    // A HANDLER ERROR: `cd` into a path that does not exist.
    let mut seen = SeenNonces::new();
    let errored = reply_payload(&handle(
        &sealed(&command(
            "cmd-pfx-2",
            ME,
            "cd /nonexistent-rd-probe-dir",
            now,
            true,
        )),
        &mut seen,
        now,
    ));
    assert!(
        errored.starts_with(want),
        "a failed `cd` does not carry {want:?}, so the controller reads the failure as a \
         successful result: {errored:?}"
    );
    // AND NOT TWICE. The prefix belongs to the agent layer; `commands::dispatch`
    // returns the bare text, which is what thin-vectors.json's err_text rows
    // are. A second copy would mean it had leaked a layer down.
    assert!(
        !errored[want.len()..].starts_with(want),
        "the error prefix is doubled: {errored:?}"
    );

    // A SUCCESS: no prefix, or every reply reads as a failure.
    let mut seen = SeenNonces::new();
    let ok = reply_payload(&handle(
        &sealed(&command("cmd-pfx-3", ME, "pwd", now, true)),
        &mut seen,
        now,
    ));
    assert!(
        !ok.starts_with(want),
        "a SUCCESSFUL reply carries the error prefix, so the controller reads every result as \
         a failure: {ok:?}"
    );
}

// EVERY CARRIED COMMAND, THROUGH THE REAL PATH, ANSWERED RATHER THAN REFUSED.
//
// THE DRIVER THE debug_assert NEEDED. Review D-I4/D-I6 (2026-11-30) and the
// reviewer's accepted one-line fix put
// `debug_assert!(!commands::carries(name))` in agent::run's `Reply::NotMine`
// arm, the one place the two facts meet. MEASURED while falsifying it: with
// `ls` planted to fall through to NotMine, tests/agent.rs stayed GREEN — no
// test drove `run` with a carried name at all, so the assert could not fire and
// was itself a guard that could not fail. This is its driver.
//
// WHAT IT CHECKS, AND WHY NOT THE OUTPUT. Each carried command gets whatever
// arguments make it harmless here (`ls .`, `peek` of a path that does not
// exist, `hash` of nothing); the answers differ per command and several depend
// on the host. What must hold for ALL of them is that the reply is NOT a
// capability refusal and NOT an unknown-command line — i.e. the dispatch
// claimed the name. In a debug build the assert fires first and names the
// command; in a release build this assertion is what catches it.
//
// THE DESTRUCTIVE PAIR IS EXCLUDED BY NAME: `kill` and `purge` end the process,
// and `purge` deletes the running image. They return OkThenShutdown rather than
// NotMine, so the arm under test is not theirs, and driving them here would end
// the test binary. Named rather than filtered by tier, so a third name cannot
// join the exclusion by accident.
#[test]
fn every_carried_command_is_answered_rather_than_refused() {
    const ENDS_THE_PROCESS: [&str; 2] = ["kill", "purge"];
    // Arguments chosen so each command has nothing to damage. A command with no
    // entry runs bare, which is the usage-line case for most of them.
    let args: std::collections::BTreeMap<&str, &str> = [
        ("ls", "."),
        ("lsjson", "."),
        ("cd", "."),
        ("peek", "/nonexistent-rd-probe"),
        ("hash", "/nonexistent-rd-probe"),
        ("download", "/nonexistent-rd-probe"),
        ("upload", "/nonexistent-rd-probe AAAA"),
        ("mkdir", ""),
        ("run", ""),
        ("scan", ""),
        ("retime", ""),
        ("reident", ""),
        ("morph", ""),
        ("gatekeeper", ""),
        ("persist", ""),
        ("tunnel", ""),
        ("info", ""),
        ("env", ""),
        ("ps", ""),
        ("pwd", ""),
    ]
    .into_iter()
    .collect();

    let mut n = 0;
    for name in core_rs::commands::carried() {
        if ENDS_THE_PROCESS.contains(name) {
            continue;
        }
        n += 1;
        let payload = match args.get(name) {
            Some(a) if !a.is_empty() => format!("{name} {a}"),
            _ => (*name).to_string(),
        };
        let mut seen = SeenNonces::new();
        let now = 1_763_000_000;
        let out = reply_payload(&handle(
            &sealed(&command("cmd-carried", ME, &payload, now, true)),
            &mut seen,
            now,
        ));
        assert!(
            !out.starts_with("capability-unavailable:"),
            "{name:?} is in commands::carried() and the agent answered it with a CAPABILITY              REFUSAL: {out:?}. A peer is being told this core does not have a command it              dispatches, which is the shape of the Critical that escaped review on 2026-11-28"
        );
        assert!(
            !out.to_lowercase().starts_with("unknown command"),
            "{name:?} is carried and the agent called it unknown: {out:?}"
        );
    }
    // AND THE LOOP RAN. A `carried()` that returned nothing would make every
    // assertion above vacuous.
    assert!(
        n >= 15,
        "only {n} carried commands were driven; the set is Tier A plus `info` and `tunnel`, so          a count this low means the loop is not seeing the dispatch"
    );
}

#[test]
fn a_name_in_no_table_is_an_unknown_command_rather_than_a_capability_claim() {
    // A controller newer than this core. It must not claim a capability gap it
    // cannot know.
    let mut seen = SeenNonces::new();
    let now = 1_763_000_000;
    let out = reply_payload(&handle(
        &sealed(&command("cmd-9", ME, "quantum-exfil", now, true)),
        &mut seen,
        now,
    ));
    assert!(
        !out.contains("capability-unavailable"),
        "an unknown name was answered with a capability refusal: {out:?}"
    );
    assert!(
        out.to_lowercase().contains("unknown command"),
        "an unknown name must say so plainly: {out:?}"
    );
}

#[test]
fn a_reply_is_sealed_under_the_mesh_key_and_not_sent_in_clear() {
    // The obvious one, stated because it is the one that would never be noticed
    // in a lab where everything works: an unsealed reply is readable by anybody
    // on the wire, and it carries a command's output.
    let mut seen = SeenNonces::new();
    let now = 1_763_000_000;
    let h = handle(
        &sealed(&command("cmd-10", ME, "pwd", now, true)),
        &mut seen,
        now,
    );
    let blob = match &h {
        Handled::Reply { blob, .. } => blob.clone(),
        other => panic!("expected a reply: {other:?}"),
    };
    assert_eq!(
        blob[0],
        core_rs::envelope::VERSION_BYTE,
        "the reply is an envelope"
    );
    // The plaintext must not be visible in the blob.
    let cwd = std::env::current_dir()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    assert!(
        !String::from_utf8_lossy(&blob).contains(&cwd),
        "the reply's plaintext is readable in the sealed bytes"
    );
    assert!(
        Envelope::new("a different mesh")
            .unwrap()
            .open(&blob)
            .is_err(),
        "the reply opens under a key that is not this mesh's"
    );
}

#[test]
fn a_garbage_blob_is_ignored_rather_than_crashing_the_peer() {
    // Anything can arrive on a public port. A panic here is a rascal that dies
    // when somebody sends it noise.
    let mut seen = SeenNonces::new();
    let now = 1_763_000_000;
    for blob in [
        vec![],
        vec![0u8],
        vec![1u8; 40],
        b"not an envelope at all".to_vec(),
        vec![0xff; 4096],
    ] {
        let h = handle(&blob, &mut seen, now);
        assert!(
            matches!(h, Handled::NotOurs(_) | Handled::Refused),
            "noise of {} bytes gave {h:?}",
            blob.len()
        );
    }
}

#[test]
fn a_response_is_not_answered_because_two_peers_would_talk_forever() {
    // FOUND BY MUTATION: removing the message-type check left the suite green,
    // because no test sent anything but a command. A peer that answered a
    // RESPONSE would reply to its neighbour's reply, which that neighbour would
    // answer in turn — two rascals filling the mesh between them, each one
    // behaving exactly as designed.
    let mut seen = SeenNonces::new();
    let now = 1_763_000_000;
    // "k" IS NOT IN THIS LIST ANY MORE, and that is S3's fix rather than a
    // weakening: a rotation notice is now APPLIED here, before the command
    // gates, exactly as Go handles MsgTypeRotate in its message-type switch. It
    // is still not ANSWERED, which is what this test is about — see
    // `a_malformed_rotation_notice_is_refused_with_a_reason` and
    // `a_signed_rotation_notice_moves_the_mesh_key` for its own verdicts.
    for ty in ["r", "p", "q", "t", "u"] {
        let mut m = command("cmd-type", ME, "info", now, true);
        m.msg_type = ty.into();
        // Re-signed, so the refusal cannot come from a signature that no longer
        // matches the changed type.
        m.signature = String::new();
        let (sk, _) = operator();
        let sig = sk.sign(&core_rs::command_verify::signable_bytes(&wire::signable(
            &m,
        )));
        m.signature = base64_std(&sig.to_bytes());

        let h = handle(&sealed(&m), &mut seen, now);
        assert!(
            matches!(h, Handled::Ignored),
            "a message of type {ty:?} was handled as {h:?}; only commands are answered here"
        );
    }
}

// ── The padding layer, at the agent's level ───────────────────────────────────
//
// THE REGRESSION TESTS FOR THE ONE DEFECT THIS BRANCH SHIPPED TO A LIVE MESH.
// Every test above seals its frames correctly now, which means none of them can
// fail the way the lab did: with a core that opened every frame and parsed none.
// These three fail if that layer is dropped again.

#[test]
fn an_unpadded_command_is_not_understood_even_though_it_opens() {
    // EXACTLY WHAT THE LIVE LAB PRODUCED. The envelope is right, the mesh key is
    // right, the message inside is a perfectly good signed command — and it is
    // not framed, so it is not a message. The old core answered this and no Go
    // peer ever sends it.
    let mut seen = SeenNonces::new();
    let now = 1_763_000_000;
    let msg = command("cmd-unpadded", ME, "info", now, true);
    let unpadded = Envelope::new(PSK)
        .unwrap()
        .seal(&wire::marshal(&msg).unwrap())
        .unwrap();

    let h = handle(&unpadded, &mut seen, now);
    assert!(
        matches!(h, Handled::NotOurs(_)),
        "an unpadded frame was accepted: {h:?}. A core that accepts both framings also \
         SENDS one of them, and the mesh only reads the other"
    );
}

#[test]
fn a_cover_frame_is_dropped_without_being_parsed_or_answered() {
    // On an idle mesh this is most of the traffic. A core that tried to unpad it
    // would read 251 random bytes as a length.
    let mut seen = SeenNonces::new();
    let now = 1_763_000_000;
    let mut frame = vec![0x5Au8; 256];
    frame[0] = core_rs::shaper::COVER_FLAG;
    frame[1..5].fill(0);
    let blob = Envelope::new(PSK).unwrap().seal(&frame).unwrap();

    let h = handle(&blob, &mut seen, now);
    assert!(
        matches!(h, Handled::Cover),
        "a cover frame came back as {h:?}; it must be recognised as cover and dropped, not \
         reported as a fault — on an idle mesh that fault is thousands of lines a minute"
    );
}

#[test]
fn the_reply_is_padded_so_a_go_peer_can_unpad_it() {
    // BOTH DIRECTIONS OR NEITHER. A core that only unpadded would read the mesh
    // and answer in a frame nobody can parse: the same silence, with the blame
    // on the other side.
    let mut seen = SeenNonces::new();
    let now = 1_763_000_000;
    let h = handle(
        &sealed(&command("cmd-pad", ME, "info", now, true)),
        &mut seen,
        now,
    );
    let blob = match &h {
        Handled::Reply { blob, .. } => blob,
        other => panic!("expected a reply: {other:?}"),
    };
    let raw = Envelope::new(PSK).unwrap().open(blob).expect("opens");

    // The plaintext must be a padded frame: a whole number of blocks while it
    // fits under the cap, and its prefix must agree with what is inside it.
    let body = core_rs::shaper::unpad(&raw).expect("the reply's plaintext is a padded frame");
    if raw.len() <= core_rs::shaper::MAX_PAD_SIZE {
        assert_eq!(
            raw.len() % core_rs::shaper::PAD_BLOCK_SIZE,
            0,
            "the reply's frame is {} bytes, which is not a whole number of {}-byte blocks",
            raw.len(),
            core_rs::shaper::PAD_BLOCK_SIZE
        );
    }
    assert!(
        raw.len() > body.len(),
        "the reply's frame is no longer than its body, so it carries no length prefix"
    );
    let m = wire::unmarshal(body).expect("and the body is the message");
    assert_eq!(m.msg_type, "r");
}

// ── The gate/execution split ─────────────────────────────────────────────────
//
// `accept` runs every gate and NOTHING ELSE; `answer` runs the command. The
// split exists because `next_event` is the swarm's poll, so a command that
// takes a while — `run` waits up to 30 s, a `scan` sweep can take minutes —
// freezes the whole node when it runs on that task. MEASURED on the live lab:
// during `run sleep 20`, a `pwd` to the same peer timed out.

#[test]
fn accept_runs_the_gates_and_not_the_command() {
    // `cd` has an observable side effect: the session's working directory. If
    // `accept` ran it, the directory would move — and then a command would have
    // run on the swarm's task, which is the whole thing this split prevents.
    let dir = tempfile::tempdir().expect("a scratch directory");
    let target = dir.path().canonicalize().expect("a real path");
    let mut seen = SeenNonces::new();
    let now = 1_763_000_000;

    let before = match core_rs::commands::dispatch(&cfg(), ME, "pwd", "") {
        core_rs::commands::Reply::Ok(p) => p,
        other => panic!("pwd: {other:?}"),
    };

    let blob = sealed(&command(
        "cmd-accept",
        ME,
        &format!("cd {}", target.to_string_lossy()),
        now,
        true,
    ));
    let accepted = accept_ok(&blob, &mut seen, now);
    assert_eq!(
        accepted.id, "cmd-accept",
        "the command's id must survive the seam"
    );
    assert_eq!(
        accepted.payload,
        b"cd "
            .iter()
            .chain(target.to_string_lossy().as_bytes())
            .copied()
            .collect::<Vec<u8>>(),
        "the payload must survive the seam as BYTES: a command's argument is not text"
    );

    let after = match core_rs::commands::dispatch(&cfg(), ME, "pwd", "") {
        core_rs::commands::Reply::Ok(p) => p,
        other => panic!("pwd: {other:?}"),
    };
    assert_eq!(
        after, before,
        "accept changed the session's working directory, so it RAN the command — on the \
         swarm's task, which is what the split exists to prevent"
    );
}

#[test]
fn answer_produces_the_same_reply_as_the_combined_path() {
    // The split must not change what an operator sees. Two runs of the same
    // command through the two paths, compared on the decoded payload — the
    // sealed bytes differ because the nonce is random.
    //
    // THE COMMAND IS A NAME NOBODY CARRIES, on purpose: its answer depends only
    // on the build's configuration. `info` was the obvious choice and was wrong
    // — it reports the SESSION'S working directory, which other tests in this
    // file change concurrently, so the comparison failed in the suite and
    // passed alone.
    let mut seen_a = SeenNonces::new();
    let mut seen_b = SeenNonces::new();
    let now = 1_763_000_000;
    let what = "no-such-command";

    let combined = reply_payload(&handle(
        &sealed(&command("cmd-x", ME, what, now, true)),
        &mut seen_a,
        now,
    ));

    let accepted = accept_ok(
        &sealed(&command("cmd-x", ME, what, now, true)),
        &mut seen_b,
        now,
    );
    let split = reply_payload(&core_rs::agent::answer(
        &ctx_for_tests(),
        &accepted,
        UnixInstant::new(now, 0).expect("a valid instant"),
    ));

    assert_eq!(
        split, combined,
        "the split path answers differently from the combined one"
    );
}

#[test]
fn the_replay_guard_is_consumed_by_accept_and_not_by_answer() {
    // STATED BECAUSE IT IS A TRADE-OFF, not an accident. The guard records on
    // ACCEPT, so a command whose execution is later dropped — the worker gone,
    // the queue closed — cannot be retried under the same id. The alternative,
    // recording after execution, would let a captured command be replayed
    // during the window a slow one is running, which is strictly worse.
    let mut seen = SeenNonces::new();
    let now = 1_763_000_000;
    let blob = sealed(&command("cmd-once", ME, "info", now, true));

    let first = core_rs::agent::accept(
        &ctx_for_tests(),
        &mut seen,
        &blob,
        UnixInstant::new(now, 0).unwrap(),
    );
    assert!(first.is_ok(), "the first arrival is accepted");

    let second = core_rs::agent::accept(
        &ctx_for_tests(),
        &mut seen,
        &blob,
        UnixInstant::new(now, 0).unwrap(),
    );
    assert!(
        matches!(second, Err(Handled::Refused)),
        "a replay was accepted a second time: {second:?}. The guard must bite in accept, \
         because execution happens elsewhere and may never happen at all"
    );
}

/// The context the split tests share.
fn ctx_for_tests() -> core_rs::agent::Context {
    let (_, key) = operator();
    core_rs::agent::Context {
        me: ME.into(),
        keys: std::sync::RwLock::new(
            core_rs::envelope::RotatingEnvelope::new(PSK).expect("a non-empty psk"),
        ),
        config: cfg(),
        operator: key,
    }
}

fn accept_ok(blob: &[u8], seen: &mut SeenNonces, now: i64) -> core_rs::agent::Accepted {
    match core_rs::agent::accept(
        &ctx_for_tests(),
        seen,
        blob,
        UnixInstant::new(now, 0).expect("a valid instant"),
    ) {
        Ok(c) => c,
        Err(v) => panic!("expected an accepted command, got {v:?}"),
    }
}

/// A rotation notice that does not open is REFUSED WITH A REASON, not ignored.
///
/// The distinction matters because the two look alike from outside and mean
/// opposite things: `Ignored` is "not my business", and this is "addressed to me
/// and I could not use it". Go's handleRotation logs each refusal separately for
/// the same reason (protocol.go:518,530).
#[test]
fn a_malformed_rotation_notice_is_refused_with_a_reason() {
    let mut seen = SeenNonces::new();
    let now = 1_763_000_000;
    let mut m = command("cmd-rot-bad", ME, "info", now, true);
    m.msg_type = "k".into();
    m.signature = String::new();
    let (sk, _) = operator();
    let sig = sk.sign(&core_rs::command_verify::signable_bytes(&wire::signable(
        &m,
    )));
    m.signature = base64_std(&sig.to_bytes());

    let h = handle(&sealed(&m), &mut seen, now);
    assert!(
        matches!(h, Handled::NotOurs(_)),
        "a rotation notice whose payload is not a sealed notice gave {h:?}; it must be \
         refused with a reason, not silently ignored"
    );
}

/// AN UNSIGNED ROTATION NOTICE IS REFUSED. It carries a new mesh key, so an
/// unsigned one is anybody on the swarm re-keying the fleet.
#[test]
fn an_unsigned_rotation_notice_is_refused() {
    let mut seen = SeenNonces::new();
    let now = 1_763_000_000;
    let mut m = command("cmd-rot-unsigned", ME, "info", now, true);
    m.msg_type = "k".into();
    m.signature = String::new();

    let h = handle(&sealed(&m), &mut seen, now);
    assert!(
        matches!(h, Handled::NotOurs(_)),
        "an unsigned rotation notice gave {h:?}"
    );
}

/// A SIGNED, SEALED ROTATION NOTICE MOVES THE MESH KEY — the finding itself.
///
/// THE CORE USED TO IGNORE THESE ENTIRELY while carrying the whole mechanism
/// ported and vectored. envelope.rs states the cost in its own words: "a peer
/// that cannot open one keeps talking under the old key until the grace window
/// closes and then goes quiet, which looks like a host that died later, for some
/// other reason." So the first `psk rotate` of an engagement dropped every Rust
/// rascal, permanently, with no diagnostic anywhere.
///
/// IT ASSERTS THE KEY MOVED, not just the verdict: a handler that returned
/// `Rotated` without touching the envelope would pass a verdict-only check and
/// lose the host exactly as before.
#[test]
fn a_signed_rotation_notice_moves_the_mesh_key() {
    let ctx = ctx_for_tests();
    let mut seen = SeenNonces::new();
    let now = 1_763_000_000;

    // The notice, sealed under the key this peer is on — which is how the
    // operator seals it, since that is the only key the fleet shares.
    let notice = serde_json::json!({"npsk": "the next mesh key", "iat": now, "grace": 600});
    let under = core_rs::envelope::Envelope::new(PSK).expect("a non-empty psk");
    let sealed_notice = under
        .seal(notice.to_string().as_bytes())
        .expect("sealing the notice");

    let mut m = command("cmd-rot-good", ME, "", now, true);
    m.msg_type = "k".into();
    // THE PAYLOAD CARRIES BASE64 TEXT, as bytes: Go's Message.Payload is a
    // string holding base64 of the sealed notice (protocol.go:521), and this
    // wire's payload is that same string's bytes.
    m.payload = base64_std(&sealed_notice).into_bytes();
    m.signature = String::new();
    let (sk, _) = operator();
    let sig = sk.sign(&core_rs::command_verify::signable_bytes(&wire::signable(
        &m,
    )));
    m.signature = base64_std(&sig.to_bytes());

    let h = agent::handle_message(
        &ctx,
        &mut seen,
        &sealed(&m),
        UnixInstant::new(now, 0).expect("a valid instant"),
    );
    match h {
        Handled::Rotated {
            ref from,
            grace_seconds,
        } => {
            assert_eq!(
                from, "12D3KooWOperator",
                "the notice's sender must be reported"
            );
            assert_eq!(grace_seconds, 600, "and the grace window it asked for");
        }
        other => panic!("a signed, sealed rotation notice gave {other:?}"),
    }

    let keys = ctx.keys.read().expect("the lock");
    assert!(
        keys.is_current("the next mesh key"),
        "the verdict said Rotated and the envelope did not move: the host is still on the \
         old key and will go quiet when the grace window closes"
    );
    assert!(
        keys.in_grace(now),
        "the outgoing key must stay readable, or every peer that has not rotated yet is \
         dropped at the moment of rotation"
    );
}

/// Answering a command must not derive a key, and must not grow the master-key
/// cache.
///
/// THE DEFECT THIS PINS: `reply_id` called `keyderiv::id_hex` with a DIFFERENT
/// first argument per reply (`me|cmd_id|secs`), so the `(salt, psk)` cache that
/// makes `keyderiv` cheap missed every single time — every answered command ran
/// a full argon2id at 32 MiB and left behind an entry that is never evicted.
/// MEASURED on darwin/arm64 before the fix: 45.1 ms per reply in release, 665 ms
/// in debug, and 17 µs when the exact string happened to be cached already,
/// which is what proved the cache was missing rather than the cost being
/// inherent.
///
/// A COUNT, NOT A STOPWATCH. A timing assertion for this would be flaky on a
/// loaded machine and meaningless across debug and release; the cache's size is
/// exact and it is the thing that was actually wrong.
#[test]
fn answering_a_command_derives_no_new_master_key() {
    let ctx = ctx_for_tests();
    let mut seen = SeenNonces::new();
    let now = 1_763_000_000;

    // Warm whatever the first message needs, so the baseline is the steady state
    // rather than the startup cost.
    let _ = agent::handle_message(
        &ctx,
        &mut seen,
        &sealed(&command("warm-up", ME, "pwd", now, true)),
        UnixInstant::new(now, 0).expect("a valid instant"),
    );
    let before = core_rs::keyderiv::cached_master_keys();

    for i in 0..8 {
        let m = command(&format!("cmd-cost-{i}"), ME, "pwd", now + i, true);
        let h = agent::handle_message(
            &ctx,
            &mut seen,
            &sealed(&m),
            UnixInstant::new(now + i, 0).expect("a valid instant"),
        );
        assert!(
            matches!(h, Handled::Reply { .. }),
            "reply {i} was not answered: {h:?}"
        );
    }

    // GROWTH WITH A BOUND, not equality — and that is honest rather than a
    // weakening. The cache is PROCESS-WIDE and the tests in this binary run in
    // parallel, so another test deriving its own key moves this count; equality
    // failed in a full run for exactly that reason while passing alone. The
    // defect added ONE ENTRY PER REPLY, so eight replies would have added eight.
    // Anything below that is the rest of the binary sharing the process, which
    // is not this test's subject.
    let after = core_rs::keyderiv::cached_master_keys();
    let grew = after.saturating_sub(before);
    assert!(
        grew < 8,
        "answering eight commands grew the master-key cache by {grew}; it is never evicted, \
         and a reply id needs uniqueness rather than a password hash"
    );
}

/// A ROTATION NOTICE ADDRESSED TO `"*"` STILL ROTATES, because that is the only
/// way Go ever sends one.
///
/// `pkg/protocol/protocol.go:486` builds the rotate message with target `"*"`,
/// and `message.go:23-25` documents the wildcard as what a broadcast uses. So do
/// ping (`:371`) and the topology request (`:589`). THREE message types, in the
/// tree, outside tests.
///
/// THE COMMENTS ON BOTH SIDES OF THIS CHECK SAID OTHERWISE, and said it as a
/// measurement: "nothing in the Go tree outside its own tests ever sets a target
/// of `"*"` at all — measured by grepping pkg/, controller/ and cmd/". The same
/// grep finds those three lines. The CONCLUSION the comment drew is right — the
/// command path must not accept the wildcard — and the evidence it offered was
/// not; the real reason is that a broadcast is answered by message TYPE, before
/// the target gate, which is a statement about ORDER.
///
/// AND NOTHING PINNED THAT ORDER. Every rotation test here addressed the notice
/// to this peer, so moving the `"k"` arm below the target check would have kept
/// the whole suite green while EVERY `psk rotate` on the mesh was dropped by
/// every Rust peer — which, after the operator's grace window closed, means
/// falling off the mesh with no message anywhere saying why. Review D-I7.
#[test]
fn a_rotation_notice_addressed_to_the_wildcard_still_rotates_because_go_sends_it_that_way() {
    let ctx = ctx_for_tests();
    let mut seen = SeenNonces::new();
    let now = 1_763_000_000;

    let notice = serde_json::json!({"npsk": "the wildcard next key", "iat": now, "grace": 900});
    let under = core_rs::envelope::Envelope::new(PSK).expect("a non-empty psk");
    let sealed_notice = under
        .seal(notice.to_string().as_bytes())
        .expect("sealing the notice");

    // THE TARGET IS THE WILDCARD, which is the whole point of this test.
    let mut m = command("cmd-rot-star", "*", "", now, true);
    m.msg_type = "k".into();
    m.payload = base64_std(&sealed_notice).into_bytes();
    m.signature = String::new();
    let (sk, _) = operator();
    let sig = sk.sign(&core_rs::command_verify::signable_bytes(&wire::signable(
        &m,
    )));
    m.signature = base64_std(&sig.to_bytes());

    let h = agent::handle_message(
        &ctx,
        &mut seen,
        &sealed(&m),
        UnixInstant::new(now, 0).expect("a valid instant"),
    );
    match h {
        Handled::Rotated { grace_seconds, .. } => {
            assert_eq!(grace_seconds, 900, "the grace window the notice asked for");
        }
        Handled::NotForUs => panic!(
            "the rotation was dropped as not-for-us. Go sends EVERY rotate with target \"*\" \
             (protocol.go:486), so this peer would ignore every key change on the mesh and \
             fall off it when the operator's grace window closed"
        ),
        other => panic!("a signed, sealed rotation notice addressed to \"*\" gave {other:?}"),
    }

    // AND THE KEY ACTUALLY MOVED, so this is not passing on the verdict alone.
    let keys = ctx.keys.read().expect("the lock");
    assert!(
        keys.is_current("the wildcard next key"),
        "the verdict said Rotated and the envelope did not move: a peer that reports Rotated \
         and stays on the old key goes quiet when the grace window closes, which is the same \
         outcome as dropping the notice and harder to see"
    );
    assert!(
        keys.in_grace(now),
        "the outgoing key must stay readable, or every peer that has not rotated yet is \
         dropped at the moment of rotation"
    );
}
