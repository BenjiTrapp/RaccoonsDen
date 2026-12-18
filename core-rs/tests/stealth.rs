//! Checks the connection-gate frame and the wire-obfuscation stream against
//! `testdata/knock-vectors.json`, which the Go side emits (`go test ./pkg/stealth/
//! -run TestKnockVectorsFileIsCurrent -update`, then copy it here) and which a Go
//! test keeps byte-identical to the committed original. The file is normative;
//! the Go code is not read.
//!
//! The file pins the frame bytes, the verdict on a single frame, the replay cache
//! and the obfs transcripts, and its `divergences` say where a correct port must
//! NOT do what Go does. The second half of this file is Rust-defined behaviour the
//! file does not carry (a clock, randomness, a property over every instant).

use core_rs::command_verify::UnixInstant;
use core_rs::keyderiv::key32;
use core_rs::stealth::{
    fresh_iv, fresh_knock_frame, knock_frame, obfs_stream, verify_knock, KnockCause, KnockKey,
    KnockReplayCache, ObfsError, ObfsKey, Role, KNOCK_MAC_LEN, KNOCK_NONCE_LEN, KNOCK_SIZE,
    KNOCK_TIMEOUT_SECS, KNOCK_TIMESTAMP_LEN, KNOCK_WINDOW_SECS, OBFS_HANDSHAKE_TIMEOUT_SECS,
    OBFS_IV_SIZE, REPLAY_RETENTION_WINDOWS,
};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vectors {
    #[allow(dead_code)]
    note: String,
    constants: Constants,
    psk: String,
    knock_key_hex: String,
    other_psk: String,
    other_knock_key_hex: String,
    frames: Vec<FrameVec>,
    verdicts: Vec<VerdictVec>,
    cache: Vec<CacheSeq>,
    composed: Vec<Sequence>,
    knock_divergences: Vec<Sequence>,
    obfs: Obfs,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Constants {
    frame_size: usize,
    timestamp_len: usize,
    nonce_len: usize,
    mac_len: usize,
    window_seconds: i64,
    knock_timeout_seconds: u64,
    replay_retention_windows: i64,
    knock_label: String,
    obfs_label: String,
    obfs_iv_size: usize,
    obfs_handshake_timeout_seconds: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FrameVec {
    name: String,
    why: String,
    key: String,
    timestamp: u64,
    nonce_hex: String,
    frame_hex: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerdictVec {
    name: String,
    why: String,
    key: String,
    frame_hex: String,
    now_secs: i64,
    now_nanos: u32,
    want: String,
    #[serde(default)]
    cause: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Step {
    #[allow(dead_code)]
    #[serde(default)]
    name: String,
    #[allow(dead_code)]
    #[serde(default)]
    why: String,
    key: String,
    frame_hex: String,
    now_secs: i64,
    now_nanos: u32,
    want: String,
    #[serde(default)]
    cause: String,
    // What Go does where it differs from `want`. Carried so a reader of the file
    // sees the weakness; this side must not follow it.
    #[serde(default)]
    go: String,
    #[allow(dead_code)]
    #[serde(default)]
    go_cause: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Sequence {
    name: String,
    why: String,
    steps: Vec<Step>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CacheStep {
    nonce_hex: String,
    now_secs: i64,
    now_nanos: u32,
    want_replay: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CacheSeq {
    name: String,
    why: String,
    steps: Vec<CacheStep>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Obfs {
    key_hex: String,
    streams: Vec<StreamVec>,
    divergences: Vec<ObfsDivergence>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StreamVec {
    name: String,
    why: String,
    client_iv_hex: String,
    server_iv_hex: String,
    plaintext_client_to_server_hex: String,
    wire_client_to_server_hex: String,
    plaintext_server_to_client_hex: String,
    wire_server_to_client_hex: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ObfsDivergence {
    name: String,
    why: String,
    iv_hex: String,
    go: String,
    want: String,
}

fn load() -> Vectors {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/knock-vectors.json");
    let raw = std::fs::read_to_string(path).unwrap_or_else(|e| {
        panic!(
            "{path} is unreadable ({e}); regenerate it with: go test ./pkg/stealth/ -run \
             TestKnockVectorsFileIsCurrent -update && cp pkg/stealth/testdata/knock-vectors.json \
             core-rs/testdata/knock-vectors.json"
        )
    });
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("{path} does not parse: {e}"))
}

fn at(secs: i64, nanos: u32) -> UnixInstant {
    UnixInstant::new(secs, nanos).expect("nanos below a second")
}

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).expect("the file's hex is hex")
}

fn arr<const N: usize>(s: &str) -> [u8; N] {
    unhex(s)
        .try_into()
        .unwrap_or_else(|_| panic!("{s} is not {N} bytes"))
}

fn knock_keys(v: &Vectors) -> impl Fn(&str) -> KnockKey {
    let main: [u8; 32] = arr(&v.knock_key_hex);
    let other: [u8; 32] = arr(&v.other_knock_key_hex);
    move |name| match name {
        "main" => KnockKey::from_bytes(main),
        "other" => KnockKey::from_bytes(other),
        _ => panic!("the file names a key {name:?} this test does not know"),
    }
}

fn cause_name(c: KnockCause) -> &'static str {
    match c {
        KnockCause::Malformed => "malformed",
        KnockCause::Expired => "expired",
        KnockCause::BadMac => "mac",
        KnockCause::Replayed => "replay",
    }
}

fn check_outcome(
    what: &str,
    got: Result<(), core_rs::stealth::KnockRefusal>,
    want: &str,
    cause: &str,
) {
    match want {
        "accepted" => assert!(
            got.is_ok(),
            "{what}: refused as {:?}, the file says accepted. A genuine peer would be turned away.",
            got.as_ref().err().map(|e| cause_name(e.cause()))
        ),
        "refused" => match got {
            Ok(()) => panic!(
                "{what}: accepted, the file says refused ({cause}). A frame Go turns away would be let through."
            ),
            Err(e) => assert_eq!(
                cause_name(e.cause()),
                cause,
                "{what}: refused for the wrong local reason"
            ),
        },
        other => panic!("{what}: unknown want {other:?}"),
    }
}

#[test]
fn the_constants_in_the_file_are_the_ones_this_crate_uses() {
    let c = load().constants;
    assert_eq!(c.frame_size, KNOCK_SIZE);
    assert_eq!(c.timestamp_len, KNOCK_TIMESTAMP_LEN);
    assert_eq!(c.nonce_len, KNOCK_NONCE_LEN);
    assert_eq!(c.mac_len, KNOCK_MAC_LEN);
    assert_eq!(
        KNOCK_TIMESTAMP_LEN + KNOCK_NONCE_LEN + KNOCK_MAC_LEN,
        KNOCK_SIZE,
        "the three fields no longer add up to the frame"
    );
    assert_eq!(
        c.window_seconds, KNOCK_WINDOW_SECS,
        "the freshness window differs from Go's: frames Go turns away as stale are accepted here, or the reverse"
    );
    assert_eq!(c.knock_timeout_seconds, KNOCK_TIMEOUT_SECS);
    assert_eq!(
        c.replay_retention_windows, REPLAY_RETENTION_WINDOWS,
        "the replay cache holds a nonce for a different time than Go's"
    );
    assert_eq!(c.obfs_iv_size, OBFS_IV_SIZE);
    assert_eq!(
        c.obfs_handshake_timeout_seconds,
        OBFS_HANDSHAKE_TIMEOUT_SECS
    );
}

#[test]
fn the_keys_come_from_the_labels_the_file_names() {
    let v = load();
    // Two labels over one PSK: a port that used the same label for both would
    // MAC with the key that obfuscates, and every frame would be refused by Go.
    assert_eq!(v.constants.knock_label, "knock");
    assert_eq!(v.constants.obfs_label, "obfs");
    assert_eq!(
        hex::encode(key32(&v.psk, &v.constants.knock_label)),
        v.knock_key_hex
    );
    assert_eq!(
        hex::encode(key32(&v.other_psk, &v.constants.knock_label)),
        v.other_knock_key_hex
    );
    assert_eq!(
        hex::encode(key32(&v.psk, &v.constants.obfs_label)),
        v.obfs.key_hex
    );
    assert_ne!(v.knock_key_hex, v.obfs.key_hex);

    // ...and the types derive them from the PSK the same way.
    let nonce = [7u8; 16];
    assert_eq!(
        knock_frame(&KnockKey::from_psk(&v.psk), 1234, &nonce),
        knock_frame(&KnockKey::from_bytes(arr(&v.knock_key_hex)), 1234, &nonce),
        "KnockKey::from_psk does not derive the knock key: a peer would MAC with a key nobody else holds"
    );
    let (c, s) = ([1u8; 16], [2u8; 16]);
    let mut from_psk = obfs_stream(&ObfsKey::from_psk(&v.psk), Role::Client, &c, &s).unwrap();
    let mut from_bytes = obfs_stream(
        &ObfsKey::from_bytes(arr(&v.obfs.key_hex)),
        Role::Client,
        &c,
        &s,
    )
    .unwrap();
    let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
    from_psk.encrypt_in_place(&mut a);
    from_bytes.encrypt_in_place(&mut b);
    assert_eq!(
        a, b,
        "ObfsKey::from_psk does not derive the obfs key: the stream would be keyed by something the peer does not hold"
    );
}

#[test]
fn the_knock_frame_matches_the_go_sides_bytes() {
    let v = load();
    assert_eq!(
        v.frames.len(),
        5,
        "{} frame cases; Go emits 5",
        v.frames.len()
    );
    let keys = knock_keys(&v);
    for f in &v.frames {
        let nonce: [u8; 16] = arr(&f.nonce_hex);
        let got = knock_frame(&keys(&f.key), f.timestamp, &nonce);
        assert_eq!(got.len(), 56);
        assert_eq!(
            hex::encode(got),
            f.frame_hex,
            "{}: this frame differs from Go's, so a Go gatekeeper would hand us to its cover site and the dial would end as a timeout.\n  {}",
            f.name,
            f.why
        );
    }
}

#[test]
fn each_frame_verdict_matches_go() {
    let v = load();
    // Drifted by seven: 20 asked, 27 emitted.
    assert_eq!(
        v.verdicts.len(),
        27,
        "{} verdict cases; Go emits 27",
        v.verdicts.len()
    );
    let keys = knock_keys(&v);
    let (mut accepted, mut refused) = (0, 0);
    for d in &v.verdicts {
        let got = verify_knock(
            &keys(&d.key),
            &mut KnockReplayCache::new(),
            &unhex(&d.frame_hex),
            at(d.now_secs, d.now_nanos),
        );
        check_outcome(&format!("{}\n  {}", d.name, d.why), got, &d.want, &d.cause);
        if d.want == "accepted" {
            accepted += 1
        } else {
            refused += 1
        }
    }
    assert!(
        accepted >= 5 && refused >= 15,
        "{accepted} accepted / {refused} refused verdicts"
    );
}

#[test]
fn the_replay_cache_behaves_as_the_go_cache_does() {
    let v = load();
    assert_eq!(
        v.cache.len(),
        5,
        "{} cache cases; Go emits 5",
        v.cache.len()
    );
    for s in &v.cache {
        let mut cache = KnockReplayCache::new();
        for (i, st) in s.steps.iter().enumerate() {
            let got = cache.witness(&unhex(&st.nonce_hex), at(st.now_secs, st.now_nanos));
            assert_eq!(
                got, st.want_replay,
                "{} step {i}: witness = {got}, Go says {}\n  {}",
                s.name, st.want_replay, s.why
            );
        }
    }
}

#[test]
fn the_composed_sequences_where_go_is_right_match_go() {
    let v = load();
    assert_eq!(
        v.composed.len(),
        5,
        "{} composed cases; Go emits 5",
        v.composed.len()
    );
    let keys = knock_keys(&v);
    for s in &v.composed {
        let mut cache = KnockReplayCache::new();
        for (i, st) in s.steps.iter().enumerate() {
            let got = verify_knock(
                &keys(&st.key),
                &mut cache,
                &unhex(&st.frame_hex),
                at(st.now_secs, st.now_nanos),
            );
            check_outcome(
                &format!("{} step {i}\n  {}", s.name, s.why),
                got,
                &st.want,
                &st.cause,
            );
        }
    }
}

#[test]
fn where_the_file_says_go_is_wrong_this_side_does_what_the_file_requires() {
    let v = load();
    assert!(!v.knock_divergences.is_empty());
    let keys = knock_keys(&v);
    for s in &v.knock_divergences {
        let mut cache = KnockReplayCache::new();
        let mut differs = false;
        for (i, st) in s.steps.iter().enumerate() {
            differs |= !st.go.is_empty() && st.go != st.want;
            let got = verify_knock(
                &keys(&st.key),
                &mut cache,
                &unhex(&st.frame_hex),
                at(st.now_secs, st.now_nanos),
            );
            check_outcome(
                &format!(
                    "{} step {i}: this is where Go is wrong and the file requires otherwise\n  {}",
                    s.name, s.why
                ),
                got,
                &st.want,
                &st.cause,
            );
        }
        assert!(
            differs,
            "{} names no step on which Go differs from the requirement",
            s.name
        );
    }
}

#[test]
fn the_obfs_transcripts_match_go_in_both_directions() {
    let v = load();
    assert_eq!(
        v.obfs.streams.len(),
        5,
        "{} stream cases; Go emits 5",
        v.obfs.streams.len()
    );
    let key = ObfsKey::from_bytes(arr(&v.obfs.key_hex));
    for s in &v.obfs.streams {
        let (civ, siv): ([u8; 16], [u8; 16]) = (arr(&s.client_iv_hex), arr(&s.server_iv_hex));
        let (c2s, s2c) = (
            unhex(&s.plaintext_client_to_server_hex),
            unhex(&s.plaintext_server_to_client_hex),
        );
        let (wire_c, wire_s) = (
            unhex(&s.wire_client_to_server_hex),
            unhex(&s.wire_server_to_client_hex),
        );
        // The IV travels in the clear in front of the ciphertext, each side's own.
        assert_eq!(
            wire_c[..16],
            civ,
            "{}: the file's client wire does not open with the client IV",
            s.name
        );
        assert_eq!(
            wire_s[..16],
            siv,
            "{}: the file's server wire does not open with the server IV",
            s.name
        );

        let mut client = obfs_stream(&key, Role::Client, &civ, &siv).unwrap();
        let mut server = obfs_stream(&key, Role::Server, &civ, &siv).unwrap();

        let mut sent = c2s.clone();
        client.encrypt_in_place(&mut sent);
        assert_eq!(
            hex::encode(&sent),
            hex::encode(&wire_c[16..]),
            "{}: what the client sends differs from Go's client. The failure this catches is a connection that \
             encrypts fine and decrypts garbage: the client's own IV keys what it WRITES, the server's what it READS.\n  {}",
            s.name, s.why
        );
        let mut read = sent.clone();
        server.decrypt_in_place(&mut read);
        assert_eq!(
            read, c2s,
            "{}: the server cannot read what the client sent",
            s.name
        );

        let mut replied = s2c.clone();
        server.encrypt_in_place(&mut replied);
        assert_eq!(
            hex::encode(&replied),
            hex::encode(&wire_s[16..]),
            "{}: what the server sends differs from Go's server\n  {}",
            s.name,
            s.why
        );
        let mut back = replied.clone();
        client.decrypt_in_place(&mut back);
        assert_eq!(
            back, s2c,
            "{}: the client cannot read what the server sent",
            s.name
        );
    }
}

#[test]
fn where_the_file_says_go_is_wrong_the_obfs_side_does_what_the_file_requires() {
    let v = load();
    assert!(!v.obfs.divergences.is_empty());
    let key = ObfsKey::from_bytes(arr(&v.obfs.key_hex));
    for d in &v.obfs.divergences {
        let iv: [u8; 16] = arr(&d.iv_hex);
        assert_ne!(d.go, d.want, "{} shows no difference", d.name);
        assert_eq!(d.want, "refused");
        for role in [Role::Client, Role::Server] {
            assert_eq!(
                obfs_stream(&key, role, &iv, &iv).err(),
                Some(ObfsError::IdenticalIvs),
                "{} ({role:?}): equal IVs were accepted, which puts both directions on one keystream and \
                 leaks the XOR of the plaintexts to anyone who records the wire.\n  {}",
                d.name,
                d.why
            );
        }
    }
}

// ---------------------------------------------------------------------------
// What the file does not carry. Rust-defined.
// ---------------------------------------------------------------------------

const T: i64 = 1_800_000_000;

fn key() -> KnockKey {
    KnockKey::from_bytes([0x42; 32])
}

#[test]
fn a_fresh_frame_is_accepted_once_and_never_twice() {
    let k = key();
    let mut cache = KnockReplayCache::new();
    let frame = fresh_knock_frame(&k).expect("the OS has a clock and entropy");
    let now = UnixInstant::now().expect("the test host clock is after 1970");
    assert!(verify_knock(&k, &mut cache, &frame, now).is_ok());
    assert_eq!(
        verify_knock(&k, &mut cache, &frame, now)
            .unwrap_err()
            .cause(),
        KnockCause::Replayed
    );
}

#[test]
fn two_fresh_frames_in_one_second_differ_by_nonce_and_both_pass() {
    let k = key();
    let mut cache = KnockReplayCache::new();
    let (a, b) = (
        fresh_knock_frame(&k).unwrap(),
        fresh_knock_frame(&k).unwrap(),
    );
    assert_ne!(
        a[KNOCK_TIMESTAMP_LEN..KNOCK_TIMESTAMP_LEN + KNOCK_NONCE_LEN],
        b[KNOCK_TIMESTAMP_LEN..KNOCK_TIMESTAMP_LEN + KNOCK_NONCE_LEN],
        "two frames carry the same nonce: the second would be refused as a replay of the first"
    );
    let now = UnixInstant::now().expect("the test host clock is after 1970");
    assert!(verify_knock(&k, &mut cache, &a, now).is_ok());
    assert!(verify_knock(&k, &mut cache, &b, now).is_ok());
}

#[test]
fn a_frame_is_never_accepted_twice_at_any_instant() {
    // The property behind the divergence vector, over every instant rather than
    // the one the file names: once a frame has been accepted, the same bytes are
    // refused at EVERY later time, whether the cache or the clock refuses them. A
    // cache that lets go a moment before the closed window does shows up as an
    // Ok somewhere in this sweep.
    let k = key();
    for skew in [-30i64, -29, 0, 29, 30] {
        for first_nanos in [0u32, 1, 500_000_000, 900_000_000, 999_999_999] {
            let frame = knock_frame(&k, (T + skew) as u64, &[0x5a; 16]);
            let mut cache = KnockReplayCache::new();
            assert!(
                verify_knock(&k, &mut cache, &frame, at(T, first_nanos)).is_ok(),
                "skew {skew} accepted at nanos {first_nanos} must pass the first time"
            );
            for tick in 1..=2400i64 {
                // every 50ms for two minutes after the first acceptance
                let total = i64::from(first_nanos) + tick * 50_000_000;
                let now = at(T + total / 1_000_000_000, (total % 1_000_000_000) as u32);
                assert!(
                    verify_knock(&k, &mut cache, &frame, now).is_err(),
                    "skew {skew}, first accepted at {first_nanos}ns: the same frame was accepted again at \
                     T+{}.{:09}s. A replay of a captured frame succeeds in that gap.",
                    total / 1_000_000_000,
                    total % 1_000_000_000
                );
            }
        }
    }
}

#[test]
fn what_the_verifier_accepted_is_forgotten_once_it_can_no_longer_matter() {
    // The sweep above proves a replay is refused; it cannot see HOW. The window
    // refuses a late replay before the cache is consulted, so a hold that never
    // expires (the cache keeps every nonce for ever) passes it, and costs a PSK
    // holder's worth of memory for every frame it ever sends. This is the check
    // that the hold ends.
    let k = key();
    let mut cache = KnockReplayCache::new();
    // Dated behind, level with and ahead of the clock: the ahead one has the
    // longest hold, until T+61.
    for (i, skew) in [-30i64, 0, 30].into_iter().enumerate() {
        let frame = knock_frame(&k, (T + skew) as u64, &[i as u8 + 1; 16]);
        verify_knock(&k, &mut cache, &frame, at(T, 0)).unwrap();
    }
    assert_eq!(cache.len(), 3);

    // Well after both the two-window retention and the longest hold, one more
    // verified frame is what triggers the sweep.
    let later = knock_frame(&k, (T + 120) as u64, &[0xee; 16]);
    verify_knock(&k, &mut cache, &later, at(T + 120, 0)).unwrap();
    assert_eq!(
        cache.len(),
        1,
        "the cache still holds nonces from two minutes ago: a hold that outlives the frame's own freshness \
         is memory that grows with every knock a peer ever sent"
    );
}

#[test]
fn a_clock_before_1970_refuses_everything_even_when_the_skew_is_small() {
    let k = key();
    for (now_secs, ts) in [(-10i64, 0u64), (-1, 0), (-1, 5), (-30, 0)] {
        let frame = knock_frame(&k, ts, &[3; 16]);
        let got = verify_knock(&k, &mut KnockReplayCache::new(), &frame, at(now_secs, 0));
        assert_eq!(
            got.unwrap_err().cause(),
            KnockCause::Expired,
            "now={now_secs} ts={ts}: a verifier whose clock has lost its time accepted a frame, which is how \
             a frame dated 0 gets through. Fail closed."
        );
    }
    // And the boundary: the epoch itself is a clock.
    let frame = knock_frame(&k, 0, &[3; 16]);
    assert!(verify_knock(&k, &mut KnockReplayCache::new(), &frame, at(0, 0)).is_ok());
}

#[test]
fn a_lost_clock_cannot_yield_an_instant_any_frame_is_accepted_against() {
    // `a_clock_before_1970_refuses_everything...` hands the verifier a negative
    // instant directly. The real clock has to be able to produce one, and used to
    // collapse to the epoch, against which a MAC-valid frame dated 0..=30 is
    // fresh: the case that test exists to refuse, reached by the only clock
    // source there is.
    let k = key();
    for ago in [1u64, 10, 31, 86_400, 50 * 365 * 86_400] {
        let before = std::time::UNIX_EPOCH - std::time::Duration::from_secs(ago);
        if let Ok(now) = UnixInstant::from_system_time(before) {
            for ts in 0..=KNOCK_WINDOW_SECS as u64 {
                let frame = knock_frame(&k, ts, &[9; 16]);
                assert!(
                    verify_knock(&k, &mut KnockReplayCache::new(), &frame, now).is_err(),
                    "a clock {ago}s before 1970 gave an instant against which a frame dated {ts} is accepted"
                );
            }
        }
        assert!(
            UnixInstant::from_system_time(before).is_err(),
            "a clock {ago}s before 1970 produced an instant: the fact that the clock is lost was thrown away"
        );
    }
}

#[test]
fn a_frame_not_exactly_56_bytes_is_malformed_whatever_it_starts_with() {
    let k = key();
    let good = knock_frame(&k, T as u64, &[1; 16]);
    for len in [0usize, 1, 55, 57, 64, 112] {
        let mut bytes = good.to_vec();
        bytes.resize(len, 0);
        let got = verify_knock(&k, &mut KnockReplayCache::new(), &bytes, at(T, 0));
        assert_eq!(
            got.unwrap_err().cause(),
            KnockCause::Malformed,
            "{len} bytes: a frame is 56, and Go reads exactly 56 from a stream; a slice of any other length \
             is not that, and a prefix that happens to verify must not pass for it"
        );
    }
}

#[test]
fn every_refusal_reads_the_same_outside_the_process() {
    let k = key();
    let good = knock_frame(&k, T as u64, &[1; 16]);
    let mut forged = good;
    forged[40] ^= 1;
    let mut cache = KnockReplayCache::new();
    let _ = verify_knock(&k, &mut cache, &good, at(T, 0));
    let causes = [
        verify_knock(&k, &mut cache, &good[..10], at(T, 0)),
        verify_knock(&k, &mut cache, &good, at(T + 100, 0)),
        verify_knock(&k, &mut cache, &forged, at(T, 0)),
        verify_knock(&k, &mut cache, &good, at(T, 0)),
    ];
    let mut seen = Vec::new();
    for c in causes {
        let e = c.unwrap_err();
        seen.push(e.cause());
        assert_eq!(
            format!("{e}"),
            format!("{}", verify_knock(&k, &mut KnockReplayCache::new(), &[], at(T, 0)).unwrap_err()),
            "Display tells one refusal from another: a log line or a reply built from it tells a prober which check it passed"
        );
        assert_eq!(
            format!("{e:?}"),
            "KnockRefusal",
            "Debug carries the cause out of the process"
        );
    }
    seen.sort_by_key(|c| *c as u8);
    seen.dedup();
    assert_eq!(
        seen.len(),
        4,
        "the four causes are not all locally distinguishable: {seen:?}"
    );
}

#[test]
fn a_key_does_not_print() {
    let shown = format!("{:?} {:?}", key(), ObfsKey::from_bytes([0x42; 32]));
    assert!(
        !shown.contains("42") && !shown.contains("66"),
        "a key's Debug shows its bytes: {shown}"
    );
}

#[test]
fn chunking_does_not_change_the_stream() {
    let key = ObfsKey::from_bytes([9; 32]);
    let (civ, siv) = ([0xff; 16], [3; 16]);
    let plain: Vec<u8> = (0..300u16).map(|i| i as u8).collect();

    let mut whole = obfs_stream(&key, Role::Client, &civ, &siv).unwrap();
    let mut expect = plain.clone();
    whole.encrypt_in_place(&mut expect);

    for chunk in [1usize, 5, 15, 16, 17, 33, 100] {
        let mut s = obfs_stream(&key, Role::Client, &civ, &siv).unwrap();
        let mut got = plain.clone();
        for piece in got.chunks_mut(chunk) {
            s.encrypt_in_place(piece);
        }
        assert_eq!(
            got, expect,
            "writes of {chunk} bytes give a different stream from one write: the peer reads a stream, not messages, so framing must not matter"
        );
    }
}

#[test]
fn the_two_directions_use_different_keystreams() {
    let key = ObfsKey::from_bytes([9; 32]);
    let (civ, siv) = ([1; 16], [2; 16]);
    let mut c = obfs_stream(&key, Role::Client, &civ, &siv).unwrap();
    let mut buf = [0u8; 48];
    c.encrypt_in_place(&mut buf);
    let sent = buf;
    c.decrypt_in_place(&mut buf);
    assert_ne!(
        buf, [0u8; 48],
        "a stream decrypts its own output: send and receive share a keystream"
    );
    assert_ne!(sent, buf);
}

#[test]
fn a_fresh_iv_is_not_the_same_twice() {
    let (a, b) = (fresh_iv().unwrap(), fresh_iv().unwrap());
    assert_ne!(a, b, "two connections drew the same IV");
    assert_ne!(a, [0u8; 16], "an all-zero IV is not a random one");
}
