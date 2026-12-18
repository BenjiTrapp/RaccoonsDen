//! Checks the Rust key schedule against `testdata/keyderiv-vectors.json`, which
//! the Go implementation emits (`go run ./cmd/rustvec`, guarded by
//! `go test ./cmd/rustvec/`). The file is normative; the Go code is not read.

use core_rs::keyderiv::{derive_topic, key32};
use serde::Deserialize;

#[derive(Deserialize)]
struct Vectors {
    app_salt: String,
    psks: Vec<String>,
    labels: Vec<String>,
    keys: Vec<KeyVec>,
    topics: Vec<TopicVec>,
}

#[derive(Deserialize)]
struct KeyVec {
    psk: String,
    label: String,
    key32_hex: String,
}

#[derive(Deserialize)]
struct TopicVec {
    psk: String,
    label: String,
    want: String,
}

fn load() -> Vectors {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/keyderiv-vectors.json"
    );
    let raw = std::fs::read_to_string(path).unwrap_or_else(|e| {
        panic!("{path} is unreadable ({e}); regenerate it with: go test ./cmd/rustvec/ -run TestVectorsFileIsCurrent -update")
    });
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("{path} does not parse: {e}"))
}

#[test]
fn keys_match_the_go_implementation() {
    let v = load();

    // Guard against the vectors shrinking: a file with 3 keys in it would pass
    // the loop below and say nothing about the other 92.
    assert_eq!(
        v.psks.len(),
        5,
        "the vector file lost PSKs; the edge cases it covers are gone"
    );
    assert_eq!(
        v.labels.len(),
        19,
        "the vector file lost labels; some key purposes are unchecked"
    );
    assert_eq!(
        v.keys.len(),
        v.psks.len() * v.labels.len(),
        "keys must be the full PSK x label product, or a combination goes unchecked"
    );
    assert!(
        v.psks.iter().any(|p| p.is_empty()),
        "the empty PSK must be covered"
    );
    assert!(
        v.psks
            .iter()
            .any(|p| p.contains('\t') && p.contains('\n') && !p.is_ascii()),
        "a PSK with unicode, tab and newline must be covered"
    );
    assert_eq!(v.app_salt, "sync-mesh/kdf/v1");
    for k in &v.keys {
        assert_eq!(
            hex::encode(key32(&k.psk, &k.label)),
            k.key32_hex,
            "key32({:?}, {:?}) differs from Go: keys derived here will not decrypt or authenticate anything a Go peer produced",
            k.psk,
            k.label
        );
    }
}

#[test]
fn derive_topic_ignores_its_label_under_a_psk() {
    let v = load();
    let labels = ["update/feed/1.0.0", "mesh-alarm", "mesh-control"];

    // The emitter writes every PSK x {update/feed/1.0.0, mesh-alarm, mesh-control}.
    // Cut to empty-PSK rows only, the topic loop would pass while the `feed/`
    // prefix and the 16-hex length went unchecked.
    assert_eq!(
        v.topics.len(),
        v.psks.len() * 3,
        "topics must be every PSK x 3 labels (the emitter's topicLabels); fewer means non-empty-PSK topics go unchecked"
    );

    let mut under_psk = 0;
    for psk in v.psks.iter().filter(|p| !p.is_empty()) {
        let topics: Vec<String> = labels.iter().map(|l| derive_topic(psk, l)).collect();
        assert!(
            topics.iter().all(|t| t == &topics[0]),
            "derive_topic({psk:?}, ..) must collapse feed, mesh-alarm and mesh-control onto ONE topic; \
             a port that separates them subscribes to a topic nobody publishes on: {topics:?}"
        );
        under_psk += 1;
    }
    assert!(
        under_psk >= 4,
        "the collapse was only checked for {under_psk} PSKs"
    );

    // The same property, against the file rather than against this crate's own
    // output, so it cannot pass by being wrong the same way twice.
    for t in &v.topics {
        assert_eq!(
            derive_topic(&t.psk, &t.label),
            t.want,
            "derive_topic({:?}, {:?}) differs from Go: this peer would join a different GossipSub topic than the mesh",
            t.psk,
            t.label
        );
    }
    assert!(
        v.topics
            .iter()
            .any(|t| t.psk.is_empty() && t.want == t.label),
        "the vector file must pin that an EMPTY psk returns the label unchanged"
    );
}

#[test]
fn hkdf_is_expand_only() {
    // The five PSK/label pairs pkg/keyderiv/golden_test.go hard-codes. They are
    // copied here by hand, deliberately NOT read from the vectors file: if the
    // file were regenerated from a wrong schedule these would still say so.
    let anchors = [
        (
            "correct horse battery staple",
            "envelope",
            "2e0388fe7fce79ca6ca002bcb4e0c6ba6cbef7c8acbc03fda426e515af8b0fe1",
        ),
        (
            "correct horse battery staple",
            "knock",
            "18a5079e76ceefd797fe8c7bd23567777cf971e51b97daaf66948c413b4d96f8",
        ),
        (
            "",
            "envelope",
            "b2b9e71733ed0be29e3bf72d050b1185186be70def9888d241d3190546b1178b",
        ),
        (
            "p@ss wörd 🦝 \t\n",
            "obfs",
            "e126948ec921bbe864433101a8a446184dbcb854ce48b52a00223aa1704db856",
        ),
        (
            "x",
            "envelope",
            "fc15ecd581099330ac6a2d7d68599fa4517fb6affaeb3c30c44d980230e630e5",
        ),
    ];
    for (psk, label, want) in anchors {
        assert_eq!(
            hex::encode(key32(psk, label)),
            want,
            "key32({psk:?}, {label:?}): HKDF-Extract was probably used where Go uses Expand only; \
             every key then differs while still looking like a key"
        );
    }
}
