//! Checks the names a Rust peer must register against `testdata/keyderiv-vectors.json`
//! (`streams`, `stream_labels`, `kad`), which the Go side emits with
//! `go run ./cmd/rustvec` and guards with `go test ./cmd/rustvec/`. The file is
//! normative; the Go code is not read.

use core_rs::mesh::{kad_protocol, stream_protocols, STREAM_LABELS};
use serde::Deserialize;

#[derive(Deserialize)]
struct Vectors {
    psks: Vec<String>,
    stream_labels: Vec<StreamLabel>,
    streams: Vec<StreamVec>,
    kad: Vec<KadVec>,
}

#[derive(Deserialize)]
struct StreamLabel {
    label: String,
    fallback: String,
}

#[derive(Deserialize)]
struct StreamVec {
    psk: String,
    label: String,
    fallback: String,
    want: String,
}

#[derive(Deserialize)]
struct KadVec {
    psk: String,
    ext: String,
    protocol: String,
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
fn every_derived_stream_protocol_id_matches_the_go_side() {
    // The spike matched 9 of the live rascal's PSK-derived stream IDs; `rly-sig`
    // only registers when the relay transport is compiled in, so it was never
    // checked against a live peer and the vector file is the ONLY thing that
    // pins it. It is covered here by the same loop as the rest.
    let v = load();

    assert_eq!(
        v.stream_labels.len(),
        11,
        "the vector file lost stream labels; protocols a Go peer opens go unchecked"
    );
    // The label set in the file and the one this crate registers must be the
    // same set, in both directions: a label only in the file is a protocol a Go
    // peer opens that this peer never serves; one only here is dead weight that
    // says the crate and the tree have drifted.
    let from_file: Vec<(&str, &str)> = v
        .stream_labels
        .iter()
        .map(|l| (l.label.as_str(), l.fallback.as_str()))
        .collect();
    let mut ours: Vec<(&str, &str)> = STREAM_LABELS.to_vec();
    let mut theirs = from_file.clone();
    ours.sort();
    theirs.sort();
    assert_eq!(
        ours, theirs,
        "STREAM_LABELS differs from the labels Go derives protocol ids from: \
         a Go peer opens a stream this peer does not register, and the feature fails with 'protocol not supported'"
    );
    assert!(
        v.stream_labels.iter().any(|l| l.label == "rly-sig"),
        "rly-sig has no live-peer check; the vector file is its only guard"
    );

    assert_eq!(
        v.streams.len(),
        v.psks.len() * v.stream_labels.len(),
        "streams must be the full PSK x label product, or a combination goes unchecked"
    );
    assert!(
        v.psks.iter().any(|p| p.is_empty()),
        "the empty PSK (fallback path) must be covered"
    );

    let mut checked = 0;
    for psk in &v.psks {
        let got = stream_protocols(psk);
        assert_eq!(
            got.len(),
            v.stream_labels.len(),
            "stream_protocols({psk:?}) returned the wrong number of protocols"
        );
        for row in v.streams.iter().filter(|s| &s.psk == psk) {
            let ours = got
                .iter()
                .find(|p| p.label == row.label)
                .unwrap_or_else(|| panic!("stream_protocols({psk:?}) has no {:?}", row.label));
            assert_eq!(
                ours.id, row.want,
                "stream protocol {:?} for PSK {:?} (empty-PSK fallback {:?}) differs from Go: \
                 this peer would register an id no Go peer opens, and the Go side gets 'protocol not supported'",
                row.label, psk, row.fallback
            );
            checked += 1;
        }
    }
    assert_eq!(
        checked,
        v.streams.len(),
        "some vector rows were never compared"
    );
}

#[test]
fn an_empty_psk_yields_each_labels_own_fallback_not_a_shared_one() {
    // Go's fallback is per call site ("/app/file/1.0.0", "/rd-engsync/1.0.0", ...),
    // not one rule. A port that returns e.g. "/app/<label>/1.0.0" gets half of
    // them right and the other half wrong in a way only per-label data shows.
    let got = stream_protocols("");
    for (label, fallback) in STREAM_LABELS {
        let p = got.iter().find(|p| p.label == *label).unwrap();
        assert_eq!(&p.id, fallback, "empty-PSK id for {label:?}");
    }
    assert!(
        got.iter().any(|p| p.id == "/rd-engsync/1.0.0")
            && got.iter().any(|p| p.id == "/libp2p/id/push/1.0.0/aux"),
        "the fallbacks that do not follow /app/<label>/1.0.0 are the ones a pattern-based port gets wrong"
    );
}

#[test]
fn ids_the_live_rascal_advertised_in_the_spike_still_derive() {
    // Hand-copied from docs/RUST_CORE_SPIKE.md Result 3: the stream ids the
    // PRODUCTION rascal advertised for MESH_PSK=spike-interop-psk. They are not
    // read from the vector file on purpose: a file regenerated from a wrong
    // derivation would still be self-consistent, and these are not.
    let got = stream_protocols("spike-interop-psk");
    let id = |label: &str| got.iter().find(|p| p.label == label).unwrap().id.clone();
    assert_eq!(
        id("engagement-sync"),
        "/23953fdf53cf6ff1/1.0.0",
        "engagement-sync"
    );
    assert_eq!(id("logtap"), "/38c25b60d729fe8a/1.0.0", "logtap");
    assert_eq!(id("sync"), "/7811795d09b532e3/1.0.0", "sync");
}

#[test]
fn the_kad_protocol_extension_matches_the_go_side() {
    // A mismatch is NOT an error at runtime: the spike measured "Failed to
    // trigger bootstrap: No known peers" with ping, pubsub and identify all
    // healthy -- a mesh that looks fine and finds nobody. Only a test catches it.
    let v = load();
    assert_eq!(
        v.kad.len(),
        v.psks.len(),
        "one kad vector per PSK, or a PSK's DHT name goes unchecked"
    );
    for row in &v.kad {
        assert_eq!(
            kad_protocol(&row.psk),
            row.protocol,
            "kad protocol for PSK {:?} (Go extension {:?}) differs: DHT bootstrap will report \
             'No known peers' while ping, pubsub and identify all look healthy",
            row.psk,
            row.ext
        );
    }
    assert!(
        v.kad.iter().any(|k| k.psk.is_empty() && k.ext == "/sync"),
        "the empty-PSK default extension must be covered"
    );
}

#[test]
fn the_kad_name_is_never_the_bare_default_and_matches_the_spike_measurement() {
    // The spike's failure: a probe advertising the bare "/ipfs/kad/1.0.0" cannot
    // see a peer that advertises the extended name, silently.
    for psk in ["spike-interop-psk", "", "x"] {
        assert_ne!(
            kad_protocol(psk),
            "/ipfs/kad/1.0.0",
            "the bare libp2p default means the extension was dropped and this peer is invisible to the Go DHT"
        );
    }
    // A REGRESSION PIN, not Go ground truth. Hand-copied from
    // docs/RUST_CORE_SPIKE.md ("Rust computed /ipfs/3040f137fd8c/kad/1.0.0") for
    // spike-interop-psk. That is the output of the spike's own Rust derivation:
    // the same doc says the gocore probe omitted dht.ProtocolExtension, so no
    // live Go Kad name is recorded in any tracked artefact. This catches this
    // crate drifting from the spike's Rust and is independent of the vector
    // file, but only the vector file (a name read from a real Go libp2p host)
    // ties the Kad name to Go. Do not read this as a live-peer check.
    assert_eq!(
        kad_protocol("spike-interop-psk"),
        "/ipfs/3040f137fd8c/kad/1.0.0"
    );
}
