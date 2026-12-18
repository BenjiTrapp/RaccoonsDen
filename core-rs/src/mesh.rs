//! The names a Rust peer must use to be visible to Go peers at all: the derived
//! stream protocol ids and the Kad protocol name. This is the contract only --
//! there is no swarm here -- and it is checked against the `streams` and `kad`
//! sections of `testdata/keyderiv-vectors.json`, which the Go side emits.
//!
//! Both kinds of mismatch are quiet. A wrong stream id is `protocol not
//! supported` on one feature; a wrong Kad name is no error at all: the spike
//! (`docs/RUST_CORE_SPIKE.md`) measured `Failed to trigger bootstrap: No known
//! peers` with ping, pubsub and identify all healthy.
//!
//! Like [`crate::keyderiv`], these always derive under the default salt, so a
//! Rust peer cannot join a mesh built with a deployment salt.

use crate::keyderiv::id_hex;

/// Every `(label, fallback)` a Go `node.DeriveProtocolID` call site uses. The
/// fallback is what Go returns for an empty PSK and it is per call site, not a
/// rule (`/app/file/1.0.0`, `/rd-engsync/1.0.0`, `/libp2p/id/push/1.0.0/aux`...).
///
/// There are eleven, not the ten the milestone brief counted: `engagement-sync`
/// (pkg/engsync) passes its label as a constant and was missed by a search for
/// string literals. A live rascal advertises it, so a Rust peer needs it.
/// `cmd/rustvec` parses the Go tree and fails if this set stops being complete.
pub const STREAM_LABELS: &[(&str, &str)] = &[
    ("capmod", "/app/cm/1.0.0"),
    ("clip", "/app/clip/1.0.0"),
    ("engagement-sync", "/rd-engsync/1.0.0"),
    ("file", "/app/file/1.0.0"),
    ("intercept", "/app/xc/1.0.0"),
    ("logtap", "/app/lt/1.0.0"),
    ("rly-sig", "/rly-sig/1.0.0"),
    ("socks", "/libp2p/id/push/1.0.0/aux"),
    ("stream", "/app/stream/1.0.0"),
    ("sync", "/app/sync/1.0.0"),
    ("via", "/app/via/1.0.0"),
];

/// The protocol id for ONE label, by name.
///
/// By name rather than by position: the labels are a sorted list and an index
/// into it would move the day a twelfth protocol is added, which is exactly the
/// kind of change nobody reviews as dangerous.
pub fn protocol_id(psk: &str, label: &str) -> Option<String> {
    stream_protocols(psk)
        .into_iter()
        .find(|p| p.label == label)
        .map(|p| p.id)
}

/// Go's `defaultProtocolExt`, used when no PSK is set.
const DEFAULT_KAD_EXT: &str = "/sync";

/// libp2p's Kad prefix and suffix; the extension sits between them.
const KAD_PREFIX: &str = "/ipfs";
const KAD_SUFFIX: &str = "/kad/1.0.0";

/// One stream protocol this peer must register.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamProtocol {
    pub label: &'static str,
    pub id: String,
}

/// `node.DeriveProtocolID(psk, label, fallback)` for every label: the fallback
/// for an empty PSK, otherwise `"/" + id_hex(psk, "proto:"+label, 16) + "/1.0.0"`.
pub fn stream_protocols(psk: &str) -> Vec<StreamProtocol> {
    STREAM_LABELS
        .iter()
        .map(|&(label, fallback)| StreamProtocol {
            label,
            id: if psk.is_empty() {
                fallback.to_string()
            } else {
                format!("/{}/1.0.0", id_hex(psk, &format!("proto:{label}"), 16))
            },
        })
        .collect()
}

/// The Kad protocol name Go's `dht.ProtocolExtension` yields:
/// `/ipfs` + extension + `/kad/1.0.0`, where the extension is
/// `"/" + id_hex(psk, "dhtproto", 12)`, or `/sync` for an empty PSK.
///
/// Dropping the extension gives `/ipfs/kad/1.0.0`, which is a DIFFERENT
/// protocol: the peers never find each other and nothing errors.
pub fn kad_protocol(psk: &str) -> String {
    let ext = if psk.is_empty() {
        DEFAULT_KAD_EXT.to_string()
    } else {
        format!("/{}", id_hex(psk, "dhtproto", 12))
    };
    format!("{KAD_PREFIX}{ext}{KAD_SUFFIX}")
}
