//! Port of `pkg/keyderiv`: argon2id -> HKDF-Expand-SHA256.
//!
//! Checked against `testdata/keyderiv-vectors.json`, which the Go side emits.
//! Two details are load-bearing, because getting either "right" yields keys that
//! look plausible and match nothing:
//!
//! * HKDF is **Expand only**. The argon2id output is already uniform, so Go uses
//!   it directly as the pseudorandom key; running Extract first changes every key.
//!   (The opposite holds one module over: `fs_handshake` derives its session key
//!   with full HKDF, Extract THEN Expand, because a Diffie-Hellman secret is not
//!   uniform. Neither is a mistake; do not "fix" either into the other.)
//! * [`derive_topic`] **ignores its label** under a PSK.
//!
//! # What is deliberately NOT ported: the deployment salt
//!
//! Go's `keyderiv` can replace its salt per engagement (`deploymentSalt`, baked
//! by kitgen `--kdf-salt` or set with `SetSalt`). This module has no such
//! override, on purpose and not by oversight: it always derives under
//! [`APP_SALT`]. A Rust peer therefore **cannot join a mesh built with a
//! deployment salt** -- it derives different keys, topic and identifiers from
//! the same PSK and silently finds nobody. It can only join default-salt
//! meshes. Adding the override is a later task and needs its own vectors (the
//! current file carries only the default salt), so it is not guessed at here.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use sha2::Sha256;

/// The fixed default salt. Fixed rather than random because two peers must derive
/// the same keys from the PSK with no handshake, so nothing can be agreed first.
pub const APP_SALT: &[u8] = b"sync-mesh/kdf/v1";

// Cost parameters are part of the key schedule: changing one changes every key.
const ARGON_TIME: u32 = 3;
const ARGON_MEMORY_KIB: u32 = 32 * 1024;
const ARGON_LANES: u32 = 2;
const MASTER_KEY_LEN: usize = 32;

type MasterKey = [u8; MASTER_KEY_LEN];

/// argon2id at 32 MiB is the expensive step and every derived key in a process
/// shares one master key, so it is paid once per (salt, psk).
/// The cache's key is (salt, psk): argon2id is paid once per pair, not once per
/// derived key.
type MasterKeyCache = Mutex<HashMap<(Vec<u8>, String), MasterKey>>;

static MASTER_KEYS: LazyLock<MasterKeyCache> = LazyLock::new(|| Mutex::new(HashMap::new()));

fn master_key(psk: &str, salt: &[u8]) -> MasterKey {
    let cache_key = (salt.to_vec(), psk.to_string());
    if let Some(mk) = MASTER_KEYS.lock().unwrap().get(&cache_key) {
        return *mk;
    }
    let params = Params::new(
        ARGON_MEMORY_KIB,
        ARGON_TIME,
        ARGON_LANES,
        Some(MASTER_KEY_LEN),
    )
    .expect("argon2 parameters are constants");
    let mut mk = [0u8; MASTER_KEY_LEN];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(psk.as_bytes(), salt, &mut mk)
        .expect("argon2id over a constant-size salt cannot fail");
    MASTER_KEYS.lock().unwrap().insert(cache_key, mk);
    mk
}

/// How many master keys are cached, for a test that needs to prove this map is
/// not growing.
///
/// EXPOSED FOR OBSERVABILITY, NOT FOR CALLERS. The map is keyed by
/// `(salt, psk)` and never evicted, which is correct for the handful of real
/// PSKs a process sees and catastrophic for anything that feeds it a fresh
/// string per call — `agent::reply_id` did exactly that, once per answered
/// command. A timing test for that would be flaky; a count is exact.
pub fn cached_master_keys() -> usize {
    MASTER_KEYS.lock().map(|m| m.len()).unwrap_or(0)
}

/// `keyderiv.Key32`: a 32-byte key bound to `label` (the HKDF info string).
pub fn key32(psk: &str, label: &str) -> [u8; 32] {
    let mk = master_key(psk, APP_SALT);
    // from_prk, not new(): `new` runs HKDF-Extract, which Go's keyderiv never does.
    // `fs_handshake::derive_session_key` DOES run it (Hkdf::new), on purpose: see there.
    let hk = Hkdf::<Sha256>::from_prk(&mk).expect("a 32-byte key is a valid HKDF PRK");
    let mut out = [0u8; 32];
    hk.expand(label.as_bytes(), &mut out)
        .expect("32 bytes is within HKDF's output limit");
    out
}

/// `keyderiv.IDHex`: the first `n_hex_chars` of the key's hex, or all 64 when
/// `n_hex_chars` is 0 or out of range. Network-visible identifiers are cut from it.
pub fn id_hex(psk: &str, label: &str, n_hex_chars: usize) -> String {
    let full = hex::encode(key32(psk, label));
    if n_hex_chars == 0 || n_hex_chars > full.len() {
        return full;
    }
    full[..n_hex_chars].to_string()
}

/// `node.DeriveTopic`. The second argument is the *default* topic, returned as is
/// for an empty PSK; under a PSK it is ignored, so feed, mesh-alarm and
/// mesh-control all land on one topic. That looks like a bug and is the protocol:
/// a peer that "fixes" it subscribes to a topic nobody publishes on.
pub fn derive_topic(psk: &str, default_topic: &str) -> String {
    if psk.is_empty() {
        return default_topic.to_string();
    }
    format!("feed/{}", id_hex(psk, "topic", 16))
}
