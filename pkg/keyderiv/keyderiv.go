// Package keyderiv is the single key-derivation schedule for everything the mesh
// derives from the pre-shared key (PSK): encryption/auth keys (envelope, knock,
// obfs, polling, dead-drop, LoTS, swarm) and network-observable identifiers
// (protocol IDs, GossipSub topic, mDNS tag, DHT rendezvous, IPC path).
//
// Previously every call site independently computed SHA-256("label:" + psk).
// That had two weaknesses (blueprint M4):
//
//  1. No key stretching. A low-entropy passphrase PSK could be brute-forced
//     offline in microseconds-per-guess if any derived key OR any observable
//     identifier leaked — and several identifiers (mDNS tag, rendezvous string,
//     protocol IDs) are broadcast on the wire, so the PSK was recoverable from
//     passive observation of a weak deployment.
//  2. Only ad-hoc string-prefix domain separation.
//
// The schedule here is argon2id(psk) -> HKDF-Expand(label): the PSK is stretched
// ONCE via memory-hard argon2id into a 32-byte master key (cached), then each
// labelled subkey is a cheap HKDF-Expand of that master key. So the expensive
// work factor is paid once at startup regardless of how many keys are derived,
// and every guess in an offline attack must pay the full argon2id cost.
package keyderiv

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"sync"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/hkdf"
)

// appSalt domain-separates this framework's key schedule. It is a FIXED constant
// rather than per-deployment random on purpose: both mesh endpoints must derive
// identical keys from the shared PSK with no prior handshake, and a random salt
// cannot be agreed out-of-band. A fixed, app-unique salt still forces an attacker
// to build argon2id tables specific to THIS salt, and argon2id's memory-hardness
// makes such precomputation impractical.
var appSalt = []byte("sync-mesh/kdf/v1")

// deploymentSalt, when non-empty, replaces appSalt for this build. It is injected
// at build time via -ldflags "-X internal/sync-mesh/pkg/keyderiv.deploymentSalt=<salt>"
// (kitgen --kdf-salt), or at runtime via SetSalt. A deployment-unique salt defeats
// precomputed argon2id tables built for the PUBLIC default salt above (which is
// visible in any released binary): an attacker who wants to brute-force a weak PSK
// must now build tables specific to THIS engagement's salt.
//
// INVARIANT: every peer in one mesh MUST derive under the same salt, otherwise
// their keys and PSK-derived identifiers diverge and they cannot find or decrypt
// each other. kitgen bakes the same salt into every artifact of one engagement.
var deploymentSalt string

// SetSalt overrides the effective KDF salt at runtime. It must be called BEFORE
// any key is derived, since the master key is cached per (salt, psk). An empty s
// is a deliberate no-op so a rascal reading an unset flag/env cannot silently wipe
// a salt already baked in via -ldflags. Intended only for the rascal-side flag
// that mirrors the baked default; the baked deploymentSalt takes effect on its own.
func SetSalt(s string) {
	if s == "" {
		return
	}
	mkMu.Lock()
	defer mkMu.Unlock()
	deploymentSalt = s
}

// effectiveSalt returns the salt in force: the per-deployment override if set,
// else the fixed app default.
func effectiveSalt() []byte {
	if deploymentSalt != "" {
		return []byte(deploymentSalt)
	}
	return appSalt
}

// argon2id parameters — fixed so every peer computes the same master key from the
// same PSK. 32 MiB / 3 passes / 2 lanes is a one-time startup cost (~tens of ms)
// while imposing a heavy per-guess work factor on an offline attacker.
const (
	argonTime    = 3
	argonMemory  = 32 * 1024 // KiB => 32 MiB
	argonThreads = 2
	masterKeyLen = 32
)

var (
	mkMu    sync.Mutex
	mkCache = map[string][masterKeyLen]byte{}
)

// masterKey stretches the PSK via argon2id, caching per PSK so the memory-hard
// cost is paid once per process.
func masterKey(psk string) [masterKeyLen]byte {
	mkMu.Lock()
	defer mkMu.Unlock()
	salt := effectiveSalt()
	// Cache per (salt, psk): a change of salt (SetSalt in tests, or distinct
	// baked builds sharing this process — not a real deployment) must not return
	// a master key stretched under the old salt. NUL separates the fields so no
	// (salt, psk) pair can collide with a different one.
	ck := string(salt) + "\x00" + psk
	if mk, ok := mkCache[ck]; ok {
		return mk
	}
	dk := argon2.IDKey([]byte(psk), salt, argonTime, argonMemory, argonThreads, masterKeyLen)
	var mk [masterKeyLen]byte
	copy(mk[:], dk)
	mkCache[ck] = mk
	return mk
}

// Derive fills out with key material bound to label. The label is the HKDF info
// string and provides domain separation, so knock/envelope/obfs/... keys are
// mutually independent and non-substitutable. out may be up to 8160 bytes.
func Derive(psk, label string, out []byte) {
	mk := masterKey(psk)
	// mk is already a uniformly-random 32-byte key (argon2id output), so it is
	// used directly as the HKDF pseudorandom key — Extract would be redundant.
	r := hkdf.Expand(sha256.New, mk[:], []byte(label))
	io.ReadFull(r, out)
}

// Key32 returns a 32-byte key for label — the common case for the mesh's
// secretbox/HMAC/AES keys.
func Key32(psk, label string) [32]byte {
	var k [32]byte
	Derive(psk, label, k[:])
	return k
}

// IDHex returns a hex identifier of nHexChars characters derived for label. Used
// for network-observable identifiers (protocol IDs, topic, mDNS tag, rendezvous,
// IPC path) so those cannot be brute-forced back to the PSK either.
func IDHex(psk, label string, nHexChars int) string {
	k := Key32(psk, label)
	s := hex.EncodeToString(k[:])
	if nHexChars <= 0 || nHexChars > len(s) {
		return s
	}
	return s[:nHexChars]
}

// Marker derives a per-deployment bracketed marker pair (open, close) for label,
// e.g. "[a1b2c3d4]" / "[/a1b2c3d4]". Both the LoTS SaaS channel (pkg/lots) and
// the LoTS dead-drop retriever (pkg/discovery) call this with the same label so
// they derive an identical marker, replacing the fixed "[rd]" literal that was
// otherwise a static, cross-deployment IOC an observer could grep trusted-site
// content for (blueprint LOW / IOC-R class). The bracketed shape is preserved so
// the embedded blob still looks like an arbitrary inline tag among normal prose.
func Marker(psk, label string) (open, close string) {
	tag := IDHex(psk, label, 8)
	return "[" + tag + "]", "[/" + tag + "]"
}
