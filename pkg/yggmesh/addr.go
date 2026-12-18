// Package yggmesh is the Yggdrasil overlay transport (Ratatoskr). Yggdrasil sits
// under libp2p as a transport.Transport. This file is its addressing layer: a
// peer is 32 bytes of ed25519 public key, and that same key is the node's libp2p
// peer.ID, so one key carries two names: a transport address and an identity.
//
// Naming discipline: comments never reach a binary, so they say plainly what
// this is. Anything that does reach one stays opaque on purpose: the keyderiv
// label prefix is "ovl-", the fallback protocol name is "ovl", error strings are
// prefixed "ovl: ", and the build tag is "meshalt" (Go records -tags in the
// binary's buildinfo, and -s -w does not strip it). Do not introduce a literal
// that names the technology.
//
// This file has no build tag and imports nothing from Yggdrasil: kitgen and the
// controller, which are built without the meshalt tag, still need to compute
// peering pins from it.
package yggmesh

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"sync"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"

	"internal/sync-mesh/pkg/keyderiv"
)

// ProtocolCode is the multiaddr code of the mesh transport protocol. It lies in
// the multicodec private-use range (0x300000-0x3FFFFF), which no assigned code
// can occupy, so it cannot collide with go-multiaddr's table.
const ProtocolCode = 0x37A1C0

// defaultName is the protocol name when no PSK is set (dev fallback).
const defaultName = "ovl"

// keySize is the length of an ed25519 public key.
const keySize = ed25519.PublicKeySize

var (
	regMu          sync.Mutex
	registeredName string
)

// ProtocolName returns the PSK-derived multiaddr protocol name, or "ovl" when
// psk is empty. Like node.DeriveProtocolID it keeps a shared literal out of the
// network-observable surface of a deployment.
func ProtocolName(psk string) string {
	if psk == "" {
		return defaultName
	}
	return keyderiv.IDHex(psk, "ovl-name", 6)
}

// Register adds the mesh protocol to the process-global multiaddr table under
// ProtocolName(psk). It is idempotent for the same PSK and returns an error,
// never panics, for anything else: the table cannot be unregistered from, so a
// second, different name would leave two names on one code.
//
// Register must be called exactly once, at startup, before any multiaddr is
// parsed anywhere in the process. go-multiaddr's protocol table is an
// unsynchronised package global; a concurrent call to ma.NewMultiaddr is a
// data race.
//
// There is deliberately no init(): the name depends on the PSK, known only at
// runtime.
func Register(psk string) error {
	name := ProtocolName(psk)

	regMu.Lock()
	defer regMu.Unlock()

	if registeredName != "" {
		if registeredName == name {
			return nil
		}
		return fmt.Errorf("ovl: multiaddr protocol already registered under a different PSK")
	}
	if p := ma.ProtocolWithName(name); p.Code != 0 {
		return fmt.Errorf("ovl: multiaddr protocol name %q is already taken", name)
	}
	if p := ma.ProtocolWithCode(ProtocolCode); p.Code != 0 {
		return fmt.Errorf("ovl: multiaddr protocol code 0x%X is already taken by %q", ProtocolCode, p.Name)
	}
	err := ma.AddProtocol(ma.Protocol{
		Name:       name,
		Code:       ProtocolCode,
		VCode:      ma.CodeToVarint(ProtocolCode),
		Size:       keySize * 8,
		Path:       false,
		Transcoder: keyTranscoder,
	})
	if err != nil {
		return fmt.Errorf("ovl: register multiaddr protocol: %w", err)
	}
	registeredName = name
	return nil
}

// keyTranscoder renders the 32-byte key as 64 hex characters.
var keyTranscoder = ma.NewTranscoderFromFunctions(
	func(s string) ([]byte, error) {
		b, err := hex.DecodeString(s)
		if err != nil {
			return nil, fmt.Errorf("ovl: key is not hex: %w", err)
		}
		if len(b) != keySize {
			return nil, fmt.Errorf("ovl: key is %d bytes, want %d", len(b), keySize)
		}
		return b, nil
	},
	func(b []byte) (string, error) {
		if len(b) != keySize {
			return "", fmt.Errorf("ovl: key is %d bytes, want %d", len(b), keySize)
		}
		return hex.EncodeToString(b), nil
	},
	func(b []byte) error {
		if len(b) != keySize {
			return fmt.Errorf("ovl: key is %d bytes, want %d", len(b), keySize)
		}
		return nil
	},
)

// Multiaddr returns /<name>/<64 hex> for key. Register must have been called
// with the same psk.
func Multiaddr(key ed25519.PublicKey, psk string) (ma.Multiaddr, error) {
	if len(key) != keySize {
		return nil, fmt.Errorf("ovl: key is %d bytes, want %d", len(key), keySize)
	}
	name := ProtocolName(psk)
	regMu.Lock()
	registered := registeredName
	regMu.Unlock()
	if registered != name {
		return nil, fmt.Errorf("ovl: multiaddr protocol is not registered for this PSK")
	}
	return ma.NewMultiaddr("/" + name + "/" + hex.EncodeToString(key))
}

// KeyFromMultiaddr extracts the key from the mesh component of m.
func KeyFromMultiaddr(m ma.Multiaddr) (ed25519.PublicKey, error) {
	if m == nil {
		return nil, fmt.Errorf("ovl: nil multiaddr")
	}
	v, err := m.ValueForProtocol(ProtocolCode)
	if err != nil {
		return nil, fmt.Errorf("ovl: no mesh component in %s: %w", m, err)
	}
	b, err := hex.DecodeString(v)
	if err != nil {
		return nil, fmt.Errorf("ovl: key is not hex: %w", err)
	}
	if len(b) != keySize {
		return nil, fmt.Errorf("ovl: key is %d bytes, want %d", len(b), keySize)
	}
	return ed25519.PublicKey(b), nil
}

// PeerID returns the libp2p peer.ID of the same key.
func PeerID(key ed25519.PublicKey) (peer.ID, error) {
	pub, err := crypto.UnmarshalEd25519PublicKey(key)
	if err != nil {
		return "", fmt.Errorf("ovl: key to libp2p public key: %w", err)
	}
	id, err := peer.IDFromPublicKey(pub)
	if err != nil {
		return "", fmt.Errorf("ovl: peer ID from key: %w", err)
	}
	return id, nil
}

// FullMultiaddr returns Multiaddr(key, psk) with /p2p/<peerID> appended — the
// form peer.AddrInfoFromP2pAddr parses.
func FullMultiaddr(key ed25519.PublicKey, psk string) (ma.Multiaddr, error) {
	m, err := Multiaddr(key, psk)
	if err != nil {
		return nil, err
	}
	id, err := PeerID(key)
	if err != nil {
		return nil, err
	}
	p2p, err := ma.NewMultiaddr("/p2p/" + id.String())
	if err != nil {
		return nil, err
	}
	return m.Encapsulate(p2p), nil
}
