//go:build !meshalt

package yggmesh

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"

	ma "github.com/multiformats/go-multiaddr"
)

// Without the meshalt tag a node asked for the overlay must fail with one
// recognisable error, not fail to compile and not do something else.

func TestStubs_ReturnTheCanonicalError(t *testing.T) {
	ctx := context.Background()
	cfgs := map[string]Config{
		"zero": {},
		"fully populated": {
			PrivKey: make(ed25519.PrivateKey, ed25519.PrivateKeySize),
			PSK:     "secret",
			Peers:   []string{"tls://203.0.113.1:1?key=00"},
			Listen:  []string{"tls://127.0.0.1:0"},
		},
	}
	for name, cfg := range cfgs {
		m, err := New(ctx, cfg)
		if !errors.Is(err, ErrNotCompiled) {
			t.Errorf("New(%s config) error = %v, want ErrNotCompiled", name, err)
		}
		if m != nil {
			t.Errorf("New(%s config) returned a Mesh alongside its error", name)
		}
	}

	var m *Mesh
	if c, err := m.DialContext(ctx, make(ed25519.PublicKey, ed25519.PublicKeySize)); !errors.Is(err, ErrNotCompiled) || c != nil {
		t.Errorf("DialContext = (%v, %v), want (nil, ErrNotCompiled)", c, err)
	}
	if _, err := m.Listener().Accept(); !errors.Is(err, ErrNotCompiled) {
		t.Errorf("Listener().Accept error = %v, want ErrNotCompiled", err)
	}
}

func TestStubs_NeverPanic(t *testing.T) {
	var cfg Config
	if _, err := New(context.Background(), cfg); err == nil {
		t.Fatal("New on a zero Config succeeded")
	}
	// The zero value and the nil pointer are both reachable: New never
	// returns a Mesh, but a caller may still hold one.
	for name, m := range map[string]*Mesh{"nil": nil, "zero": {}} {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("%s Mesh panicked: %v", name, r)
				}
			}()
			l := m.Listener()
			if l == nil {
				t.Errorf("%s Mesh: Listener() is nil; a caller would dereference it", name)
			} else {
				_ = l.Addr()
				_ = l.Close()
			}
			_, _ = m.DialContext(context.TODO(), nil)
			_ = m.PublicKey()
			_ = m.PeeringPeerIDs()
			_ = m.Close()
		}()
	}
}

// TestStubs_NameNothing guards the artefact budget: the message and every
// sentinel of this half are readable in the binary.
func TestStubs_NameNothing(t *testing.T) {
	for _, e := range []error{ErrNotCompiled, ErrNoPSK, ErrUnpinnedPeer} {
		if strings.Contains(strings.ToLower(e.Error()), "ygg") {
			t.Errorf("%q names the technology", e)
		}
	}
}

const offChildEnv = "YGGMESH_OFF_CHILD"

// TestOffBuild_HasNoYggProtocolRegistered: an overlay address reaching a build
// that cannot use it must be dropped quietly. Both parsers must reject it, and
// the one a remote peer can reach must not echo it into an error libp2p logs.
//
// Addresses arrive from the network as bytes (identify, peerstore, DHT), and
// go-multiaddr's byte parser reports only the protocol code. Its string parser
// quotes its whole input in the error ("failed to parse multiaddr %q"), which
// this package cannot change; strings come from the operator's own flags and
// config, never from a peer, so for that path rejection is all that is checked.
//
// Register is untagged and other tests in this package call it, and the table
// it writes cannot be undone, so the unregistered state is checked in a fresh
// process rather than assumed.
func TestOffBuild_HasNoYggProtocolRegistered(t *testing.T) {
	if os.Getenv(offChildEnv) == "" {
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(exe, "-test.run=^TestOffBuild_HasNoYggProtocolRegistered$", "-test.count=1")
		cmd.Env = append(os.Environ(), offChildEnv+"=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("in a process where nothing registered the protocol: %v\n%s", err, out)
		}
		return
	}

	if p := ma.ProtocolWithCode(ProtocolCode); p.Code != 0 {
		t.Fatalf("child process already has code 0x%X registered as %q", ProtocolCode, p.Name)
	}
	key := make([]byte, ed25519.PublicKeySize)
	for i := range key {
		key[i] = byte(0xA0 + i)
	}
	keyHex := hex.EncodeToString(key)

	// The wire form: varint(code) followed by the 32 key bytes.
	wire := append(ma.CodeToVarint(ProtocolCode), key...)
	if m, err := ma.NewMultiaddrBytes(wire); err == nil {
		t.Fatalf("NewMultiaddrBytes accepted an overlay address: %v", m)
	} else {
		for _, leak := range []string{keyHex, string(key), hex.EncodeToString(wire)} {
			if strings.Contains(err.Error(), leak) {
				t.Errorf("the byte-parse error echoes the address, which libp2p would log: %v", err)
			}
		}
	}

	// The operator-typed form.
	addr := "/" + ProtocolName("off-build-psk") + "/" + keyHex
	if m, err := ma.NewMultiaddr(addr); err == nil {
		t.Fatalf("ma.NewMultiaddr(%q) = %v, want an error", addr, m)
	}
	if _, err := ma.NewMultiaddr(addr + "/p2p/12D3KooWAbc"); err == nil {
		t.Error("an overlay address with a /p2p suffix parsed")
	}
}
