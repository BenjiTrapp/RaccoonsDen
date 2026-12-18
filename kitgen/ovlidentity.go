package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"

	"github.com/libp2p/go-libp2p/core/crypto"
)

const (
	ovlIdentityDefaultPath   = "hub-identity.key"
	ovlIdentityDefaultListen = "tls://0.0.0.0:443"
)

// ovlPeeringSchemes are the link schemes a peering URI can carry.
var ovlPeeringSchemes = []string{"tls", "tcp", "quic", "ws", "wss"}

// cmdOvlIdentity creates the hub's identity before any kit that points at it is
// generated: an agent's peering URI must pin the hub's key with ?key=, so the
// key has to exist first.
func cmdOvlIdentity() {
	if err := runOvlIdentity(os.Args[2:], os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

// runOvlIdentity writes a libp2p ed25519 identity, in the format the node's
// -identity flag loads, and prints three lines: the identity path, the hex
// public key, and a peering URI pinned to that key. The URI is the last line and
// nothing else, so it can be piped or pasted.
//
// No password is taken or printed: the link password is derived from the mesh
// PSK inside the agent.
func runOvlIdentity(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("ovl-identity", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "Usage: kitgen ovl-identity [--host <host[:port]>] [--listen <uri>] [-o <path>]")
		fmt.Fprintln(os.Stderr)
		fmt.Fprintln(os.Stderr, "Creates the hub identity (run the hub with -identity <path>) and prints a")
		fmt.Fprintln(os.Stderr, "peering URI pinned to its key, for --ovl-peer or a dead-drop payload.")
		fmt.Fprintln(os.Stderr)
		fmt.Fprintln(os.Stderr, "A NAME IN --host MUST BE PUBLICLY RESOLVABLE. The agent installs a DoH-only")
		fmt.Fprintln(os.Stderr, "resolver so the C2 name never reaches the victim's DNS server, and it has no")
		fmt.Fprintln(os.Stderr, "fallback — so a name only the local network knows (a Docker container, an")
		fmt.Fprintln(os.Stderr, "internal lab host, a /etc/hosts entry) resolves for you and not for the")
		fmt.Fprintln(os.Stderr, "implant: the dial times out while the port is wide open. Use an address for")
		fmt.Fprintln(os.Stderr, "those. A real engagement domain is fine, because it resolves anywhere.")
		fmt.Fprintln(os.Stderr)
		fs.PrintDefaults()
	}
	path := fs.String("o", ovlIdentityDefaultPath, "identity file to write (an existing valid one is reused, never overwritten)")
	listen := fs.String("listen", ovlIdentityDefaultListen, "the hub's link address, as a URI")
	host := fs.String("host", "", "address agents dial: replaces the host (and optionally the port) of --listen; needed while --listen is a wildcard. A NAME must be publicly resolvable — the agent resolves over DoH only and never asks the local resolver")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return errors.New("unexpected positional argument (all inputs are flags)")
	}

	u, err := ovlPeeringBase(*listen, *host)
	if err != nil {
		return err
	}
	priv, err := ovlLoadOrCreateIdentity(*path)
	if err != nil {
		return err
	}
	rawPub, err := priv.GetPublic().Raw()
	if err != nil {
		return fmt.Errorf("public key: %w", err)
	}
	pub := hex.EncodeToString(rawPub)

	q := u.Query()
	q.Set("key", pub)
	u.RawQuery = q.Encode()

	abs, err := filepath.Abs(*path)
	if err != nil {
		abs = *path
	}
	fmt.Fprintf(out, "[*] Hub identity (run the hub with -identity): %s\n", abs)
	fmt.Fprintf(out, "[*] Hub public key: %s\n", pub)
	fmt.Fprintln(out, u.String())
	return nil
}

// ovlPeeringBase turns --listen/--host into the URI agents dial, minus the pin.
//
// Every rejection of --listen is a fixed message. The input may carry a secret
// (userinfo, ?password=), and url.Parse's *url.Error quotes its whole input, so
// that error is deliberately not wrapped.
func ovlPeeringBase(listen, host string) (*url.URL, error) {
	u, err := url.Parse(listen)
	if err != nil {
		return nil, errors.New("--listen: not a valid URI (the input is not repeated here: it may carry a secret)")
	}
	if !slices.Contains(ovlPeeringSchemes, u.Scheme) {
		return nil, fmt.Errorf("--listen: the scheme must be one of %v", ovlPeeringSchemes)
	}
	if u.User != nil {
		return nil, errors.New("--listen: no credentials belong in a peering URI")
	}
	q := u.Query()
	if q.Has("password") {
		return nil, errors.New("--listen: the link password is derived from the PSK on the agent; do not put one in the URI")
	}
	if q.Has("key") {
		return nil, errors.New("--listen: the key pin is added from the generated identity")
	}

	h, port := u.Hostname(), u.Port()
	if host != "" {
		if hh, pp, err := net.SplitHostPort(host); err == nil {
			h, port = hh, pp
		} else {
			h = host
		}
	}
	if ip := net.ParseIP(h); h == "" || (ip != nil && ip.IsUnspecified()) {
		return nil, errors.New("the hub's listen address is a wildcard, which no agent can dial: pass --host <address agents reach the hub at>")
	}
	if port == "" {
		return nil, errors.New("no port: give one in --listen or --host")
	}
	u.Host = net.JoinHostPort(h, port)
	return u, nil
}

// ovlLoadOrCreateIdentity loads the identity at path, or creates it. It reads
// and writes what pkg/node's loadOrGenerateIdentity does: a libp2p ed25519 key,
// crypto.MarshalPrivateKey, mode 0600. An existing file is never rewritten; one
// that does not parse is an error rather than something to replace, because a
// hub's key is what every agent pins.
func ovlLoadOrCreateIdentity(path string) (crypto.PrivKey, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		priv, err := crypto.UnmarshalPrivateKey(data)
		if err != nil {
			return nil, fmt.Errorf("%s exists but is not an identity file (left untouched): %w", path, err)
		}
		// The agent's loader accepts any libp2p key, but only a 32-byte ed25519
		// public key is a valid pin; anything else prints a URI that never connects.
		pub, err := priv.GetPublic().Raw()
		if err != nil || priv.Type() != crypto.Ed25519 || len(pub) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%s holds a %v identity, not an ed25519 one: it cannot be pinned (left untouched)", path, priv.Type())
		}
		return priv, nil
	}
	if !os.IsNotExist(err) {
		return nil, fmt.Errorf("cannot read %s: %w", path, err)
	}

	priv, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("key generation failed: %w", err)
	}
	raw, err := crypto.MarshalPrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("marshal identity: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, fmt.Errorf("cannot create %s: %w", path, err)
	}
	if _, err := f.Write(raw); err != nil {
		f.Close()
		os.Remove(path)
		return nil, fmt.Errorf("write %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		os.Remove(path)
		return nil, fmt.Errorf("write %s: %w", path, err)
	}
	return priv, nil
}
