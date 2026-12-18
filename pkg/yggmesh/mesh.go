//go:build meshalt

package yggmesh

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/yggdrasil-network/yggdrasil-go/src/core"

	"internal/sync-mesh/pkg/keyderiv"
	"internal/sync-mesh/pkg/logger"
)

var (
	// ErrNoPSK: without a PSK there is no group password and no pnet, so the
	// node would be one peering away from the public overlay.
	ErrNoPSK = errors.New("ovl: a PSK is required")
	// ErrUnpinnedPeer: every peering must pin the remote key with ?key=.
	ErrUnpinnedPeer = errors.New("ovl: peering does not pin a key")
)

// Config configures a Mesh. Peers, Listen and Allow are as on the command
// line: peering URIs, listen URIs and hex ed25519 public keys.
type Config struct {
	PrivKey ed25519.PrivateKey
	PSK     string
	// Peers are the nodes we dial. Each must pin its key with ?key=, which
	// src/core checks against that one neighbour only.
	Peers  []string
	Listen []string
	// Allow, when non-empty, is the only set of keys admitted to an inbound
	// peering. It is deliberately not fed from the Peers pins: those say whom
	// we dial, not whom we admit, and a hub that pins its hub-to-hub links
	// must still admit agents with keys it has never seen.
	//
	// Empty means anyone holding the PSK-derived link password may peer in.
	// That is intended: admission here is by secret, not by identity. This
	// overlay is a transport, not a trust boundary; pnet and Noise still gate
	// the mesh behind it. Do not "fix" this by adding the pins back.
	Allow       []string
	SessionIdle time.Duration // QUIC session idle timeout; 0 keeps quic-go's default
}

// Mesh is one overlay node and the QUIC session layer over it. It runs no TUN
// adapter and no admin socket, and writes nothing to disk.
//
// Three locks keep it off the public overlay, all from the PSK:
//  1. the group password, which keys the overlay's session encryption;
//  2. the same value as the password of every link, peering and listener alike,
//     replacing any operator-supplied one;
//  3. AllowedPublicKeys, from cfg.Allow only (see Config.Allow).
//
// Each peering also pins its neighbour's key with ?key=; that is a per-link
// check on whom we dial, separate from lock 3.
type Mesh struct {
	core      *core.Core
	sess      *session
	listeners []*core.Listener
	pins      []peer.ID

	stopCtx   func() bool
	closeOnce sync.Once
}

// groupPassword is the overlay group password and the per-link password.
// Hex keeps it printable in a URI; 64 characters is exactly blake2b.Size, the
// link-password cap in src/core.
func groupPassword(psk string) string {
	k := keyderiv.Key32(psk, "ovl-group")
	return hex.EncodeToString(k[:])
}

// withLinkPassword returns raw with its password query parameter set to pass,
// discarding any operator-supplied value.
func withLinkPassword(raw, pass string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("ovl: parse URI: %w", err)
	}
	q := u.Query()
	q.Set("password", pass)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// peeringPins returns the keys a peering URI pins, or ErrUnpinnedPeer.
func peeringPins(raw string) ([]ed25519.PublicKey, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("ovl: parse peering URI: %w", err)
	}
	hexKeys := u.Query()["key"]
	if len(hexKeys) == 0 {
		return nil, ErrUnpinnedPeer
	}
	keys := make([]ed25519.PublicKey, 0, len(hexKeys))
	for _, h := range hexKeys {
		k, err := parseKey(h)
		if err != nil {
			return nil, fmt.Errorf("ovl: peering pin: %w", err)
		}
		keys = append(keys, k)
	}
	return keys, nil
}

func parseKey(h string) (ed25519.PublicKey, error) {
	b, err := hex.DecodeString(h)
	if err != nil {
		return nil, fmt.Errorf("ovl: key is not hex: %w", err)
	}
	if len(b) != keySize {
		return nil, fmt.Errorf("ovl: key is %d bytes, want %d", len(b), keySize)
	}
	return ed25519.PublicKey(b), nil
}

// selfSignedCert is the node's certificate, used both by src/core for its
// TLS-carried links and by the QUIC session layer.
func selfSignedCert(priv ed25519.PrivateKey) (tls.Certificate, error) {
	pub := priv.Public().(ed25519.PublicKey)
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("ovl: certificate serial: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: hex.EncodeToString(pub)},
		NotBefore:             time.Now(),
		NotAfter:              time.Date(9999, time.December, 31, 23, 59, 59, 0, time.UTC),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("ovl: create certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("ovl: parse certificate: %w", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}, nil
}

// New starts the node: its listeners, its peerings, and the session layer.
// The mesh lives until Close or until ctx is done, whichever comes first.
//
// An unreachable peering is not an error: src/core keeps retrying it with its
// own exponential backoff.
//
// New does not register the multiaddr protocol and parses no multiaddr; the
// caller calls Register once at startup, before anything parses one.
func New(ctx context.Context, cfg Config) (*Mesh, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if cfg.PSK == "" {
		return nil, ErrNoPSK
	}
	if len(cfg.PrivKey) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("ovl: private key is %d bytes, want %d", len(cfg.PrivKey), ed25519.PrivateKeySize)
	}
	if cfg.SessionIdle < 0 {
		return nil, fmt.Errorf("ovl: session idle timeout must not be negative, got %v", cfg.SessionIdle)
	}
	pass := groupPassword(cfg.PSK)

	var (
		peers   []string
		allowed []ed25519.PublicKey
		pinIDs  []peer.ID
		seen    = map[string]bool{}
	)
	for _, raw := range cfg.Peers {
		keys, err := peeringPins(raw)
		if err != nil {
			return nil, err
		}
		for _, k := range keys {
			if seen[string(k)] {
				continue
			}
			seen[string(k)] = true
			id, err := PeerID(k)
			if err != nil {
				return nil, err
			}
			pinIDs = append(pinIDs, id)
		}
		u, err := withLinkPassword(raw, pass)
		if err != nil {
			return nil, err
		}
		peers = append(peers, u)
	}
	for _, h := range cfg.Allow {
		k, err := parseKey(h)
		if err != nil {
			return nil, fmt.Errorf("ovl: allow-list: %w", err)
		}
		allowed = append(allowed, k)
	}
	// Listeners carry the derived password too: src/core checks the link
	// password on both ends, so a listener without it would admit only
	// peerings that also lack one, and none of ours do.
	var listens []string
	for _, raw := range cfg.Listen {
		u, err := withLinkPassword(raw, pass)
		if err != nil {
			return nil, err
		}
		listens = append(listens, u)
	}

	cert, err := selfSignedCert(cfg.PrivKey)
	if err != nil {
		return nil, err
	}
	// Listeners and peerings are started below with Listen/AddPeer rather than
	// passed as ListenAddress/Peer options: core.New only logs a listener that
	// fails to bind (a taken port would leave the node silently deaf), and a
	// Peer option that fails makes core.New return nil while the earlier
	// peerings keep running on a Core nobody can Stop. AddPeer creates the same
	// persistent link the option does.
	opts := []core.SetupOption{
		core.GroupPassword(pass),
		// Without privacy, nodeinfo answers any overlay node with the build
		// name, version, OS and architecture.
		core.NodeInfoPrivacy(true),
	}
	for _, k := range allowed {
		opts = append(opts, core.AllowedPublicKey(k))
	}
	red := newRedactor(pass)
	c, err := core.New(&cert, coreLogger{red}, opts...)
	if err != nil {
		return nil, fmt.Errorf("ovl: start node: %w", err)
	}

	m := &Mesh{core: c, pins: pinIDs}
	if m.sess, err = newSession(c, cert, cfg.SessionIdle); err != nil {
		c.Stop()
		return nil, err
	}
	for _, raw := range listens {
		u, _ := url.Parse(raw) // parsed above
		l, err := c.Listen(u, "")
		if err != nil {
			_ = m.Close()
			return nil, fmt.Errorf("ovl: listen on %s: %w", red.redact(u.String()), err)
		}
		m.listeners = append(m.listeners, l)
	}
	for _, raw := range peers {
		u, _ := url.Parse(raw) // parsed above
		if err := c.AddPeer(u, ""); err != nil && !errors.Is(err, core.ErrLinkAlreadyConfigured) {
			_ = m.Close()
			return nil, fmt.Errorf("ovl: add peering %s: %w", red.redact(u.String()), err)
		}
	}
	m.stopCtx = context.AfterFunc(ctx, func() { _ = m.Close() })
	return m, nil
}

// passwordParam matches a password query parameter's value, whatever it is.
var passwordParam = regexp.MustCompile(`(?i)(password=)[^&\s"'\x60]*`)

// redactor keeps the derived password out of anything that may be logged.
// The password is both the group password and every link's password, so it
// is the one secret this package hands to the vendored core.
type redactor struct{ secret *regexp.Regexp }

func newRedactor(secret string) redactor {
	if secret == "" {
		return redactor{} // an empty pattern would match between every byte
	}
	return redactor{regexp.MustCompile("(?i)" + regexp.QuoteMeta(secret))}
}

// redact blanks the value of every password parameter, then every
// occurrence of the secret itself in any letter case, so the secret is caught
// even where it appears without the query around it.
func (r redactor) redact(s string) string {
	s = passwordParam.ReplaceAllString(s, "${1}REDACTED")
	if r.secret == nil {
		return s
	}
	return r.secret.ReplaceAllLiteralString(s, "REDACTED")
}

// Listener returns a listener for inbound session streams. Each call returns
// a fresh listener; closing it stops only its own Accept, not the mesh.
func (m *Mesh) Listener() net.Listener { return m.sess.listener() }

// DialContext opens a stream to the node holding key, reusing the session to
// it when there is one.
func (m *Mesh) DialContext(ctx context.Context, key ed25519.PublicKey) (net.Conn, error) {
	return m.sess.dial(ctx, key)
}

// PublicKey is the node's ed25519 public key, which is also its overlay address.
func (m *Mesh) PublicKey() ed25519.PublicKey {
	return append(ed25519.PublicKey(nil), m.core.PublicKey()...)
}

// PeeringPeerIDs returns the libp2p peer.ID of every key pinned by a peering.
func (m *Mesh) PeeringPeerIDs() []peer.ID {
	return append([]peer.ID(nil), m.pins...)
}

// Close stops the session layer, the listeners, the peerings and the node.
// It is safe to call more than once.
func (m *Mesh) Close() error {
	m.closeOnce.Do(func() {
		if m.stopCtx != nil {
			m.stopCtx()
		}
		before := m.linkTX()
		remotes := m.sess.closeSessions()
		m.awaitCloseFlush(before, remotes)
		m.core.Stop()
		m.sess.closeTransport()
	})
	return nil
}

// closeFlushTimeout bounds how long Close waits for its session closes to
// reach the wire.
const closeFlushTimeout = 2 * time.Second

// linkTX is the bytes written so far on each up link, by remote key.
func (m *Mesh) linkTX() map[string]uint64 {
	tx := map[string]uint64{}
	for _, p := range m.core.GetPeers() {
		if p.Up && p.Key != nil {
			tx[string(p.Key)] += p.TXBytes
		}
	}
	return tx
}

// awaitCloseFlush waits until the links the session closes leave by have
// written since they were queued, or closeFlushTimeout passes. A QUIC close is
// handed to the overlay asynchronously, and stopping the node tears its links
// down under whatever is still queued: a close dropped there leaves the peer
// to idle the session out. A remote that is a direct peer waits for its own
// link to send; one further away, for any link to. Bytes written are not
// proof that a close was among them, so this narrows the loss, not closes it.
func (m *Mesh) awaitCloseFlush(before map[string]uint64, remotes []ed25519.PublicKey) {
	if len(remotes) == 0 {
		return
	}
	sent := func(now map[string]uint64) bool {
		if len(now) == 0 {
			return true // no link left to wait on
		}
		anySent := false
		for k, n := range now {
			if n > before[k] {
				anySent = true
			}
		}
		for _, r := range remotes {
			b, direct := before[string(r)]
			n, up := now[string(r)]
			switch {
			case direct && up && n <= b:
				return false
			case !direct && !anySent:
				return false
			}
		}
		return true
	}
	for deadline := time.Now().Add(closeFlushTimeout); time.Now().Before(deadline); {
		if sent(m.linkTX()) {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// coreLogger adapts src/core's logger onto pkg/logger. Every line is
// redacted, not just the call sites known to log a URI: link.go:325 logs a
// full peering URI, password included, and future versions may add more.
type coreLogger struct{ redactor }

func (l coreLogger) emit(level func(string, ...any), s string) {
	level("ovl: %s", l.redact(strings.TrimRight(s, "\n")))
}

func (l coreLogger) Printf(f string, v ...any) { l.emit(logger.Info, fmt.Sprintf(f, v...)) }
func (l coreLogger) Println(v ...any)          { l.emit(logger.Info, fmt.Sprintln(v...)) }
func (l coreLogger) Infof(f string, v ...any)  { l.emit(logger.Info, fmt.Sprintf(f, v...)) }
func (l coreLogger) Infoln(v ...any)           { l.emit(logger.Info, fmt.Sprintln(v...)) }
func (l coreLogger) Warnf(f string, v ...any)  { l.emit(logger.Warn, fmt.Sprintf(f, v...)) }
func (l coreLogger) Warnln(v ...any)           { l.emit(logger.Warn, fmt.Sprintln(v...)) }
func (l coreLogger) Errorf(f string, v ...any) { l.emit(logger.Error, fmt.Sprintf(f, v...)) }
func (l coreLogger) Errorln(v ...any)          { l.emit(logger.Error, fmt.Sprintln(v...)) }
func (l coreLogger) Debugf(f string, v ...any) { l.emit(logger.Debug, fmt.Sprintf(f, v...)) }
func (l coreLogger) Debugln(v ...any)          { l.emit(logger.Debug, fmt.Sprintln(v...)) }
func (l coreLogger) Traceln(v ...any)          { l.emit(logger.Debug, fmt.Sprintln(v...)) }
