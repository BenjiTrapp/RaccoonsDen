package transport

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"math/big"
	"net"
	"time"

	utls "github.com/refraction-networking/utls"

	"internal/sync-mesh/pkg/stealth"
)

type TLSWrapper struct {
	serverTLS    *tls.Config
	clientID     utls.ClientHelloID
	sni          string
	knockKey     []byte                  // PSK-derived knock key (nil = no gatekeeper)
	obfsKey      []byte                  // PSK-derived obfuscation key (nil = no wire obfs)
	sessionCache utls.ClientSessionCache // shared across dials → TLS session resumption (IOC-R7)
	gatekeeper   interface {
		Authenticate(net.Conn) bool
	}
}

func NewTLSWrapper(sni string) (*TLSWrapper, error) {
	cert, err := generateSelfSigned()
	if err != nil {
		return nil, err
	}

	serverCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"h2", "http/1.1"},
	}

	if sni == "" {
		sni = "www.google.com"
	}

	return &TLSWrapper{
		serverTLS: serverCfg,
		// Pin the same Chrome ClientHello the HTTP paths use so the libp2p uTLS
		// fingerprint is deterministic and matches the advertised UA (M7).
		clientID:     ChromeHelloID,
		sni:          sni,
		sessionCache: utls.NewLRUClientSessionCache(32),
	}, nil
}

// SetKnockKey enables knock authentication on the client (dial) side.
func (w *TLSWrapper) SetKnockKey(key []byte) {
	w.knockKey = key
}

// SetGatekeeper enables knock authentication on the server (listen) side.
// The gatekeeper validates knocks and serves cover content to failed connections.
func (w *TLSWrapper) SetGatekeeper(g interface{ Authenticate(net.Conn) bool }) {
	w.gatekeeper = g
}

// SetObfsKey enables AES-CTR wire obfuscation for all connections.
func (w *TLSWrapper) SetObfsKey(key []byte) {
	w.obfsKey = key
}

func (w *TLSWrapper) WrapClient(conn net.Conn) (net.Conn, error) {
	uconn := utls.UClient(conn, &utls.Config{
		ServerName:         w.sni,
		InsecureSkipVerify: true,
		NextProtos:         []string{"h2", "http/1.1"},
		ClientSessionCache: w.sessionCache,
	}, w.clientID)

	if err := uconn.Handshake(); err != nil {
		conn.Close()
		return nil, err
	}

	// Send knock authentication if gatekeeper is enabled. Use the single
	// canonical implementation in pkg/stealth so the wire format (timestamp +
	// nonce + HMAC) never drifts between the dial and listen sides.
	if w.knockKey != nil {
		if err := stealth.SendKnock(uconn, w.knockKey); err != nil {
			uconn.Close()
			return nil, err
		}
	}

	var result net.Conn = uconn
	if w.obfsKey != nil {
		oc, err := stealth.WrapObfsClient(result, w.obfsKey)
		if err != nil {
			uconn.Close()
			return nil, err
		}
		result = oc
	}

	return result, nil
}

func (w *TLSWrapper) WrapServer(conn net.Conn) (net.Conn, error) {
	tlsConn := tls.Server(conn, w.serverTLS)
	tlsConn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := tlsConn.Handshake(); err != nil {
		conn.Close()
		return nil, err
	}
	tlsConn.SetDeadline(time.Time{})

	// Validate knock if gatekeeper is enabled
	if w.gatekeeper != nil {
		if !w.gatekeeper.Authenticate(tlsConn) {
			// Connection handed to cover site — don't close here
			return nil, errKnockFailed
		}
	}

	var result net.Conn = tlsConn
	if w.obfsKey != nil {
		oc, err := stealth.WrapObfsServer(result, w.obfsKey)
		if err != nil {
			tlsConn.Close()
			return nil, err
		}
		result = oc
	}

	return result, nil
}

// errKnockFailed is returned when a connection fails knock authentication.
// The connection has been handed to the cover site and must not be used.
var errKnockFailed = fmt.Errorf("knock authentication failed")

func (w *TLSWrapper) WrapListener(ln net.Listener) net.Listener {
	return &tlsListener{inner: ln, wrapper: w}
}

type tlsListener struct {
	inner   net.Listener
	wrapper *TLSWrapper
}

func (l *tlsListener) Accept() (net.Conn, error) {
	conn, err := l.inner.Accept()
	if err != nil {
		return nil, err
	}
	return l.wrapper.WrapServer(conn)
}

func (l *tlsListener) Close() error {
	return l.inner.Close()
}

func (l *tlsListener) Addr() net.Addr {
	return l.inner.Addr()
}

func generateSelfSigned() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}

	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	template := &x509.Certificate{
		SerialNumber: serial,
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}

	return tls.Certificate{
		Certificate: [][]byte{certDER},
		PrivateKey:  key,
	}, nil
}
