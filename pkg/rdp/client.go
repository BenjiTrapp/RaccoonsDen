package rdp

import (
	"bufio"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net"
	"sync"
	"time"
)

// Config is what an RDP connection needs that cannot be guessed.
type Config struct {
	Addr     string // host:port, e.g. 10.0.0.5:3389
	Domain   string // may be empty for a local account
	Username string
	Password string

	Workstation string // name this client reports; empty is accepted

	Width  uint16 // desktop width to request; 0 → 1280
	Height uint16 // desktop height to request; 0 → 800

	// Timeout bounds each read and write DURING THE CONNECT SEQUENCE, where a
	// silent server means a stuck handshake and giving up is right.
	Timeout time.Duration

	// Dial replaces the TCP connection, so a session can travel over something
	// other than a direct socket.
	//
	// WHY IT IS A HOOK AND NOT A FEATURE OF THIS PACKAGE. The in-console viewer
	// runs inside the CONTROLLER, which is not a mesh node — it drives the
	// operator's rascal over a control socket. So "RDP through the mesh" cannot
	// be a dial option here; it is a local port the rascal opened, and the
	// caller knows how to arrange that. This package's job ends at "give me a
	// stream to the server".
	Dial func(network, addr string) (net.Conn, error)

	// IdleTimeout bounds reads once the session is active. Zero means NO
	// deadline, and zero is the default.
	//
	// WHY THIS IS A SEPARATE FIELD. Using the connect timeout for the update loop
	// kills an idle session: a desktop nobody is touching sends nothing, so after
	// twenty quiet seconds the read failed with "i/o timeout" and the viewer went
	// dark. The first input event then went to a dead connection. An idle remote
	// desktop is the normal case, not a fault.
	IdleTimeout time.Duration
}

func (c *Config) defaults() {
	if c.Width == 0 {
		c.Width = 1280
	}
	if c.Height == 0 {
		c.Height = 800
	}
	if c.Timeout == 0 {
		c.Timeout = 15 * time.Second
	}
}

// Client is a connected RDP session.
type Client struct {
	cfg  Config
	conn net.Conn // the TLS connection after the negotiation

	// selectedProtocol is what the SERVER chose, which is not always what was
	// asked for.
	selectedProtocol uint32

	// serverCertFingerprint is kept so the caller can show it. RDP certificates
	// are self-signed by default, so a fingerprint is the only thing an operator
	// can actually compare against a previous session.
	serverCertFingerprint string

	// credsspVersion is what the SERVER reported, which decides how the
	// public-key binding is computed.
	credsspVersion int
	authenticated  bool

	// Negotiated session parameters, filled in as the stages complete.
	desktopWidth  uint16
	desktopHeight uint16
	shareID       uint32
	userID        uint16
	ioChannelID   uint16
	channelIDs    []uint16
	joined        []uint16
	serverBPP     uint16
	active        bool
	fb            *Framebuffer
	fragBuf       []byte

	// sendMu serialises writes: the update loop and the input path are different
	// goroutines, and two interleaved PDUs on one TLS connection are two corrupt
	// PDUs.
	sendMu sync.Mutex

	// r buffers reads so the first byte can decide between the slow and the fast
	// path without consuming it from the connection.
	r *bufio.Reader
}

// SelectedProtocol reports what the server chose: protocolRDP, protocolSSL or
// protocolHybrid.
func (c *Client) SelectedProtocol() uint32 { return c.selectedProtocol }

// CredSSPSelected reports whether the SERVER chose NLA — i.e. whether
// Authenticate must run at all.
//
// Callers need this bit, which is why it is exported rather than leaving them to
// compare SelectedProtocol against constants this package keeps private. Dial
// deliberately asks for Hybrid *or* SSL, so the answer is genuinely unknown
// until the server replies: a host with NLA disabled answers protocolSSL, and
// Authenticate then fails by design because there is no CredSSP exchange to
// run. A caller that skips the stage on this predicate works against both kinds
// of host; one that always authenticates works only against the first.
func (c *Client) CredSSPSelected() bool { return c.selectedProtocol&protocolHybrid != 0 }

// ServerCertFingerprint is the SHA-256 of the server's leaf certificate, hex,
// colon-separated. Empty before the TLS stage.
func (c *Client) ServerCertFingerprint() string { return c.serverCertFingerprint }

// DesktopSize reports the size the server actually granted, which can differ
// from the size requested.
func (c *Client) DesktopSize() (uint16, uint16) { return c.desktopWidth, c.desktopHeight }

// Dial performs the X.224 negotiation and the TLS handshake and returns a
// client ready for the CredSSP stage.
//
// NLA IS ASKED FOR FIRST, deliberately. Asking for standard RDP security against
// a hardened host gets failure code 5 and nothing else; asking for Hybrid gets
// either Hybrid or a specific reason. The server's answer is recorded rather
// than assumed, because a host that has NLA *disabled* answers protocolSSL and
// the CredSSP stage must then be skipped — a client that ploughed on with
// CredSSP against such a host would hang.
func Dial(cfg Config) (*Client, error) {
	cfg.defaults()

	dial := cfg.Dial
	if dial == nil {
		dial = func(network, addr string) (net.Conn, error) {
			return net.DialTimeout(network, addr, cfg.Timeout)
		}
	}
	raw, err := dial("tcp", cfg.Addr)
	if err != nil {
		return nil, fmt.Errorf("rdp: dial %s: %w", cfg.Addr, err)
	}
	c := &Client{cfg: cfg}

	if err := raw.SetDeadline(time.Now().Add(cfg.Timeout)); err != nil {
		raw.Close()
		return nil, err
	}

	// ── X.224 negotiation ──
	if err := writeTPKT(raw, x224ConnectionRequest(protocolHybrid|protocolSSL)); err != nil {
		raw.Close()
		return nil, fmt.Errorf("rdp: send connection request: %w", err)
	}
	confirm, err := readTPKT(raw)
	if err != nil {
		raw.Close()
		return nil, fmt.Errorf("rdp: read connection confirm: %w", err)
	}
	selected, err := parseConnectionConfirm(confirm)
	if err != nil {
		raw.Close()
		return nil, err
	}
	c.selectedProtocol = selected

	if selected == protocolRDP {
		raw.Close()
		return nil, fmt.Errorf("rdp: server selected legacy standard RDP security (RC4 with " +
			"an RSA key exchange), which this client does not implement — it is disabled by " +
			"default on anything current and its crypto is broken")
	}

	// ── TLS ──
	//
	// InsecureSkipVerify is not laziness and not a default to be fixed later: an
	// RDP server's certificate is SELF-SIGNED unless an enterprise CA issued one,
	// so there is no chain to verify and mstsc itself shows a warning and
	// continues. What replaces verification is the fingerprint, exposed so the
	// operator can compare it with the previous session — which is the actual
	// defence against a machine-in-the-middle here.
	host, _, splitErr := net.SplitHostPort(cfg.Addr)
	if splitErr != nil {
		host = cfg.Addr
	}
	tlsConn := tls.Client(raw, &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
		// TLS 1.3 IS CAPPED OUT DELIBERATELY. Windows offers it and the handshake
		// completes, and then the CredSSP exchange goes SILENT: the server accepts
		// the authenticate and never answers, with no alert and no error code.
		// Capping at 1.2 turns that into a working session — the same client code,
		// one line different. Measured against Windows 11 (build 26100).
		MaxVersion: tls.VersionTLS12,
	})
	if err := tlsConn.Handshake(); err != nil {
		raw.Close()
		return nil, fmt.Errorf("rdp: TLS handshake: %w", err)
	}
	st := tlsConn.ConnectionState()
	if len(st.PeerCertificates) > 0 {
		c.serverCertFingerprint = fingerprint(st.PeerCertificates[0])
	}
	c.conn = tlsConn
	return c, nil
}

// CredSSPVersion is the version the server reported, 0 before authentication.
func (c *Client) CredSSPVersion() int { return c.credsspVersion }

// Authenticated reports whether the CredSSP exchange completed.
func (c *Client) Authenticated() bool { return c.authenticated }

// Authenticate runs NLA. It is a separate step from Dial so a caller can inspect
// the certificate fingerprint before sending credentials to whatever presented
// it — which is the only check available when the certificate is self-signed.
func (c *Client) Authenticate() error {
	if c.selectedProtocol&protocolHybrid == 0 {
		return fmt.Errorf("rdp: the server selected protocol %d, not CredSSP — there is "+
			"nothing to authenticate at this layer", c.selectedProtocol)
	}
	return c.authenticate()
}

// Close releases the connection.
func (c *Client) Close() error {
	if c.conn != nil {
		return c.conn.Close()
	}
	return nil
}

// TLSVersion reports the negotiated TLS version as a string, for the operator's
// benefit: an RDP host pinned to TLS 1.0 is a finding in itself.
func (c *Client) TLSVersion() string {
	tc, ok := c.conn.(*tls.Conn)
	if !ok {
		return ""
	}
	switch tc.ConnectionState().Version {
	case tls.VersionTLS10:
		return "TLS1.0"
	case tls.VersionTLS11:
		return "TLS1.1"
	case tls.VersionTLS12:
		return "TLS1.2"
	case tls.VersionTLS13:
		return "TLS1.3"
	default:
		return fmt.Sprintf("0x%04x", tc.ConnectionState().Version)
	}
}

func fingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	h := hex.EncodeToString(sum[:])
	out := make([]byte, 0, len(h)+len(h)/2)
	for i := 0; i < len(h); i += 2 {
		if i > 0 {
			out = append(out, ':')
		}
		out = append(out, h[i], h[i+1])
	}
	return string(out)
}

// publicKeyDER returns the bytes CredSSP binds the channel to (MS-CSSP 3.1.5):
// both sides seal a hash over them, so a machine-in-the-middle that terminated
// the TLS session cannot reproduce the confirmation.
//
// WHICH BYTES, EXACTLY, IS THE WHOLE PROBLEM. The specification says "the public
// key", and there are two DER encodings of one: the X.509
// SubjectPublicKeyInfo (AlgorithmIdentifier + BIT STRING) and the PKCS#1
// RSAPublicKey (SEQUENCE of modulus and exponent). Windows binds to the
// PKCS#1 form — it is what OpenSSL's i2d_PublicKey produces, which is what
// every working client feeds the hash.
//
// Go's x509.Certificate hands out the OTHER one in RawSubjectPublicKeyInfo, and
// using it produced the most expensive symptom available: NTLM authentication
// SUCCEEDED (the host logged event 4624, logon type 3, NTLM V2) and then the
// server went silent — no error code, no close, just no answer. The credentials
// were right, the sealing was right, and the bytes under the hash were wrong.
func (c *Client) publicKeyDER() ([]byte, error) {
	tc, ok := c.conn.(*tls.Conn)
	if !ok {
		return nil, fmt.Errorf("rdp: no TLS connection, so there is no public key to bind to")
	}
	certs := tc.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return nil, fmt.Errorf("rdp: the server presented no certificate")
	}
	switch pub := certs[0].PublicKey.(type) {
	case *rsa.PublicKey:
		return x509.MarshalPKCS1PublicKey(pub), nil
	default:
		// An RDP server certificate is RSA in every deployment this can reach;
		// an ECDSA one would need its own encoding and is refused rather than
		// bound to bytes that would silently fail to match.
		return nil, fmt.Errorf("rdp: the server's certificate carries a %T public key; "+
			"CredSSP's channel binding here is defined for RSA", pub)
	}
}
