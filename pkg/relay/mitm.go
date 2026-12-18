package relay

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"sync"
	"time"
)

// MITMCA is an in-memory certificate authority used ONLY to terminate the
// operator's OWN browser TLS on the SOCKS-hijack leg, so HTTPS-target browsing
// can be decrypted and re-issued over the authenticated relay connection. It is
// generated fresh per hijack.
//
// HONESTY / SCOPE: this is a local intercepting proxy for the operator's own
// browser — exactly like mitmproxy/Burp. It is NOT a bypass of anyone's trust:
//
//   - The operator must import CACertPEM() into their OWN browser/OS trust store
//     for the minted leaf certs to validate; otherwise the browser warns. We do
//     not and cannot forge a chain the browser trusts without that import.
//   - It does not impersonate the target to the victim, nor break the target's
//     real certificate — the victim is coerced over SMB/HTTP (capture side); the
//     upstream leg to the real target uses its genuine TLS (see HTTPTarget).
//   - Cert-pinned / HSTS-preloaded apps will still refuse even with the CA
//     imported (documented rest-gap).
type MITMCA struct {
	caCert *x509.Certificate
	caKey  *ecdsa.PrivateKey
	caPEM  []byte

	mu   sync.Mutex
	leaf map[string]*tls.Certificate
}

// caIdentities are generic, non-attributing subjects for the ephemeral MITM CA.
// A fixed framework name here (previously CN "Raccoon Relay MITM CA" / O
// "raccoons-den") is a forensic attribution string baked into the shipped
// binary and into every cert the CA issues — it names the framework and, being
// a single static value, correlates across deployments. Instead we pick a
// believable, generic corporate-CA identity per generation. These mimic the
// benign look of an enterprise TLS-inspection / web-proxy CA, which is exactly
// the role this CA plays on the operator's own hijack leg. They intentionally
// do NOT impersonate any real vendor (no trademarked names).
var caIdentities = []pkix.Name{
	{CommonName: "Internal Issuing CA", Organization: []string{"IT Services"}},
	{CommonName: "Corporate Proxy CA", Organization: []string{"Network Security"}},
	{CommonName: "SSL Inspection Root CA", Organization: []string{"Information Security"}},
	{CommonName: "Web Gateway CA", Organization: []string{"Enterprise IT"}},
}

// pickCAIdentity returns a random subject from caIdentities using crypto/rand so
// the CA subject varies per generation instead of presenting one static,
// framework-naming value. Falls back to the first entry if rand fails.
func pickCAIdentity() pkix.Name {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(len(caIdentities))))
	if err != nil {
		return caIdentities[0]
	}
	return caIdentities[n.Int64()]
}

// NewMITMCA generates a fresh ephemeral CA.
func NewMITMCA() (*MITMCA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pickCAIdentity(),
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	caCert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &MITMCA{
		caCert: caCert,
		caKey:  key,
		caPEM:  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		leaf:   make(map[string]*tls.Certificate),
	}, nil
}

// CACertPEM returns the PEM-encoded CA certificate (public — safe to print) for
// the operator to import into their browser/OS trust store.
func (c *MITMCA) CACertPEM() []byte { return c.caPEM }

func randSerial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
}

// leafFor mints (and caches) a leaf certificate for host, signed by the CA.
func (c *MITMCA) leafFor(host string) (*tls.Certificate, error) {
	host = stripPort(host)

	c.mu.Lock()
	if cert, ok := c.leaf[host]; ok {
		c.mu.Unlock()
		return cert, nil
	}
	c.mu.Unlock()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: host},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.caCert, &key.PublicKey, c.caKey)
	if err != nil {
		return nil, err
	}
	leaf, _ := x509.ParseCertificate(der)
	cert := &tls.Certificate{
		Certificate: [][]byte{der, c.caCert.Raw},
		PrivateKey:  key,
		Leaf:        leaf,
	}

	c.mu.Lock()
	c.leaf[host] = cert
	c.mu.Unlock()
	return cert, nil
}

// ServerTLSConfig is the exported form of serverTLSConfig, reused by the
// on-target forward proxy (pkg/command/proxy.go) so its HTTPS-decrypt leg mints
// leaf certs from the same generic, non-attributing CA identity pool. Keeping
// one CA implementation avoids re-baking a second (potentially framework-named)
// certificate authority into the rascal binary.
func (c *MITMCA) ServerTLSConfig(defaultHost string) *tls.Config {
	return c.serverTLSConfig(defaultHost)
}

// serverTLSConfig returns a tls.Config that mints certs on demand from the
// ClientHello SNI, falling back to defaultHost when no SNI is present.
func (c *MITMCA) serverTLSConfig(defaultHost string) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"}, // we bridge HTTP/1.1 over the relay
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			name := hello.ServerName
			if name == "" {
				name = stripPort(defaultHost)
			}
			return c.leafFor(name)
		},
	}
}

// stripPort returns the host portion of a "host:port" (or the input unchanged).
func stripPort(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return hostport
}
