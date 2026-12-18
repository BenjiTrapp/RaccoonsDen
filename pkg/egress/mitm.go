package egress

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"sync"
	"time"
)

// CA is an in-memory certificate authority used by the local MITM proxy to mint
// leaf certificates on the fly for each host a tool connects to. Nothing touches
// disk; the operator trusts CACertPEM() in whatever tool they point at the proxy.
type CA struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	certDER []byte

	mu    sync.Mutex
	leafs map[string]*tls.Certificate
	// now/serial are injectable so tests are deterministic.
	now    func() time.Time
	serial func() *big.Int
}

// NewCA generates a fresh ECDSA P-256 CA valid for a year.
func NewCA() (*CA, error) {
	return newCAAt(time.Now, sequentialSerial())
}

func newCAAt(now func() time.Time, serial func() *big.Int) (*CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("egress ca: keygen: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               pkix.Name{CommonName: "raccoons-den egress MITM CA", Organization: []string{"raccoons-den"}},
		NotBefore:             now().Add(-time.Hour),
		NotAfter:              now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("egress ca: self-sign: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("egress ca: parse: %w", err)
	}
	return &CA{
		cert: cert, key: key, certDER: der,
		leafs:  map[string]*tls.Certificate{},
		now:    now,
		serial: serial,
	}, nil
}

// CertPEM returns the CA certificate in PEM form for the operator to trust.
func (c *CA) CertPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.certDER})
}

// LeafFor returns (minting + caching on first use) a leaf certificate for host.
func (c *CA) LeafFor(host string) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if lf, ok := c.leafs[host]; ok {
		return lf, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("egress leaf: keygen: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: c.serial(),
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    c.now().Add(-time.Hour),
		NotAfter:     c.now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	// A literal IP host must go in IPAddresses (SAN), not DNSNames, or TLS
	// verification of an IP-addressed connection fails.
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &key.PublicKey, c.key)
	if err != nil {
		return nil, fmt.Errorf("egress leaf: sign %s: %w", host, err)
	}
	lf := &tls.Certificate{
		Certificate: [][]byte{der, c.certDER},
		PrivateKey:  key,
		Leaf:        mustLeaf(der),
	}
	c.leafs[host] = lf
	return lf, nil
}

func mustLeaf(der []byte) *x509.Certificate {
	crt, _ := x509.ParseCertificate(der)
	return crt
}

// sequentialSerial hands out monotonically increasing serials without relying on
// wall-clock or randomness for uniqueness within a process.
func sequentialSerial() func() *big.Int {
	var mu sync.Mutex
	n := int64(1)
	return func() *big.Int {
		mu.Lock()
		defer mu.Unlock()
		s := big.NewInt(n)
		n++
		return s
	}
}
