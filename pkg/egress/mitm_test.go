package egress

import (
	"crypto/x509"
	"testing"
)

func TestCAMintsVerifiableLeaf(t *testing.T) {
	ca, err := NewCA()
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	// The CA cert must parse and be a CA.
	pemBytes := ca.CertPEM()
	if len(pemBytes) == 0 {
		t.Fatal("empty CA PEM")
	}
	if !ca.cert.IsCA {
		t.Fatal("CA cert IsCA=false")
	}

	leaf, err := ca.LeafFor("example.com")
	if err != nil {
		t.Fatalf("LeafFor: %v", err)
	}
	if leaf.Leaf == nil {
		t.Fatal("leaf.Leaf not populated")
	}

	// The leaf must chain to the CA and cover the SNI host.
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	if _, err := leaf.Leaf.Verify(x509.VerifyOptions{DNSName: "example.com", Roots: roots}); err != nil {
		t.Fatalf("leaf does not verify against CA: %v", err)
	}

	// Second call for the same host is cached (same pointer).
	leaf2, _ := ca.LeafFor("example.com")
	if leaf2 != leaf {
		t.Error("LeafFor did not cache per host")
	}
}
