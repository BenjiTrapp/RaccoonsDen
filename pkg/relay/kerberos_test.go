package relay

import (
	"bytes"
	"testing"
)

// a synthetic bare AP-REQ: [APPLICATION 14] with arbitrary content.
func fakeAPReq() []byte { return derTLV(tagAPReq, []byte{0xde, 0xad, 0xbe, 0xef}) }

func TestGSSKerberosAPReqWrapsWithMechAndTokID(t *testing.T) {
	apreq := fakeAPReq()
	gss := gssKerberosAPReq(apreq)

	tag, content, rest, err := readTLV(gss)
	if err != nil {
		t.Fatalf("readTLV: %v", err)
	}
	if tag != 0x60 {
		t.Fatalf("outer tag = 0x%02x, want 0x60 (GSS [APPLICATION 0])", tag)
	}
	if len(rest) != 0 {
		t.Fatalf("trailing bytes after GSS token")
	}
	if !bytes.HasPrefix(content, oidKerberos5) {
		t.Fatalf("GSS content does not start with Kerberos mech OID")
	}
	after := content[len(oidKerberos5):]
	if !bytes.HasPrefix(after, gssKrbTokIDAPReq) {
		t.Fatalf("missing AP-REQ TOK_ID 0x0100")
	}
	if !bytes.Equal(after[len(gssKrbTokIDAPReq):], apreq) {
		t.Fatalf("AP-REQ payload not preserved")
	}
}

func TestNormalizeKerberosGSS(t *testing.T) {
	apreq := fakeAPReq()
	gss := gssKerberosAPReq(apreq)
	// A "complete SPNEGO" input: run the bare AP-REQ through the init builder.
	spnego, err := spnegoClientInitKerberos(apreq)
	if err != nil {
		t.Fatalf("build spnego: %v", err)
	}

	tests := []struct {
		name          string
		in            []byte
		wantSPNEGO    bool
		wantMechEqual []byte // expected mechToken when not already-SPNEGO
	}{
		{"bare-apreq", apreq, false, gss},
		{"gss-kerberos", gss, false, gss},
		{"already-spnego", spnego, true, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mech, already, err := normalizeKerberosGSS(tc.in)
			if err != nil {
				t.Fatalf("normalize: %v", err)
			}
			if already != tc.wantSPNEGO {
				t.Fatalf("alreadySPNEGO = %v, want %v", already, tc.wantSPNEGO)
			}
			if tc.wantSPNEGO {
				if !bytes.Equal(mech, tc.in) {
					t.Fatalf("already-SPNEGO token must be returned verbatim")
				}
			} else if !bytes.Equal(mech, tc.wantMechEqual) {
				t.Fatalf("mechToken mismatch")
			}
		})
	}
}

func TestNormalizeKerberosGSSRejectsGarbage(t *testing.T) {
	for _, in := range [][]byte{
		nil,
		{0x30, 0x00},               // SEQUENCE, not a GSS/AP-REQ token
		derTLV(0x60, []byte{0x01}), // GSS wrapper with neither OID
	} {
		if _, _, err := normalizeKerberosGSS(in); err == nil {
			t.Fatalf("expected error for %x", in)
		}
	}
}

func TestSpnegoClientInitKerberosStructure(t *testing.T) {
	apreq := fakeAPReq()
	tok, err := spnegoClientInitKerberos(apreq)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	// Outer must be a GSS [APPLICATION 0] carrying the SPNEGO OID and advertising
	// the Kerberos mech in the mechTypes list.
	tag, content, _, err := readTLV(tok)
	if err != nil || tag != 0x60 {
		t.Fatalf("outer tag=0x%02x err=%v", tag, err)
	}
	if !bytes.HasPrefix(content, oidSPNEGO) {
		t.Fatalf("SPNEGO OID missing")
	}
	if !containsOID(tok, oidKerberos5) {
		t.Fatalf("Kerberos mech OID not advertised")
	}
	// It must be recognised as already-SPNEGO if fed back in.
	_, already, err := normalizeKerberosGSS(tok)
	if err != nil || !already {
		t.Fatalf("re-normalize: already=%v err=%v", already, err)
	}
}
