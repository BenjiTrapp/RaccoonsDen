package recon

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"strings"
	"testing"
	"unicode/utf16"
)

// encryptCpassword is the test-only inverse of DecryptCpassword: UTF-16LE
// encode → PKCS#7 pad → AES-256-CBC (MS14-025 key, zero IV) → base64 with the
// trailing '=' stripped (as GPP stores it). It lets the round-trip test verify
// the decryptor without depending on any external vector.
func encryptCpassword(t *testing.T, plaintext string) string {
	t.Helper()
	// UTF-16LE encode.
	u16 := utf16.Encode([]rune(plaintext))
	pt := make([]byte, 0, len(u16)*2)
	for _, c := range u16 {
		pt = append(pt, byte(c), byte(c>>8))
	}
	// PKCS#7 pad.
	pad := aes.BlockSize - len(pt)%aes.BlockSize
	for i := 0; i < pad; i++ {
		pt = append(pt, byte(pad))
	}
	block, err := aes.NewCipher(gppAESKey)
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}
	ct := make([]byte, len(pt))
	cipher.NewCBCEncrypter(block, make([]byte, aes.BlockSize)).CryptBlocks(ct, pt)
	return strings.TrimRight(base64.StdEncoding.EncodeToString(ct), "=")
}

func TestDecryptCpassword_RoundTrip(t *testing.T) {
	for _, pw := range []string{
		"Password1",
		"Local*ested1",
		"p@ss w0rd with spaces",
		"短い", // non-ASCII / multi-byte UTF-16
		"a",
	} {
		cp := encryptCpassword(t, pw)
		got, err := DecryptCpassword(cp)
		if err != nil {
			t.Fatalf("DecryptCpassword(%q enc of %q): %v", cp, pw, err)
		}
		if got != pw {
			t.Errorf("round-trip: got %q, want %q", got, pw)
		}
	}
}

// TestDecryptCpassword_PublicVector cross-checks against the widely published
// MS14-025 example so a silent key/IV/encoding regression is caught.
func TestDecryptCpassword_PublicVector(t *testing.T) {
	const cp = "j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw"
	const want = "Local*P4ssword!"
	got, err := DecryptCpassword(cp)
	if err != nil {
		t.Fatalf("DecryptCpassword public vector: %v", err)
	}
	if got != want {
		t.Errorf("public vector decrypted to %q, want %q", got, want)
	}
}

func TestDecryptCpassword_Errors(t *testing.T) {
	if _, err := DecryptCpassword(""); err == nil {
		t.Error("empty cpassword: expected error")
	}
	if _, err := DecryptCpassword("!!!not base64!!!"); err == nil {
		t.Error("bad base64: expected error")
	}
}

func TestParseGPPXML_Groups(t *testing.T) {
	cp := encryptCpassword(t, "Local*ested1")
	xmlDoc := `<?xml version="1.0" encoding="utf-8"?>
<Groups clsid="{3125E937-EB16-4b4c-9934-544FC6D24D26}">
  <User clsid="{DF5F1855-51E5-4d24-8B1A-D9BDE98BA1D1}" name="Administrator (built-in)"
        image="2" changed="2013-01-01 00:00:00" uid="{...}">
    <Properties action="U" newName="" fullName="" description=""
        cpassword="` + cp + `" changeLogon="0" noChange="1" neverExpires="1"
        acctDisabled="0" userName="Administrator (built-in)"/>
  </User>
</Groups>`
	findings, err := ParseGPPXML([]byte(xmlDoc))
	if err != nil {
		t.Fatalf("ParseGPPXML: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1: %+v", len(findings), findings)
	}
	f := findings[0]
	if f.Password != "Local*ested1" {
		t.Errorf("Password = %q, want Local*ested1", f.Password)
	}
	if f.Username != "Administrator (built-in)" {
		t.Errorf("Username = %q, want Administrator (built-in)", f.Username)
	}
	if f.Changed != "2013-01-01 00:00:00" {
		t.Errorf("Changed = %q", f.Changed)
	}
}

func TestParseGPPXML_ClearedPasswordSkipped(t *testing.T) {
	// A Properties element with an empty cpassword (password cleared) yields
	// no finding.
	xmlDoc := `<Groups><User><Properties cpassword="" userName="svc"/></User></Groups>`
	findings, err := ParseGPPXML([]byte(xmlDoc))
	if err != nil {
		t.Fatalf("ParseGPPXML: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("got %d findings, want 0 (empty cpassword): %+v", len(findings), findings)
	}
}

func TestParseGPPXML_ScheduledTaskRunAs(t *testing.T) {
	cp := encryptCpassword(t, "Sched!23")
	xmlDoc := `<ScheduledTasks><Task><Properties runAs="CORP\svc_task" cpassword="` + cp + `"/></Task></ScheduledTasks>`
	findings, err := ParseGPPXML([]byte(xmlDoc))
	if err != nil {
		t.Fatalf("ParseGPPXML: %v", err)
	}
	if len(findings) != 1 || findings[0].Password != "Sched!23" || findings[0].Username != `CORP\svc_task` {
		t.Fatalf("unexpected findings: %+v", findings)
	}
}
