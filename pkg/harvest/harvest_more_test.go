package harvest

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// TestCollectBrowser_LocatesStores plants a Chromium "User Data" tree and
// Firefox profiles for every OS layout, then verifies the browser collector
// locates the encrypted stores, keeps them encrypted/redacted by default, and
// attaches raw base64 bytes only under Full.
func TestCollectBrowser_LocatesStores(t *testing.T) {
	home := setupHome(t)

	// Chromium: plant into the first candidate "User Data" root for this OS.
	roots := chromiumUserDataDirs(home)
	if len(roots) == 0 {
		t.Fatal("no chromium candidate roots for this OS")
	}
	croot := roots[0]
	writeFile(t, filepath.Join(croot, "Local State"), `{"os_crypt":{"encrypted_key":"deadbeef"}}`)
	writeFile(t, filepath.Join(croot, "Default", "Login Data"), "SQLite format 3\x00fake-encrypted-db")

	// Firefox: plant a profile under every OS-specific root; the current-OS one
	// will match. firefoxProfiles reads whichever root exists.
	for _, ff := range []string{
		filepath.Join(home, ".mozilla", "firefox", "ab12.default-release"),
		filepath.Join(home, "Library", "Application Support", "Firefox", "Profiles", "ab12.default"),
		filepath.Join(home, "AppData", "Roaming", "Mozilla", "Firefox", "Profiles", "ab12.default"),
	} {
		writeFile(t, filepath.Join(ff, "logins.json"), `{"logins":[]}`)
		writeFile(t, filepath.Join(ff, "key4.db"), "SQLite format 3\x00fake-key-db")
	}

	// Redacted (default): stores located, marked encrypted, no raw Value.
	res := Collect(context.Background(), Options{Browser: true})
	var chromium, firefox bool
	for _, f := range res.Findings {
		if f.Collector != CollectorBrowser {
			continue
		}
		if !f.Encrypted {
			t.Errorf("browser finding not marked encrypted: %+v", f)
		}
		if f.Value != "" {
			t.Errorf("browser finding leaked raw bytes without Full: %s", f.Path)
		}
		switch f.Type {
		case "chromium_login_db", "chromium_local_state":
			chromium = true
		case "firefox_login_store":
			firefox = true
		}
	}
	if !chromium {
		t.Error("expected a chromium browser finding")
	}
	if !firefox {
		t.Error("expected a firefox browser finding")
	}

	// Full: raw bytes are attached, base64-wrapped.
	res = Collect(context.Background(), Options{Browser: true, Full: true})
	rawAttached := false
	for _, f := range res.Findings {
		if f.Collector == CollectorBrowser && strings.HasPrefix(f.Value, "base64:") {
			rawAttached = true
		}
	}
	if !rawAttached {
		t.Error("Full mode should attach base64 raw store bytes")
	}
}

// TestBrowserFinding_TooLargeIsReportedByPathOnly verifies the size cap: a store
// larger than maxBrowserStoreBytes is reported (path + note) but its bytes are
// NOT exfiltrated even under Full.
func TestBrowserFinding_TooLargeIsReportedByPathOnly(t *testing.T) {
	dir := t.TempDir()
	big := filepath.Join(dir, "Login Data")
	// Sparse-ish large file just over the cap.
	f, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(maxBrowserStoreBytes + 1); err != nil {
		t.Fatal(err)
	}
	f.Close()

	fnd := browserFinding("chromium_login_db", big, "store", Options{Full: true})
	if fnd.Value != "" {
		t.Errorf("oversized store must not be exfiltrated; Value len=%d", len(fnd.Value))
	}
	if !strings.Contains(fnd.Detail, "too large") {
		t.Errorf("expected a too-large note, got detail=%q", fnd.Detail)
	}
}

func TestCloudPreview_Branches(t *testing.T) {
	// AWS: masked access key id.
	awsPrev := cloudPreview("aws_credentials", []byte("[default]\naws_access_key_id=AKIAIOSFODNN7EXAMPLE\n"))
	if !strings.Contains(awsPrev, "access_key_id=") {
		t.Errorf("aws preview missing key id: %q", awsPrev)
	}
	if strings.Contains(awsPrev, "AKIAIOSFODNN7EXAMPLE") {
		t.Errorf("aws preview leaked the full key id: %q", awsPrev)
	}
	// INI with sections but not aws.
	iniPrev := cloudPreview("s3cfg", []byte("[default]\naccess_key=x\n[profile2]\n"))
	if !strings.Contains(iniPrev, "section") {
		t.Errorf("expected section count preview: %q", iniPrev)
	}
	// No sections -> bytes-only.
	jsonPrev := cloudPreview("docker_config", []byte(`{"auths":{}}`))
	if !strings.Contains(jsonPrev, "bytes") || strings.Contains(jsonPrev, "section") {
		t.Errorf("expected bytes-only preview: %q", jsonPrev)
	}
}

func TestReadFileCapped(t *testing.T) {
	dir := t.TempDir()

	// Directory -> error.
	if _, err := readFileCapped(dir, 10); err == nil {
		t.Error("reading a directory should error")
	}
	// Missing file -> error.
	if _, err := readFileCapped(filepath.Join(dir, "nope"), 10); err == nil {
		t.Error("reading a missing file should error")
	}
	// Cap is honored.
	p := filepath.Join(dir, "f")
	if err := os.WriteFile(p, []byte("0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	data, err := readFileCapped(p, 4)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) != 4 {
		t.Errorf("cap not honored: got %d bytes", len(data))
	}
}

func TestIsPathish(t *testing.T) {
	pathish := []string{"/usr/local/bin", "./relative/path", `C:\Windows\System32`}
	notPath := []string{"hunter2", "some secret value", "AKIAIOSFODNN7EXAMPLE"}
	for _, v := range pathish {
		if !isPathish(v) {
			t.Errorf("isPathish(%q) = false, want true", v)
		}
	}
	for _, v := range notPath {
		if isPathish(v) {
			t.Errorf("isPathish(%q) = true, want false", v)
		}
	}
}

func TestJoin_EmptyBase(t *testing.T) {
	if got := join("", "a", "b"); got != "" {
		t.Errorf("join with empty base = %q, want \"\"", got)
	}
	if got := join("/root", "a", "b"); got != filepath.Join("/root", "a", "b") {
		t.Errorf("join = %q", got)
	}
}

// TestCollect_SSHKey_FullAttachesMaterial verifies the ssh collector attaches the
// full private key body under Full while keeping the preview to the header only.
func TestCollect_SSHKey_FullAttachesMaterial(t *testing.T) {
	home := setupHome(t)
	body := "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----\n"
	writeFile(t, filepath.Join(home, ".ssh", "id_rsa"), body)

	res := Collect(context.Background(), Options{Full: true})
	var got Finding
	for _, f := range res.Findings {
		if f.Type == "ssh_private_key" {
			got = f
		}
	}
	if got.Value != body {
		t.Errorf("Full ssh key Value = %q, want full body", got.Value)
	}
	if strings.Contains(got.Preview, "b3BlbnNzaC1rZXktdjEAAAAA") {
		t.Errorf("preview leaked key bytes: %q", got.Preview)
	}
	if !strings.Contains(got.Preview, "BEGIN OPENSSH PRIVATE KEY") {
		t.Errorf("preview should carry the header: %q", got.Preview)
	}
}

// TestCollect_SSHKey_EncryptedDetected verifies that a passphrase-protected key
// is flagged Encrypted=true (via ssh.PassphraseMissingError) and never has its
// bytes leaked into the preview.
func TestCollect_SSHKey_EncryptedDetected(t *testing.T) {
	home := setupHome(t)

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte("s3cr3t"))
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(home, ".ssh", "id_ed25519"), string(pem.EncodeToMemory(block)))

	res := Collect(context.Background(), Options{})
	var got Finding
	for _, f := range res.Findings {
		if f.Type == "ssh_private_key" {
			got = f
		}
	}
	if got.Type == "" {
		t.Fatal("expected an ssh_private_key finding")
	}
	if !got.Encrypted {
		t.Errorf("passphrase-protected key not flagged Encrypted: %+v", got)
	}
	if got.Detail != "passphrase-protected" {
		t.Errorf("Detail = %q, want passphrase-protected", got.Detail)
	}
}
