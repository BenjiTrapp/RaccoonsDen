//go:build darwin

package harvest

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCollectKeychain_LocatesUserKeychains(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	kcDir := filepath.Join(home, "Library", "Keychains")
	if err := os.MkdirAll(kcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// One real target + a decoy that must NOT be picked up.
	if err := os.WriteFile(filepath.Join(kcDir, "login.keychain-db"), []byte("KEYCHAINBYTES"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(kcDir, "notes.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Without Full: located, encrypted, NO raw value on the wire.
	found, err := collectKeychain(context.Background(), Options{})
	if err != nil {
		t.Fatalf("collectKeychain: %v", err)
	}
	var login *Finding
	for i := range found {
		if strings.HasSuffix(found[i].Path, "login.keychain-db") {
			login = &found[i]
		}
		if strings.HasSuffix(found[i].Path, "notes.txt") {
			t.Errorf("decoy non-keychain file was collected: %s", found[i].Path)
		}
	}
	if login == nil {
		t.Fatal("login.keychain-db was not located")
	}
	if !login.Encrypted {
		t.Error("keychain finding should be marked Encrypted")
	}
	if login.Collector != CollectorKeychain {
		t.Errorf("collector = %q, want %q", login.Collector, CollectorKeychain)
	}
	if login.Value != "" {
		t.Error("raw Value must be empty without Full (locate-only)")
	}
}

func TestCollectKeychain_FullAttachesBytes(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	kcDir := filepath.Join(home, "Library", "Keychains")
	if err := os.MkdirAll(kcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(kcDir, "login.keychain-db"), []byte("KEYCHAINBYTES"), 0o600); err != nil {
		t.Fatal(err)
	}

	found, err := collectKeychain(context.Background(), Options{Full: true})
	if err != nil {
		t.Fatalf("collectKeychain: %v", err)
	}
	var login *Finding
	for i := range found {
		if strings.HasSuffix(found[i].Path, "login.keychain-db") {
			login = &found[i]
		}
	}
	if login == nil {
		t.Fatal("login.keychain-db was not located")
	}
	if !strings.HasPrefix(login.Value, "base64:") {
		t.Errorf("Full run should attach base64 raw bytes, got %q", login.Value)
	}
}
