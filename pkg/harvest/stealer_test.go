package harvest

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"strings"
	"testing"
)

// planted marks the fixture bytes we expect to be exfiltrated only with Full.
const plantedWalletBytes = "PLAINTEXT-WALLET-VAULT-BYTES-0001"

func TestCollectWallets_LocatesAndRedacts(t *testing.T) {
	home := setupHome(t)

	// Desktop wallet: plant the first candidate (Exodus vault).
	wallets := desktopWalletPaths(home)
	if len(wallets) == 0 {
		t.Fatal("no desktop wallet candidates for this OS")
	}
	writeFile(t, wallets[0].path, plantedWalletBytes)

	// Browser-extension wallet: plant a MetaMask LevelDB file under the first
	// Chromium user-data root's Default profile.
	roots := chromiumUserDataDirs(home)
	extFile := join(roots[0], "Default", "Local Extension Settings",
		extensionWallets[0].id, "000003.ldb")
	writeFile(t, extFile, plantedWalletBytes)

	// Redacted by default.
	res := Collect(context.Background(), Options{Wallets: true})
	var sawDesktop, sawExt bool
	for _, f := range res.Findings {
		if f.Collector != CollectorWallets {
			continue
		}
		if f.Value != "" {
			t.Errorf("wallet finding carries Value in redacted mode: %q", f.Value)
		}
		if strings.Contains(f.Preview+f.Detail, plantedWalletBytes) {
			t.Errorf("wallet finding leaked raw bytes: %+v", f)
		}
		switch f.Type {
		case "desktop_wallet":
			sawDesktop = true
		case "ext_wallet_vault":
			sawExt = true
		}
	}
	if !sawDesktop {
		t.Error("expected a desktop_wallet finding")
	}
	if !sawExt {
		t.Error("expected an ext_wallet_vault finding")
	}

	// A wallets OpSec warning must be present.
	if !hasWarnPrefix(res.Warnings, "wallets:") {
		t.Errorf("expected a wallets OpSec warning; got %v", res.Warnings)
	}

	// With Full, the raw bytes are attached (base64) but the preview stays clean.
	full := Collect(context.Background(), Options{Wallets: true, Full: true})
	if !anyValueContains(t, full.Findings, CollectorWallets, plantedWalletBytes) {
		t.Error("Full mode should attach the raw wallet bytes")
	}
}

func TestCollectTokens_LocatesDiscordStore(t *testing.T) {
	home := setupHome(t)

	apps := chatAppStores(home)
	var discord chatApp
	for _, a := range apps {
		if a.name == "Discord" {
			discord = a
			break
		}
	}
	if discord.dir == "" {
		t.Fatal("no Discord store path for this OS")
	}
	writeFile(t, discord.localState, `{"os_crypt":{"encrypted_key":"x"}}`)
	writeFile(t, join(discord.dir, "000005.ldb"), "encrypted-token-blob")

	res := Collect(context.Background(), Options{Tokens: true})
	var sawState, sawStore bool
	for _, f := range res.Findings {
		if f.Collector != CollectorTokens {
			continue
		}
		if f.Value != "" {
			t.Errorf("token finding carries Value in redacted mode: %q", f.Value)
		}
		switch f.Type {
		case "app_local_state":
			sawState = true
		case "app_token_store":
			sawStore = true
		}
	}
	if !sawState || !sawStore {
		t.Errorf("expected Discord local_state + token_store findings (state=%v store=%v)", sawState, sawStore)
	}
	if !hasWarnPrefix(res.Warnings, "tokens:") {
		t.Errorf("expected a tokens OpSec warning; got %v", res.Warnings)
	}
}

func TestCollectFileSweep_MatchesHighValueDocs(t *testing.T) {
	home := setupHome(t)
	writeFile(t, join(home, "Desktop", "seed-phrase.txt"), "twelve secret words here")
	writeFile(t, join(home, "Documents", "vault.kdbx"), "KeePassvaultbytes")
	writeFile(t, join(home, "Downloads", "vacation.jpg"), "not a secret")

	res := Collect(context.Background(), Options{Files: true})
	hits := map[string]bool{}
	for _, f := range res.Findings {
		if f.Collector == CollectorFileSweep {
			hits[f.Path] = true
			if f.Value != "" {
				t.Errorf("file-sweep finding carries Value in redacted mode: %q", f.Value)
			}
		}
	}
	if !hits[join(home, "Desktop", "seed-phrase.txt")] {
		t.Error("expected the seed-phrase.txt hit (name hint)")
	}
	if !hits[join(home, "Documents", "vault.kdbx")] {
		t.Error("expected the vault.kdbx hit (extension)")
	}
	if hits[join(home, "Downloads", "vacation.jpg")] {
		t.Error("vacation.jpg is not high-value and must not be swept")
	}
}

func TestStealerProfile_EnablesAllStagesAndWarns(t *testing.T) {
	setupHome(t)
	res := Collect(context.Background(), Options{Stealer: true})
	if !hasWarnPrefix(res.Warnings, "stealer profile:") {
		t.Errorf("expected the stealer-profile emulation warning; got %v", res.Warnings)
	}
	// The profile turns on the loud sub-collectors, so their warnings appear too.
	for _, p := range []string{"browser:", "wallets:", "tokens:", "files:"} {
		if !hasWarnPrefix(res.Warnings, p) {
			t.Errorf("stealer profile should trigger the %q warning; got %v", p, res.Warnings)
		}
	}
}

func TestBundle_FoldsArtifactsIntoOneArchive(t *testing.T) {
	home := setupHome(t)
	wallets := desktopWalletPaths(home)
	writeFile(t, wallets[0].path, plantedWalletBytes)

	// Bundle without Full: nothing to archive, but a warning explains why.
	noFull := Collect(context.Background(), Options{Wallets: true, Bundle: true})
	if bundleFinding(noFull.Findings) != nil {
		t.Error("bundle without Full must not produce a stealer_bundle")
	}
	if !hasWarnPrefix(noFull.Warnings, "bundle:") {
		t.Errorf("expected a bundle warning explaining the no-Full no-op; got %v", noFull.Warnings)
	}

	// Bundle with Full: one stealer_bundle ZIP, and the individual wallet
	// finding's raw Value is moved into the archive (cleared on the finding).
	full := Collect(context.Background(), Options{Wallets: true, Full: true, Bundle: true})
	b := bundleFinding(full.Findings)
	if b == nil {
		t.Fatal("expected a stealer_bundle finding with Full+Bundle")
	}
	if !strings.HasPrefix(b.Value, "base64:") {
		t.Fatalf("bundle Value should be base64 ZIP bytes: %q", b.Preview)
	}
	// The ZIP must actually contain the planted bytes — read as a ZIP, not searched as a
	// byte blob. The first version of this check looked for the raw string inside the
	// archive, which only worked while compress/flate happened to emit a STORED block for
	// those 33 bytes: it passed on go1.27 and failed on the go1.26.6 the CI pinned from
	// go.mod at the time. A test that asserts how the standard library encodes something
	// fails on a toolchain bump and says nothing about this package — and go.mod has since
	// moved to go1.27.4, which is exactly that bump.
	zipBytes, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(b.Value, "base64:"))
	if err != nil {
		t.Fatalf("bundle base64 decode: %v", err)
	}
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		t.Fatalf("bundle is not a readable ZIP: %v", err)
	}
	var found string
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatalf("opening %s in the bundle: %v", f.Name, err)
		}
		content, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatalf("reading %s in the bundle: %v", f.Name, err)
		}
		if strings.Contains(string(content), plantedWalletBytes) {
			found = f.Name
			break
		}
	}
	if found == "" {
		names := make([]string, 0, len(zr.File))
		for _, f := range zr.File {
			names = append(names, f.Name)
		}
		t.Errorf("no entry in the bundle carries the planted wallet bytes; entries: %v", names)
	}
	// ...and the per-file wallet finding must no longer carry the raw bytes.
	for _, f := range full.Findings {
		if f.Collector == CollectorWallets && strings.Contains(f.Value, plantedWalletBytes) {
			t.Errorf("bundled finding still carries raw Value; should be moved into the archive: %+v", f)
		}
	}
}

// --- helpers ---

func hasWarnPrefix(warnings []string, prefix string) bool {
	for _, w := range warnings {
		if strings.HasPrefix(w, prefix) {
			return true
		}
	}
	return false
}

func bundleFinding(findings []Finding) *Finding {
	for i := range findings {
		if findings[i].Type == "stealer_bundle" {
			return &findings[i]
		}
	}
	return nil
}

func anyValueContains(t *testing.T, findings []Finding, col, want string) bool {
	t.Helper()
	for _, f := range findings {
		if f.Collector != col || !strings.HasPrefix(f.Value, "base64:") {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(f.Value, "base64:"))
		if err != nil {
			continue
		}
		if strings.Contains(string(raw), want) {
			return true
		}
	}
	return false
}
