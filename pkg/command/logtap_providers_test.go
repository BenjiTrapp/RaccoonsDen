//go:build !nocap_tap

package command

import (
	"strings"
	"testing"
)

// guidShape validates {8-4-4-4-12} hex (braces optional) without depending on the
// Windows-only parseGUID, so the catalog is checked on every platform.
func guidShape(s string) bool {
	s = strings.Trim(strings.TrimSpace(s), "{}")
	parts := strings.Split(s, "-")
	if len(parts) != 5 {
		return false
	}
	want := []int{8, 4, 4, 4, 12}
	for i, p := range parts {
		if len(p) != want[i] {
			return false
		}
		for _, c := range p {
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return false
			}
		}
	}
	return true
}

func TestCredentialProviderCatalogIsWellFormed(t *testing.T) {
	if len(credentialProviderCatalog) == 0 {
		t.Fatal("credential provider catalog is empty")
	}
	seenAlias := map[string]bool{}
	seenName := map[string]bool{}
	for _, p := range credentialProviderCatalog {
		if p.Alias == "" || p.Name == "" || p.Why == "" {
			t.Errorf("incomplete catalog entry: %+v", p)
		}
		la := strings.ToLower(p.Alias)
		if seenAlias[la] {
			t.Errorf("duplicate alias %q", p.Alias)
		}
		seenAlias[la] = true
		ln := strings.ToLower(p.Name)
		if seenName[ln] {
			t.Errorf("duplicate provider name %q", p.Name)
		}
		seenName[ln] = true
		if !guidShape(p.GUID) {
			t.Errorf("provider %q has a malformed GUID %q", p.Alias, p.GUID)
		}
		// Alias and full name must both resolve back to the same entry.
		if got, ok := lookupProviderByAlias(p.Alias); !ok || got.Name != p.Name {
			t.Errorf("alias %q did not resolve back", p.Alias)
		}
		if got, ok := lookupProviderByAlias(p.Name); !ok || got.Alias != p.Alias {
			t.Errorf("full name %q did not resolve back", p.Name)
		}
		// Case-insensitive lookup.
		if _, ok := lookupProviderByAlias(strings.ToUpper(p.Alias)); !ok {
			t.Errorf("alias %q is not case-insensitive", p.Alias)
		}
	}
}

func TestProviderPresetExpansion(t *testing.T) {
	for _, preset := range []string{"creds", "cred", "credentials", "auth", "CREDS"} {
		got, ok := expandProviderPreset(preset)
		if !ok {
			t.Fatalf("preset %q not recognized", preset)
		}
		if len(got) != len(credentialProviderCatalog) {
			t.Fatalf("preset %q expanded to %d, want %d", preset, len(got), len(credentialProviderCatalog))
		}
	}
	// A plain alias or an unknown token is not a preset.
	if _, ok := expandProviderPreset("lsa"); ok {
		t.Fatal("alias 'lsa' was treated as a preset")
	}
	if _, ok := expandProviderPreset("nope"); ok {
		t.Fatal("unknown token was treated as a preset")
	}
}

func TestLookupProviderUnknown(t *testing.T) {
	if _, ok := lookupProviderByAlias("definitely-not-a-provider"); ok {
		t.Fatal("unknown provider resolved")
	}
}

// The catalog must cover the two headline credential sources.
func TestCredentialProviderCatalogCoversKeySources(t *testing.T) {
	for _, alias := range []string{"kernel-process", "security-auditing", "dpapi"} {
		if _, ok := lookupProviderByAlias(alias); !ok {
			t.Errorf("catalog missing %q", alias)
		}
	}
}
