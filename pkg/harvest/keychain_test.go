package harvest

import (
	"context"
	"strings"
	"testing"
)

// TestCollect_KeychainWiring verifies the keychain option is wired into the
// engine on every OS: the OpSec warning is emitted before the collector runs,
// so the operator always sees the locate-only / offline-decrypt contract. On
// non-darwin the collector itself is a no-op (keychain_other.go), which must
// not produce an error.
func TestCollect_KeychainWiring(t *testing.T) {
	res := Collect(context.Background(), Options{Keychain: true})

	sawWarning := false
	for _, w := range res.Warnings {
		if strings.HasPrefix(w, "keychain (macOS):") {
			sawWarning = true
		}
	}
	if !sawWarning {
		t.Errorf("expected the keychain OpSec warning, got warnings=%v", res.Warnings)
	}
	for _, e := range res.Errors {
		if strings.HasPrefix(e, CollectorKeychain+":") {
			t.Errorf("keychain collector reported an error: %s", e)
		}
	}
}
