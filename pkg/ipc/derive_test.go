package ipc

import (
	"strings"
	"testing"
)

func TestIPCToken_PSKDerivationDeterministic(t *testing.T) {
	t.Setenv("MESH_PSK", "unit-test-key")
	a := ipcToken()
	b := ipcToken()
	if a == "" || a != b {
		t.Fatalf("token empty or non-deterministic: %q vs %q", a, b)
	}
}

func TestIPCToken_EmptyWithoutPSK(t *testing.T) {
	t.Setenv("MESH_PSK", "")
	if got := ipcToken(); got != "" {
		t.Fatalf("expected empty token without PSK, got %q", got)
	}
}

func TestDefaultSocketPath_PSKChangesPathAndDropsStaticIOC(t *testing.T) {
	t.Setenv("MESH_PSK", "")
	base := defaultSocketPath()

	t.Setenv("MESH_PSK", "some-mesh-key")
	keyed := defaultSocketPath()

	if base == keyed {
		t.Fatalf("PSK-derived path should differ from the no-PSK default (both %q)", keyed)
	}
	// The old byte-identical IOC literals must not survive on either path.
	for _, p := range []string{base, keyed} {
		if strings.Contains(p, ".dbus-session-bus") || strings.Contains(p, "8524.3120.123456789") {
			t.Fatalf("path still carries the old static IOC literal: %q", p)
		}
	}

	// Same PSK must be reproducible so the operator CLI and rascal agree.
	if again := defaultSocketPath(); again != keyed {
		t.Fatalf("PSK-derived path not reproducible: %q vs %q", keyed, again)
	}
}
