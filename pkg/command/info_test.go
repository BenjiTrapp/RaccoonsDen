package command

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"regexp"
	"strings"
	"testing"
)

// TestInfoSelfSHA256 verifies the info command emits a SelfSHA256 line whose
// value is the real SHA-256 of the running test binary — the value the
// controller's BlueCheck inventory keys off.
func TestInfoSelfSHA256(t *testing.T) {
	out, err := NewInfoCommand().Execute(context.Background(), "")
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}

	m := regexp.MustCompile(`(?m)^SelfSHA256: ([0-9a-f]{64})$`).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no SelfSHA256 line in info output:\n%s", out)
	}

	exe, err := os.Executable()
	if err != nil {
		t.Skipf("cannot resolve test executable: %v", err)
	}
	data, err := os.ReadFile(exe)
	if err != nil {
		t.Skipf("cannot read test executable: %v", err)
	}
	sum := sha256.Sum256(data)
	if want := hex.EncodeToString(sum[:]); m[1] != want {
		t.Errorf("SelfSHA256 = %s, want %s", m[1], want)
	}
}

// TestInfoBaselineLines guards the stable lines the web UI / inventory parse.
func TestInfoBaselineLines(t *testing.T) {
	out, err := NewInfoCommand().Execute(context.Background(), "")
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	for _, prefix := range []string{"OS/Arch:", "Hostname:", "Elevated:", "PID:"} {
		if !strings.Contains(out, prefix) {
			t.Errorf("info output missing %q line:\n%s", prefix, out)
		}
	}
}
