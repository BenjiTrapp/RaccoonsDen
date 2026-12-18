package outlookbof

import (
	"encoding/base64"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/bof"
)

func TestObjectWindowsX64(t *testing.T) {
	for _, arch := range []string{"", "x64", "amd64", "x86_64"} {
		obj, err := Object("windows", arch)
		if err != nil {
			t.Fatalf("Object(windows, %q): %v", arch, err)
		}
		if len(obj) == 0 {
			t.Fatalf("Object(windows, %q): empty object", arch)
		}
		// COFF for x86-64 starts with the machine magic 0x8664 (little-endian).
		if obj[0] != 0x64 || obj[1] != 0x86 {
			t.Fatalf("Object(windows, %q): not an x64 COFF (magic %02x%02x)", arch, obj[0], obj[1])
		}
	}
}

func TestObjectRejectsNonWindows(t *testing.T) {
	for _, os := range []string{"linux", "darwin", "freebsd"} {
		if _, err := Object(os, "x64"); err == nil {
			t.Fatalf("Object(%q): expected error, got nil", os)
		}
	}
	if _, err := Object("windows", "arm64"); err == nil {
		t.Fatal("Object(windows, arm64): expected error, got nil")
	}
}

func TestBuildPayloadShape(t *testing.T) {
	cmd, err := BuildPayload("windows", "x64", "cfo@corp.de", "Q3", "<b>hi</b>", "")
	if err != nil {
		t.Fatalf("BuildPayload: %v", err)
	}
	parts := strings.Fields(cmd)
	if len(parts) != 4 || parts[0] != "bof" || parts[2] != "go" {
		t.Fatalf("unexpected command shape: %q", cmd)
	}
	if _, err := base64.StdEncoding.DecodeString(parts[1]); err != nil {
		t.Fatalf("obj not valid base64: %v", err)
	}
	rawArgs, err := base64.StdEncoding.DecodeString(parts[3])
	if err != nil {
		t.Fatalf("args not valid base64: %v", err)
	}
	// The packed args must carry the recipient we passed (null-terminated,
	// length-prefixed by PackArgs) — a cheap round-trip sanity check.
	if !strings.Contains(string(rawArgs), "cfo@corp.de") {
		t.Fatalf("packed args missing recipient: %q", rawArgs)
	}
	// And it must be the exact byte layout PackArgs emits.
	want := bof.PackArgs("cfo@corp.de", "Q3", "<b>hi</b>", "")
	if base64.StdEncoding.EncodeToString(want) != parts[3] {
		t.Fatal("packed args do not match bof.PackArgs layout/order")
	}
}

func TestBuildPayloadRejectsNonWindows(t *testing.T) {
	if _, err := BuildPayload("linux", "x64", "a@b.c", "s", "b", ""); err == nil {
		t.Fatal("expected error for linux target")
	}
}
