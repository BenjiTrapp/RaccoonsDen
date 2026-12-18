package main

// vncbofOSArch maps the console's platform token to what vncbof.Object wants.
// Its default used to be ("linux", "x64"), which meant any token it did not
// recognise — darwin included — was silently relabelled as Linux and served an
// ELF object. Combined with the console classifying "darwin/arm64" as
// "linux-arm64", a macOS peer received a Linux BOF and answered with a Mach-O
// parse error that looked like a loader defect.

import (
	"strings"
	"testing"

	"internal/sync-mesh/pkg/bof/vncbof"
)

func TestVncbofOSArchDoesNotInventAPlatform(t *testing.T) {
	known := []struct{ tok, os, arch string }{
		{"windows", "windows", "x64"},
		{"win", "windows", "x64"},
		{"linux", "linux", "x64"},
		{"", "linux", "x64"},
		{"linux-arm64", "linux", "arm64"},
		{"arm64", "linux", "arm64"},
	}
	for _, c := range known {
		os, arch := vncbofOSArch(c.tok)
		if os != c.os || arch != c.arch {
			t.Errorf("vncbofOSArch(%q) = (%q,%q), want (%q,%q)", c.tok, os, arch, c.os, c.arch)
		}
	}

	// THE CENTRAL ASSERTION. An unrecognised token must come back out, so that
	// Object() can refuse it by its real name instead of being handed "linux".
	for _, tok := range []string{"darwin", "macos", "freebsd", "nonsense"} {
		os, _ := vncbofOSArch(tok)
		if os == "linux" || os == "windows" {
			t.Errorf("vncbofOSArch(%q) returned %q — an unknown platform relabelled as a "+
				"known one is how a Mac came to be sent a Linux ELF object", tok, os)
		}
		if os != tok {
			t.Errorf("vncbofOSArch(%q) = %q, want the token passed through", tok, os)
		}
	}
}

// End to end through the two functions: the console's darwin token must produce
// a refusal, not a payload. This is the whole bug in one assertion.
func TestADarwinTokenCannotProduceAPayload(t *testing.T) {
	os, arch := vncbofOSArch("darwin")
	payload, err := vncbof.BuildPayload(os, arch, "connect", "10.0.0.1", 5500)
	if err == nil {
		t.Fatalf("a darwin peer got a dispatchable payload of %d bytes; it would be a "+
			"Linux ELF object and the peer would answer with a Mach-O parse error",
			len(payload))
	}
	if !strings.Contains(err.Error(), "macOS") {
		t.Errorf("refusal %q does not name macOS, so the operator cannot tell an "+
			"unimplemented feature from a broken peer", err)
	}
}
