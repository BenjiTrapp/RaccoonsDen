//go:build darwin

package screen

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestCaptureJPEG_Darwin exercises the real screencapture path. It is tolerant
// of a missing Screen-Recording TCC grant (the common CI / headless case): on a
// denial it asserts the honest sentinel error and a matching Preflight advisory;
// with the grant it asserts a valid JPEG + plausible dimensions. Either way it
// verifies the code path, not a specific host permission state.
func TestCaptureJPEG_Darwin(t *testing.T) {
	data, w, h, err := CaptureJPEG(40)
	if err != nil {
		if !errors.Is(err, errScreenRecordingDenied) {
			t.Fatalf("unexpected error (want errScreenRecordingDenied): %v", err)
		}
		ok, adv := Preflight()
		if ok {
			t.Fatal("Preflight reported ok while CaptureJPEG failed")
		}
		if adv == "" {
			t.Fatal("Preflight returned no advisory on a denied capture")
		}
		t.Logf("Screen Recording not granted; honest denial path verified: %v", err)
		return
	}

	// Grant present: validate the JPEG we produced.
	if len(data) < 2 || data[0] != 0xFF || data[1] != 0xD8 {
		t.Fatalf("output is not a JPEG (magic %x %x, len %d)", data[0], data[1], len(data))
	}
	if w <= 0 || h <= 0 {
		t.Fatalf("implausible dimensions %dx%d", w, h)
	}
	sw, sh := ScreenSize()
	if sw != w || sh != h {
		// Displays don't change mid-test; a mismatch means one path is wrong.
		t.Fatalf("ScreenSize %dx%d != CaptureJPEG dims %dx%d", sw, sh, w, h)
	}
	if ok, adv := Preflight(); !ok || adv != "" {
		t.Fatalf("Preflight should be clean when capture works: ok=%v adv=%q", ok, adv)
	}
	t.Logf("Screen Recording granted; captured %d-byte JPEG at %dx%d", len(data), w, h)
}

// TestCaptureJPEG_LeavesNoTempArtifact ensures the transient PNG is removed
// regardless of capture outcome (the documented disk-artifact rest-gap must be
// truly transient, not leaked).
func TestCaptureJPEG_LeavesNoTempArtifact(t *testing.T) {
	before := scPNGCount(t)
	_, _, _, _ = CaptureJPEG(40)
	after := scPNGCount(t)
	if after > before {
		t.Fatalf("screencapture temp PNG leaked: before=%d after=%d", before, after)
	}
}

func scPNGCount(t *testing.T) int {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(os.TempDir(), "sc-*.png"))
	if err != nil {
		t.Fatalf("glob temp dir: %v", err)
	}
	return len(m)
}
