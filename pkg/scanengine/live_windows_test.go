//go:build windows

package scanengine

import (
	"os"
	"testing"
)

// The live test runs only when an operator points it at a real engine, because
// nothing else can exercise a native DLL. It is gated on an environment variable
// rather than a path in the tree so CI stays green and a developer with the
// engine can run it deliberately:
//
//	RD_SCANENGINE=C:\tools\scan.dll go test ./pkg/scanengine -run Live -v
//
// What it proves, and what it does not: that the engine loads, initialises,
// scans a buffer and reports a well-formed verdict through THIS binding. It does
// not prove the numbers are right — that is the engine's business — and it does
// not prove the ABI for a different engine version.
func TestLiveScan(t *testing.T) {
	path := os.Getenv("RD_SCANENGINE")
	if path == "" {
		t.Skip("set RD_SCANENGINE to an engine DLL to run the live scan test")
	}
	e, err := Open(path)
	if err != nil {
		t.Fatalf("Open(%s): %v", path, err)
	}
	defer e.Close()

	info := e.Info()
	t.Logf("engine api=%s version=%s hash=%s config=%s",
		info.APIVersion, info.Version, info.Hash, info.InitConfig)
	if info.Version == "" {
		t.Error("the engine reported no version; a measurement would not be attributable")
	}

	// A tiny, unambiguous buffer: the engine must return a score and a verdict
	// for it without a callback being lost.
	res, err := e.Scan([]byte("hello, scan engine\n"), Options{})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if res.ScanResult != CodeOK {
		t.Errorf("scan result = %s, want ok", res.ScanResult)
	}
	if res.Score < 0 || res.Score > 1 {
		// Not a hard failure — the engine's range is its own — but worth seeing.
		t.Logf("score %.6f is outside the usual [0,1] band", res.Score)
	}
	t.Logf("benign probe: score=%.6f verdict=%s type=%d archive=%v",
		res.Score, res.Verdict.String(), res.FileType, res.IsArchive)

	// The engine's own telemetry must be reachable through the caller-buffer
	// shape (buf, len) that dfi_get_telemetry actually takes.
	if _, err := e.Telemetry(); err != nil {
		t.Errorf("Telemetry: %v", err)
	}
}
