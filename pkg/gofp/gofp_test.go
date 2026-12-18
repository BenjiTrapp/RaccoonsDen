package gofp

import (
	"os"
	"testing"
)

// TestScanMarkers checks the two things scanMarkers must get right: it counts a
// byte pattern (not a "symbol") and it pulls the version out by regex. The
// pattern used here is deliberately the weakest marker so the count is exact.
func TestScanMarkers(t *testing.T) {
	data := []byte("xx runtime. yy runtime. zz runtime. go1.21.5 \xff Go buildinf: tail")
	findings, ver := scanMarkers(data)

	got := map[string]int{}
	for _, f := range findings {
		got[f.Marker] = f.Count
	}
	if got["runtime-symbol"] != 3 {
		t.Errorf("runtime-symbol count = %d, want 3", got["runtime-symbol"])
	}
	if got["buildinfo-magic"] != 1 {
		t.Errorf("buildinfo-magic count = %d, want 1", got["buildinfo-magic"])
	}
	if ver != "go1.21.5" {
		t.Errorf("go version = %q, want go1.21.5", ver)
	}
}

// TestVerdict pins the classification boundary. "confirmed" must require a
// decisive marker; the version+runtime pair alone is only "likely" because a
// hand-written binary could carry both strings.
func TestVerdict(t *testing.T) {
	cases := []struct {
		name     string
		findings []Finding
		want     string
	}{
		{"nothing", nil, "no-go-markers"},
		{"runtime only", []Finding{{Marker: "runtime-symbol", Count: 5}}, "no-go-markers"},
		{"runtime+version", []Finding{
			{Marker: "runtime-symbol", Count: 5},
			{Marker: "go-version", Count: 1},
		}, "likely"},
		{"buildinfo confirms", []Finding{
			{Marker: "buildinfo-magic", Count: 1, Solid: true},
		}, "confirmed"},
		{"pclntab confirms", []Finding{
			{Marker: "pclntab-magic-f1", Count: 1, Solid: true},
		}, "confirmed"},
	}
	for _, tc := range cases {
		if got := verdict(tc.findings); got != tc.want {
			t.Errorf("%s: verdict = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestIsMachO(t *testing.T) {
	if !isMachO([]byte{0xcf, 0xfa, 0xed, 0xfe}) {
		t.Error("0xcffaedfe (64-bit LE Mach-O) not recognised")
	}
	if isMachO([]byte("MZ\x90\x00")) {
		t.Error("MZ recognised as Mach-O")
	}
}

// TestInspectSelf is the end-to-end check that needs no fixture: the test binary
// is itself a Go binary, so gofp must confirm it. The format varies by host, so
// only "confirmed" and a non-empty version are asserted.
func TestInspectSelf(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	rep, err := Inspect(self)
	if err != nil {
		t.Fatal(err)
	}
	switch rep.Format {
	case "pe", "elf", "macho":
	default:
		t.Errorf("test binary format = %q, want pe|elf|macho", rep.Format)
	}
	if rep.Verdict != "confirmed" {
		t.Errorf("test binary verdict = %q, want confirmed", rep.Verdict)
	}
	if rep.GoVersion == "" {
		t.Error("test binary Go version is empty; regex failed on a known-Go file")
	}
}

// TestInspectBytesMatchesInspect pins the new entry point this package adds
// over the original cmd/gofp: a caller that already has the bytes in memory
// (a build pipeline, pkg/scanengine) must get the identical report Inspect
// would produce from the same path, without a second disk read.
func TestInspectBytesMatchesInspect(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	fromPath, err := Inspect(self)
	if err != nil {
		t.Fatal(err)
	}
	fromBytes := InspectBytes(self, data)
	if fromPath.Format != fromBytes.Format || fromPath.Verdict != fromBytes.Verdict ||
		fromPath.GoVersion != fromBytes.GoVersion || len(fromPath.Findings) != len(fromBytes.Findings) {
		t.Errorf("InspectBytes diverged from Inspect: %+v vs %+v", fromPath, fromBytes)
	}
}
