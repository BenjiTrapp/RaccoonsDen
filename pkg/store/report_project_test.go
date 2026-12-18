//go:build !nosqlite

package store

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A fresh engagement has no project, and that must be a normal answer rather
// than an error — the UI offers to create one.
func TestReportProjectAbsentIsNotAnError(t *testing.T) {
	s := openTemp(t)
	p, err := s.ReportProjectGet()
	if err != nil {
		t.Fatalf("ReportProjectGet on a fresh store: %v", err)
	}
	if p.Exists {
		t.Error("a fresh store reports an existing project")
	}
	files, err := s.ReportFiles()
	if err != nil {
		t.Fatalf("ReportFiles: %v", err)
	}
	if len(files) != 0 {
		t.Errorf("fresh store has %d report files", len(files))
	}
}

func TestReportProjectBrandingRoundTrip(t *testing.T) {
	s := openTemp(t)
	const doc = `{"company":"Globex & Sons","color_primary":"#112233"}`
	if err := s.ReportProjectSetBranding(doc); err != nil {
		t.Fatalf("SetBranding: %v", err)
	}
	p, err := s.ReportProjectGet()
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if !p.Exists {
		t.Error("project does not exist after SetBranding")
	}
	if p.Branding != doc {
		t.Errorf("branding round-trip: got %q want %q", p.Branding, doc)
	}
	if p.CreatedAt == "" || p.UpdatedAt == "" {
		t.Errorf("timestamps not stamped: created=%q updated=%q", p.CreatedAt, p.UpdatedAt)
	}

	// Upsert must replace, not duplicate: the row is pinned at id = 1.
	if err := s.ReportProjectSetBranding(`{"company":"Other"}`); err != nil {
		t.Fatalf("second SetBranding: %v", err)
	}
	p2, _ := s.ReportProjectGet()
	if !strings.Contains(p2.Branding, "Other") {
		t.Errorf("branding not replaced: %q", p2.Branding)
	}
}

// version is what lets a reconnecting editor ask "what did I miss" instead of
// reloading, so it must be monotonic per file and never reset by an update.
func TestReportFileVersionIsMonotonic(t *testing.T) {
	s := openTemp(t)
	v1, err := s.ReportFilePut("main.tex", "authored", "one", "alice")
	if err != nil {
		t.Fatalf("put: %v", err)
	}
	v2, err := s.ReportFilePut("main.tex", "authored", "two", "bob")
	if err != nil {
		t.Fatalf("put: %v", err)
	}
	if v1 != 1 || v2 != 2 {
		t.Errorf("versions not monotonic: %d then %d", v1, v2)
	}
	f, err := s.ReportFile("main.tex")
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if f.Body != "two" || f.UpdatedBy != "bob" {
		t.Errorf("last write did not win: body=%q by=%q", f.Body, f.UpdatedBy)
	}
	if f.Version != 2 {
		t.Errorf("stored version = %d, want 2", f.Version)
	}
}

// Sync and project creation write many files at once. A partial write would
// leave a project whose \input points at a file that was never written — so the
// batch has to be a transaction.
func TestReportFilesPutIsAtomic(t *testing.T) {
	s := openTemp(t)
	good := []ReportFile{
		{Path: "main.tex", Kind: "authored", Body: "main"},
		{Path: "config.tex", Kind: "generated", Body: "config"},
	}
	if err := s.ReportFilesPut(good, "alice"); err != nil {
		t.Fatalf("ReportFilesPut: %v", err)
	}
	files, _ := s.ReportFiles()
	if len(files) != 2 {
		t.Fatalf("want 2 files, got %d", len(files))
	}
	// Path-sorted, so config.tex precedes main.tex.
	if files[0].Path != "config.tex" || files[1].Path != "main.tex" {
		t.Errorf("files are not path-sorted: %q, %q", files[0].Path, files[1].Path)
	}
	if files[0].Kind != "generated" || files[1].Kind != "authored" {
		t.Errorf("kind not persisted: %q, %q", files[0].Kind, files[1].Kind)
	}

	// A batch containing an invalid row must leave the store untouched. An
	// empty path is refused by a CHECK constraint, so this batch fails on its
	// second row — and the first row must not survive it.
	bad := []ReportFile{
		{Path: "new-one.tex", Kind: "authored", Body: "should not survive"},
		{Path: "", Kind: "authored", Body: "empty path"},
	}
	if err := s.ReportFilesPut(bad, "alice"); err == nil {
		t.Fatal("a batch with an empty path succeeded — an empty path is meaningless and must be refused")
	}
	after, _ := s.ReportFiles()
	if len(after) != 2 {
		t.Errorf("a failed batch changed the file count: %d, want 2", len(after))
	}
	for _, f := range after {
		if f.Path == "new-one.tex" {
			t.Error("a failed batch left a partial write behind — ReportFilesPut is not atomic")
		}
	}
}

func TestReportFileMissingIsAnError(t *testing.T) {
	s := openTemp(t)
	if _, err := s.ReportFile("nope.tex"); err == nil {
		t.Error("reading a missing file succeeded — an empty body is indistinguishable from an empty file")
	}
}

func TestReportAssetRoundTripAndSourceDelete(t *testing.T) {
	s := openTemp(t)
	png := []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 0xde, 0xad}
	if err := s.ReportAssetPut(ReportAsset{
		Path: "assets/shot_1.png", Mime: "image/png", Bytes: png,
		Source: "notepad", Origin: "note-abc",
	}); err != nil {
		t.Fatalf("ReportAssetPut: %v", err)
	}
	if err := s.ReportAssetPut(ReportAsset{
		Path: "assets/logo.png", Mime: "image/png", Bytes: png, Source: "upload",
	}); err != nil {
		t.Fatalf("ReportAssetPut: %v", err)
	}

	list, err := s.ReportAssets()
	if err != nil {
		t.Fatalf("ReportAssets: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("want 2 assets, got %d", len(list))
	}
	// A listing must not carry the bytes — it renders in a file tree.
	for _, a := range list {
		if len(a.Bytes) != 0 {
			t.Errorf("%s: listing includes %d bytes of content", a.Path, len(a.Bytes))
		}
		if a.Size != len(png) {
			t.Errorf("%s: size = %d, want %d", a.Path, a.Size, len(png))
		}
	}

	got, mime, err := s.ReportAssetBytes("assets/shot_1.png")
	if err != nil {
		t.Fatalf("ReportAssetBytes: %v", err)
	}
	if !bytes.Equal(got, png) || mime != "image/png" {
		t.Errorf("asset round-trip failed: %d bytes, mime %q", len(got), mime)
	}

	// Retiring notepad screenshots must not touch an operator's own upload.
	if err := s.ReportAssetsDeleteBySource("notepad"); err != nil {
		t.Fatalf("ReportAssetsDeleteBySource: %v", err)
	}
	list, _ = s.ReportAssets()
	if len(list) != 1 || list[0].Path != "assets/logo.png" {
		t.Errorf("source-scoped delete removed the wrong assets: %+v", list)
	}
}

func TestReportProjectDeleteClearsEverything(t *testing.T) {
	s := openTemp(t)
	_ = s.ReportProjectSetBranding(`{"company":"Globex"}`)
	_, _ = s.ReportFilePut("main.tex", "authored", "x", "alice")
	_ = s.ReportAssetPut(ReportAsset{Path: "assets/a.png", Mime: "image/png", Bytes: []byte{1}})

	if err := s.ReportProjectDelete(); err != nil {
		t.Fatalf("ReportProjectDelete: %v", err)
	}
	p, _ := s.ReportProjectGet()
	files, _ := s.ReportFiles()
	assets, _ := s.ReportAssets()
	if p.Exists || len(files) != 0 || len(assets) != 0 {
		t.Errorf("delete left state behind: exists=%v files=%d assets=%d",
			p.Exists, len(files), len(assets))
	}
}

// The report is the one artifact that deliberately contains the client's name
// and unredacted finding text. Blueprint §6 claims it lives only inside the
// encrypted store — so that claim gets a test, the same shape as
// TestEncryptionAtRest.
func TestReportProjectIsEncryptedAtRest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	s, err := Open(path, testKey())
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	const secret = "Globex Pharmaceuticals Incorporated"
	if err := s.ReportProjectSetBranding(`{"company":"` + secret + `"}`); err != nil {
		t.Fatalf("SetBranding: %v", err)
	}
	if _, err := s.ReportFilePut("content/70-findings.tex", "authored",
		`\finding{}{critical}{Domain admin via `+secret+` file share}`, "alice"); err != nil {
		t.Fatalf("put: %v", err)
	}
	if err := s.Close(false); err != nil {
		t.Fatalf("close: %v", err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read db: %v", err)
	}
	if bytes.Contains(raw, []byte(secret)) {
		t.Error("the client name is readable in the database file")
	}
	if bytes.Contains(raw, []byte("SQLite format 3")) {
		t.Error("the database carries a plaintext SQLite header")
	}
	if bytes.Contains(raw, []byte(`\finding`)) {
		t.Error("report LaTeX is readable in the database file")
	}
}
