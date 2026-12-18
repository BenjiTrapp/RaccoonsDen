package engagement

import (
	"os"
	"strings"
	"testing"
	"time"
)

// a minimal valid 1x1 PNG (magic header + IHDR is enough for imageKind).
var tinyPNG = []byte{
	0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a,
	0x00, 0x00, 0x00, 0x0d, 'I', 'H', 'D', 'R',
	0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00,
}

func TestAddAndListNotes(t *testing.T) {
	withHermeticRoot(t)
	if _, err := New("note", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := AddNote("note", Note{Text: "## first\nfound a **cred** on the share"}); err != nil {
		t.Fatalf("AddNote: %v", err)
	}
	if _, err := AddNote("note", Note{Text: "second", Tags: []string{"Finding", "finding", " Milestone "}}); err != nil {
		t.Fatalf("AddNote 2: %v", err)
	}
	notes, err := ListNotes("note")
	if err != nil {
		t.Fatal(err)
	}
	if len(notes) != 2 {
		t.Fatalf("got %d notes, want 2", len(notes))
	}
	if notes[0].Timestamp == "" {
		t.Error("note timestamp not stamped")
	}
	// tags normalized: lowercased + deduped.
	if len(notes[1].Tags) != 2 || notes[1].Tags[0] != "finding" || notes[1].Tags[1] != "milestone" {
		t.Errorf("tags not normalized: %+v", notes[1].Tags)
	}
}

func TestAddNoteRejectsEmptyAndClosed(t *testing.T) {
	withHermeticRoot(t)
	if _, err := New("nn", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := AddNote("nn", Note{}); err == nil {
		t.Error("empty note should be rejected")
	}
	if _, err := Close("nn"); err != nil {
		t.Fatal(err)
	}
	if _, err := AddNote("nn", Note{Text: "late"}); err == nil {
		t.Error("adding a note to a closed engagement should fail")
	}
}

func TestUpdateNote(t *testing.T) {
	withHermeticRoot(t)
	if _, err := New("up", nil); err != nil {
		t.Fatal(err)
	}
	a, err := AddNote("up", Note{Text: "first", Tags: []string{"draft"}})
	if err != nil {
		t.Fatal(err)
	}
	if a.ID == "" {
		t.Fatal("AddNote did not stamp an ID")
	}
	if _, err := AddNote("up", Note{Text: "second"}); err != nil {
		t.Fatal(err)
	}

	updated, err := UpdateNote("up", a.ID, "## first\nrewritten", []string{"Finding", "finding"})
	if err != nil {
		t.Fatalf("UpdateNote: %v", err)
	}
	if updated.Edited == "" {
		t.Error("edit timestamp not stamped")
	}
	if updated.Timestamp != a.Timestamp {
		t.Error("original timestamp should be preserved on edit")
	}

	notes, err := ListNotes("up")
	if err != nil {
		t.Fatal(err)
	}
	if len(notes) != 2 {
		t.Fatalf("got %d notes after edit, want 2 (no duplication)", len(notes))
	}
	if notes[0].ID != a.ID || notes[0].Text != "## first\nrewritten" {
		t.Errorf("edited note not persisted: %+v", notes[0])
	}
	if len(notes[0].Tags) != 1 || notes[0].Tags[0] != "finding" {
		t.Errorf("tags not normalized on edit: %+v", notes[0].Tags)
	}
	if notes[1].Text != "second" {
		t.Error("edit corrupted a sibling note")
	}

	// Unknown id and closed engagement are rejected.
	if _, err := UpdateNote("up", "does-not-exist", "x", nil); err == nil {
		t.Error("editing an unknown id should fail")
	}
	if _, err := Close("up"); err != nil {
		t.Fatal(err)
	}
	if _, err := UpdateNote("up", a.ID, "late", nil); err == nil {
		t.Error("editing a note in a closed engagement should fail")
	}
}

func TestNoteOperatorAttribution(t *testing.T) {
	withHermeticRoot(t)
	if _, err := New("attr", nil); err != nil {
		t.Fatal(err)
	}
	// The authoring operator handle is stamped on add and survives a roundtrip.
	added, err := AddNote("attr", Note{Text: "found creds", Operator: "alice"})
	if err != nil {
		t.Fatalf("AddNote: %v", err)
	}
	if added.Operator != "alice" {
		t.Fatalf("AddNote dropped operator: %+v", added)
	}
	notes, err := ListNotes("attr")
	if err != nil {
		t.Fatal(err)
	}
	if len(notes) != 1 || notes[0].Operator != "alice" {
		t.Fatalf("operator not persisted: %+v", notes)
	}

	// Editing preserves the original author (a different operator's edit does not
	// rewrite authorship — only text/tags/edited change).
	if _, err := UpdateNote("attr", added.ID, "found creds (rewritten)", nil); err != nil {
		t.Fatalf("UpdateNote: %v", err)
	}
	notes, _ = ListNotes("attr")
	if notes[0].Operator != "alice" {
		t.Errorf("edit clobbered the original author: %+v", notes[0])
	}

	// A note with no operator omits the field entirely (single-operator output is
	// unchanged).
	if _, err := AddNote("attr", Note{Text: "no author"}); err != nil {
		t.Fatal(err)
	}
	p, _ := NotebookPath("attr")
	data, _ := os.ReadFile(p)
	if strings.Count(string(data), `"operator"`) != 1 {
		t.Errorf("operator key should appear exactly once (the attributed note), got:\n%s", data)
	}
}

func TestSaveScreenshotValidates(t *testing.T) {
	withHermeticRoot(t)
	if _, err := New("shot", nil); err != nil {
		t.Fatal(err)
	}
	// A non-image is rejected.
	if _, err := SaveScreenshot("shot", "x.png", []byte("not an image")); err == nil {
		t.Error("non-image should be rejected")
	}
	rel, err := SaveScreenshot("shot", "../../etc/passwd", tinyPNG)
	if err != nil {
		t.Fatalf("SaveScreenshot: %v", err)
	}
	// Traversal is neutralized and extension is forced to the detected type.
	if !strings.HasPrefix(rel, "screenshots/") || !strings.HasSuffix(rel, ".png") {
		t.Errorf("relpath = %q, want screenshots/*.png with no traversal", rel)
	}
	if strings.Contains(rel, "..") || strings.Contains(rel, "/etc/") {
		t.Errorf("relpath leaked traversal: %q", rel)
	}
}

func TestReportInlinesNotesAndScreenshot(t *testing.T) {
	withHermeticRoot(t)
	if _, err := New("rn", nil); err != nil {
		t.Fatal(err)
	}
	rel, err := SaveScreenshot("rn", "loot.png", tinyPNG)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AddNote("rn", Note{
		Text:       "dumped hashes here, psk=supersecretlongvalue1234",
		Screenshot: rel,
		Caption:    "the share",
		Tags:       []string{"finding"},
	}); err != nil {
		t.Fatal(err)
	}

	// Markdown: notes section + relative image link + redacted secret.
	md, err := Generate("rn", "markdown")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"## Notes (Operator Journal)", "#finding", "![the share](screenshots/", "dumped hashes here"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q", want)
		}
	}
	if strings.Contains(md, "supersecretlongvalue1234") {
		t.Error("markdown notes leaked a secret")
	}

	// HTML: screenshot inlined as a base64 data URI (self-contained, no external ref).
	html, err := Generate("rn", "html")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(html, "data:image/png;base64,") {
		t.Error("html did not inline the screenshot as a data URI")
	}
	if strings.Contains(html, "http://") || strings.Contains(html, "https://") {
		t.Error("html report is not self-contained")
	}
	if strings.Contains(html, "supersecretlongvalue1234") {
		t.Error("html notes leaked a secret")
	}
}

// Two screenshots saved inside the same second must not collide.
//
// The filename carries a SECOND-resolution timestamp, and the caller stores the
// returned path on a note. Before this was fixed, a second save in the same
// second overwrote the first file and both notes pointed at one image — so one
// capture was gone, with nothing in the log to say so. Two notes taken in quick
// succession (or a script taking several) is ordinary operator behaviour.
func TestSaveScreenshotDoesNotCollideWithinOneSecond(t *testing.T) {
	root := t.TempDir()
	t.Setenv(EnvRoot, root)
	if _, err := New("shots", nil); err != nil {
		t.Fatalf("New: %v", err)
	}
	// Pin the clock so every save lands in the same second — the condition the
	// bug needed, which a real-time test would only hit by luck.
	nowUTC = func() time.Time { return time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC) }
	t.Cleanup(func() { nowUTC = func() time.Time { return time.Now().UTC() } })

	png := []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 'a', 'b', 'c'}
	seen := map[string]bool{}
	for i := 0; i < 3; i++ {
		rel, err := SaveScreenshot("shots", "demo.png", png)
		if err != nil {
			t.Fatalf("SaveScreenshot %d: %v", i, err)
		}
		if seen[rel] {
			t.Fatalf("save %d returned the same path again (%q) — one capture overwrote another", i, rel)
		}
		seen[rel] = true
	}
	dir, err := ScreenshotsDir("shots")
	if err != nil {
		t.Fatalf("ScreenshotsDir: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 3 {
		t.Errorf("3 saves produced %d files — a screenshot was lost", len(entries))
	}
}
