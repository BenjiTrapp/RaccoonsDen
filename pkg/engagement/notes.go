package engagement

// Operator journal (notepad). Notes are authored as Markdown and appended to the
// engagement's own notes/notebook.jsonl, one JSON object per line. Screenshots are
// stored as files under notes/screenshots/ and referenced by a relative path so a
// note stays a small text record; the report inlines them (base64 data URI) for the
// self-contained HTML, or references them as ![](screenshots/…) in Markdown.
//
// Everything an operator writes here is Markdown by construction — the CLI, the web
// notepad, and the report all treat Note.Text as a Markdown fragment.

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// maxScreenshotBytes caps an inlined screenshot so a notebook (and the
// self-contained HTML report that base64-inlines images) stays a sane size.
const maxScreenshotBytes = 8 << 20 // 8 MiB

// Note is one operator journal entry, authored as Markdown.
type Note struct {
	ID         string   `json:"id,omitempty"`         // stable id (stamped on add; used to edit in place)
	Timestamp  string   `json:"ts"`                   // RFC3339 UTC (stamped on add)
	Text       string   `json:"text"`                 // Markdown body
	Tags       []string `json:"tags,omitempty"`       // free-form labels (e.g. "finding", "milestone")
	Screenshot string   `json:"screenshot,omitempty"` // relative path under notes/, e.g. "screenshots/foo.png"
	Caption    string   `json:"caption,omitempty"`    // short caption for the screenshot
	Edited     string   `json:"edited,omitempty"`     // RFC3339 UTC of the last in-place edit (if any)
	Operator   string   `json:"operator,omitempty"`   // authoring operator handle (free-form label, never a secret); stamped on add
}

// newNoteID returns a short random hex id for a note (stable across edits).
func newNoteID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		// Fall back to a timestamp-derived id; uniqueness is best-effort here.
		return "n" + nowUTC().Format("20060102T150405.000000000")
	}
	return hex.EncodeToString(b[:])
}

// NotesDir returns the engagement's notes directory (<engagement>/notes).
func NotesDir(name string) (string, error) { return Path(name, "notes") }

// NotebookPath returns the engagement's notebook file (notes/notebook.jsonl).
func NotebookPath(name string) (string, error) {
	return Path(name, filepath.Join("notes", "notebook.jsonl"))
}

// ScreenshotsDir returns the engagement's screenshot directory (notes/screenshots).
func ScreenshotsDir(name string) (string, error) {
	return Path(name, filepath.Join("notes", "screenshots"))
}

// AddNote appends a note to the engagement's notebook. The engagement must exist
// and be open (a closed engagement is read-only). Timestamp is stamped if empty.
// Returns the stored note (with its final Timestamp).
func AddNote(name string, n Note) (Note, error) {
	cfg, err := Open(name)
	if err != nil {
		return Note{}, err
	}
	if cfg.Status == StatusClosed {
		return Note{}, fmt.Errorf("engagement %q is closed (read-only) — reopen it to add notes", name)
	}
	if strings.TrimSpace(n.Text) == "" && n.Screenshot == "" {
		return Note{}, fmt.Errorf("note is empty (need Markdown text or a screenshot)")
	}
	if n.Timestamp == "" {
		n.Timestamp = nowUTC().Format(time.RFC3339)
	}
	if n.ID == "" {
		n.ID = newNoteID()
	}
	n.Tags = normTags(n.Tags)

	dir, err := NotesDir(name)
	if err != nil {
		return Note{}, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Note{}, err
	}
	p, err := NotebookPath(name)
	if err != nil {
		return Note{}, err
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return Note{}, err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	if err := enc.Encode(n); err != nil {
		return Note{}, err
	}
	return n, nil
}

// ListNotes returns the engagement's notes in insertion (chronological) order. A
// missing notebook yields no notes (not an error); a corrupt line is skipped.
func ListNotes(name string) ([]Note, error) {
	if _, err := Open(name); err != nil {
		return nil, err
	}
	p, err := NotebookPath(name)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	var out []Note
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var n Note
		if json.Unmarshal([]byte(line), &n) != nil {
			continue
		}
		out = append(out, n)
	}
	return out, sc.Err()
}

// UpdateNote rewrites the Markdown text and tags of the note with the given id,
// preserving its timestamp, screenshot and caption, and stamping an edit time. The
// engagement must be open (closed is read-only). The notebook is rewritten
// atomically (temp file + rename). Returns the updated note.
func UpdateNote(name, id, text string, tags []string) (Note, error) {
	cfg, err := Open(name)
	if err != nil {
		return Note{}, err
	}
	if cfg.Status == StatusClosed {
		return Note{}, fmt.Errorf("engagement %q is closed (read-only) — reopen it to edit notes", name)
	}
	if strings.TrimSpace(id) == "" {
		return Note{}, fmt.Errorf("note id is required")
	}
	notes, err := ListNotes(name)
	if err != nil {
		return Note{}, err
	}
	idx := -1
	for i := range notes {
		if notes[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return Note{}, fmt.Errorf("note %q not found", id)
	}
	if strings.TrimSpace(text) == "" && notes[idx].Screenshot == "" {
		return Note{}, fmt.Errorf("note is empty (need Markdown text or a screenshot)")
	}
	notes[idx].Text = text
	notes[idx].Tags = normTags(tags)
	notes[idx].Edited = nowUTC().Format(time.RFC3339)

	p, err := NotebookPath(name)
	if err != nil {
		return Note{}, err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for i := range notes {
		if err := enc.Encode(notes[i]); err != nil {
			return Note{}, err
		}
	}
	tmp, err := os.CreateTemp(filepath.Dir(p), ".notebook-*.tmp")
	if err != nil {
		return Note{}, err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after a successful rename
	if _, err := tmp.Write(buf.Bytes()); err != nil {
		tmp.Close()
		return Note{}, err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return Note{}, err
	}
	if err := tmp.Close(); err != nil {
		return Note{}, err
	}
	if err := os.Rename(tmpName, p); err != nil {
		return Note{}, err
	}
	return notes[idx], nil
}

// SaveScreenshot validates and stores an image under notes/screenshots/, returning
// the note-relative path ("screenshots/<file>") to record in a Note.Screenshot. The
// filename is sanitized and prefixed with a UTC timestamp for uniqueness; the image
// type is verified by magic bytes (PNG/JPEG/GIF/WEBP) and capped in size.
func SaveScreenshot(name, filename string, data []byte) (string, error) {
	if _, err := Open(name); err != nil {
		return "", err
	}
	if len(data) == 0 {
		return "", fmt.Errorf("empty screenshot")
	}
	if len(data) > maxScreenshotBytes {
		return "", fmt.Errorf("screenshot too large (%d bytes, cap %d)", len(data), maxScreenshotBytes)
	}
	ext, ok := imageKind(data)
	if !ok {
		return "", fmt.Errorf("unrecognized image (want PNG/JPEG/GIF/WEBP)")
	}
	dir, err := ScreenshotsDir(name)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	base := sanitizeBase(filename)
	if base == "" {
		base = "shot"
	}
	// Force the extension to match the detected type (ignore any attacker-supplied one).
	base = strings.TrimSuffix(base, filepath.Ext(base))

	// The timestamp is second-resolution, so two screenshots saved inside the
	// same second collide — and because the caller stores the RETURNED path on
	// a note, a collision silently replaces the first note's evidence with the
	// second note's image. Both notes then point at one file and one capture is
	// gone. So the name is made unique instead of assumed unique: O_EXCL means
	// the check and the create cannot race each other either.
	stamp := nowUTC().Format("20060102T150405")
	for n := 0; n < 1000; n++ {
		fname := fmt.Sprintf("%s-%s%s", stamp, base, ext)
		if n > 0 {
			fname = fmt.Sprintf("%s-%s-%d%s", stamp, base, n+1, ext)
		}
		f, err := os.OpenFile(filepath.Join(dir, fname), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if os.IsExist(err) {
			continue
		}
		if err != nil {
			return "", err
		}
		if _, err := f.Write(data); err != nil {
			f.Close()
			return "", err
		}
		if err := f.Close(); err != nil {
			return "", err
		}
		return filepath.Join("screenshots", fname), nil
	}
	return "", fmt.Errorf("could not find a free screenshot name for %q within this second", base)
}

// imageKind returns the canonical extension for a recognized image, by magic bytes.
func imageKind(b []byte) (ext string, ok bool) {
	switch {
	case len(b) >= 8 && bytes.Equal(b[:8], []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a}):
		return ".png", true
	case len(b) >= 3 && b[0] == 0xff && b[1] == 0xd8 && b[2] == 0xff:
		return ".jpg", true
	case len(b) >= 6 && (bytes.Equal(b[:6], []byte("GIF87a")) || bytes.Equal(b[:6], []byte("GIF89a"))):
		return ".gif", true
	case len(b) >= 12 && bytes.Equal(b[:4], []byte("RIFF")) && bytes.Equal(b[8:12], []byte("WEBP")):
		return ".webp", true
	}
	return "", false
}

// sanitizeBase reduces a caller-supplied filename to a safe base name: strips any
// path, keeps only [-_.a-zA-Z0-9], and bounds the length. No traversal is possible.
func sanitizeBase(s string) string {
	s = filepath.Base(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		}
	}
	out := strings.Trim(b.String(), ".")
	if len(out) > 48 {
		out = out[:48]
	}
	return out
}

// normTags trims, lowercases, drops empties and de-dups tags deterministically.
func normTags(tags []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, t := range tags {
		t = strings.ToLower(strings.TrimSpace(t))
		if t == "" || seen[t] {
			continue
		}
		seen[t] = true
		out = append(out, t)
	}
	return out
}
