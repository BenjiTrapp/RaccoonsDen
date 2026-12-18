package engagement

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Exported access to the report's defensive secret mask.
//
// redactSecrets/redactMultiline are the last-line mask this package applies to
// everything it writes into a report: primary redaction happens upstream at
// audit-write time, and this guards against whatever slipped through. The
// LaTeX report engine (pkg/reportdoc) needs exactly the same pass over exactly
// the same material — store text on its way into a shareable document — and a
// second implementation of a redaction policy is a second implementation that
// drifts, in the direction where drift means a leaked credential.
//
// So it is exported here rather than copied there. The policy stays in one
// place; these are a name for it, not a variant of it.

// RedactForReport masks secret-looking values in a single line of text: the
// value following a secret-looking key (psk=, token:, password …) and any bare
// token that reads as high-entropy material.
//
// It is a defence, not a guarantee. It cannot recognise a credential that
// looks like prose, and it deliberately does not touch operator-authored
// narrative — see the information-disclosure row of
// docs/REPORT_ENGINE_BLUEPRINT.md §6 for where that boundary sits and why
// pretending otherwise would be a false promise.
func RedactForReport(s string) string { return redactSecrets(s) }

// RedactForReportMultiline applies RedactForReport line by line, preserving
// line breaks so Markdown and LaTeX paragraph structure survive (the
// single-line pass collapses newlines).
func RedactForReportMultiline(s string) string { return redactMultiline(s) }

// ReadNoteScreenshot returns a note's screenshot bytes and MIME type for the
// LaTeX report engine, which stores the image as a report asset rather than
// inlining it as a data URI.
//
// rel is the note-relative path recorded in Note.Screenshot. The same guards
// the HTML report's inliner applies hold here, and for the same reasons: the
// path must resolve INSIDE the engagement's notes directory (a note is operator
// input and must not be able to name /etc/shadow), the file must be a
// recognised image, and it must be within the size cap.
func ReadNoteScreenshot(name, rel string) ([]byte, string, error) {
	notesDir, err := NotesDir(name)
	if err != nil {
		return nil, "", err
	}
	full := filepath.Join(notesDir, filepath.FromSlash(rel))
	if clean := filepath.Clean(full); !strings.HasPrefix(clean, filepath.Clean(notesDir)+string(os.PathSeparator)) {
		return nil, "", fmt.Errorf("screenshot path %q escapes the notes directory", rel)
	}
	fi, err := os.Stat(full)
	if err != nil {
		return nil, "", err
	}
	if fi.Size() == 0 {
		return nil, "", fmt.Errorf("screenshot %q is empty", rel)
	}
	if fi.Size() > maxScreenshotBytes {
		return nil, "", fmt.Errorf("screenshot %q is %d bytes (cap %d)", rel, fi.Size(), maxScreenshotBytes)
	}
	b, err := os.ReadFile(full)
	if err != nil {
		return nil, "", err
	}
	// Trust the bytes, not the extension — the same magic-byte check SaveScreenshot
	// applies on the way in.
	ext, ok := imageKind(b)
	if !ok {
		return nil, "", fmt.Errorf("screenshot %q is not a recognised image", rel)
	}
	mime := mimeForExt(ext)
	if mime == "" {
		return nil, "", fmt.Errorf("screenshot %q has no known MIME type", rel)
	}
	return b, mime, nil
}
