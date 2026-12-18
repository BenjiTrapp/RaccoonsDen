//go:build darwin

package clipboard

import (
	"encoding/base64"
	"os/exec"
	"strings"
)

// Read captures the current macOS clipboard. Text comes from `pbpaste` (always
// present). Images are best-effort: if the pasteboard holds no plain text and
// `pngpaste` is installed, we grab a PNG; otherwise we report the type honestly
// without a silent blank.
func Read() (Snapshot, error) {
	// pbpaste with the default (public.utf8-plain-text) type.
	out, err := exec.Command("pbpaste").Output()
	if err == nil && len(out) > 0 {
		return Snapshot{Kind: KindText, Text: string(out), Bytes: len(out)}, nil
	}

	// No text. Probe the pasteboard types to distinguish "empty" from "image".
	types, _ := exec.Command("osascript", "-e", "clipboard info").Output()
	ts := strings.ToLower(string(types))
	hasImage := strings.Contains(ts, "picture") || strings.Contains(ts, "tiff") || strings.Contains(ts, "png")

	if hasImage {
		if path, lerr := exec.LookPath("pngpaste"); lerr == nil {
			// pngpaste - writes the clipboard PNG to stdout.
			if png, perr := exec.Command(path, "-").Output(); perr == nil && len(png) > 0 {
				return Snapshot{
					Kind:     KindImage,
					ImageB64: base64.StdEncoding.EncodeToString(png),
					Bytes:    len(png),
				}, nil
			}
		}
		return Snapshot{
			Kind:  KindImage,
			Bytes: 0,
			Note:  "clipboard holds an image but `pngpaste` is not installed — install it (brew install pngpaste) to capture image bytes",
		}, nil
	}

	if err != nil {
		// pbpaste itself failed (very rare) — surface it rather than claim empty.
		return Snapshot{Kind: KindEmpty, Note: "pbpaste: " + err.Error()}, nil
	}
	return Snapshot{Kind: KindEmpty}, nil
}

// ChangeToken hashes the captured text (macOS exposes no clipboard sequence
// counter). Image-only changes without accompanying text may be missed.
func ChangeToken() uint64 {
	s, _ := Read()
	if s.Kind == KindImage && s.ImageB64 != "" {
		return hashText(s.ImageB64)
	}
	return hashText(s.Text)
}

func restGapsOS() []string {
	return []string{
		"macOS exposes no clipboard sequence counter, so monitor mode detects changes by hashing the captured text; an image-only change without a text change can be missed.",
		"Image capture needs the external `pngpaste` tool on PATH; without it an image on the clipboard is reported as present but not captured (honest, not silent).",
		"Reading the pasteboard is a normal user-context operation (pbpaste / osascript); no privilege escalation and no injection.",
	}
}
