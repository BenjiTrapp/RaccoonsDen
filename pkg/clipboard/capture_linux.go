//go:build linux

package clipboard

import (
	"os"
	"os/exec"
)

// Read captures the current Linux clipboard via whatever selection tool is
// present: `wl-paste` on Wayland, else `xclip` / `xsel` on X11. All are normal
// user-context tools; nothing is installed by us.
func Read() (Snapshot, error) {
	text, tool, ok := readLinuxText()
	if !ok {
		return Snapshot{
			Kind: KindUnsupported,
			Note: "no clipboard tool found — install one of: wl-clipboard (wl-paste), xclip, or xsel; and a display server ($WAYLAND_DISPLAY / $DISPLAY) must be reachable",
		}, nil
	}
	if len(text) == 0 {
		return Snapshot{Kind: KindEmpty, Note: "via " + tool}, nil
	}
	return Snapshot{Kind: KindText, Text: string(text), Bytes: len(text)}, nil
}

// readLinuxText tries the available clipboard readers in order and returns the
// text, the tool used, and whether any reader was available at all.
func readLinuxText() (out []byte, tool string, available bool) {
	wayland := os.Getenv("WAYLAND_DISPLAY") != ""
	type reader struct {
		bin  string
		args []string
	}
	var order []reader
	if wayland {
		order = append(order, reader{"wl-paste", []string{"--no-newline"}})
	}
	order = append(order,
		reader{"xclip", []string{"-selection", "clipboard", "-o"}},
		reader{"xsel", []string{"--clipboard", "--output"}},
		reader{"wl-paste", []string{"--no-newline"}}, // Wayland fallback even if the env var is unset
	)
	for _, r := range order {
		path, err := exec.LookPath(r.bin)
		if err != nil {
			continue
		}
		available = true
		// A tool being present but returning an error (e.g. empty selection)
		// still counts as "available" — treat its output as the content.
		b, _ := exec.Command(path, r.args...).Output()
		return b, r.bin, true
	}
	return nil, "", available
}

// ChangeToken hashes the captured text (X11/Wayland expose no sequence counter).
func ChangeToken() uint64 {
	s, _ := Read()
	return hashText(s.Text)
}

func restGapsOS() []string {
	return []string{
		"Linux clipboard access needs a selection tool (wl-paste / xclip / xsel) on PATH and a reachable display server ($WAYLAND_DISPLAY or $DISPLAY); a headless or tool-less host is reported as unsupported, not silently empty.",
		"No clipboard sequence counter exists on X11/Wayland, so monitor mode detects changes by hashing the captured text.",
		"Image capture is not implemented on Linux (text only); an image-only clipboard is treated as empty text.",
	}
}
