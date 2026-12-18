//go:build darwin

package screen

import (
	"bytes"
	"context"
	"errors"
	"image"
	"image/jpeg"
	_ "image/png" // register PNG decoder for screencapture output
	"os"
	"os/exec"
	"time"
)

// errScreenRecordingDenied signals that screencapture could not read the
// display — on macOS 10.15+ this is the symptom of a missing Screen-Recording
// TCC grant (the OS refuses the capture rather than returning wallpaper-only on
// current macOS). It is distinct from errNoDisplay so callers can surface the
// TCC-specific guidance. See Preflight() and the `tcc` command (mac-5).
var errScreenRecordingDenied = errors.New("screencapture failed: Screen Recording permission likely not granted (TCC)")

// CaptureJPEG grabs the main display via the built-in `screencapture` CLI
// (mac-1). This is the pure-Go / no-cgo path: no CoreGraphics linkage, no
// bundled framework. screencapture cannot write to stdout, so we capture to a
// short-lived temp PNG, decode it, re-encode to JPEG at the requested quality,
// and delete the temp file immediately.
//
// OPSEC / honesty (rest-gaps):
//   - Screen capture is TCC-gated (Screen Recording). Without the grant, current
//     macOS FAILS the capture (no image) and the FIRST attempt may raise a
//     user-visible consent prompt attributed to the parent process. We surface
//     this via Preflight() rather than silently emitting black/empty frames.
//   - The temp PNG is a transient on-disk artifact (created 0600 in the temp
//     dir, removed within milliseconds). screencapture offers no stdout sink and
//     `-c` (clipboard) would clobber the user's pasteboard (louder), so the temp
//     file is the least-bad option — documented, not hidden.
//
// DO NOT "OPTIMISE" THIS INTO CoreGraphics. Dropping the CLI and the temp file
// for CGDisplayCreateImage looks like a clear win — no child process, no disk
// artefact, and a framebuffer suitable for a continuous stream. It is a trap,
// and it was measured (docs/E2E_TESTLOG.md Test 114) on macOS 26.5.2:
//
//	screencapture -x        → fails: "could not create image from display"
//	CGDisplayCreateImage    → returns a 5120x1440 image … of the WALLPAPER
//
// Without the Screen Recording grant the CoreGraphics path does not fail, it
// silently returns the desktop picture with no windows on it. Confirmed by
// looking at the frame, not by inspecting its statistics: luma spread alone
// cannot tell a dark desktop from a dark wallpaper.
//
// So the CLI's loud refusal is the FEATURE here, and it is what lets Preflight()
// tell the operator the truth. The API is also SCREEN_CAPTURE_OBSOLETE(…, 15.0)
// in the SDK, and its replacement (ScreenCaptureKit) needs the same TCC grant —
// no in-process technique changes that, because TCC is enforced per responsible
// process, not per API.
func CaptureJPEG(quality int) ([]byte, int, int, error) {
	f, err := os.CreateTemp("", "sc-*.png")
	if err != nil {
		return nil, 0, 0, err
	}
	tmp := f.Name()
	f.Close()
	// screencapture will (re)create the file; remove our placeholder first so a
	// failed capture leaves no stale/empty PNG to misread.
	os.Remove(tmp)
	defer os.Remove(tmp)

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	// -x no sound, -m main monitor only, -r no DPI metadata, -t png.
	cmd := exec.CommandContext(ctx, "/usr/sbin/screencapture", "-x", "-m", "-r", "-t", "png", tmp)
	if err := cmd.Run(); err != nil {
		return nil, 0, 0, errScreenRecordingDenied
	}

	data, err := os.ReadFile(tmp)
	if err != nil || len(data) == 0 {
		// No file / empty => the capture was refused (TCC) or produced nothing.
		return nil, 0, 0, errScreenRecordingDenied
	}

	img, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return nil, 0, 0, err
	}
	b := img.Bounds()

	var buf bytes.Buffer
	buf.Grow(len(data) / 4)
	if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: quality}); err != nil {
		return nil, 0, 0, err
	}
	return buf.Bytes(), b.Dx(), b.Dy(), nil
}

// Preflight probes whether a capture will actually succeed on this host and, if
// not, returns operator-facing guidance. It is used by the `screen` command to
// WARN (not refuse) before starting a stream: on macOS a missing Screen-Recording
// TCC grant makes every frame fail, which would otherwise present to the operator
// as a silent black stream. Honesty contract — surface the gate, don't no-op.
//
// Note: this test capture is itself the action that may raise the one-time TCC
// consent prompt (attributed to the parent process). That is unavoidable — there
// is no way to query Screen-Recording status without attempting a capture.
func Preflight() (bool, string) {
	if _, _, _, err := CaptureJPEG(1); err != nil {
		return false, "WARNING: screen capture failed — macOS Screen Recording permission (TCC) " +
			"is likely not granted for this process. Run `tcc` to confirm posture. Streaming will " +
			"start anyway and frames will begin once the grant is in place (the first attempt may " +
			"have raised a consent prompt)."
	}
	return true, ""
}

// ScreenSize returns the main-display dimensions. It reuses CaptureJPEG (one
// grab at stream start) rather than linking CoreGraphics; on a TCC denial it
// returns 0,0, which is only informational in the stream config.
func ScreenSize() (int, int) {
	_, w, h, err := CaptureJPEG(1)
	if err != nil {
		return 0, 0
	}
	return w, h
}
