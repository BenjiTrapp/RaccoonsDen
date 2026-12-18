package tunnel

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type DeployResult struct {
	ChromePath string
	ProfileDir string
	SwbnPath   string
	IWAEnabled bool
	ChromePID  int
	Mode       ProfileMode // profile mode actually used (auto may resolve to real/temp)
	Backups    []string    // real-mode backup files, for RevertProfile
	Message    string
}

// Deploy is the backward-compatible entry point: throwaway-temp-profile install
// (the historical behavior). New callers should use DeployWithOptions.
func Deploy(swbnData []byte, proxyAddr string) (*DeployResult, error) {
	return DeployWithOptions(swbnData, proxyAddr, InstallOptions{Mode: ProfileModeTemp})
}

// DeployWithOptions handles the full ligolo-iwa deployment pipeline with an
// operator-selected profile mode (temp|real|auto):
//  1. Locate Chrome
//  2. Write .swbn bundle to temp
//  3. Enable IWA dev mode — in a throwaway profile (temp) or the user's live
//     profile with Secure-Preferences MAC recompute + dev-warning snooze (real)
//  4. Launch Chrome with the IWA
func DeployWithOptions(swbnData []byte, proxyAddr string, opts InstallOptions) (*DeployResult, error) {
	result := &DeployResult{}

	mode, err := ParseProfileMode(string(opts.Mode))
	if err != nil {
		return nil, err
	}

	chromePath, err := FindChrome()
	if err != nil {
		return nil, fmt.Errorf("Chrome not found: %w", err)
	}
	result.ChromePath = chromePath

	tmpDir, err := os.MkdirTemp("", "chrome-iwa-*")
	if err != nil {
		return nil, fmt.Errorf("create temp dir: %w", err)
	}

	swbnPath := filepath.Join(tmpDir, "ligolo-iwa.swbn")
	if err := os.WriteFile(swbnPath, swbnData, 0644); err != nil {
		return nil, fmt.Errorf("write .swbn: %w", err)
	}
	result.SwbnPath = swbnPath

	// auto resolves to real when safe, else temp.
	if mode == ProfileModeAuto {
		if canUseRealProfile(opts.ProfileName) {
			mode = ProfileModeReal
		} else {
			mode = ProfileModeTemp
		}
	}
	result.Mode = mode

	var msg strings.Builder

	switch mode {
	case ProfileModeReal:
		opts.Mode = ProfileModeReal
		backups, err := InstallIWAIntoRealProfile(opts)
		if err != nil {
			return nil, fmt.Errorf("real-profile install: %w", err)
		}
		result.IWAEnabled = true
		result.Backups = backups
		msg.WriteString("Profile mode: real (user's live Chrome profile)\n")
		msg.WriteString("Secure Preferences: MACs recomputed; dev-mode warning snoozed\n")
		if len(backups) > 0 {
			msg.WriteString("Backups: " + strings.Join(backups, ", ") + " (revert via `iwa revert`)\n")
		}
	default: // temp
		userDataDir, err := FindChromeUserDataDir()
		if err == nil && !IsChromeRunning() {
			if err := EnableIWADevMode(userDataDir); err == nil {
				result.IWAEnabled = true
			}
		}
		msg.WriteString("Profile mode: temp (throwaway profile)\n")
	}

	proc, err := LaunchChromeWithIWA(chromePath, swbnPath, proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("launch Chrome: %w", err)
	}
	result.ChromePID = proc.Pid

	msg.WriteString(fmt.Sprintf("Chrome launched (PID %d)\n", proc.Pid))
	msg.WriteString(fmt.Sprintf("IWA bundle: %s\n", swbnPath))
	if result.IWAEnabled {
		msg.WriteString("IWA dev mode: enabled in Chrome preferences\n")
	} else {
		msg.WriteString("IWA dev mode: enable manually via chrome://flags/#enable-isolated-web-app-dev-mode\n")
	}
	msg.WriteString(fmt.Sprintf("Proxy target: %s\n", proxyAddr))
	msg.WriteString("Tunnel agent should connect to the Ligolo-ng proxy automatically")
	result.Message = msg.String()

	return result, nil
}

// StatusText renders what `Status` reports, from answers rather than from the
// host.
//
// PULLED OUT SO IT CAN BE ASSERTED. `Status` reads three host facts — whether
// Chrome is installed, whether it is running, where its user data is — so a
// test calling it reports the MACHINE and not the code. The four renderings in
// `pkg/command/testdata/tunnel-vectors.json` were a transcription of this
// function with nothing able to disagree with them, which is the shape this
// tree has spent a review cycle removing.
//
// AN EMPTY chromePath MEANS NOT FOUND, and that arm returns the whole answer
// with NO trailing newline, while the normal path builds three lines each
// ending in one. That asymmetry is in the original and is kept deliberately: a
// port that tidied it would change what an operator sees.
func StatusText(chromePath string, running bool, userDataDir string) string {
	if chromePath == "" {
		return "Chrome: not found"
	}
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Chrome: %s\n", chromePath))
	if running {
		sb.WriteString("Chrome: running\n")
	} else {
		sb.WriteString("Chrome: not running\n")
	}
	if userDataDir == "" {
		sb.WriteString("User data: not found\n")
	} else {
		sb.WriteString(fmt.Sprintf("User data: %s\n", userDataDir))
	}
	return sb.String()
}

// Status reports what this host can tell about Chrome, for `tunnel status`.
//
// THE HOST READS LIVE HERE and the rendering lives in StatusText, so the words
// an operator sees are pinned by vectors while the three probes stay where they
// have to be.
func Status() string {
	chromePath, err := FindChrome()
	if err != nil {
		return StatusText("", false, "")
	}
	userDataDir, uerr := FindChromeUserDataDir()
	if uerr != nil {
		userDataDir = ""
	}
	return StatusText(chromePath, IsChromeRunning(), userDataDir)
}
