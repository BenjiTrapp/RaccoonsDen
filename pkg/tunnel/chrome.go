package tunnel

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

func FindChrome() (string, error) {
	if runtime.GOOS == "darwin" {
		// macOS keeps browsers in app bundles and puts NOTHING on PATH, so the
		// PATH-only search below found nothing on every Mac — which quietly
		// disabled every headless feature there (iwa, and now the crawler's
		// render mode) with the message "not found in PATH", technically true
		// and useless. Bundles first, PATH after, for a Homebrew chromium.
		for _, p := range []string{
			"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			"/Applications/Chromium.app/Contents/MacOS/Chromium",
			"/Applications/Google Chrome Canary.app/Contents/MacOS/Google Chrome Canary",
			"/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
		} {
			if _, err := os.Stat(p); err == nil {
				return p, nil
			}
		}
	}
	if runtime.GOOS != "windows" {
		for _, name := range []string{"google-chrome", "google-chrome-stable", "chromium-browser", "chromium"} {
			if p, err := exec.LookPath(name); err == nil {
				return p, nil
			}
		}
		return "", errors.New("Chrome/Chromium not found (checked the macOS app bundles and PATH)")
	}

	candidates := []string{
		filepath.Join(os.Getenv("PROGRAMFILES"), "Google", "Chrome", "Application", "chrome.exe"),
		filepath.Join(os.Getenv("PROGRAMFILES(X86)"), "Google", "Chrome", "Application", "chrome.exe"),
		filepath.Join(os.Getenv("LOCALAPPDATA"), "Google", "Chrome", "Application", "chrome.exe"),
	}
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	return "", errors.New("Chrome not found")
}

func FindChromeUserDataDir() (string, error) {
	var base string
	switch runtime.GOOS {
	case "windows":
		base = filepath.Join(os.Getenv("LOCALAPPDATA"), "Google", "Chrome", "User Data")
	case "darwin":
		home, _ := os.UserHomeDir()
		base = filepath.Join(home, "Library", "Application Support", "Google", "Chrome")
	default:
		home, _ := os.UserHomeDir()
		base = filepath.Join(home, ".config", "google-chrome")
	}
	if _, err := os.Stat(base); err != nil {
		return "", fmt.Errorf("Chrome user data not found at %s", base)
	}
	return base, nil
}

// EnableIWADevMode modifies Chrome's Local State to enable the
// enable-isolated-web-app-dev-mode flag and IWA install feature.
func EnableIWADevMode(userDataDir string) error {
	localStatePath := filepath.Join(userDataDir, "Local State")
	data, err := os.ReadFile(localStatePath)
	if err != nil {
		return fmt.Errorf("read Local State: %w", err)
	}

	var state map[string]interface{}
	if err := json.Unmarshal(data, &state); err != nil {
		return fmt.Errorf("parse Local State: %w", err)
	}

	browser, _ := state["browser"].(map[string]interface{})
	if browser == nil {
		browser = make(map[string]interface{})
		state["browser"] = browser
	}

	flagsRaw, _ := browser["enabled_labs_experiments"].([]interface{})
	flags := make([]string, 0, len(flagsRaw)+1)
	for _, f := range flagsRaw {
		if s, ok := f.(string); ok {
			flags = append(flags, s)
		}
	}

	iwaFlag := "isolated-web-app-dev-mode@1"
	found := false
	for _, f := range flags {
		if strings.HasPrefix(f, "isolated-web-app-dev-mode") {
			found = true
			break
		}
	}
	if !found {
		flags = append(flags, iwaFlag)
	}

	ifaces := make([]interface{}, len(flags))
	for i, f := range flags {
		ifaces[i] = f
	}
	browser["enabled_labs_experiments"] = ifaces

	out, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal Local State: %w", err)
	}
	return os.WriteFile(localStatePath, out, 0644)
}

// LaunchChromeWithIWA starts Chrome with the .swbn file for IWA installation.
// Uses a separate user data dir to avoid conflicts with running Chrome instances.
func LaunchChromeWithIWA(chromePath, swbnPath, proxyAddr string) (*os.Process, error) {
	absSwbn, err := filepath.Abs(swbnPath)
	if err != nil {
		return nil, err
	}

	tmpProfile, err := os.MkdirTemp("", "chrome-iwa-*")
	if err != nil {
		return nil, fmt.Errorf("create temp profile: %w", err)
	}

	args := []string{
		"--user-data-dir=" + tmpProfile,
		"--enable-features=IsolatedWebApps,IsolatedWebAppDevMode",
		"--install-isolated-web-app-from-file=" + absSwbn,
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-background-networking",
		"--disable-sync",
	}

	cmd := exec.Command(chromePath, args...)
	cmd.Stdout = nil
	cmd.Stderr = nil
	if err := cmd.Start(); err != nil {
		os.RemoveAll(tmpProfile)
		return nil, fmt.Errorf("start Chrome: %w", err)
	}

	return cmd.Process, nil
}

// ChromeRunningProbe is the argv IsChromeRunning runs, per platform.
//
// NAMED SO THE SECOND IMPLEMENTATION CAN BE HELD TO IT. core-rs ports this
// probe and had the Windows arm wrong in two ways at once (review B-M8): it
// omitted `/NH` and it ignored the exit status. `/NH` matters because the
// header row is locale-dependent text this check greps, and the status matters
// because Go's `.Output()` returns an error on a non-zero exit while Rust's
// `.output()` returns Ok with a failed status — so the port parsed the stdout
// of a tasklist that had FAILED, where this returns false.
//
// WINDOWS BEHAVIOUR IS UNVERIFIED on this branch: no Windows host is reachable,
// so what is pinned is the ARGV and the status rule, read off this function.
var ChromeRunningProbe = map[string][]string{
	"windows": {"tasklist", "/FI", "IMAGENAME eq chrome.exe", "/NH"},
	"darwin":  {"pgrep", "-x", "chrome"},
	"linux":   {"pgrep", "-x", "chrome"},
}

// IsChromeRunning checks if any Chrome process is currently running.
func IsChromeRunning() bool {
	if runtime.GOOS == "windows" {
		argv := ChromeRunningProbe["windows"]
		out, err := exec.Command(argv[0], argv[1:]...).Output()
		if err != nil {
			return false
		}
		return strings.Contains(string(out), "chrome.exe")
	}
	argv := ChromeRunningProbe[runtime.GOOS]
	if argv == nil {
		argv = ChromeRunningProbe["linux"]
	}
	out, err := exec.Command(argv[0], argv[1:]...).Output()
	return err == nil && len(out) > 0
}
