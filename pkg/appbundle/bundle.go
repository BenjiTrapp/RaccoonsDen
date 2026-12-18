// Package appbundle generates a macOS application bundle (`Foo.app`) around a
// compiled Mach-O executable — the double-clickable delivery container for the
// mac-10 App-bundle/SMB Gatekeeper strand (T1204.002 User Execution: Malicious
// File; T1553.001 Subvert Trust Controls: Gatekeeper Bypass).
//
// VERIFIABLE CORE (this file, pure Go, no cgo, portable): laying out the bundle
// tree, copying the executable, and emitting a well-formed Info.plist / PkgInfo.
// It is unit-testable on any host and produces the exact on-disk structure dyld
// and LaunchServices expect.
//
// HONESTY / documented rest-gaps (never overclaimed):
//   - The bundle is UNSIGNED. A signed + notarized bundle (Developer ID, the
//     hardened runtime, a stapled notarization ticket) requires an Apple
//     Developer identity and the macOS-only `codesign` / `notarytool` toolchain;
//     that is an explicit rest-gap this package does NOT attempt.
//   - Gatekeeper only assesses (and can block) a bundle that carries the
//     `com.apple.quarantine` extended attribute — set by browsers, Mail,
//     AirDrop and other quarantine-aware transports. A bundle written straight
//     to disk here has NO quarantine attribute, so on a default-configured Mac
//     it launches without a Gatekeeper prompt; a copy that DID pick up the
//     attribute (e.g. an HTTPS download) is subject to full assessment and, being
//     unsigned, is blocked. Whether a given delivery path applies quarantine is
//     the operator's to verify — see the darwin-only Quarantine/SetQuarantine/
//     ClearQuarantine helpers, which read and manipulate exactly that attribute.
package appbundle

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// ErrUnsupported is returned by the quarantine helpers on non-darwin hosts,
// where the com.apple.quarantine extended attribute does not exist.
var ErrUnsupported = errors.New("quarantine xattr operations are only supported on darwin")

// Config describes the bundle to generate. AppName and BundleID are required;
// every other field has a sensible default filled by withDefaults.
type Config struct {
	AppName        string // "Foo" → Foo.app (required)
	BundleID       string // CFBundleIdentifier, e.g. com.apple.systemupdate (required)
	ExecutableName string // CFBundleExecutable; default = sanitized AppName
	Version        string // CFBundleShortVersionString; default "1.0"
	DisplayName    string // CFBundleDisplayName; default AppName
	MinOSVersion   string // LSMinimumSystemVersion; default "10.13"
	Agent          bool   // LSUIElement=1 → background agent, no Dock icon
	HighResolution bool   // NSHighResolutionCapable=true
	IconPath       string // optional path to a .icns copied into Resources/
}

// withDefaults returns a copy of c with empty fields filled and the executable
// name sanitized to something LaunchServices will accept as a file name.
func (c Config) withDefaults() Config {
	out := c
	if out.ExecutableName == "" {
		out.ExecutableName = sanitizeExecName(out.AppName)
	} else {
		out.ExecutableName = sanitizeExecName(out.ExecutableName)
	}
	if out.Version == "" {
		out.Version = "1.0"
	}
	if out.DisplayName == "" {
		out.DisplayName = out.AppName
	}
	if out.MinOSVersion == "" {
		out.MinOSVersion = "10.13"
	}
	return out
}

// sanitizeExecName strips path separators and whitespace so the executable name
// is a single safe file-name component. Falls back to "app" if nothing remains.
func sanitizeExecName(s string) string {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, string(os.PathSeparator), "")
	s = strings.ReplaceAll(s, "/", "")
	s = strings.ReplaceAll(s, "\\", "")
	s = strings.ReplaceAll(s, " ", "")
	if s == "" {
		return "app"
	}
	return s
}

// InfoPlist returns the Contents/Info.plist bytes for cfg (defaults applied).
// All interpolated values are XML-escaped.
func InfoPlist(cfg Config) []byte {
	c := cfg.withDefaults()

	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString(`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">` + "\n")
	b.WriteString(`<plist version="1.0">` + "\n")
	b.WriteString("<dict>\n")

	writeStringKey(&b, "CFBundleName", c.AppName)
	writeStringKey(&b, "CFBundleDisplayName", c.DisplayName)
	writeStringKey(&b, "CFBundleExecutable", c.ExecutableName)
	writeStringKey(&b, "CFBundleIdentifier", c.BundleID)
	writeStringKey(&b, "CFBundlePackageType", "APPL")
	writeStringKey(&b, "CFBundleShortVersionString", c.Version)
	writeStringKey(&b, "CFBundleVersion", c.Version)
	writeStringKey(&b, "CFBundleInfoDictionaryVersion", "6.0")
	writeStringKey(&b, "LSMinimumSystemVersion", c.MinOSVersion)
	if c.IconPath != "" {
		writeStringKey(&b, "CFBundleIconFile", filepath.Base(c.IconPath))
	}
	if c.Agent {
		writeBoolKey(&b, "LSUIElement", true)
	}
	if c.HighResolution {
		writeBoolKey(&b, "NSHighResolutionCapable", true)
	}

	b.WriteString("</dict>\n")
	b.WriteString("</plist>\n")
	return []byte(b.String())
}

func writeStringKey(b *strings.Builder, key, val string) {
	fmt.Fprintf(b, "\t<key>%s</key>\n\t<string>%s</string>\n", xmlEscape(key), xmlEscape(val))
}

func writeBoolKey(b *strings.Builder, key string, val bool) {
	tag := "false"
	if val {
		tag = "true"
	}
	fmt.Fprintf(b, "\t<key>%s</key>\n\t<%s/>\n", xmlEscape(key), tag)
}

// xmlEscape escapes the five XML predefined entities. We avoid encoding/xml's
// escaper because it rewrites some characters (e.g. newlines in attributes) in
// ways that are unnecessary for element text; the plist only needs these five.
func xmlEscape(s string) string {
	r := strings.NewReplacer(
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		`"`, "&quot;",
		"'", "&apos;",
	)
	return r.Replace(s)
}

// Build assembles a Foo.app bundle in destDir around the executable at execPath
// and returns the absolute path to the created .app directory.
func Build(execPath string, cfg Config, destDir string) (bundlePath string, err error) {
	if strings.TrimSpace(cfg.AppName) == "" {
		return "", errors.New("appbundle: AppName is required")
	}
	if strings.TrimSpace(cfg.BundleID) == "" {
		return "", errors.New("appbundle: BundleID is required")
	}
	info, err := os.Stat(execPath)
	if err != nil {
		return "", fmt.Errorf("appbundle: executable %q: %w", execPath, err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("appbundle: executable %q is not a regular file", execPath)
	}

	c := cfg.withDefaults()

	appDir, err := filepath.Abs(filepath.Join(destDir, c.AppName+".app"))
	if err != nil {
		return "", fmt.Errorf("appbundle: resolve bundle path: %w", err)
	}
	contents := filepath.Join(appDir, "Contents")
	macOS := filepath.Join(contents, "MacOS")
	resources := filepath.Join(contents, "Resources")
	for _, d := range []string{macOS, resources} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return "", fmt.Errorf("appbundle: mkdir %q: %w", d, err)
		}
	}

	// Contents/MacOS/<ExecutableName> — the launched binary, mode 0755.
	if err := copyFile(execPath, filepath.Join(macOS, c.ExecutableName), 0o755); err != nil {
		return "", fmt.Errorf("appbundle: copy executable: %w", err)
	}

	// Contents/Info.plist
	if err := os.WriteFile(filepath.Join(contents, "Info.plist"), InfoPlist(c), 0o644); err != nil {
		return "", fmt.Errorf("appbundle: write Info.plist: %w", err)
	}

	// Contents/PkgInfo — the 8-byte legacy type/creator record for an application.
	if err := os.WriteFile(filepath.Join(contents, "PkgInfo"), []byte("APPL????"), 0o644); err != nil {
		return "", fmt.Errorf("appbundle: write PkgInfo: %w", err)
	}

	// Optional icon.
	if c.IconPath != "" {
		dst := filepath.Join(resources, filepath.Base(c.IconPath))
		if err := copyFile(c.IconPath, dst, 0o644); err != nil {
			return "", fmt.Errorf("appbundle: copy icon: %w", err)
		}
	}

	return appDir, nil
}

// copyFile copies src to dst, creating dst with the given mode.
func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	// OpenFile honors mode only on create and is subject to umask; enforce it.
	return os.Chmod(dst, mode)
}
