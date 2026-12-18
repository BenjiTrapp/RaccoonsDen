package appbundle

import (
	"encoding/xml"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeFakeExec drops a non-executable file to stand in for a compiled binary.
func writeFakeExec(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "rascal")
	if err := os.WriteFile(p, []byte("\x7fELF fake payload"), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestBuild_Layout(t *testing.T) {
	exec := writeFakeExec(t)
	dest := t.TempDir()

	appPath, err := Build(exec, Config{
		AppName:  "System Update",
		BundleID: "com.apple.systemupdate",
		Agent:    true,
	}, dest)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if !strings.HasSuffix(appPath, "System Update.app") {
		t.Errorf("bundle path = %q, want …/System Update.app", appPath)
	}

	// Executable present, mode 0755, name sanitized (spaces stripped).
	execDst := filepath.Join(appPath, "Contents", "MacOS", "SystemUpdate")
	fi, err := os.Stat(execDst)
	if err != nil {
		t.Fatalf("stat executable: %v", err)
	}
	if fi.Mode().Perm() != 0o755 {
		t.Errorf("executable mode = %o, want 0755", fi.Mode().Perm())
	}

	// PkgInfo is exactly APPL????.
	pkg, err := os.ReadFile(filepath.Join(appPath, "Contents", "PkgInfo"))
	if err != nil {
		t.Fatalf("read PkgInfo: %v", err)
	}
	if string(pkg) != "APPL????" {
		t.Errorf("PkgInfo = %q, want APPL????", pkg)
	}

	// Info.plist is well-formed XML and carries the required keys.
	plistBytes, err := os.ReadFile(filepath.Join(appPath, "Contents", "Info.plist"))
	if err != nil {
		t.Fatalf("read Info.plist: %v", err)
	}
	if err := xml.Unmarshal(plistBytes, new(struct {
		XMLName xml.Name `xml:"plist"`
	})); err != nil {
		t.Fatalf("Info.plist is not well-formed XML: %v", err)
	}
	plist := string(plistBytes)
	for _, want := range []string{
		"<key>CFBundleExecutable</key>", "<string>SystemUpdate</string>",
		"<key>CFBundleIdentifier</key>", "<string>com.apple.systemupdate</string>",
		"<key>CFBundlePackageType</key>", "<string>APPL</string>",
		"<key>LSUIElement</key>", // Agent=true
	} {
		if !strings.Contains(plist, want) {
			t.Errorf("Info.plist missing %q\n---\n%s", want, plist)
		}
	}
}

func TestBuild_IconAndPlistKey(t *testing.T) {
	exec := writeFakeExec(t)
	dest := t.TempDir()
	icon := filepath.Join(t.TempDir(), "app.icns")
	if err := os.WriteFile(icon, []byte("icns-bytes"), 0o644); err != nil {
		t.Fatal(err)
	}

	appPath, err := Build(exec, Config{
		AppName:  "Helper",
		BundleID: "com.example.helper",
		IconPath: icon,
	}, dest)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if _, err := os.Stat(filepath.Join(appPath, "Contents", "Resources", "app.icns")); err != nil {
		t.Errorf("icon not copied into Resources: %v", err)
	}
	plist, _ := os.ReadFile(filepath.Join(appPath, "Contents", "Info.plist"))
	if !strings.Contains(string(plist), "<key>CFBundleIconFile</key>") ||
		!strings.Contains(string(plist), "<string>app.icns</string>") {
		t.Errorf("CFBundleIconFile not set:\n%s", plist)
	}
	// Agent=false → LSUIElement must be absent.
	if strings.Contains(string(plist), "LSUIElement") {
		t.Errorf("LSUIElement present without Agent=true:\n%s", plist)
	}
}

func TestBuild_Errors(t *testing.T) {
	dest := t.TempDir()
	if _, err := Build("/nonexistent/binary", Config{AppName: "X", BundleID: "y"}, dest); err == nil {
		t.Error("expected error on missing executable")
	}
	exec := writeFakeExec(t)
	if _, err := Build(exec, Config{AppName: "", BundleID: "y"}, dest); err == nil {
		t.Error("expected error on empty AppName")
	}
	if _, err := Build(exec, Config{AppName: "X", BundleID: ""}, dest); err == nil {
		t.Error("expected error on empty BundleID")
	}
}

func TestInfoPlist_Defaults(t *testing.T) {
	plist := string(InfoPlist(Config{AppName: "Foo", BundleID: "com.foo.bar"}))
	for _, want := range []string{
		"<key>CFBundleShortVersionString</key>", "<string>1.0</string>", // Version default
		"<key>CFBundleDisplayName</key>", "<string>Foo</string>", // DisplayName defaults to AppName
		"<key>CFBundleExecutable</key>", "<string>Foo</string>", // exec name from AppName
		"<key>LSMinimumSystemVersion</key>", "<string>10.13</string>",
	} {
		if !strings.Contains(plist, want) {
			t.Errorf("default plist missing %q\n---\n%s", want, plist)
		}
	}
}

func TestInfoPlist_XMLEscaping(t *testing.T) {
	plist := string(InfoPlist(Config{AppName: `A & B <C>`, BundleID: "com.x.y"}))
	if strings.Contains(plist, "A & B <C>") {
		t.Error("raw special characters leaked into plist (not XML-escaped)")
	}
	if !strings.Contains(plist, "A &amp; B &lt;C&gt;") {
		t.Errorf("expected escaped app name in plist:\n%s", plist)
	}
	// Must still parse.
	if err := xml.Unmarshal([]byte(plist), new(struct {
		XMLName xml.Name `xml:"plist"`
	})); err != nil {
		t.Fatalf("escaped plist not well-formed: %v", err)
	}
}
