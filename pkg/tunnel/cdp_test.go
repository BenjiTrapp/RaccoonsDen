package tunnel

import (
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestFindBrowserDoesNotPanic(t *testing.T) {
	// FindBrowser should not panic even if no browser is installed
	path, browser, err := FindBrowser()
	if err != nil {
		t.Logf("No browser found (expected in CI): %v", err)
		return
	}
	if path == "" {
		t.Fatal("FindBrowser returned empty path with nil error")
	}
	if browser != "chrome" && browser != "edge" {
		t.Fatalf("unexpected browser type: %s", browser)
	}
	t.Logf("Found %s at %s", browser, path)
}

func TestFindEdgeWindows(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Edge detection test only runs on Windows")
	}
	path, err := findEdge()
	if err != nil {
		t.Logf("Edge not found (may not be installed): %v", err)
		return
	}
	if path == "" {
		t.Fatal("findEdge returned empty path with nil error")
	}
	t.Logf("Found Edge at %s", path)
}

func TestNewCDPClient(t *testing.T) {
	c := NewCDPClient(9222)
	if c.debugPort != 9222 {
		t.Fatalf("expected port 9222, got %d", c.debugPort)
	}
	if c.pending == nil {
		t.Fatal("pending map should be initialized")
	}
}

func TestIWASessionStatusNilProcess(t *testing.T) {
	s := &IWASession{}
	if s.Status() != "not running" {
		t.Fatalf("expected 'not running', got %q", s.Status())
	}
}

// TestIWALaunchAllowsTheDevToolsOrigin is a regression guard for a bug that hid for as
// long as nothing dialled the WebSocket: Chrome 111+ rejects a DevTools upgrade whose
// Origin is not allowed, x/net/websocket always sends one, and the failure surfaces as a
// bare "bad status" from Connect — not as anything that names the cause.
func TestIWALaunchAllowsTheDevToolsOrigin(t *testing.T) {
	src, err := os.ReadFile("cdp.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "--remote-allow-origins=") {
		t.Error("LaunchHeadlessIWA no longer passes --remote-allow-origins, so the CDP " +
			"WebSocket upgrade will be refused by any Chrome 111 or newer and every call " +
			"after Connect becomes unreachable")
	}
}

// headlessFlagsInOrder is the flag list LaunchHeadlessWithBrowser passed before it was
// extracted into HeadlessArgs. It is written out literally on purpose: the extraction
// must be a pure move, and a test that derived its expectation from HeadlessArgs itself
// would pass whatever the list became.
func headlessFlagsInOrder(profile string) []string {
	return []string{
		"--user-data-dir=" + profile,
		"--remote-debugging-port=0",
		"--remote-allow-origins=*",
		"--headless=new",
		"--disable-gpu",
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-background-networking",
		"--disable-sync",
		"--no-sandbox",
	}
}

// A fake browser that records its argv and answers the DevToolsActivePort handshake, so
// the test exercises the real LaunchHeadlessWithBrowser end to end without Chrome.
func TestLaunchHeadlessWithBrowserPassesExactlyTheHeadlessFlagsInOrder(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fake browser is a shell script")
	}
	dir := t.TempDir()
	argvFile := dir + "/argv"
	script := dir + "/fakebrowser"
	body := "#!/bin/sh\n" +
		"for a in \"$@\"; do printf '%s\\n' \"$a\" >> '" + argvFile + "'; case \"$a\" in --user-data-dir=*) p=\"${a#--user-data-dir=}\";; esac; done\n" +
		"printf '9222\\n/devtools/browser/x\\n' > \"$p/DevToolsActivePort\"\n" +
		"exec sleep 30\n"
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}

	port, proc, profile, err := LaunchHeadlessWithBrowser(script, "tunnel-argv-test", "--extra-one", "--extra-two=2")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { proc.Kill(); proc.Wait(); os.RemoveAll(profile) }()
	if port != 9222 {
		t.Errorf("port = %d", port)
	}

	var got []string
	for i := 0; i < 50; i++ { // the script writes argv before the port file, but allow for fs lag
		b, _ := os.ReadFile(argvFile)
		got = strings.Fields(string(b))
		if len(got) >= 12 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	want := append(headlessFlagsInOrder(profile), "--extra-one", "--extra-two=2")
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("argv changed.\n got: %q\nwant: %q", got, want)
	}
}

func TestHeadlessArgsIsTheLiteralFlagListInOrder(t *testing.T) {
	got := HeadlessArgs("/p")
	want := headlessFlagsInOrder("/p")
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got %q want %q", got, want)
	}
}
