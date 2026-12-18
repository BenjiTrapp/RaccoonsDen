package main

import (
	"os"
	"strings"
	"testing"
)

// isGopacketTool must recognise gopacket / impacket-go binaries (which accept a
// native -proxy flag) regardless of any path prefix, and nothing else.
func TestIsGopacketTool(t *testing.T) {
	yes := []string{
		"gopacket-secretsdump",
		"impacket-wmiexec",
		"/usr/local/bin/gopacket-getuserspns",
		"./impacket-smbclient",
	}
	no := []string{
		"nxc",
		"crackmapexec",
		"nmap",
		"gopacket", // bare, no tool suffix — not a runnable impacket-go binary
		"secretsdump-gopacket",
		"",
	}
	for _, b := range yes {
		if !isGopacketTool(b) {
			t.Errorf("isGopacketTool(%q) = false, want true", b)
		}
	}
	for _, b := range no {
		if isGopacketTool(b) {
			t.Errorf("isGopacketTool(%q) = true, want false", b)
		}
	}
}

func TestHasFlag(t *testing.T) {
	args := []string{"secretsdump", "-proxy", "socks5h://127.0.0.1:1080", "corp/u:p@dc"}
	if !hasFlag(args, "-proxy") {
		t.Error("hasFlag did not find -proxy")
	}
	if hasFlag(args, "-ldaps") {
		t.Error("hasFlag found a flag that isn't present")
	}
	if hasFlag(nil, "-proxy") {
		t.Error("hasFlag(nil) should be false")
	}
}

// buildProxyEnv must (1) inject the four proxy vars pointing at proxyURL and
// (2) strip any pre-existing proxy vars so a stale operator-shell value can't
// override us. Non-proxy environment is preserved.
func TestBuildProxyEnv(t *testing.T) {
	t.Setenv("ALL_PROXY", "socks5h://127.0.0.1:9999") // stale value that must be overwritten
	t.Setenv("HTTPS_PROXY", "http://old:3128")
	t.Setenv("RACCOON_MARKER", "keep-me")

	const url = "socks5h://127.0.0.1:1080"
	env := buildProxyEnv(url)

	// Build a map, asserting each proxy var appears exactly once.
	seen := map[string]int{}
	var marker string
	for _, e := range env {
		k, v, _ := strings.Cut(e, "=")
		ku := strings.ToUpper(k)
		switch ku {
		case "ALL_PROXY", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY":
			seen[ku]++
			if ku != "NO_PROXY" && v != url {
				t.Errorf("%s = %q, want %q", ku, v, url)
			}
		}
		if k == "RACCOON_MARKER" {
			marker = v
		}
	}
	for _, k := range []string{"ALL_PROXY", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"} {
		if seen[k] != 1 {
			t.Errorf("%s appears %d times, want exactly 1 (stale value not stripped?)", k, seen[k])
		}
	}
	if marker != "keep-me" {
		t.Errorf("non-proxy env not preserved: RACCOON_MARKER = %q", marker)
	}
}

// redactExternalArgs masks credential-looking values so plaintext secrets never
// land in the controller's audit log, while leaving the rest of the command
// legible. (The child process still gets the originals — this only sanitises
// OUR record.)
func TestRedactExternalArgs(t *testing.T) {
	cases := []struct {
		name string
		in   []string
		want []string
	}{
		{
			"password flag",
			[]string{"smb", "dc01", "-u", "admin", "-p", "Sup3rSecret!"},
			[]string{"smb", "dc01", "-u", "admin", "-p", "***"},
		},
		{
			"hash flags",
			[]string{"smb", "dc01", "-H", "aabbccdd", "--hashes", "lm:nt"},
			[]string{"smb", "dc01", "-H", "***", "--hashes", "***"},
		},
		{
			"user pass host target",
			[]string{"secretsdump", "corp.local/admin:Sup3rSecret!@dc01.corp.local"},
			[]string{"secretsdump", "corp.local/admin:***@dc01.corp.local"},
		},
		{
			"no secrets untouched",
			[]string{"smb", "10.0.0.0/24", "--shares"},
			[]string{"smb", "10.0.0.0/24", "--shares"},
		},
		{
			"user without password is not mangled",
			[]string{"smb", "dc01", "-u", "admin"},
			[]string{"smb", "dc01", "-u", "admin"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := redactExternalArgs(tc.in)
			if len(got) != len(tc.want) {
				t.Fatalf("len = %d, want %d (%v)", len(got), len(tc.want), got)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Errorf("arg[%d] = %q, want %q", i, got[i], tc.want[i])
				}
			}
			// The originals must be unchanged: redaction returns a copy.
			for _, a := range tc.in {
				if a == "***" {
					t.Fatal("test input already contained a mask token")
				}
			}
		})
	}
}

// redactExternalArgs must not leak a secret when the caller re-uses the input
// slice afterwards (it operates on a copy).
func TestRedactExternalArgsCopiesInput(t *testing.T) {
	in := []string{"-p", "hunter2"}
	_ = redactExternalArgs(in)
	if in[1] != "hunter2" {
		t.Errorf("input slice was mutated: %q", in[1])
	}
}

// needsProxychains must flag the raw-socket tools we alias (which ignore
// ALL_PROXY) and nothing that speaks a native -proxy flag.
func TestNeedsProxychains(t *testing.T) {
	for _, b := range []string{"nxc", "netexec", "crackmapexec", "cme", "/usr/bin/nxc"} {
		if !needsProxychains(b) {
			t.Errorf("needsProxychains(%q) = false, want true", b)
		}
	}
	for _, b := range []string{"gopacket-secretsdump", "curl", "nmap", "impacket-wmiexec"} {
		if needsProxychains(b) {
			t.Errorf("needsProxychains(%q) = true, want false", b)
		}
	}
}

// writeProxychainsConf must produce a config that routes through the given
// local SOCKS port and resolves DNS through the proxy, and its cleanup must
// remove the file.
func TestWriteProxychainsConf(t *testing.T) {
	path, cleanup, err := writeProxychainsConf("1080")
	if err != nil {
		t.Fatalf("writeProxychainsConf: %v", err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read conf: %v", err)
	}
	conf := string(b)
	for _, want := range []string{"strict_chain", "proxy_dns", "socks5 127.0.0.1 1080"} {
		if !strings.Contains(conf, want) {
			t.Errorf("conf missing %q:\n%s", want, conf)
		}
	}
	cleanup()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("cleanup did not remove %s (err=%v)", path, err)
	}
}

// noteSocksStarted parses the authoritative port from the rascal's response and
// the display route from the command args; noteSocksStopped clears both. These
// drive the runner's "which port do tools point at" bookkeeping.
func TestNoteSocksStartedFromResponse(t *testing.T) {
	defer noteSocksStopped()

	noteSocksStarted("SOCKS5 proxy started on 127.0.0.1:1080", []string{"start", "QmExitPeerABCDEFGHIJ"})
	mu.RLock()
	port, route := socksActivePort, socksActiveRoute
	mu.RUnlock()
	if port != "1080" {
		t.Errorf("port = %q, want 1080", port)
	}
	if route == "" {
		t.Error("route not derived from exit-peer arg")
	}

	// A non-default port in the response wins over the 1080 default.
	noteSocksStarted("SOCKS5 proxy started on 127.0.0.1:9050 (chained)", []string{"start", "peer", "--chain", "a,b,c"})
	mu.RLock()
	port, route = socksActivePort, socksActiveRoute
	mu.RUnlock()
	if port != "9050" {
		t.Errorf("port = %q, want 9050", port)
	}
	if !strings.Contains(route, "→") {
		t.Errorf("chain route = %q, want multi-hop arrows", route)
	}
}

// When the response carries no port (unexpected format), fall back to the
// --port arg, else the 1080 default — never empty, which would wrongly look
// like "no proxy" to the runner.
func TestNoteSocksStartedPortFallback(t *testing.T) {
	defer noteSocksStopped()

	noteSocksStarted("started, listening", []string{"start", "peer", "--port", "1081"})
	mu.RLock()
	port := socksActivePort
	mu.RUnlock()
	if port != "1081" {
		t.Errorf("port = %q, want 1081 (from --port arg)", port)
	}

	noteSocksStarted("something unparseable", []string{"start", "peer"})
	mu.RLock()
	port = socksActivePort
	mu.RUnlock()
	if port != "1080" {
		t.Errorf("port = %q, want 1080 (default)", port)
	}
}

func TestNoteSocksStopped(t *testing.T) {
	noteSocksStarted("SOCKS5 proxy started on 127.0.0.1:1080", []string{"start", "peer"})
	noteSocksStopped()
	mu.RLock()
	port, route := socksActivePort, socksActiveRoute
	mu.RUnlock()
	if port != "" || route != "" {
		t.Errorf("after stop: port=%q route=%q, want both empty", port, route)
	}
}
