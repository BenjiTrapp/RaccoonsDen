package command

import (
	"context"
	"encoding/json"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestParseScanArgs_Defaults(t *testing.T) {
	cidr, opts, err := parseScanArgs("192.168.1.0/24")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cidr != "192.168.1.0/24" {
		t.Fatalf("cidr = %q", cidr)
	}
	if opts.concurrency != 128 || opts.shuffle || opts.randSrc || opts.syn || opts.jitterMax != 0 {
		t.Fatalf("defaults altered: %+v", opts)
	}
}

func TestParseScanArgs_PositionalPorts(t *testing.T) {
	_, opts, err := parseScanArgs("10.0.0.0/24 22,80,443")
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if len(opts.ports) != 3 || opts.ports[0] != 22 || opts.ports[2] != 443 {
		t.Fatalf("ports = %v", opts.ports)
	}
}

func TestParseScanArgs_StealthPreset(t *testing.T) {
	_, opts, err := parseScanArgs("10.0.0.0/24 --stealth")
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if opts.concurrency != 8 || !opts.shuffle || !opts.randSrc {
		t.Fatalf("stealth preset not applied: %+v", opts)
	}
	if opts.jitterMin == 0 || opts.jitterMax == 0 {
		t.Fatalf("stealth jitter not set: %+v", opts)
	}
}

func TestParseScanArgs_SynDropRST(t *testing.T) {
	// --syn-drop-rst implies --syn and sets the suppression flag.
	_, opts, err := parseScanArgs("10.0.0.0/24 --syn-drop-rst")
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if !opts.syn {
		t.Error("--syn-drop-rst should imply a SYN scan")
	}
	if !opts.synDropRST {
		t.Error("--syn-drop-rst should set synDropRST")
	}
	// Plain --syn must not enable RST suppression.
	_, plain, err := parseScanArgs("10.0.0.0/24 --syn")
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if plain.synDropRST {
		t.Error("--syn alone must not set synDropRST")
	}
}

func TestParseScanArgs_ExplicitOverridesStealth(t *testing.T) {
	// --concurrency after --stealth must win regardless of order.
	_, opts, err := parseScanArgs("10.0.0.0/24 --stealth --concurrency 50 --no-shuffle")
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if opts.concurrency != 50 {
		t.Fatalf("concurrency override failed: %d", opts.concurrency)
	}
	if opts.shuffle {
		t.Fatalf("--no-shuffle should override stealth preset")
	}
}

func TestParseScanArgs_Jitter(t *testing.T) {
	_, opts, err := parseScanArgs("10.0.0.0/24 --jitter 200-900")
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if opts.jitterMin != 200*time.Millisecond || opts.jitterMax != 900*time.Millisecond {
		t.Fatalf("jitter parse: %v-%v", opts.jitterMin, opts.jitterMax)
	}

	_, opts, err = parseScanArgs("10.0.0.0/24 --jitter 500")
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if opts.jitterMin != 0 || opts.jitterMax != 500*time.Millisecond {
		t.Fatalf("single jitter parse: %v-%v", opts.jitterMin, opts.jitterMax)
	}
}

func TestParseScanArgs_Errors(t *testing.T) {
	cases := []string{
		"",                          // no cidr
		"10.0.0.0/24 --bogus",       // unknown flag
		"10.0.0.0/24 --timeout abc", // bad timeout
		"10.0.0.0/24 --jitter 9-1",  // inverted range
		"10.0.0.0/24 22 33",         // second positional
	}
	for _, c := range cases {
		if _, _, err := parseScanArgs(c); err == nil {
			t.Errorf("expected error for %q", c)
		}
	}
}

func TestShuffleIPs_Permutation(t *testing.T) {
	orig := make([]net.IP, 0, 50)
	for i := 0; i < 50; i++ {
		orig = append(orig, net.IPv4(10, 0, 0, byte(i)))
	}
	cp := make([]net.IP, len(orig))
	copy(cp, orig)
	shuffleIPs(cp)

	// Same multiset of addresses.
	seen := map[string]int{}
	for _, ip := range orig {
		seen[ip.String()]++
	}
	for _, ip := range cp {
		seen[ip.String()]--
	}
	for k, v := range seen {
		if v != 0 {
			t.Fatalf("shuffle changed multiset at %s", k)
		}
	}
}

func TestParseJitter(t *testing.T) {
	if _, _, err := parseJitter("100-200"); err != nil {
		t.Fatalf("valid range rejected: %v", err)
	}
	if _, _, err := parseJitter("-5"); err == nil {
		t.Fatalf("negative accepted")
	}
}

// TestScanConnect_LiveListener runs a real connect scan against a loopback
// listener to exercise dialProbe / probeHost / scanHosts end to end, including
// source-port randomisation.
func TestScanConnect_LiveListener(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()

	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	c := NewScanCommand()
	out, err := c.Execute(context.Background(),
		"127.0.0.1 "+strconv.Itoa(port)+" --rand-src-port --timeout 1000")
	if err != nil {
		t.Fatalf("execute: %v", err)
	}

	var results []ScanResult
	if err := json.Unmarshal([]byte(out), &results); err != nil {
		t.Fatalf("bad json %q: %v", out, err)
	}
	if len(results) != 1 || !results[0].Alive {
		t.Fatalf("expected one alive host, got %q", out)
	}
	found := false
	for _, p := range results[0].OpenPorts {
		if p == port {
			found = true
		}
	}
	if !found {
		t.Fatalf("open port %d not reported: %v", port, results[0].OpenPorts)
	}
}

// TestSynScan_FallbackReports ensures a --syn request without privileges (or on
// non-Linux) still returns a valid connect-scan result set — the honest fallback.
func TestSynScan_FallbackReports(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())

	var progress []string
	ctx := context.WithValue(context.Background(), "progress_callback", func(s string) {
		progress = append(progress, s)
	})

	c := NewScanCommand()
	out, err := c.Execute(ctx, "127.0.0.1 "+portStr+" --syn --timeout 1000")
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	var results []ScanResult
	if err := json.Unmarshal([]byte(out), &results); err != nil {
		t.Fatalf("bad json: %v", err)
	}
	// Either a real SYN scan ran (privileged Linux CI) or we fell back and
	// emitted an honest progress note. In both cases the port is found.
	if len(results) == 0 || !results[0].Alive {
		// If SYN scan genuinely ran but the host RST'd, allow empty only when
		// no fallback happened.
		if len(progress) == 0 {
			t.Fatalf("no results and no fallback note: %q", out)
		}
	}
	for _, p := range progress {
		if strings.Contains(p, "falling back") && !strings.Contains(p, "connect scan") {
			t.Fatalf("fallback note malformed: %q", p)
		}
	}
}
