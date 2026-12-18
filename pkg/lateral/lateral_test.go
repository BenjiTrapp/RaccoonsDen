package lateral

import (
	"reflect"
	"testing"
)

func TestParseARPProc(t *testing.T) {
	data := "IP address       HW type     Flags       HW address            Mask     Device\n" +
		"192.168.1.1      0x1         0x2         3C:37:86:AA:BB:CC     *        eth0\n" +
		"192.168.1.9      0x1         0x0         00:00:00:00:00:00     *        eth0\n" + // incomplete → skip
		"127.0.0.1        0x1         0x2         3C:37:86:AA:BB:DD     *        lo\n" // loopback → skip

	got := parseARPProc(data)
	if len(got) != 1 {
		t.Fatalf("want 1 target, got %d: %+v", len(got), got)
	}
	if got[0].IP != "192.168.1.1" || got[0].MAC != "3c:37:86:aa:bb:cc" {
		t.Errorf("unexpected target %+v", got[0])
	}
	if len(got[0].Sources) != 1 || got[0].Sources[0] != SourceARP {
		t.Errorf("want source arp, got %v", got[0].Sources)
	}
}

func TestParseARPCmd(t *testing.T) {
	// macOS/BSD then Windows layout, plus an incomplete + a loopback line.
	data := "? (192.168.1.1) at 3c:37:86:aa:bb:cc on en0 ifscope [ethernet]\n" +
		"? (10.0.0.20) at (incomplete) on en0\n" +
		"  192.168.1.50          3c-37-86-11-22-33     dynamic\n" +
		"? (127.0.0.1) at 3c:37:86:aa:bb:dd on lo0\n"

	got := parseARPCmd(data)
	if len(got) != 3 {
		t.Fatalf("want 3 targets, got %d: %+v", len(got), got)
	}
	// incomplete MAC should be dropped but the IP kept
	if got[1].IP != "10.0.0.20" || got[1].MAC != "" {
		t.Errorf("incomplete entry mishandled: %+v", got[1])
	}
	if got[2].MAC != "3c:37:86:11:22:33" {
		t.Errorf("windows MAC not normalized: %+v", got[2])
	}
}

func TestParseKnownHosts(t *testing.T) {
	data := "# a comment\n" +
		"192.168.1.10 ssh-ed25519 AAAA...\n" +
		"[10.0.0.5]:2222 ssh-rsa BBBB...\n" +
		"webserver.internal,192.168.1.11 ecdsa-sha2-nistp256 CCCC...\n" +
		"|1|hashedbase64=|morehash= ssh-ed25519 DDDD...\n" + // hashed → skip
		"@cert-authority *.example.com ssh-rsa EEEE...\n" + // wildcard host → skip
		"*.wild.net ssh-rsa FFFF...\n" // wildcard → skip

	got := parseKnownHosts(data)

	var ips, hosts []string
	for _, t := range got {
		if t.IP != "" {
			ips = append(ips, t.IP)
		}
		if t.Hostname != "" {
			hosts = append(hosts, t.Hostname)
		}
	}
	wantIPs := []string{"192.168.1.10", "10.0.0.5", "192.168.1.11"}
	if !reflect.DeepEqual(ips, wantIPs) {
		t.Errorf("ips = %v, want %v", ips, wantIPs)
	}
	if !reflect.DeepEqual(hosts, []string{"webserver.internal"}) {
		t.Errorf("hosts = %v, want [webserver.internal]", hosts)
	}
	// the bracketed entry carries its non-default port
	for _, tg := range got {
		if tg.IP == "10.0.0.5" {
			if len(tg.Ports) != 1 || tg.Ports[0] != 2222 {
				t.Errorf("bracketed port not parsed: %+v", tg)
			}
		}
	}
}

func TestSplitKnownHostToken(t *testing.T) {
	cases := []struct {
		in   string
		host string
		port int
	}{
		{"192.168.1.1", "192.168.1.1", 22},
		{"[10.0.0.5]:2222", "10.0.0.5", 2222},
		{"[2001:db8::1]:22", "2001:db8::1", 22},
		{"*.example.com", "", 0},
		{"", "", 0},
	}
	for _, c := range cases {
		h, p := splitKnownHostToken(c.in)
		if h != c.host || p != c.port {
			t.Errorf("splitKnownHostToken(%q) = (%q,%d), want (%q,%d)", c.in, h, p, c.host, c.port)
		}
	}
}

func TestParseProcNetTCP(t *testing.T) {
	// sl local_address rem_address st ...
	// rem_address is little-endian hex. 0100007F=127.0.0.1, C0A8010A=192.168.1.10.
	data := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt\n" +
		"   0: 0100007F:0035 0A01A8C0:01BB 01 00000000:00000000 00:00000000 00000000\n" + // ESTABLISHED → 192.168.1.10:443
		"   1: 0100007F:0035 0100007F:1F90 01 00000000:00000000 00:00000000 00000000\n" + // ESTABLISHED to loopback → skip
		"   2: 0100007F:0035 08080808:01BB 06 00000000:00000000 00:00000000 00000000\n" // TIME_WAIT → skip

	got := parseProcNetTCP(data)
	if len(got) != 1 {
		t.Fatalf("want 1 target, got %d: %+v", len(got), got)
	}
	if got[0].IP != "192.168.1.10" || len(got[0].Ports) != 1 || got[0].Ports[0] != 443 {
		t.Errorf("unexpected %+v", got[0])
	}
}

func TestParseNetstat(t *testing.T) {
	// macOS uses '.' before the port; Windows uses ':'.
	data := "Active Internet connections\n" +
		"tcp4  0 0  192.168.1.5.52011   93.184.216.34.443   ESTABLISHED\n" +
		"  TCP    192.168.1.5:52012      140.82.112.3:443       ESTABLISHED\n" +
		"tcp4  0 0  192.168.1.5.52013   127.0.0.1.8080      ESTABLISHED\n" + // loopback → skip
		"tcp4  0 0  192.168.1.5.52014   140.82.112.3.443    TIME_WAIT\n" // not established → skip

	got := parseNetstat(data)
	if len(got) != 2 {
		t.Fatalf("want 2 targets, got %d: %+v", len(got), got)
	}
	if got[0].IP != "93.184.216.34" || got[0].Ports[0] != 443 {
		t.Errorf("macOS parse wrong: %+v", got[0])
	}
	if got[1].IP != "140.82.112.3" || got[1].Ports[0] != 443 {
		t.Errorf("windows parse wrong: %+v", got[1])
	}
}

func TestSplitAddrPort(t *testing.T) {
	cases := []struct {
		in   string
		ip   string
		port int
		ok   bool
	}{
		{"93.184.216.34.443", "93.184.216.34", 443, true},
		{"140.82.112.3:443", "140.82.112.3", 443, true},
		{"garbage", "", 0, false},
		{"1.2.3.4.notaport", "", 0, false},
	}
	for _, c := range cases {
		ip, p, ok := splitAddrPort(c.in)
		if ip != c.ip || p != c.port || ok != c.ok {
			t.Errorf("splitAddrPort(%q) = (%q,%d,%v), want (%q,%d,%v)", c.in, ip, p, ok, c.ip, c.port, c.ok)
		}
	}
}

func TestAggregatorMerge(t *testing.T) {
	agg := newAggregator()
	agg.add([]Target{{IP: "10.0.0.5", MAC: "aa:bb:cc:dd:ee:ff", Sources: []string{SourceARP}}})
	agg.add([]Target{{IP: "10.0.0.5", Ports: []int{22}, Sources: []string{SourceKnownHosts}}})
	agg.add([]Target{{IP: "10.0.0.5", Ports: []int{443}, Sources: []string{SourceConns}}})

	out := agg.results()
	if len(out) != 1 {
		t.Fatalf("want 1 merged target, got %d", len(out))
	}
	got := out[0]
	if got.MAC != "aa:bb:cc:dd:ee:ff" {
		t.Errorf("MAC not preserved: %+v", got)
	}
	if !reflect.DeepEqual(got.Ports, []int{22, 443}) {
		t.Errorf("ports = %v, want [22 443]", got.Ports)
	}
	if !reflect.DeepEqual(got.Sources, []string{SourceARP, SourceKnownHosts, SourceConns}) {
		t.Errorf("sources = %v", got.Sources)
	}
}

func TestNormalizeSSHAddr(t *testing.T) {
	cases := map[string]string{
		"10.0.0.5":      "10.0.0.5:22",
		"10.0.0.5:2222": "10.0.0.5:2222",
		"host.internal": "host.internal:22",
		"[2001:db8::1]": "[2001:db8::1]:22",
	}
	for in, want := range cases {
		if got := normalizeSSHAddr(in); got != want {
			t.Errorf("normalizeSSHAddr(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestValidateSSHGuards(t *testing.T) {
	if _, err := ValidateSSH(nil, nil, "root", "pw"); err == nil {
		t.Error("want error for no targets")
	}
	if _, err := ValidateSSH(nil, []string{"h"}, "", "pw"); err == nil {
		t.Error("want error for empty user")
	}
	toomany := make([]string, maxValidateTargets+1)
	for i := range toomany {
		toomany[i] = "10.0.0.1"
	}
	if _, err := ValidateSSH(nil, toomany, "root", "pw"); err == nil {
		t.Error("want error for too many targets")
	}
}

func TestIsRoutableIP(t *testing.T) {
	cases := map[string]bool{
		"192.168.1.1": true,
		"8.8.8.8":     true,
		"127.0.0.1":   false,
		"0.0.0.0":     false,
		"224.0.0.1":   false,
		"notanip":     false,
	}
	for in, want := range cases {
		if got := isRoutableIP(in); got != want {
			t.Errorf("isRoutableIP(%q) = %v, want %v", in, got, want)
		}
	}
}
