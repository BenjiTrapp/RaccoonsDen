package attack

import (
	"sort"
	"strings"
	"testing"
)

func eq(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	x := append([]string(nil), a...)
	y := append([]string(nil), b...)
	sort.Strings(x)
	sort.Strings(y)
	for i := range x {
		if x[i] != y[i] {
			return false
		}
	}
	return true
}

func TestIDs_KnownCommands(t *testing.T) {
	cases := []struct {
		cmd  string
		want []string
	}{
		{"scan 10.0.0.0/24", []string{"T1046", "T1018"}},
		{"recon dc01", []string{"T1135", "T1018", "T1518.001"}},
		{"spray corp users.txt Winter2026", []string{"T1110.003"}},
		// winrm carries T1550.002 as well: its NT-hash path is real pass-the-hash
		// (pkg/ntlmv2 + pkg/recon/winrm_pth.go), not a documented rest-gap any more.
		{"winrm host user -env", []string{"T1021.006", "T1059", "T1550.002", "T1550.003"}},
		{"harvest", []string{
			"T1003.002", "T1003.004", "T1003.005",
			"T1555.003", "T1555.004", "T1539", "T1552.001", "T1528",
			"T1005", "T1074.001", "T1560.001",
		}},
		{"screenshot", []string{"T1113"}},
		// alias shares canonical mapping
		{"bh dc01", []string{"T1087.002", "T1069.002", "T1482"}},
		{"rs 10.0.0.0/24", []string{"T1046", "T1590"}},
		// host situational-awareness / discovery commands
		{"info", []string{"T1082", "T1033"}},
		{"ps", []string{"T1057"}},
		{"env", []string{"T1082"}},
		{"ls /etc", []string{"T1083"}},
		{"pwd", []string{"T1083"}},
		{"cron @reboot /bin/backdoor", []string{"T1053.003"}},
		{"download /etc/shadow", []string{"T1005"}},
		{"security", []string{"T1518.001"}},
		{"gatekeeper /Applications/x.app", []string{"T1553.001"}},
		// `gopacket`/`gp` dispatches to impacket-go tools; the technique is the SUBTOOL's.
		// These expectations used to be {"gopacket en0", T1040} — an INTERFACE name as the
		// argument — which is the misreading (gopacket the packet library, not the
		// impacket-go runner) that produced the wrong mapping in the first place.
		{"gopacket secretsdump corp/admin:pass@dc01", []string{"T1003.002", "T1003.003", "T1003.006"}},
		{"gp secretsdump corp/admin:pass@dc01", []string{"T1003.002", "T1003.003", "T1003.006"}},
		{"gopacket getuserspns corp/user:pass@dc01", []string{"T1558.003"}},
		{"gopacket wmiexec corp/admin:pass@fs01", []string{"T1047"}},
		{"gopacket psexec corp/admin:pass@fs01", []string{"T1021.002", "T1569.002"}},
		{"gopacket ticketer -nthash … corp.local", []string{"T1558.001"}},
		{"gp addcomputer corp/user:pass@dc01", []string{"T1136.002"}},
		// Case is normalised: the tools are spelled getTGT / getST / findDelegation.
		{"gopacket getTGT corp/user:pass@dc01", []string{"T1558"}},
		{"gopacket findDelegation corp/user:pass@dc01", []string{"T1087.002"}},
		// The bare runner only prints usage, so it carries no technique. Mapping it to one
		// would be wrong for every subtool but that one.
		{"gopacket", nil},
		{"gp", nil},
		// An unknown subtool is not guessed at.
		{"gopacket notatool x", nil},
		// busybox-BOF (bf-*) equivalents mirror their shell-tool semantics
		{"bf-ps", []string{"T1057"}},
		{"bf-id", []string{"T1033"}},
		{"bf-ls /tmp", []string{"T1083"}},
		{"bf-ifconfig", []string{"T1016"}},
		{"bf-netstat -an", []string{"T1049"}},
		{"bf-curl http://x/y", []string{"T1105"}},
		{"bf-crontab -l", []string{"T1053.003"}},
	}
	for _, c := range cases {
		got := IDs(c.cmd)
		if !eq(got, c.want) {
			t.Errorf("IDs(%q) = %v, want %v", c.cmd, got, c.want)
		}
	}
}

func TestIDs_FirstTokenOnly(t *testing.T) {
	// Redaction scrubs the secret arg but preserves the command name; the
	// mapper must give the same result with or without trailing args.
	base := IDs("winrm")
	red := IDs("winrm host administrator [redacted]")
	if !eq(base, red) {
		t.Fatalf("first-token mapping differs: %v vs %v", base, red)
	}
}

// TestIDs_PersistCommandLineUntagged replaces the old keyword-scan test
// (TestIDs_PersistSubTechniques): persistSubs is retired, and tagging for
// persist's install/remove/reconfigure/discover/verify-callback verbs now
// happens console-side from the catalogue via TagPersistInstall
// (persist_tag_test.go), never by scanning the command line IDs() sees.
// Ruling R64 is explicit that this is accepted, not a regression to patch
// over: a raw forwarded `persist apply --exec=<key>` tags nothing, on
// purpose, because inventing an executor-key→technique table here would
// just rebuild the mapping this retirement deletes, in a second place.
func TestIDs_PersistCommandLineUntagged(t *testing.T) {
	cases := []string{
		"persist install --method systemd",
		"persist install --method launch-agent",
		"persist install --method launchdaemon",
		"persist add cron @reboot",
		"persist schtask /create",
		"persist run-key HKCU",
		"persist wmi eventsub",
		"persist service create",
	}
	for _, cmd := range cases {
		if got := IDs(cmd); len(got) != 0 {
			t.Errorf("IDs(%q) = %v, want empty — persistSubs is retired", cmd, got)
		}
	}
}

func TestIDs_PersistProbeUntagged(t *testing.T) {
	// Bare `persist` / `persist list` is a feasibility probe, not a TTP.
	if got := IDs("persist"); len(got) != 0 {
		t.Errorf("IDs(persist) = %v, want empty", got)
	}
	if got := IDs("persist list"); len(got) != 0 {
		t.Errorf("IDs(persist list) = %v, want empty", got)
	}
}

func TestIDs_Unmapped(t *testing.T) {
	for _, cmd := range []string{"", "peers", "help", "among-us-plumbing", "   "} {
		if got := IDs(cmd); len(got) != 0 {
			t.Errorf("IDs(%q) = %v, want empty", cmd, got)
		}
	}
}

func TestIDs_CaseInsensitive(t *testing.T) {
	if !eq(IDs("SCAN 10.0.0.0/24"), IDs("scan 10.0.0.0/24")) {
		t.Error("IDs should be case-insensitive on the command token")
	}
}

func TestCatalogCoversAllMappedIDs(t *testing.T) {
	// Every ID any command can emit must resolve in the catalog, or the UI
	// would render an ID with no name.
	check := func(ids []string, from string) {
		for _, id := range ids {
			if _, ok := catalog[id]; !ok {
				t.Errorf("%s emits %s but it is missing from catalog", from, id)
			}
		}
	}
	for cmd, ids := range baseMap {
		check(ids, "baseMap["+cmd+"]")
	}
	// persistSubs was iterated here until the persistence subsystem retired it
	// (design §8 / Ruling R64): a bare `persist` is a feasibility probe and must
	// not claim techniques, and install/remove/reconfigure are now tagged
	// console-side from Technique.MITRE, where the catalogue is already in hand.
	// The loop is gone rather than commented out because the symbol is gone.
	//
	// dispatcherSubs was NOT covered here, which was a real hole rather than an
	// oversight worth leaving: an ID typo'd in a subtool table shrinks IDs()'s
	// answer silently, and the only guard that noticed was the controller's
	// length comparison for the two commands it happens to iterate.
	for cmd, subs := range dispatcherSubs {
		for sub, ids := range subs {
			check(ids, "dispatcherSubs["+cmd+"]["+sub+"]")
		}
	}
}

// The `rly` dispatcher's housekeeping and planning subcommands must carry NO
// technique. A base mapping would have given all of them the delivery
// techniques, which is the misreading dispatcherSubs exists to prevent — and
// the absence of an entry is not self-documenting, so it is asserted. `step` is
// here for its own reason: the controller's guided surface records four
// operator decisions and dispatches one read-only `info`, so even T1572 would
// be a claim that a wizard tunnelled a protocol.
func TestIDs_RlyHousekeepingIsUntagged(t *testing.T) {
	for _, cmd := range []string{"rly", "rly status", "rly close", "rly step"} {
		if got := IDs(cmd); len(got) != 0 {
			t.Errorf("IDs(%q) = %v, want empty: reading, stopping or planning a sibling is not a technique", cmd, got)
		}
	}
	ids := IDs("rly deliver")
	if len(ids) == 0 {
		t.Fatal("IDs(\"rly deliver\") is empty; delivering and running a relay kit is a technique")
	}
	for _, want := range []string{"T1105", "T1620", "T1572", "T1090"} {
		found := false
		for _, id := range ids {
			if id == want {
				found = true
			}
		}
		if !found {
			t.Errorf("IDs(\"rly deliver\") = %v, missing %s", ids, want)
		}
	}
}

func TestCatalogSortedAndWellFormed(t *testing.T) {
	cat := Catalog()
	if len(cat) == 0 {
		t.Fatal("empty catalog")
	}
	for i, tec := range cat {
		if !strings.HasPrefix(tec.ID, "T") || tec.Name == "" || tec.Tactic == "" {
			t.Errorf("catalog[%d] malformed: %+v", i, tec)
		}
		if i > 0 && cat[i-1].ID > tec.ID {
			t.Errorf("catalog not ID-sorted at %d: %s > %s", i, cat[i-1].ID, tec.ID)
		}
	}
}

// The VS Code extension weaponizer is a controller-side Initial-Access
// builder, not a peer command — same posture as excelcoon/lnkweapon/isoweapon
// above. Its audit label's first token must resolve to exactly the two
// techniques pkg/vscodeext/iameta.Techniques() names (T1176.002, T1204.001),
// so the ATT&CK matrix shows the build without the implant ever linking the
// iameta package itself.
func TestVSCodeExtBaseMapTokenIsTagged(t *testing.T) {
	want := []string{"T1176.002", "T1204.001"}
	if got := IDs("vscodeext pub.name"); !eq(got, want) {
		t.Fatalf("IDs(vscodeext ...) = %v, want %v", got, want)
	}
}

func TestTechniquesResolvesNames(t *testing.T) {
	ts := Techniques("spray corp users.txt Summer2026")
	if len(ts) != 1 || ts[0].ID != "T1110.003" || ts[0].Name == "" {
		t.Fatalf("Techniques(spray) = %+v", ts)
	}
	if ts[0].Tactic != "credential-access" {
		t.Errorf("unexpected tactic %q", ts[0].Tactic)
	}
}
