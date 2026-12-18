package privesc

import "testing"

// The sudo and getcap parsers are the two places the scan trusts external output, and
// the two that decide whether a critical finding is raised at all. They are pure so
// they can be tested here, on any platform, against real command output.

func TestParseSudoList(t *testing.T) {
	out := `Matching Defaults entries for bob on host:
    env_reset, mail_badpass

User bob may run the following commands on host:
    (root) NOPASSWD: /usr/bin/find
    (ALL : ALL) ALL
    (root) /usr/bin/less, /usr/bin/vim
    (root) NOPASSWD: /bin/systemctl restart nginx`
	rules := parseSudoList(out)
	if len(rules) != 4 {
		t.Fatalf("got %d rules, want 4:\n%+v", len(rules), rules)
	}
	if !rules[0].NoPass {
		t.Error("the first rule is NOPASSWD but parsed as password-required")
	}
	if len(rules[0].Commands) != 1 || rules[0].Commands[0] != "/usr/bin/find" {
		t.Errorf("rule 0 commands = %v, want [/usr/bin/find]", rules[0].Commands)
	}
	// The "(ALL : ALL) ALL" line: the command list is the bare "ALL".
	if len(rules[1].Commands) != 1 || rules[1].Commands[0] != "ALL" {
		t.Errorf("rule 1 commands = %v, want [ALL]", rules[1].Commands)
	}
	// A comma-separated list must split cleanly, and it is NOT nopass.
	if len(rules[2].Commands) != 2 || rules[2].NoPass {
		t.Errorf("rule 2 = %+v, want two commands and no NOPASSWD", rules[2])
	}
	if !rules[3].NoPass {
		t.Error("rule 3 carries NOPASSWD but parsed otherwise")
	}
}

func TestParseSudoListIgnoresProse(t *testing.T) {
	// The preamble and the Defaults block carry colons and parentheses but no rule;
	// they must not become phantom findings.
	out := "Matching Defaults entries for bob on host:\n    env_reset\n\n" +
		"User bob may run the following commands on host:\n"
	if got := parseSudoList(out); len(got) != 0 {
		t.Fatalf("prose produced %d phantom rule(s): %+v", len(got), got)
	}
}

func TestParseGetcap(t *testing.T) {
	out := `/usr/bin/ping cap_net_raw=ep
/usr/bin/python3.11 cap_setuid=ep
getcap: /proc/1/root/tmp: Permission denied
/usr/bin/traceroute cap_net_admin,cap_net_raw=eip

`
	entries := parseGetcap(out)
	if len(entries) != 3 {
		t.Fatalf("got %d entries, want 3 (the getcap: warning line must be skipped):\n%+v", len(entries), entries)
	}
	if entries[1].Path != "/usr/bin/python3.11" || entries[1].Caps != "cap_setuid=ep" {
		t.Errorf("entry 1 = %+v", entries[1])
	}
}

func TestCapGrantsPrivilege(t *testing.T) {
	yes := []string{"cap_setuid=ep", "cap_dac_read_search+ep", "cap_net_raw,cap_setgid=eip", "cap_sys_admin=ep"}
	for _, c := range yes {
		if !capGrantsPrivilege(c) {
			t.Errorf("capGrantsPrivilege(%q) = false, want true", c)
		}
	}
	no := []string{"cap_net_raw=ep", "cap_net_bind_service=ep", "", "cap_chown=ep"}
	for _, c := range no {
		if capGrantsPrivilege(c) {
			t.Errorf("capGrantsPrivilege(%q) = true, want false", c)
		}
	}
}
