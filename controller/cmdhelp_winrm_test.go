package main

import (
	"strings"
	"testing"
)

// The controller help is one of the five surfaces a command touches (CLAUDE.md
// pitfall 12). The live demo caught it stating "PtH/Kerberos … are rest-gaps"
// after both had shipped; this test keeps the help honest from now on.
func TestWinRMHelpMatchesImplementation(t *testing.T) {
	h, ok := cmdHelpRegistry["winrm"]
	if !ok {
		t.Fatal("no help entry for winrm")
	}
	blob := strings.ToLower(h.tagline + " " + h.note + " " +
		strings.Join(h.synopsis, " ") + " " + strings.Join(h.examples, " "))
	for _, arg := range append(h.required, h.optional...) {
		blob += " " + strings.ToLower(arg.name+" "+arg.desc)
	}
	// Must now ADVERTISE what was built.
	for _, must := range []string{"pass-the-hash", "kerberos", "overpass-the-hash", "ccache", "--realm", "nthash"} {
		if !strings.Contains(blob, must) {
			t.Errorf("winrm help does not mention %q", must)
		}
	}
	// Must NOT still claim they are missing.
	for _, stale := range []string{
		"pass-the-hash is a rest-gap",
		"pass-the-hash not supported",
		"kerberos/credssp not wired",
		"ntlmv2 only",
	} {
		if strings.Contains(blob, stale) {
			t.Errorf("winrm help still claims %q — it contradicts the implementation", stale)
		}
	}
	// The honest limits that DO remain must stay stated.
	for _, must := range []string{"credssp", "wmi/dcom", "spn", "4768"} {
		if !strings.Contains(blob, must) {
			t.Errorf("winrm help dropped the honest limit %q", must)
		}
	}
}
