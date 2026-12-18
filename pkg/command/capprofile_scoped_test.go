//go:build nocap_recon && nocap_lateral && nocap_media && nocap_tap && nocap_relay && nocap_creds && nocap_cloud && nocap_vmloot && nocap_mail && nocap_netintel && nocap_ioring && nocap_privesc

package command

import (
	"context"
	"strings"
	"testing"
)

// The counterpart to capprofile_full_test.go: this file compiles only in a REALLY
// scoped build, i.e. the `minimal`/`sleeper` tag set. It is the end-to-end proof
// that a gated command still answers — and answers usefully — instead of
// vanishing into "unknown command".
//
// Run it the way CI does:
//
//	go test -tags "nocap_recon,nocap_media,nocap_tap,nocap_creds,nocap_cloud,\
//	  nocap_vmloot,nocap_mail,nocap_netintel,nocap_ioring" ./pkg/command/ -run Scoped -v

func TestScopedBuildAnswersGatedCommandsWithAStub(t *testing.T) {
	e := NewExecutor()
	registerOptional(e, nil, nil)

	gated := map[string]string{
		"recon": "recon", "ldap": "recon", "winrm": "recon", "bloodhound": "recon",
		"screen": "media", "clipboard": "media",
		"intercept": "tap", "logtap": "tap", "proxy": "tap",
		"harvest": "creds", "cloud": "cloud", "vmloot": "vmloot",
		"smb": "lateral", "netshare-search": "lateral", "deploy": "lateral",
		"validate": "lateral", "discover": "lateral", "rly": "lateral", "relay": "relay",
		"spearphish": "mail", "netintel": "netintel", "ringreaper": "ioring",
		"privesc": "privesc",
	}
	for name, group := range gated {
		cmd, ok := e.commands[name]
		if !ok {
			t.Errorf("%s: not registered at all in a scoped build — it would read as \"unknown command\"", name)
			continue
		}
		stub, isStub := cmd.(capStub)
		if !isStub {
			t.Errorf("%s: expected a capability stub, got %T", name, cmd)
			continue
		}
		if stub.group != group {
			t.Errorf("%s: stub reports group %q, want %q", name, stub.group, group)
		}
		_, err := cmd.Execute(context.Background(), "")
		if err == nil {
			t.Errorf("%s: stub executed without an error", name)
			continue
		}
		msg := err.Error()
		if !strings.HasPrefix(msg, CapUnavailablePrefix) {
			t.Errorf("%s: error %q lacks the controller-matchable prefix", name, msg)
		}
		if !strings.Contains(msg, "--via") {
			t.Errorf("%s: error %q does not point at the --via way out", name, msg)
		}
	}
}

// Core commands must survive every profile — if one of these is a stub, a
// capability group has swallowed something that is not optional.
func TestScopedBuildKeepsCoreCommands(t *testing.T) {
	e := NewExecutor()
	registerOptional(e, nil, nil)
	for _, name := range []string{"recon", "screen"} {
		if _, ok := e.commands[name]; !ok {
			t.Fatalf("precondition: %s should at least be stubbed", name)
		}
	}
	// The core set is registered by NewHandler, which needs a node; assert instead
	// that registerOptional did NOT claim any core name.
	for _, core := range []string{"ls", "info", "socks", "run", "persist", "download", "upload"} {
		if _, taken := e.commands[core]; taken {
			t.Errorf("registerOptional registered the core command %q — core must stay in NewHandler", core)
		}
	}
}
