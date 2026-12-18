//go:build !nocap_recon && !nocap_lateral && !nocap_relay && !nocap_bof && !nocap_media && !nocap_tap && !nocap_creds && !nocap_cloud && !nocap_vmloot && !nocap_mail && !nocap_netintel && !nocap_ioring && !nocap_privesc

package command

import "testing"

// Runs only in a build with EVERY capability compiled in (the plain `go build` /
// `go test` case). Its scoped counterpart is capprofile_scoped_test.go.

// In the untagged build every capability is present, so no registered command may
// be a stub. This catches a caps_<g>.go that forgot a registration (which would
// otherwise only show up as a missing command at runtime).
func TestNoStubsInFullBuild(t *testing.T) {
	e := NewExecutor()
	registerOptional(e, nil, nil)
	for name, cmd := range e.commands {
		if _, isStub := cmd.(capStub); isStub {
			t.Errorf("command %q is a capability stub in an untagged (full) build", name)
		}
	}
	// Spot-check that the gated groups really did register through registerOptional.
	for _, want := range []string{"recon", "bof", "screen", "logtap", "harvest", "cloud", "vmloot",
		"spearphish", "netintel", "ringreaper", "privesc", "smb", "netshare-search", "discover", "relay", "rly", "getsystem"} {
		if _, ok := e.commands[want]; !ok {
			t.Errorf("registerOptional did not register %q in a full build", want)
		}
	}
}
