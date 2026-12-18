//go:build !nocap_bof

package rdpview

// The input sender reads the peer's cache id out of the TEXT that bof-preload
// returns. That is a boundary between two packages held together by a format
// string, and the only kind of test worth having for it is one where the REAL
// producer answers: a hand-written sample proves that the regex matches the
// sample.
//
// If this file's build tag looks surprising: pkg/command's BOF commands are
// compiled out by -tags nocap_bof, which is exactly the build whose rascal has
// no `bof` command and makes the PowerShell fallback necessary. The production
// code in this package does not import pkg/command at all.

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/bof/rdpinputbof"
	"internal/sync-mesh/pkg/command"
)

// The id the sender extracts must be the id the cache actually issued, matched
// against the real command's real output.
func TestTheCacheIDIsReadBackFromWhatBofPreloadReallyPrints(t *testing.T) {
	obj, err := rdpinputbof.Object("windows", "x64")
	if err != nil {
		t.Fatalf("the embedded object is unavailable: %v", err)
	}
	out, err := command.NewBofPreloadCommand().Execute(context.Background(),
		base64.StdEncoding.EncodeToString(obj))
	if err != nil {
		t.Fatalf("bof-preload refused the input BOF: %v", err)
	}

	m := cacheIDRe.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("the sender cannot find a cache id in what bof-preload prints:\n  %q\n"+
			"every batch would fall back to PowerShell, silently and for the whole "+
			"session", out)
	}
	id := m[1]

	// The id has to be the one the cache will answer to, not merely some hex
	// that happened to sit nearby. A pattern that grabbed the BYTE COUNT out of
	// "cached 2115 bytes as <id>" looks just as plausible and extracts "2115";
	// only asking the cache tells the two apart.
	//
	// The substring below is the real refusal from pkg/command/bofcache.go. An
	// earlier version of this test invented "not found", which matches nothing
	// the command ever prints — so the byte-count fault passed it.
	_, err = command.NewBofRunCommand().Execute(context.Background(), id+" go")
	switch {
	case err == nil:
		t.Logf("bof-run accepted id %s outright", id)
	case strings.Contains(err.Error(), "no cached BOF with id"):
		t.Errorf("the extracted id %q is not in the cache: %v\neverything would fall "+
			"back to PowerShell for the whole session, and nothing would say so", id, err)
	default:
		// Any other error means the id was FOUND and the object was then run —
		// which cannot work here: this is a Windows COFF and the test host is
		// not Windows. That is the expected outcome and not a failure.
		t.Logf("bof-run located the id and refused to execute it on this host, "+
			"as expected: %v", err)
	}
}
