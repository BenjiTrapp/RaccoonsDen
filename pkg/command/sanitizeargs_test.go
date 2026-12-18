package command

// WHAT sanitizeArgs PROMISES, AND WHO IT PROMISES IT TO.
//
// sanitizeArgs (persist.go) strips secret flag values out of the argv that gets
// written into a persistence artefact — a systemd unit, a launchd plist, a
// scheduled task. Those files sit on the TARGET host, readable by anyone there
// for the length of the engagement, so a value that survives this function is a
// secret the operator handed to the host.
//
// The persistence card tells the operator exactly that:
// static/persistcard_test.go pins the form's text as "sanitizeArgs() strips
// --psk from every persisted definition" and "no baked key". Until this file,
// NOTHING ON THIS BRANCH TESTED THE FUNCTION — the claim was asserted in the UI
// and unverified in the code. (pkg/command's branch rust-core-m4 has a vector
// file and a Rust twin; neither is here.)
//
// HOW THE MATCH WORKS, because it is narrower than it looks: sanitizeArgs
// compares each argument to every name in sensitiveFlags either EXACTLY (and
// then drops the following argument) or as an `=`-prefix. Never a substring.
// That is deliberate — --pskfile is a path to a key, not a key — but it also
// means any future flag whose name EXTENDS a listed one falls straight through.
// TestARascalFlagThatCarriesASecretIsCovered below is what stops that being
// discovered on a target host.

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// withArgs runs fn with os.Args set to prog plus args, and restores it after.
// sanitizeArgs reads os.Args directly, so there is no seam to inject through
// and this is the honest way to drive it.
func withArgs(t *testing.T, args []string, fn func()) {
	t.Helper()
	saved := os.Args
	t.Cleanup(func() { os.Args = saved })
	os.Args = append([]string{"rascal"}, args...)
	fn()
}

// Every name in sensitiveFlags must be redacted in BOTH forms, and the cases
// are DERIVED from the list rather than typed out, so a name added to
// sensitiveFlags is covered here the moment it lands.
func TestEverySensitiveFlagIsRedactedInBothForms(t *testing.T) {
	if len(sensitiveFlags) < 10 {
		t.Fatalf("sensitiveFlags holds %d names; this guard is blind rather than the "+
			"list clean — it derives its cases from that list", len(sensitiveFlags))
	}
	const secret = "Sup3rSecretValue"
	for _, sf := range sensitiveFlags {
		t.Run(sf+" with a separate value", func(t *testing.T) {
			withArgs(t, []string{"-op-name", "alpha", sf, secret, "-port", "4242"}, func() {
				got := sanitizeArgs()
				if strings.Contains(got, secret) {
					t.Errorf("sanitizeArgs() = %q, which still carries the value of %s. "+
						"That argv is written into a systemd unit / launchd plist / "+
						"scheduled task on the target host", got, sf)
				}
				// The rest of the command line has to survive, or the artefact
				// records something that would not reproduce the rascal.
				for _, keep := range []string{"-op-name", "alpha", "-port", "4242"} {
					if !strings.Contains(got, keep) {
						t.Errorf("sanitizeArgs() = %q, which dropped %q along with the "+
							"secret", got, keep)
					}
				}
			})
		})
		t.Run(sf+"=value", func(t *testing.T) {
			withArgs(t, []string{sf + "=" + secret, "-port", "4242"}, func() {
				got := sanitizeArgs()
				if strings.Contains(got, secret) {
					t.Errorf("sanitizeArgs() = %q, which still carries the value of %s=",
						got, sf)
				}
			})
		})
		t.Run(strings.ToUpper(sf)+" in upper case", func(t *testing.T) {
			withArgs(t, []string{strings.ToUpper(sf) + "=" + secret}, func() {
				if got := sanitizeArgs(); strings.Contains(got, secret) {
					t.Errorf("sanitizeArgs() = %q: the match lower-cases the argument, so "+
						"an upper-case flag must redact too", got)
				}
			})
		})
	}
}

// WHAT IS DELIBERATELY NOT REDACTED, pinned so it stays a decision.
func TestTheNonMatchesAreTheOnesWeMeanToKeep(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		keep string
		why  string
	}{
		{
			name: "a path to a key is not a key",
			args: []string{"--pskfile", "/tmp/k"},
			keep: "/tmp/k",
			why: "--pskfile extends --psk, so the exact-or-`=` match does not fire. That " +
				"is wanted: the artefact has to record WHERE the key came from or it " +
				"would not reproduce the rascal, and a path is not the secret",
		},
		{
			name: "a LoTS identifier is not its token",
			args: []string{"-lots-slack", "C01234567"},
			keep: "C01234567",
			why: "every lots-* flag takes an IDENTIFIER (channel, spreadsheet, block, " +
				"folder) and the token arrives in $LOTS_TOKEN — see rascal/main.go's own " +
				"flag help. The env-only policy is what protects those, not this function",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withArgs(t, tc.args, func() {
				if got := sanitizeArgs(); !strings.Contains(got, tc.keep) {
					t.Errorf("sanitizeArgs() = %q, which dropped %q. %s", got, tc.keep, tc.why)
				}
			})
		})
	}
}

// rascalFlagDecl matches the rascal's flag declarations. The shape is uniform
// (flag.String("name", …), flag.Bool("name", …)) and a floor below guards
// against the pattern silently matching nothing.
var rascalFlagDecl = regexp.MustCompile(`flag\.[A-Za-z]+\(\s*"([a-z0-9][a-z0-9-]*)"`)

// secretLookingFlag is the heuristic: a flag whose NAME suggests it carries a
// credential. It is deliberately wide — a false positive costs one allowlist
// entry with a reason, a false negative costs a secret on a target host.
var secretLookingFlag = regexp.MustCompile(`psk|key|secret|token|pass|hash|cred|auth|pw|lots`)

// A SECRET-BEARING RASCAL FLAG MUST BE ONE sanitizeArgs REDACTS.
//
// This is the guard the `--passphrase` observation asked for. That flag does
// not exist in this tree — checked — so nothing needed widening; what was
// missing was anything to notice the day one does. sensitiveFlags is a
// hand-written list and the rascal's flag set grows independently of it, so
// this derives the question from the source rather than trusting the list.
//
// Every exception is an allowlist entry WITH ITS REASON, which is the part that
// makes the next reader able to disagree.
func TestARascalFlagThatCarriesASecretIsCovered(t *testing.T) {
	// Relative to pkg/command/. Stated because a moved file turns this guard
	// into a skip, and the floor below is what makes that loud.
	const rascalMain = "../../rascal/main.go"
	src, err := os.ReadFile(filepath.Clean(rascalMain))
	if err != nil {
		t.Fatalf("reading %s: %v — this guard derives the rascal's flag set from that "+
			"file, so it cannot run blind", rascalMain, err)
	}

	// name -> why it carries no secret despite the name.
	allowed := map[string]string{
		"psk": "", // covered by sensitiveFlags; asserted, not excused
		"lots-slack": "takes a CHANNEL_ID; the bot token arrives in $LOTS_TOKEN " +
			"(rascal/main.go's own flag help)",
		"lots-sheets":  "takes a SPREADSHEET_ID; OAuth token in $LOTS_TOKEN",
		"lots-notion":  "takes a BLOCK_ID; integration token in $LOTS_TOKEN",
		"lots-dropbox": "takes a FOLDER; OAuth token in $LOTS_TOKEN",
		"lots-s3": "takes region/bucket[/prefix]; the credentials arrive in $LOTS_TOKEN " +
			"as ACCESS_KEY:SECRET_KEY (rascal/main.go:349). This entry exists because " +
			"this guard caught it missing from a hand-written allowlist — which is the " +
			"whole argument for deriving the question from the source",
		"lots-msgraph": "a bool switch; OAuth token in $LOTS_TOKEN",
		"lots-min":     "a poll interval in seconds, not a credential",
		"lots-max":     "a poll interval in seconds, not a credential",
		"deaddrop-lots": "takes trusted-site URLs carrying a PSK-MARKED drop — a marker " +
			"derived from the PSK, not the PSK (rascal/main.go:337). If that ever " +
			"becomes the key itself, this entry is wrong and the flag belongs in " +
			"sensitiveFlags",
	}

	var found, checked int
	for _, m := range rascalFlagDecl.FindAllStringSubmatch(string(src), -1) {
		name := m[1]
		found++
		if !secretLookingFlag.MatchString(name) {
			continue
		}
		checked++
		if why, ok := allowed[name]; ok {
			if why != "" {
				continue // an allowed exception, with its reason recorded above
			}
		}
		// Not excused: sanitizeArgs must strip its value, in both forms.
		const secret = "Sup3rSecretValue"
		for _, args := range [][]string{
			{"--" + name, secret},
			{"-" + name, secret},
			{"--" + name + "=" + secret},
			{"-" + name + "=" + secret},
		} {
			withArgs(t, args, func() {
				if got := sanitizeArgs(); strings.Contains(got, secret) {
					t.Errorf("the rascal accepts %v, whose name says it carries a "+
						"credential, and sanitizeArgs() = %q leaves the value in. That "+
						"argv is written into a persistence artefact on the TARGET host. "+
						"Add the flag to sensitiveFlags (persist.go) — and note that the "+
						"match is exact-or-`=`, never a substring, so a name that merely "+
						"extends a listed one does NOT inherit its redaction. If the flag "+
						"genuinely carries no secret, add it to this test's allowlist with "+
						"the reason", args, got)
				}
			})
		}
	}

	// AN ALLOWLIST THAT CANNOT FIRE IS A CLAIM OF COVERAGE WITH NONE, which is
	// the defect this whole file exists to prevent — and the first draft of this
	// test had ten such entries: the pattern did not contain "lots", so every
	// lots-* excuse sat there looking considered while nothing ever consulted it.
	declared := map[string]bool{}
	for _, m := range rascalFlagDecl.FindAllStringSubmatch(string(src), -1) {
		declared[m[1]] = true
	}
	for name := range allowed {
		if !declared[name] {
			t.Errorf("the allowlist excuses %q, which the rascal does not declare — a dead "+
				"entry reads as a considered exception and is not one", name)
		}
		if !secretLookingFlag.MatchString(name) {
			t.Errorf("the allowlist excuses %q, but %q never matches it, so the excuse is "+
				"never consulted and the flag was never actually checked", name,
				secretLookingFlag)
		}
	}

	if found < 40 {
		t.Fatalf("found only %d flag declarations in %s; the pattern is wrong, not the "+
			"rascal flagless — this guard would pass by checking nothing", found, rascalMain)
	}
	if checked == 0 {
		t.Fatalf("none of %d rascal flags matched the secret-looking pattern %q, which "+
			"cannot be right: --psk alone should. The guard is blind",
			found, secretLookingFlag)
	}
	t.Logf("%d rascal flags declared, %d name-matched as possibly secret-bearing", found, checked)
}
