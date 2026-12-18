package command

import (
	"testing"

	"internal/sync-mesh/pkg/capmod/modkit"
)

// modkit.FlagIs is a copy of flagIs, because a module cannot import this
// package (it would link the whole agent). The copy exists to decide what a
// delivered module refuses; if it ever disagreed with the parser harvest uses,
// a spelling harvest accepts would walk past the refusal. This is the test that
// holds the two together.
func TestModkitFlagIsAgreesWithFlagIs(t *testing.T) {
	names := []string{"sam", "lsa", "dcc2", "secrets", "browser"}
	toks := []string{
		"", " ", "sam", "SAM", " Sam ", "sam=true", "sam=TRUE", "sam=1", "sam=yes", "sam=on",
		"sam=false", "sam=0", "sam=", "=sam", "samba", "sam=true,lsa", "secrets", "secrets=1",
		"dcc2", "lsa=ON", "browser", "browser=Yes", "sam true", "sam\t",
	}
	for _, name := range names {
		for _, tok := range toks {
			if got, want := modkit.FlagIs(tok, name), flagIs(tok, name); got != want {
				t.Errorf("modkit.FlagIs(%q, %q) = %v but flagIs = %v: a delivered module's refuse list would disagree with the parser it is protecting", tok, name, got, want)
			}
		}
	}
}
