package main

import "testing"

// Permutation's control-flow junk is what actually makes two builds differ:
// measured on a 41,164,800-byte windows rascal, the always-on data-global half
// moves 59 bytes (Go's own build id) because the globals it injects are unused
// and the linker drops them. So the flag that reaches InjectJunkCodeWith is the
// whole mechanism, and its DEFAULT is the thing worth a test.
func TestJunkCodeIsOnByDefault(t *testing.T) {
	on, explicit := junkCodeFromArgs([]string{"--os", "windows", "--arch", "amd64"})
	if explicit {
		t.Error("no junk flag was given but the decision is reported as explicit")
	}
	if !on {
		t.Error("a generate with no junk flag resolved to junk-code OFF: every CLI build " +
			"would permute by ~59 bytes while appearing to be permuted")
	}
}

func TestNoJunkCodeFlagDisablesIt(t *testing.T) {
	if on, _ := junkCodeFromArgs([]string{"--no-junk-code"}); on {
		t.Error("--no-junk-code did not disable control-flow junk: the opt-out is the only " +
			"way to get a build without it, and it silently did nothing")
	}
}

// Review Focus 5. Every stored operator command line and every copy-paste from
// the Builder UI passes --junk-code today. If that becomes an unknown flag, the
// switch's default arm prints "unknown flag" and exits, so an upgrade breaks
// every saved invocation.
// A reviewer showed the first version of this could not fail: the function
// starts at `on := true`, so deleting the "--junk-code" case left it green. The
// assertion that distinguishes "accepted" from "ignored" is EXPLICIT.
func TestLegacyJunkCodeFlagStillAccepted(t *testing.T) {
	on, explicit := junkCodeFromArgs([]string{"--junk-code"})
	if !on {
		t.Error("the legacy --junk-code flag no longer turns junk code on")
	}
	if !explicit {
		t.Error("--junk-code was not recognised at all — it only looked accepted because the " +
			"default is on. A build script passing it would then reach the unknown-flag arm " +
			"of cmdGenerate's switch, which prints usage and exits")
	}
}

// And the half the reviewer found unpinned: cmdGenerate's parser must ACCEPT
// both names. Nothing reached its switch, so deleting the arm left every test
// green while `kitgen generate --junk-code` died with "unknown flag" — breaking
// every stored operator command line and every copy-paste from the Builder.
//
// There is now exactly one place that knows these names, and both the parser
// and this test read it.
func TestCmdGenerateAcceptsBothJunkFlags(t *testing.T) {
	for _, f := range []string{"--junk-code", "--no-junk-code"} {
		if !isJunkCodeFlag(f) {
			t.Errorf("%s is not recognised as a junk-code flag, so cmdGenerate's unknown-flag "+
				"arm would reject it and exit", f)
		}
	}
	if isJunkCodeFlag("--garble") {
		t.Error("isJunkCodeFlag claims --garble: the unknown-flag arm would then silently swallow " +
			"a real typo instead of reporting it")
	}
	if len(junkCodeFlags) != 2 {
		t.Errorf("junkCodeFlags has %d entries, want the two the parser and the docs name", len(junkCodeFlags))
	}
}

func TestTheLastJunkFlagWins(t *testing.T) {
	if on, _ := junkCodeFromArgs([]string{"--junk-code", "--no-junk-code"}); on {
		t.Error("--no-junk-code after --junk-code did not win: last-flag-wins is what every " +
			"other flag in this parser does, and a wrapper script appending an override " +
			"relies on it")
	}
	if on, _ := junkCodeFromArgs([]string{"--no-junk-code", "--junk-code"}); !on {
		t.Error("--junk-code after --no-junk-code did not win")
	}
}
