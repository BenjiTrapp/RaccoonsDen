package main

// THE PREDICATE THAT NEVER ARRIVED.
//
// buildLogtapCmd renders a start request into the `logtap start …` command the
// implant receives as ONE STRING. It concatenated values raw, and the implant
// split that string with strings.Fields — so any multi-word value was shredded.
//
// MEASURED on macOS before the fix: the predicate `process == "logger"` matched
// 3 events when handed straight to `log stream`, and produced ZERO rows through
// the Log Explorer. Nothing reported an error. The session started, stayed
// healthy, and sat at 0 rows while `log` was being asked to match the one-word
// predicate `process`.
//
// Both halves are now fixed — the controller quotes, the implant's tokeniser
// honours quotes — and these tests pin the controller half.

import (
	"strings"
	"testing"
)

func TestBuildLogtapCmdQuotesMultiWordValues(t *testing.T) {
	cases := []struct {
		name string
		req  logStartReq
		// want is a fragment that must appear verbatim in the rendered command.
		want string
	}{
		{
			"macOS predicate with spaces and double quotes",
			logStartReq{Peer: "p", Source: "uls", Predicate: `process == "logger"`},
			`--predicate 'process == "logger"'`,
		},
		{
			// EVEN WITHOUT SPACES this must be quoted, and working out why is the
			// point of the case. Unquoted, the implant's tokeniser treats the
			// inner double quotes as grouping and REMOVES them, so `log` would
			// receive process==logger — which NSPredicate rejects, because the
			// right-hand side is no longer a string literal. Wrapping in single
			// quotes preserves the double quotes verbatim.
			"a predicate with no spaces still needs quoting, to protect its inner quotes",
			logStartReq{Peer: "p", Source: "uls", Predicate: `process=="logger"`},
			`--predicate 'process=="logger"'`,
		},
		{
			"journald unit with a space",
			logStartReq{Peer: "p", Source: "jrn", Units: []string{"my service.service"}},
			`--unit 'my service.service'`,
		},
		{
			"file path with a space",
			logStartReq{Peer: "p", Source: "file", Path: `/var/log/My App/x.log`},
			`--path '/var/log/My App/x.log'`,
		},
	}
	for _, c := range cases {
		got := buildLogtapCmd(c.req)
		if !strings.Contains(got, c.want) {
			t.Errorf("%s:\n  got  %s\n  want it to contain %s", c.name, got, c.want)
		}
	}
}

// The rendered command must survive the implant's own tokeniser as the SAME
// values. This is the end-to-end property; the quoting style is incidental.
//
// The tokeniser lives in pkg/command (splitArgs). It cannot be imported from
// here, so this re-implements the same quoting rules — single and double quotes
// group, and are removed — which is enough to prove the round-trip.
func TestQuotedCommandRoundTripsThroughAQuoteAwareSplitter(t *testing.T) {
	split := func(raw string) []string {
		var out []string
		var cur strings.Builder
		inTok := false
		var quote byte
		for i := 0; i < len(raw); i++ {
			ch := raw[i]
			switch {
			case quote != 0:
				if ch == quote {
					quote = 0
				} else {
					cur.WriteByte(ch)
				}
			case ch == '\'' || ch == '"':
				quote = ch
				inTok = true
			case ch == ' ' || ch == '\t' || ch == '\n':
				if inTok {
					out = append(out, cur.String())
					cur.Reset()
					inTok = false
				}
			default:
				cur.WriteByte(ch)
				inTok = true
			}
		}
		if inTok {
			out = append(out, cur.String())
		}
		return out
	}

	const predicate = `process == "logger" OR subsystem == "com.apple.sshd"`
	cmd := buildLogtapCmd(logStartReq{Peer: "p", Source: "uls", Predicate: predicate})
	toks := split(cmd)

	// Find --predicate and check the NEXT token is the whole predicate.
	idx := -1
	for i, tk := range toks {
		if tk == "--predicate" {
			idx = i
			break
		}
	}
	if idx < 0 {
		t.Fatalf("--predicate is not in the tokenised command: %q", toks)
	}
	if idx+1 >= len(toks) {
		t.Fatalf("--predicate is the last token; its value was lost: %q", toks)
	}
	got := toks[idx+1]
	// THE INNER DOUBLE QUOTES MUST SURVIVE. Single-quote wrapping makes the
	// tokeniser treat everything up to the closing single quote as literal, so
	// `log` receives the predicate exactly as the operator typed it. An earlier
	// version of this test expected the quotes to be stripped; that would have
	// handed NSPredicate an unquoted string literal, which it rejects.
	want := predicate
	if got != want {
		t.Errorf("the predicate did not survive tokenisation:\n  got  %q\n  want %q\n  (full command: %s)",
			got, want, cmd)
	}
	// And the old behaviour must be impossible: the token after --predicate must
	// not be just the first word.
	if got == "process" {
		t.Error("the predicate was shredded into words — this is the original defect")
	}
}

// A value containing both quote kinds has no safe form. It is returned
// unchanged so the failure is visible, rather than silently half-quoted.
func TestAValueWithBothQuoteKindsIsLeftVisiblyUnquoted(t *testing.T) {
	v := `a 'b' "c"`
	got := shellQuoteArg(v)
	if got != v {
		t.Errorf("shellQuoteArg(%q) = %q; a value with both quote kinds should come back "+
			"unchanged so the operator sees the problem", v, got)
	}
}

func TestEmptyAndSimpleValues(t *testing.T) {
	if got := shellQuoteArg(""); got != "''" {
		t.Errorf("empty value rendered as %q", got)
	}
	if got := shellQuoteArg("simple"); got != "simple" {
		t.Errorf("a value needing no quotes was quoted: %q", got)
	}
}
