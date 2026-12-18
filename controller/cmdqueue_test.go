package main

import (
	"os"
	"strings"
	"testing"
)

// The redaction only helps if the call sites use it. `rly`'s REPL case wrote
// the raw command line to the audit log, which is a persisted artefact, so the
// mask existing in this file proved nothing about the line that gets written.
//
// FALSIFICATION: put `auditLog.Log(audit.EventCommandSent, peer, rlyCmd, "")`
// back and this goes red.
func TestRlyReplAuditsARedactedCommandLine(t *testing.T) {
	src, err := os.ReadFile("repl.go")
	if err != nil {
		t.Fatalf("read repl.go: %v", err)
	}
	s := string(src)
	i := strings.Index(s, "\tcase \"rly\":")
	if i < 0 {
		t.Fatal("repl.go has no `case \"rly\"` — this guard is reading the wrong file")
	}
	// Up to the next case label, which is the extent of the rly branch.
	rest := s[i+len("\tcase \"rly\":"):]
	if j := strings.Index(rest, "\n\tcase \""); j >= 0 {
		rest = rest[:j]
	}
	if !strings.Contains(rest, "auditLog.Log(") {
		t.Fatal("the rly REPL case no longer audit-logs at all; this guard is stale")
	}
	if !strings.Contains(rest, "redactCommandForQueue(rlyCmd)") {
		t.Errorf("the rly REPL case audit-logs a command line that did not go through "+
			"redactCommandForQueue — `--arg -psk --arg <secret>` would land in the audit "+
			"log, which is a persisted artefact. Branch:\n%s", rest)
	}
}
func TestCmdQueueRegisterComplete(t *testing.T) {
	q := newCmdQueue(200)
	q.register("id-abc12345", "cmd whoami", "peer-xyz98765", "web")

	it, ok := q.get("id-abc12345")
	if !ok {
		t.Fatalf("registered command not found")
	}
	if it.Status != cmdRunning {
		t.Errorf("fresh command should be running, got %q", it.Status)
	}
	if it.Short != "abc12345" { // last 8 chars of "id-abc12345"
		t.Errorf("short id wrong: %q", it.Short)
	}
	if it.PeerShort != "xyz98765" {
		t.Errorf("peer short wrong: %q", it.PeerShort)
	}

	// A second register must NOT clobber (idempotent dispatch).
	q.register("id-abc12345", "different", "", "repl")
	if it, _ := q.get("id-abc12345"); it.Command != "cmd whoami" {
		t.Errorf("re-register clobbered the command: %q", it.Command)
	}

	q.complete("id-abc12345", "nt authority\\system", cmdDone)
	it, _ = q.get("id-abc12345")
	if it.Status != cmdDone || it.Output != "nt authority\\system" {
		t.Errorf("complete did not store result: status=%q out=%q", it.Status, it.Output)
	}
	if it.OutputLen != len("nt authority\\system") {
		t.Errorf("output len wrong: %d", it.OutputLen)
	}
}

// complete on an unknown id auto-creates a minimal entry (REPL async result that
// was never registered at dispatch) so nothing is silently dropped.
func TestCmdQueueCompleteAutoCreates(t *testing.T) {
	q := newCmdQueue(200)
	q.complete("late-999", "surprise output", cmdDone)
	it, ok := q.get("late-999")
	if !ok {
		t.Fatalf("auto-created entry not found")
	}
	if it.Source != "repl" || it.Status != cmdDone || it.Output != "surprise output" {
		t.Errorf("auto-created entry wrong: %+v", it)
	}
}

// list omits the (possibly large) output body but OutputLen still signals it;
// get returns the full body.
func TestCmdQueueListOmitsBody(t *testing.T) {
	q := newCmdQueue(200)
	q.register("only-1", "whoami", "", "web")
	q.complete("only-1", "big body here", cmdDone)

	ls := q.list()
	if len(ls) != 1 {
		t.Fatalf("expected 1 item, got %d", len(ls))
	}
	if ls[0].Output != "" {
		t.Errorf("list must omit output body, got %q", ls[0].Output)
	}
	if ls[0].OutputLen != len("big body here") {
		t.Errorf("list must keep OutputLen, got %d", ls[0].OutputLen)
	}
	if full, _ := q.get("only-1"); full.Output != "big body here" {
		t.Errorf("get must return full body, got %q", full.Output)
	}
}

// The ring evicts oldest past the cap.
func TestCmdQueueEviction(t *testing.T) {
	q := newCmdQueue(3)
	for _, id := range []string{"a", "b", "c", "d"} {
		q.register(id, "cmd "+id, "", "web")
	}
	if _, ok := q.get("a"); ok {
		t.Errorf("oldest entry 'a' should have been evicted")
	}
	if _, ok := q.get("d"); !ok {
		t.Errorf("newest entry 'd' should be present")
	}
	if ls := q.list(); len(ls) != 3 {
		t.Errorf("cap not honored: %d items", len(ls))
	}
}

// counts tallies each state.
func TestCmdQueueCounts(t *testing.T) {
	q := newCmdQueue(200)
	q.register("r1", "x", "", "web")
	q.register("d1", "x", "", "web")
	q.complete("d1", "ok", cmdDone)
	q.register("e1", "x", "", "web")
	q.complete("e1", "boom", cmdError)

	running, done, errored := q.counts()
	if running != 1 || done != 1 || errored != 1 {
		t.Errorf("counts wrong: running=%d done=%d error=%d", running, done, errored)
	}
}

// get resolves by short (suffix), exact, and prefix; newest wins on ambiguity.
func TestCmdQueueGetResolution(t *testing.T) {
	q := newCmdQueue(200)
	q.register("20260904aaaa1234", "old", "", "web")
	q.register("20260904bbbb1234", "new", "", "web") // same 4-char suffix "1234"? no, "b1234" vs "a1234"

	// Exact long id.
	if it, ok := q.get("20260904aaaa1234"); !ok || it.Command != "old" {
		t.Errorf("exact id lookup failed")
	}
	// Short (last 8) suffix.
	if it, ok := q.get("bbbb1234"); !ok || it.Command != "new" {
		t.Errorf("short suffix lookup failed: ok=%v", ok)
	}
	// cmd: prefix is stripped.
	if _, ok := q.get("cmd:20260904aaaa1234"); !ok {
		t.Errorf("cmd: prefix should be stripped before lookup")
	}
	// Miss.
	if _, ok := q.get("does-not-exist"); ok {
		t.Errorf("bogus id should not resolve")
	}
}

// Credentials in secret-bearing commands are masked before storage; -env and
// unknown commands are stored verbatim.
func TestRedactCommandForQueue(t *testing.T) {
	cases := map[string]string{
		"winrm host user Sup3rSecret whoami": "winrm host user *** whoami",
		"wql host user Passw0rd host":        "wql host user *** host",
		"ldap dc user Hunter2 --base dc=x":   "ldap dc user *** --base dc=x",
		"winrm host user -env whoami":        "winrm host user -env whoami", // env → not masked
		"shell whoami":                       "shell whoami",                // unknown → verbatim
		"":                                   "",
	}
	for in, want := range cases {
		if got := redactCommandForQueue(in); got != want {
			t.Errorf("redact(%q) = %q, want %q", in, got, want)
		}
	}
}

// `rly` carries its credential in no fixed position: an operator who wants the
// mesh PSK on the sibling's argv types `--arg -psk --arg <secret>`, and those
// two `--arg` occurrences need not be adjacent. The agent REFUSES that flag
// (pkg/rlysibling.RejectExtraArg), but the refusal happens on the agent and
// this controller writes the queue entry and the audit line first — and the
// audit log is a persisted artefact, which is exactly what a credential may not
// reach. So the mask is the second line of defence, and it is the one that runs
// first.
//
// WHAT THIS TEST IS NOW FOR, AND WHAT IT NO LONGER DISCRIMINATES. Every shape
// below was once the discriminating case for one leak family, because three
// successive versions of redactRlyCommand tried to mask the credential's VALUE
// and keep the rest of the operator's argv — and each of them fixed one family
// and opened another. redactRlyCommand now withholds the ENTIRE argument tail
// as soon as any token names a credential flag, so all of these shapes produce
// the SAME two-token output. They are kept as documentation of real operator
// mistypes, not as discrimination:
//
//   - the interleaved shapes (`--arg -psk --as a.out --arg <secret>`), the
//     `--arg=value` shapes and the trailing-value shapes (`--arg -psk
//     <secret>`, the repeated `--arg` omitted once) no longer distinguish
//     anything FROM EACH OTHER. All three families collapse onto one output,
//     and no rearrangement of them can produce a different one, because the
//     decision is per-token and order-independent;
//   - `--as -psk --scope host` and `--as -psk host.example` were round 3's
//     evidence that the arity table was load-bearing. There is no arity table
//     any more, and both now WITHHOLD rather than being kept verbatim. They
//     survive only to record that the over-mask is deliberate;
//   - `--as token --kit /tmp/k` and `--as psk --scope host` were the
//     anti-corruption cases: a VALUE that spells a credential flag name used to
//     be kept verbatim. They now withhold too. That is the price named in
//     redactRlyCommand's doc comment — the line is not corrupted, it is
//     withheld with a marker that says why — and these two cases are where a
//     reader meets it.
//
// The discrimination now lives in TestRedactRlyCommandCannotLeakOverASweep,
// which is a sweep and not a table precisely because a table is what each of
// those three rounds had.
//
// FALSIFICATION: drop the `rly` branch from redactCommandForQueue and every
// secret-bearing case below stores the PSK verbatim in /api/queue and in the
// audit log.
func TestRedactRlyCommandMasksTheArgPassthrough(t *testing.T) {
	withheld := "rly deliver " + rlyArgsWithheld
	cases := map[string]string{
		"rly deliver --kit /tmp/k --scope h --arg -psk --arg Sup3rSecret": withheld,
		"rly deliver --arg -psk=Sup3rSecret":                              withheld,
		"rly deliver --arg --psk --arg Sup3rSecret":                       withheld,
		"rly deliver --arg -lots-token --arg Sup3rSecret":                 withheld,
		"rly deliver --arg MESH_PSK=Sup3rSecret":                          withheld,

		// Interleaved: another of rly's OWN flags between the credential flag
		// and its value. A positional mask hid `--as` and left the secret.
		"rly deliver --kit k --scope h --arg -psk --as a.out --arg Sup3rSecret": withheld,
		"rly deliver --arg -psk --scope h --arg Sup3rSecret":                    withheld,

		// The `--arg=value` shape, where the credential flag is the token's
		// PAYLOAD rather than its head — which is why the fold checks every
		// `=`-separated segment and not just the first.
		"rly deliver --arg=-psk --arg=Sup3rSecret":                              withheld,
		"rly deliver --kit k --scope h --arg=-psk --as a.out --arg=Sup3rSecret": withheld,
		"rly deliver --arg=-psk=Sup3rSecret":                                    withheld,

		// The repeated `--arg` omitted once, so the credential's value is a
		// POSITIONAL. flag.Parse stops there and the child's argv gets only
		// `-psk`, which the agent refuses — but the line is audited before it
		// is sent, which is the whole reason this redaction exists.
		"rly deliver --arg -psk Sup3rSecret":                   withheld,
		"rly deliver --kit k --scope h --arg -psk Sup3rSecret": withheld,
		"rly deliver --arg=-psk Sup3rSecret":                   withheld,
		"rly deliver --arg -psk Sup3rSecret --scope h":         withheld,
		"rly deliver --arg --arg -psk --arg Sup3rSecret":       withheld,

		// rly's own level: not a flag this command has, so the agent's parser
		// refuses it — but only after this line has been written.
		"rly deliver -psk Sup3rSecret": withheld,
		"rly deliver -psk=Sup3rSecret": withheld,

		// A credential flag with no value on the line at all still withholds:
		// the interesting audit fact is that the line NAMED one.
		"rly deliver --arg -psk": withheld,

		// A VALUE that spells a credential flag name. These used to be kept
		// verbatim and are the readability this round deliberately gave up.
		"rly deliver --as token --kit /tmp/k": withheld,
		"rly deliver --as psk --scope host":   withheld,
		"rly deliver --as -psk --scope host":  withheld,
		"rly deliver --as -psk host.example":  withheld,

		// Nothing names a credential: stored verbatim, so the audit trail stays
		// readable for every line that is not about to be refused.
		"rly deliver --kit /tmp/k --scope host.example --as a.out": "rly deliver --kit /tmp/k --scope host.example --as a.out",
		"rly deliver --arg -rly-signal --arg tt":                   "rly deliver --arg -rly-signal --arg tt",
		"rly deliver --arg":                                        "rly deliver --arg",
		"rly status":                                               "rly status",
		"rly close":                                                "rly close",
		"rly":                                                      "rly",
	}
	for in, want := range cases {
		got := redactCommandForQueue(in)
		if got != want {
			t.Errorf("redact(%q) = %q, want %q", in, got, want)
		}
		if got != in && strings.Contains(got, "Sup3rSecret") {
			t.Errorf("redact(%q) left the credential in a line that is audit-logged and "+
				"stored: %q", in, got)
		}
	}
}

// rlySweepAlphabet is the token alphabet the differential sweep below builds
// command lines from. It is a superset of the nine tokens the reviewer's sweep
// used (`--arg`, `--arg=-psk`, `-psk`, `--scope`, `h`, `--verbose`, `x`,
// `Sup3rSecret`, `--`), which found 19 regressions at body length 4 and 275 at
// body length 5 against the previous implementation.
//
// Each entry is here because some version of this redaction read it as a
// different KIND of token: a flag name, a value, a payload, a separator or a
// positional. That distinction is the thing redactRlyCommand no longer makes,
// and the sweep is how that is demonstrated rather than asserted.
//
// `names` is decided BY HAND against rlySecretFlagNames, so the sweep's oracle
// for "this line names a credential flag" is not the implementation's own fold.
// Seventeen booleans are few enough to check by eye, and a folding bug
// (`--arg=-psk` read as the name `arg`, which is how one round leaked this very
// token) turns the sweep red instead of hiding inside its own definition.
var rlySweepAlphabet = []struct {
	tok   string
	names bool
}{
	{"--arg", false},                     // the passthrough, repeated or not
	{"--arg=-psk", true},                 // a credential flag as an inline PAYLOAD
	{"--arg=Sup3rSecret", false},         // the credential VALUE as an inline payload
	{"-psk", true},                       // the credential flag, one dash
	{"--psk", true},                      // the credential flag, two dashes
	{"-psk=Sup3rSecret", true},           // flag and value in a single token
	{"MESH_PSK=Sup3rSecret", true},       // the env-variable spelling of the same disclosure
	{"-lots-token", true},                // a second name out of the one secret table
	{"--scope", false},                   // one of rly's own flags, to interleave with
	{"--as", false},                      // the own flag whose value can itself be flag-shaped
	{"--kit", false},                     // another own flag
	{"--verbose", false},                 // a flag `rly deliver` does not define
	{"--", false},                        // flag's end-of-flags marker
	{"h", false},                         // an ordinary value
	{"x", false},                         // a second ordinary value, so order can vary
	{"token", true},                      // a bare value that SPELLS a credential name
	{"Sup3rSecret", false},               // the credential itself, bare
	{"--arg=MESH_PSK=Sup3rSecret", true}, // two `=` in one token, name in the middle
}

// rlySweepSecret is the token the sweep treats as the credential, the same
// string the shape table above uses.
const rlySweepSecret = "Sup3rSecret"

// TestRedactRlyCommandCannotLeakOverASweep is the acceptance gate for this
// redaction, and it exists because a hand-written table is not one.
//
// WHY A SWEEP. Three successive versions of redactRlyCommand each fixed one
// family of leak shapes and introduced another, and each was evidenced by its
// own table — so each was closed over the shapes somebody had already thought
// of. A differential sweep over a small token alphabet broke that pattern in
// under a second. This is that sweep, kept in the repo so the next person
// cannot regress it with a hand-written case.
//
// WHAT IT PROVES, and it is a structural claim rather than a count of shapes:
// for EVERY line the sweep builds, either
//
//   - no token names a credential flag, and the line is stored unchanged
//     (whitespace-normalised) — there is nothing on it the one secret table
//     calls a credential, so there is no value for one either; or
//   - some token names one, and the stored line is the base word, at most one
//     `rly` verb, and a COMPILE-TIME CONSTANT marker. Nothing else from the
//     input appears in it. That is the "zero by construction" part: a redacted
//     line carries no input-derived material beyond two tokens drawn from fixed
//     sets, so no value typed anywhere on that line — the credential or
//     anything else — can survive, in any arrangement, at any length.
//
// The sweep checks the OUTPUT's shape rather than recomputing the expected
// string, so it is a property and not a second copy of the implementation.
func TestRedactRlyCommandCannotLeakOverASweep(t *testing.T) {
	// `rly` alone and each verb, so the head-keeping logic is swept too and not
	// only the tail. The longer bodies go on `rly deliver`, which is the only
	// subcommand that takes flags at all. None of these head words is in
	// rlySecretFlagNames, so a line's credential can only come from its body.
	prefixes := []struct {
		head    []string
		maxBody int
	}{
		{[]string{"rly", "deliver"}, 5},
		{[]string{"rly"}, 3},
		{[]string{"rly", "status"}, 3},
		{[]string{"rly", "close"}, 3},
	}

	total, redacted, named := 0, 0, 0
	for _, p := range prefixes {
		for _, h := range p.head {
			if rlySecretFlagNames[h] {
				t.Fatalf("sweep head word %q is itself a credential name; the sweep's "+
					"body-only oracle would be wrong", h)
			}
		}
		body := make([]string, 0, p.maxBody)
		fields := make([]string, 0, len(p.head)+p.maxBody)
		namesInBody := 0

		var walk func(depth int)
		walk = func(depth int) {
			total++
			fields = append(append(fields[:0], p.head...), body...)
			in := strings.Join(fields, " ")
			got := redactCommandForQueue(in)
			credential := namesInBody > 0
			if credential {
				named++
			}

			switch {
			case !strings.HasSuffix(got, rlyArgsWithheld):
				// Nothing was withheld, so nothing on the line may name a
				// credential flag.
				if credential {
					t.Fatalf("redact(%q) = %q kept a line that NAMES a credential flag; "+
						"the whole tail should have been withheld", in, got)
				}
				if got != in {
					t.Fatalf("redact(%q) = %q changed a line with no credential on it; "+
						"an audit trail that is not about to be refused must stay readable",
						in, got)
				}
			default:
				redacted++
				if !credential {
					t.Fatalf("redact(%q) = %q withheld a tail with no credential named on "+
						"it; over-masking is safe but this one is not explainable", in, got)
				}
				// The structural claim: what is left is the base word, at most
				// one rly verb, and the constant marker — no input-derived
				// material beyond that, so no typed value can survive.
				kept := strings.Fields(strings.TrimSuffix(got, " "+rlyArgsWithheld))
				if len(kept) == 0 || len(kept) > 2 {
					t.Fatalf("redact(%q) = %q kept %d tokens; a redacted line may keep only "+
						"the base word and the verb", in, got, len(kept))
				}
				if strings.ToLower(kept[0]) != "rly" {
					t.Fatalf("redact(%q) = %q kept %q as the base word", in, got, kept[0])
				}
				if len(kept) == 2 && !rlySubcommands[strings.ToLower(kept[1])] {
					t.Fatalf("redact(%q) = %q kept %q, which is not one of rly's verbs — a "+
						"token from the tail survived the redaction", in, got, kept[1])
				}
				if strings.Contains(got, rlySweepSecret) {
					t.Fatalf("redact(%q) = %q left the credential in a line that is "+
						"audit-logged and stored", in, got)
				}
			}

			if depth == p.maxBody {
				return
			}
			for _, a := range rlySweepAlphabet {
				body = append(body, a.tok)
				if a.names {
					namesInBody++
				}
				walk(depth + 1)
				if a.names {
					namesInBody--
				}
				body = body[:len(body)-1]
			}
		}
		walk(0)
	}

	// Guard the gate itself: a sweep that built nothing, or that never reached
	// the redacting branch, or whose by-hand oracle disagreed with what the
	// function actually did, would otherwise pass silently.
	if total < 1000000 || redacted == 0 || named != redacted {
		t.Fatalf("the sweep did not exercise what it claims: inputs=%d named=%d redacted=%d",
			total, named, redacted)
	}
	t.Logf("swept %d command lines over a %d-token alphabet; %d named a credential flag and "+
		"all %d had the whole argument tail withheld; 0 left a secret token in the output",
		total, len(rlySweepAlphabet), named, redacted)
}
