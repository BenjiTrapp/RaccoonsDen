package main

// Task 10 / decision B2, Review Focus 1: /api/exec tokenises with
// strings.Fields and persistFlags understands no quoting, so
// `--payload=/home/u/My Documents/agent` arrives truncated with a stray
// positional, and a value containing '=' can confuse persistFlags' own
// split-on-first-'='. The fix is the card encoding a value before
// strings.Fields ever sees it, and runPersistWebOp decoding it back
// before any verb handler runs — see persist_encode.go's own doc.
//
// Fix report (round 2 review) added: the two-token `--k v` form's own
// subtest (Finding 3), the positional round trip through `persist adopt`
// (Finding 1), the table test pinning that this hop's rewritten tokens
// agree with persistFlags' own reading of DATA tokens (Finding 2), and a
// shared install-scenario helper so Finding 1's style of fix is applied
// once rather than copy-pasted (Finding 6).

import (
	"reflect"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/persist"
	"internal/sync-mesh/pkg/persistwire"
)

// scriptInstallMesh scripts a fake mesh for a `persist install
// systemd-user --payload=<payload> --name=<name>` dispatch against the
// REAL (decoded) values, deriving its "persist apply …"/"persist
// probe-locator …"/"persist verify …" expectations from the SAME
// renderPersistFlags the production path calls — Finding 6: this was
// duplicated almost verbatim across two tests before this helper;
// Finding 1's style of fix (decode applies to X too) would otherwise
// have to be applied in two places that can silently drift apart.
//
// Finding 7: it also asserts the rendered flags string actually CONTAINS
// the real payload substring — if renderPersistFlags ever stopped
// emitting --payload at all, the scripted command and the real dispatch
// would omit it EQUALLY and every test using only mesh-dispatch success
// as its oracle would stay green with no payload ever delivered. This
// assertion makes the helper self-evidencing instead of depending on a
// run recorded in a report.
func scriptInstallMesh(t *testing.T, peer, payload, name string) meshClient {
	t.Helper()
	mesh := newFakeMesh()
	withRegisteredPersistExecutors(t, mesh)
	target := peer + "-host"
	mesh.on(peer, "persist facts", persistwire.EncodeFactsReply("", target, "linux/amd64", ""), nil)

	technique, ok := persist.ByID("systemd-user")
	if !ok {
		t.Fatal("test setup: catalogue has no systemd-user technique")
	}
	key := persistEngagementKey()
	// Resolved against the REAL payload — exactly what persistInstallCmd
	// will resolve against too, PROVIDED the decode hop restored it
	// before persistFlags ever ran.
	resolved, err := persist.Resolve(technique, map[string]string{"payload": payload, "name": name}, key)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	marker, err := persist.Marker(key, resolved.TechniqueID, target)
	if err != nil {
		t.Fatalf("Marker: %v", err)
	}
	values := map[string]string{"marker": marker}
	for k, v := range resolved.Values {
		values[k] = v
	}
	flags, err := renderPersistFlags(resolved.ExecutorKey, values)
	if err != nil {
		t.Fatalf("renderPersistFlags: %v", err)
	}
	if !strings.Contains(flags, payload) {
		t.Fatalf("test setup: renderPersistFlags's own output %q does not contain the payload %q — "+
			"the scripted mesh command and the real dispatch would both omit it equally, which would "+
			"make every assertion below pass with no payload delivered at all", flags, payload)
	}
	art := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/" + name + ".service"}}
	mesh.on(peer, "persist probe-locator "+flags, persistwire.EncodeLocateReply(true, false, "ok"), nil)
	mesh.on(peer, "persist apply "+flags, "applied systemd-unit\n"+persistwire.EncodeArtefactLine(art), nil)
	verifyFlags, err := renderPersistFlags(resolved.ExecutorKey, map[string]string{"artefact": art.Encode()})
	if err != nil {
		t.Fatalf("renderPersistFlags (verify): %v", err)
	}
	mesh.on(peer, "persist verify "+verifyFlags, persistwire.EncodeVerdictReply(persistwire.VerdictPresent), nil)
	return mesh
}

// TestEncodedValuesRoundTripThroughTheWebDispatch is the end-to-end proof
// Review Focus 1 demands: it builds the EXACT command line the card
// would build for an encoded --payload — for a value containing a space,
// a value containing '=', and (Finding 3) the SAME space-containing
// value through the two-token `--payload <encoded>` form instead of
// `--payload=<encoded>` — pushes each through strings.Fields, the real
// tokeniser /api/exec runs, and then through runPersistWebOp's own
// decode, and asserts the value that reaches persist.Install is
// byte-identical to the original. The fake mesh (scriptInstallMesh) is
// scripted with the flags string renderPersistFlags would build from the
// REAL, decoded payload; if decode did not run (or decoded to the wrong
// bytes), persist.Install would dispatch a DIFFERENT "persist apply …"
// line than the one scripted, the fake mesh would refuse it with its own
// "no script for" error, and this test would fail for that reason — this
// is deliberately NOT the weaker
// persistDecodeFlagValue(persistEncodeFlagValue(x)) == x check, which
// never exercises the strings.Fields hop where the bug actually lives.
func TestEncodedValuesRoundTripThroughTheWebDispatch(t *testing.T) {
	for _, tc := range []struct {
		name     string
		payload  string
		twoToken bool // Finding 3: the "--k v" form, not just "--k=v"
	}{
		{name: "space", payload: "/home/u/My Documents/agent"},
		{name: "equals", payload: "/opt/x=y/agent"},
		{name: "two_token_form", payload: "/opt/two-token/My Documents/agent", twoToken: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("MESH_PSK", "web-op-roundtrip-psk-0123456789")

			peer := "web-peer-roundtrip-" + tc.name
			mesh := scriptInstallMesh(t, peer, tc.payload, "rt-svc")

			setActiveEngagement("eng-web-roundtrip-" + tc.name)
			t.Cleanup(func() { setActiveEngagement("") })

			// The command line the card would build: pcEncode's Go
			// mirror on the one flag that breaks today, pushed through
			// the SAME tokeniser /api/exec runs before runPersistWebOp
			// ever sees it.
			payloadFlag := `--payload=` + persistEncodeFlagValue(tc.payload)
			if tc.twoToken {
				payloadFlag = `--payload ` + persistEncodeFlagValue(tc.payload)
			}
			cmdLine := "persist install systemd-user " + payloadFlag + " --name=rt-svc --accept-no-callback"
			pf := strings.Fields(cmdLine)
			if pf[0] != "persist" {
				t.Fatalf("test setup: command line does not start with persist: %q", cmdLine)
			}

			out, handled, err := runPersistWebOp(mesh, peer, pf[1:])
			if !handled {
				t.Fatal("runPersistWebOp did not claim `install`")
			}
			if err != nil {
				t.Fatalf("runPersistWebOp install: %v", err)
			}
			if !strings.Contains(out, "installed") {
				t.Errorf("install output does not report success:\n%s", out)
			}
		})
	}
}

// TestEncodedPositionalArgumentRoundTripsThroughAdopt is Finding 1 /
// Ruling R113: persist adopt's <locator> is a POSITIONAL, read straight
// out of persistFlags' own pos slice (persist_ops.go:1208) — the
// identical space/'=' hazard a flag value carries, one argument position
// over. `persist adopt /home/u/My Documents/agent` over /api/exec would
// otherwise become pos[0] == "/home/u/My" and a stray "Documents/agent",
// adopting (or failing to find) a DIFFERENT locator on a customer's host.
//
// This scripts the discover sweep persistAdoptCmd re-runs with a scan hit
// whose marker matches "bashrc" — Ownership becomes ours, and the claim
// succeeds — keyed on the REAL, space-containing locator. If the decode
// hop did not also decode positionals, the operator's argument would
// stay the literal "b64:…" string, it would never match the scripted
// Found's real locator, and ClaimFound would report no match rather than
// "adopted" — this is the falsification the fix report runs by hand, and
// it is also exactly why this test's oracle (the literal word
// "adopted") catches the bug rather than passing vacuously.
func TestEncodedPositionalArgumentRoundTripsThroughAdopt(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("MESH_PSK", "web-op-adopt-roundtrip-psk-0123456789")

	const peer = "web-peer-adopt-roundtrip"
	const locator = "/home/u/My Documents/.bashrc"
	const target = "adopt-roundtrip-host"
	mesh := newFakeMesh()
	mesh.on(peer, "persist facts", persistwire.EncodeFactsReply("", target, "linux/amd64", ""), nil)

	key := persistEngagementKey()
	marker, err := persist.Marker(key, "bashrc", target)
	if err != nil {
		t.Fatalf("Marker: %v", err)
	}
	mesh.on(peer, `persist scan --exec="systemd-unit"`, persistwire.NoLocatorsFoundReply("systemd-unit"), nil)
	mesh.on(peer, `persist scan --exec="shell-profile"`,
		persistwire.EncodeScanLines([]persistwire.ScanHit{{Locator: locator, Marker: marker}}), nil)

	setActiveEngagement("eng-web-adopt-roundtrip")
	t.Cleanup(func() { setActiveEngagement("") })

	cmdLine := "persist adopt " + persistEncodeFlagValue(locator)
	pf := strings.Fields(cmdLine)
	if pf[0] != "persist" {
		t.Fatalf("test setup: command line does not start with persist: %q", cmdLine)
	}

	out, handled, err := runPersistWebOp(mesh, peer, pf[1:])
	if !handled {
		t.Fatal("runPersistWebOp did not claim `adopt`")
	}
	if err != nil {
		t.Fatalf("runPersistWebOp adopt: %v", err)
	}
	if !strings.Contains(out, "adopted") {
		t.Errorf("adopt output does not report success — the encoded, space-containing locator did not "+
			"round-trip through the positional-argument decode:\n%s", out)
	}
}

// TestUnencodedValuesAreUnchanged is the surface this convention must
// NOT disturb: a hand-typed `persist install … --payload=/opt/.x` in the
// web terminal carries no "b64:" prefix at all, and must keep working
// exactly as it does today.
func TestUnencodedValuesAreUnchanged(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("MESH_PSK", "web-op-unencoded-psk-0123456789")

	const peer = "web-peer-unencoded"
	mesh := scriptInstallMesh(t, peer, "/opt/.x", "plain-svc")

	setActiveEngagement("eng-web-unencoded")
	t.Cleanup(func() { setActiveEngagement("") })

	out, handled, err := runPersistWebOp(mesh, peer, []string{"install", "systemd-user", "--payload=/opt/.x", "--name=plain-svc", "--accept-no-callback"})
	if !handled {
		t.Fatal("runPersistWebOp did not claim `install`")
	}
	if err != nil {
		t.Fatalf("runPersistWebOp install: %v", err)
	}
	if !strings.Contains(out, "installed") {
		t.Errorf("install output does not report success:\n%s", out)
	}
}

// TestADamagedEncodedValueIsRefusedNotTruncated is the operator-safety
// pin: a "b64:" value that is not valid base64 must be refused, naming
// the flag, rather than silently decoded to something empty or partial —
// a wrong path on a customer's host is exactly the outcome this whole
// convention exists to prevent.
func TestADamagedEncodedValueIsRefusedNotTruncated(t *testing.T) {
	mesh := newFakeMesh() // nothing scripted: any dispatch attempt is itself a failure
	out, handled, err := runPersistWebOp(mesh, "some-peer", []string{"install", "systemd-user", "--payload=b64:!!!!"})
	if !handled {
		t.Fatal("runPersistWebOp did not claim `install` — a damaged value must be refused here, not fall through to the legacy peer dispatch")
	}
	if err == nil {
		t.Fatalf("a damaged b64: value was accepted silently (output %q)", out)
	}
	if out != "" {
		t.Errorf("a refused install must not also produce output: %q", out)
	}
	if !strings.Contains(err.Error(), "payload") {
		t.Errorf("refusal does not name the offending flag: %v", err)
	}
}

// TestADamagedEncodedPositionalIsRefusedNotTruncated is
// TestADamagedEncodedValueIsRefusedNotTruncated's sibling for Finding 1's
// widened scope: a damaged "b64:" POSITIONAL (persist adopt's locator,
// here) must be refused too, naming its argument position since it has
// no flag name to print.
func TestADamagedEncodedPositionalIsRefusedNotTruncated(t *testing.T) {
	mesh := newFakeMesh() // nothing scripted: any dispatch attempt is itself a failure
	out, handled, err := runPersistWebOp(mesh, "some-peer", []string{"adopt", "b64:!!!!"})
	if !handled {
		t.Fatal("runPersistWebOp did not claim `adopt` — a damaged positional must be refused here, not fall through to the legacy peer dispatch")
	}
	if err == nil {
		t.Fatalf("a damaged b64: positional was accepted silently (output %q)", out)
	}
	if out != "" {
		t.Errorf("a refused adopt must not also produce output: %q", out)
	}
	if !strings.Contains(err.Error(), "b64:!!!!") {
		t.Errorf("refusal does not name the offending argument: %v", err)
	}
}

// TestDecodeArgsRefusesATwoTokenValueThatDecodesToABareFlag is Finding
// 5: the "--k v" two-token branch's own hazard. Writing a decoded value
// that happens to start with "--" into out[i+1] unchecked would NOT be
// caught as damaged — it is valid base64 — but it would corrupt the
// LATER persistFlags parse: persistFlags' own two-token lookahead
// (`!strings.HasPrefix(args[i+1], "--")`) would read the preceding flag
// as bare and reparse the decoded value as a second, unrelated flag.
// Before decoding, the token was the opaque "b64:…" and carried no such
// risk — decoding is what INTRODUCES it, so this must refuse rather than
// silently hand back a corrupted parse.
func TestDecodeArgsRefusesATwoTokenValueThatDecodesToABareFlag(t *testing.T) {
	encoded := persistEncodeFlagValue("--not-really-a-flag")
	_, err := persistDecodeArgsFlagValues([]string{"--payload", encoded})
	if err == nil {
		t.Fatal("a two-token value that decodes to something starting with \"--\" was accepted; " +
			"persistFlags would misparse it as a NEW flag rather than --payload's value")
	}
	if !strings.Contains(err.Error(), "payload") {
		t.Errorf("refusal does not name the offending flag: %v", err)
	}
}

// TestDecodeArgsRewritesExactlyTheTokensPersistFlagsReadsAsData is
// Finding 2's pin: persistDecodeArgsFlagValues' tokenisation is
// structurally duplicated against persistFlags' own (persist_ops.go —
// "persistFlags stays unchanged" by design, so this file's loop cannot
// just CALL it), and nothing proved the two agree beyond a manual read.
// This table encodes every token persistFlags will read as DATA — a
// flag's value in either form, or a positional — and leaves every token
// persistFlags treats as a flag NAME untouched (never run through
// persistEncodeFlagValue at all, since names are never decoded), then
// asserts that persistFlags, reading the hop's OUTPUT, recovers exactly
// the pre-encoding plaintext. A hop that rewrote the wrong index, or
// missed one persistFlags actually reads as data, surfaces here as a
// mismatch between what was asked for and what came back — not as a
// wrong path on a live host.
func TestDecodeArgsRewritesExactlyTheTokensPersistFlagsReadsAsData(t *testing.T) {
	for _, tc := range []struct {
		name          string
		args          []string
		wantFlags     map[string]string
		wantPos       []string
		wantErrSubstr string // set only for a case that must be REFUSED
	}{
		{
			name:      "inline --k=v",
			args:      []string{"--payload=" + persistEncodeFlagValue("/opt/x")},
			wantFlags: map[string]string{"payload": "/opt/x"},
		},
		{
			name:      "two-token --k v",
			args:      []string{"--payload", persistEncodeFlagValue("/opt/y")},
			wantFlags: map[string]string{"payload": "/opt/y"},
		},
		{
			name:      "bare --k with nothing after",
			args:      []string{"--staged"},
			wantFlags: map[string]string{"staged": ""},
		},
		{
			name:      "--k --j (bare flag followed by another flag, no value consumed)",
			args:      []string{"--staged", "--accept-no-callback"},
			wantFlags: map[string]string{"staged": "", "accept-no-callback": ""},
		},
		{
			name:      "trailing --k at the end of args",
			args:      []string{"--payload=" + persistEncodeFlagValue("/opt/z"), "--staged"},
			wantFlags: map[string]string{"payload": "/opt/z", "staged": ""},
		},
		{
			name:      "positional then flag",
			args:      []string{persistEncodeFlagValue("systemd-user"), "--payload=" + persistEncodeFlagValue("/opt/w")},
			wantFlags: map[string]string{"payload": "/opt/w"},
			wantPos:   []string{"systemd-user"},
		},
		{
			// Re-review's own note: the "positional then flag" case above
			// uses "systemd-user", which cannot exercise the symmetric
			// twin of Finding 5 — a positional that DECODES to something
			// starting with "--" would otherwise be read by persistFlags
			// as a flag NAME, not a positional, and silently vanish from
			// pos. This case's only token decodes to "--entry-id-123",
			// which persistDecodeArgsFlagValues must refuse outright.
			name:          "positional that decodes to something starting with --",
			args:          []string{persistEncodeFlagValue("--entry-id-123")},
			wantErrSubstr: "--entry-id-123",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			decoded, err := persistDecodeArgsFlagValues(tc.args)
			if tc.wantErrSubstr != "" {
				if err == nil {
					t.Fatalf("persistDecodeArgsFlagValues(%#v) = %#v, <nil>; want a refusal mentioning %q",
						tc.args, decoded, tc.wantErrSubstr)
				}
				if !strings.Contains(err.Error(), tc.wantErrSubstr) {
					t.Errorf("refusal %q does not mention %q", err.Error(), tc.wantErrSubstr)
				}
				return
			}
			if err != nil {
				t.Fatalf("persistDecodeArgsFlagValues: %v", err)
			}
			gotFlags, gotPos := persistFlags(decoded)
			if tc.wantFlags == nil {
				tc.wantFlags = map[string]string{}
			}
			if !reflect.DeepEqual(gotFlags, tc.wantFlags) {
				t.Errorf("flags = %#v, want %#v (decoded args: %#v)", gotFlags, tc.wantFlags, decoded)
			}
			if !reflect.DeepEqual(gotPos, tc.wantPos) {
				t.Errorf("pos = %#v, want %#v (decoded args: %#v)", gotPos, tc.wantPos, decoded)
			}
		})
	}
}

// TestDecodeArgsRefusesAPositionalThatDecodesToABareFlag is Finding 5's
// symmetric twin, in the branch Finding 1 added (review round 3): a
// positional that decodes to something starting with "--" must be
// refused, not silently written back as a positional that persistFlags'
// OWN `!strings.HasPrefix(a, "--")` test will then read as a flag NAME —
// dropping it out of pos entirely. Before decoding, the token was the
// opaque "b64:…" and carried no such risk; decoding is what introduces
// it, exactly as it does in the two-token branch, and this branch is
// reached only when the plaintext token did NOT already start with "--"
// (the `if !strings.HasPrefix(a, "--")` guard above it), so this can only
// fire on a value the decode itself created.
func TestDecodeArgsRefusesAPositionalThatDecodesToABareFlag(t *testing.T) {
	encoded := persistEncodeFlagValue("--not-really-a-positional")
	_, err := persistDecodeArgsFlagValues([]string{encoded})
	if err == nil {
		t.Fatal("a positional that decodes to something starting with \"--\" was accepted; " +
			"persistFlags would misread it as a FLAG NAME rather than a positional, dropping it out of pos")
	}
	if !strings.Contains(err.Error(), "--not-really-a-positional") {
		t.Errorf("refusal does not name the offending token: %v", err)
	}
}
