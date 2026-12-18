package command

import (
	"bytes"
	"errors"
	"go/parser"
	"go/token"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/persistwire"
)

// fakeExecFamily is a minimal in-memory stand-in for execFamily. It exercises
// the verb-dispatch framework (flag parsing, lookup, error wrapping, output
// shape) without touching systemctl or the filesystem — that half belongs to
// persist_apply_linux_test.go, which this darwin/arm64 session cannot run
// (see the task report).
type fakeExecFamily struct {
	applyFn        func(map[string]string) (persistwire.Artefacts, error)
	revertFn       func(persistwire.Artefacts) error
	verifyFn       func(persistwire.Artefacts) (persistwire.Verdict, error)
	locateFn       func(map[string]string) (locateResult, error)
	scanFn         func() ([]scanHit, error)
	artefactKindFn func() persistwire.ArtefactKind
}

func (f fakeExecFamily) apply(p map[string]string) (persistwire.Artefacts, error) {
	return f.applyFn(p)
}
func (f fakeExecFamily) revert(a persistwire.Artefacts) error { return f.revertFn(a) }
func (f fakeExecFamily) verify(a persistwire.Artefacts) (persistwire.Verdict, error) {
	return f.verifyFn(a)
}
func (f fakeExecFamily) locate(p map[string]string) (locateResult, error) { return f.locateFn(p) }
func (f fakeExecFamily) scan() ([]scanHit, error)                         { return f.scanFn() }
func (f fakeExecFamily) artefactKind() persistwire.ArtefactKind           { return f.artefactKindFn() }

// withExecFamily registers f under key for the duration of the test, then
// restores whatever (if anything) was there before, so fakes from one test
// never leak into another test's lookup.
func withExecFamily(t *testing.T, key string, f execFamily) {
	t.Helper()
	old, had := execFamilies[key]
	execFamilies[key] = f
	t.Cleanup(func() {
		if had {
			execFamilies[key] = old
		} else {
			delete(execFamilies, key)
		}
	})
}

func TestApplyRejectsAnUnknownExecutorKey(t *testing.T) {
	_, err := persistApplyVerb("--exec=no-such-family --payload=/x")
	if err == nil {
		t.Fatal("expected an error for an unregistered executor key")
	}
	if !strings.Contains(err.Error(), "no-such-family") {
		t.Errorf("error %q does not name the unknown key", err)
	}
}

// TestApplyFoldsAPartialSuccessArtefactIntoItsErrorText is R29/R30's test:
// when fam.apply fails AFTER writing something real, the artefact for what
// it wrote must still be recoverable from persistApplyVerb's error — the
// only place it can travel, since handler.go's "error: "+err.Error() reply
// drops everything else (ruling R30 leaves that convention untouched). It
// round-trips the VERB'S REAL error text through persistwire's REAL parser,
// not a hardcoded string, so the renderer and the reader cannot drift apart
// from each other without this test catching it.
func TestApplyFoldsAPartialSuccessArtefactIntoItsErrorText(t *testing.T) {
	want := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/fake/partial.service"}}
	withExecFamily(t, "fake-partial", fakeExecFamily{
		applyFn: func(map[string]string) (persistwire.Artefacts, error) {
			return want, errors.New("systemctl enable --now failed")
		},
	})
	_, err := persistApplyVerb("--exec=fake-partial --payload=/bin/true")
	if err == nil {
		t.Fatal("expected an error: fam.apply reported one")
	}
	got, ok := persistwire.ParseArtefactLine(err.Error())
	if !ok {
		t.Fatalf("error text %q carries no parseable artefact line", err.Error())
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("round-tripped artefacts = %#v, want %#v", got, want)
	}
}

// TestApplyErrorCarriesNoArtefactLineWhenApplyWroteNothing is the above
// test's counterpart: an ordinary failure (nothing was ever written) must
// not grow a spurious "artefact=" line, which would otherwise hand remove a
// descriptor for something that was never actually on the host.
func TestApplyErrorCarriesNoArtefactLineWhenApplyWroteNothing(t *testing.T) {
	withExecFamily(t, "fake-total-failure", fakeExecFamily{
		applyFn: func(map[string]string) (persistwire.Artefacts, error) {
			return nil, errors.New("no permission to write anywhere")
		},
	})
	_, err := persistApplyVerb("--exec=fake-total-failure --payload=/bin/true")
	if err == nil {
		t.Fatal("expected an error: fam.apply reported one")
	}
	if _, ok := persistwire.ParseArtefactLine(err.Error()); ok {
		t.Errorf("error text %q carries an artefact line although apply wrote nothing", err.Error())
	}
}

// TestApplyRefusesASuccessThatProducedNoArtefact is R32's mirror on the
// success side: no family does this today (every apply() returns either an
// artefact or an error), but the verb must not depend on that forever. An
// "applied" reply with nothing for remove to act on is the same anti-goal
// as a silent error, whichever path produces it.
func TestApplyRefusesASuccessThatProducedNoArtefact(t *testing.T) {
	withExecFamily(t, "fake-empty-success", fakeExecFamily{
		applyFn: func(map[string]string) (persistwire.Artefacts, error) {
			return nil, nil
		},
	})
	out, err := persistApplyVerb("--exec=fake-empty-success --payload=/bin/true")
	if err == nil {
		t.Fatalf("apply reported success with no artefact at all; output = %q", out)
	}
	if _, ok := persistwire.ParseArtefactLine(err.Error()); ok {
		t.Errorf("error text %q carries an artefact line although apply wrote nothing", err.Error())
	}
}

func TestApplyPrintsAnArtefactDescriptorAsItsLastLine(t *testing.T) {
	want := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/fake/unit.service"}}
	withExecFamily(t, "fake-apply", fakeExecFamily{
		applyFn: func(p map[string]string) (persistwire.Artefacts, error) {
			if p["payload"] != "/bin/true" {
				t.Errorf("apply did not receive its params: %#v", p)
			}
			return want, nil
		},
	})
	out, err := persistApplyVerb("--exec=fake-apply --payload=/bin/true")
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	lines := strings.Split(out, "\n")
	last := lines[len(lines)-1]
	if last != "artefact="+want.Encode() {
		t.Errorf("last line = %q, want artefact=%s", last, want.Encode())
	}
}

func TestVerifyPrintsAThreeStateVerdict(t *testing.T) {
	art := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/x"}}
	for _, verdict := range []persistwire.Verdict{persistwire.VerdictPresent, persistwire.VerdictAbsent, persistwire.VerdictUnknown} {
		verdict := verdict
		withExecFamily(t, "fake-verify", fakeExecFamily{
			verifyFn: func(persistwire.Artefacts) (persistwire.Verdict, error) { return verdict, nil },
		})
		out, err := persistVerifyVerb("--exec=fake-verify --artefact=" + art.Encode())
		if err != nil {
			t.Fatalf("verify(%s): %v", verdict, err)
		}
		// Round-tripped through persistwire's REAL parser, not a hardcoded
		// "verdict=" string, so the verb's renderer and the console's
		// reader cannot drift apart from each other (R52).
		got, ok := persistwire.ParseVerdictReply(out)
		if !ok {
			t.Fatalf("verify(%s) output %q does not parse as a verdict reply", verdict, out)
		}
		if got != verdict {
			t.Errorf("verify(%s) parsed verdict = %q", verdict, got)
		}
	}
}

func TestProbeLocatorReportsFeasibilityAndOccupancySeparately(t *testing.T) {
	// An occupied locator with a feasible mechanism must print BOTH facts:
	// the console refuses to overwrite something already there, and that
	// decision needs feasible=true AND occupied=true together, not one
	// collapsed into the other.
	withExecFamily(t, "fake-locator", fakeExecFamily{
		locateFn: func(map[string]string) (locateResult, error) {
			return locateResult{Feasible: true, Occupied: true, Reason: "already present"}, nil
		},
	})
	out, err := persistProbeLocatorVerb("--exec=fake-locator --name=taken")
	if err != nil {
		t.Fatalf("probe-locator: %v", err)
	}
	// Round-tripped through persistwire's REAL parser, not a hardcoded
	// "feasible=... occupied=... reason=..." string (R52).
	feasible, occupied, reason, ok := persistwire.ParseLocateReply(out)
	if !ok {
		t.Fatalf("probe-locator output %q does not parse as a locate reply", out)
	}
	if !feasible || !occupied || reason != "already present" {
		t.Errorf("probe-locator parsed = (feasible=%t occupied=%t reason=%q)", feasible, occupied, reason)
	}
}

func TestScanListsLocatorsWithAnyMarkerFound(t *testing.T) {
	withExecFamily(t, "fake-scan", fakeExecFamily{
		scanFn: func() ([]scanHit, error) {
			return []scanHit{
				{Locator: "/etc/systemd/system/ours.service", Marker: "deadbeefcafef00d"},
				{Locator: "/etc/systemd/system/theirs.service", Marker: ""},
			}, nil
		},
	})
	out, err := persistScanVerb("--exec=fake-scan")
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if !strings.Contains(out, "locator=/etc/systemd/system/ours.service marker=deadbeefcafef00d") {
		t.Errorf("scan output missing marked locator: %q", out)
	}
	if !strings.Contains(out, "locator=/etc/systemd/system/theirs.service marker=-") {
		t.Errorf("scan output missing unmarked locator: %q", out)
	}
}

// TestScanEmptyReplyMatchesTheSharedSentinel is R50's fix for the sentinel
// living as a hardcoded copy on the console side (discover.go, before this
// change): persistScanVerb's own empty-scan reply must equal
// persistwire.NoLocatorsFoundReply's output exactly, round-tripped through
// the REAL verb rather than asserted against a hardcoded string, so the two
// sides cannot drift the way EncodeArtefactLine/ParseArtefactLine already
// prevent for apply (R30).
func TestScanEmptyReplyMatchesTheSharedSentinel(t *testing.T) {
	withExecFamily(t, "fake-scan-empty", fakeExecFamily{
		scanFn: func() ([]scanHit, error) { return nil, nil },
	})
	out, err := persistScanVerb("--exec=fake-scan-empty")
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if want := persistwire.NoLocatorsFoundReply("fake-scan-empty"); out != want {
		t.Errorf("out = %q, want the shared sentinel %q", out, want)
	}
}

// TestScanFoldsPartialHitsIntoItsErrorTextWhenAFamilyScanPartiallyFails is
// Ruling R48: when fam.scan returns hits ALONGSIDE an error — one directory
// of several unreadable, the other fine — the hits it did get must still
// be recoverable from persistScanVerb's error, the only place they can
// travel once handler.go's shared "error: "+err.Error() reply convention
// (left untouched, same as R30) drops everything else. It round-trips the
// VERB'S REAL error text through persistwire's REAL parser, not a
// hardcoded string, so the renderer and the reader cannot drift apart
// from each other without this test catching it.
func TestScanFoldsPartialHitsIntoItsErrorTextWhenAFamilyScanPartiallyFails(t *testing.T) {
	want := []scanHit{{Locator: "/etc/systemd/system/partial-scan.service", Marker: "cafef00dcafef00d"}}
	withExecFamily(t, "fake-scan-partial", fakeExecFamily{
		scanFn: func() ([]scanHit, error) {
			return want, errors.New("/home/other/.config/systemd/user: permission denied")
		},
	})
	_, err := persistScanVerb("--exec=fake-scan-partial")
	if err == nil {
		t.Fatal("expected an error: fam.scan reported one")
	}
	got, ok := persistwire.ParseScanLines(err.Error())
	if !ok {
		t.Fatalf("error text %q carries no parseable scan line", err.Error())
	}
	if len(got) != 1 || got[0].Locator != want[0].Locator || got[0].Marker != want[0].Marker {
		t.Errorf("round-tripped hits = %#v, want %#v", got, want)
	}
}

// TestScanErrorCarriesNoScanLineWhenScanFoundNothing is the above test's
// counterpart: a total scan failure (no hits at all) must not grow a
// spurious "locator=" line, which would otherwise hand discover a hit for
// something that was never actually found.
func TestScanErrorCarriesNoScanLineWhenScanFoundNothing(t *testing.T) {
	withExecFamily(t, "fake-scan-total-failure", fakeExecFamily{
		scanFn: func() ([]scanHit, error) {
			return nil, errors.New("permission denied")
		},
	})
	_, err := persistScanVerb("--exec=fake-scan-total-failure")
	if err == nil {
		t.Fatal("expected an error: fam.scan reported one")
	}
	if _, ok := persistwire.ParseScanLines(err.Error()); ok {
		t.Errorf("error text %q carries a scan line although scan found nothing", err.Error())
	}
}

func TestSystemdUnitBodyIsWellFormedAndCarriesTheMarker(t *testing.T) {
	body := systemdUnitContent("/opt/implant/run", "Update helper", "deadbeefcafef00d")
	for _, must := range []string{"[Unit]", "[Service]", "[Install]", `ExecStart="/opt/implant/run"`} {
		if !strings.Contains(body, must) {
			t.Errorf("unit body missing %q:\n%s", must, body)
		}
	}
	desc := unitDescription(body)
	if !strings.Contains(desc, "deadbeefcafef00d") {
		t.Errorf("Description %q does not carry the marker", desc)
	}
	if got := extractMarker(desc); got != "deadbeefcafef00d" {
		t.Errorf("extractMarker(%q) = %q", desc, got)
	}
}

// TestSystemdUnitMarkerIsABareTokenNotAFixedLabel is I5: the marker must
// not be wrapped in a fixed "[marker:...]" label — that bracketed literal
// is itself a correlatable, cross-engagement, cross-deployment signature
// (one grep finds every artefact this tool ever wrote), independent of the
// hex value inside it. The token must still round-trip by shape alone.
func TestSystemdUnitMarkerIsABareTokenNotAFixedLabel(t *testing.T) {
	body := systemdUnitContent("/opt/implant/run", "Update helper", "deadbeefcafef00d")
	desc := unitDescription(body)
	if strings.Contains(desc, "[marker:") || strings.Contains(desc, "]") {
		t.Errorf("Description %q still carries the old fixed [marker:...] label", desc)
	}
	if got := extractMarker(desc); got != "deadbeefcafef00d" {
		t.Errorf("extractMarker(%q) = %q, want the bare token recovered by shape", desc, got)
	}
}

// TestSystemdUnitEmptyDescriptionGetsAPlausibleDefault is I5's other half:
// systemdUnitContent falls back to a plausible sentence whenever it is
// called with description="" — which happens for a direct `persist apply`
// (always, since that path never goes through the catalogue at all) and
// for a console-driven install whenever the operator leaves the
// catalogue's "description" param unset (I-7, final review: it is a
// declared Param now, but carries no Default, so an unset one reaches
// here exactly as empty as before I-7 existed). Before this fix,
// Description= then carried NOTHING but the marker label, which made the
// tag the entire field rather than one token inside an ordinary one.
func TestSystemdUnitEmptyDescriptionGetsAPlausibleDefault(t *testing.T) {
	body := systemdUnitContent("/opt/implant/run", "", "deadbeefcafef00d")
	desc := unitDescription(body)
	if got := extractMarker(desc); got != "deadbeefcafef00d" {
		t.Errorf("extractMarker(%q) = %q", desc, got)
	}
	withoutMarker := strings.TrimSpace(strings.TrimSuffix(desc, "deadbeefcafef00d"))
	if withoutMarker == "" {
		t.Errorf("Description %q carries nothing but the marker — no plausible default text", desc)
	}
}

// TestRefuseUnitFieldInjectionRejectsWhatWouldChangeTheRenderedUnit is the
// IMPORTANT-fix test: payload, description and marker reach
// systemdUnitContent with no agent-level check today, safe only because
// pkg/persist.Resolve refuses these characters upstream — a premise that
// does not hold for a directly-invoked `persist apply` (the same premise
// systemdUnitPath's name check already does not rely on). Each character
// here is one that would change what the unit says, not just how it reads:
// a newline injects a second unit-file line/directive, '"' closes the
// quotes ExecStart= is wrapped in, '\' starts a systemd quoted-string escape
// sequence, '$' triggers ExecStart='s own environment substitution, and '%'
// triggers specifier expansion wherever %-specifiers are honoured (not just
// ExecStart= — Description= supports them too).
func TestRefuseUnitFieldInjectionRejectsWhatWouldChangeTheRenderedUnit(t *testing.T) {
	cases := []string{
		"/bin/true\nExecStartPre=/bin/evil", // second-directive injection
		`/bin/true"`,                        // closes ExecStart='s quotes early
		`/bin/true\n`,                       // backslash: a quoted-string escape, not a literal
		"$HOME/evil",                        // ExecStart= environment substitution
		"100%done",                          // specifier expansion (%d, %o, ... are specifiers)
		"line one\rline two",                // CR is a control character too
	}
	for _, v := range cases {
		if err := refuseUnitFieldInjection("payload", v); err == nil {
			t.Errorf("refuseUnitFieldInjection accepted %q", v)
		}
	}
}

func TestRefuseUnitFieldInjectionAcceptsOrdinaryText(t *testing.T) {
	cases := []string{
		"/opt/implant/run",
		"a plain description with spaces",
		"deadbeefcafef00d",
		"",
	}
	for _, v := range cases {
		if err := refuseUnitFieldInjection("payload", v); err != nil {
			t.Errorf("refuseUnitFieldInjection(%q) = %v, want nil", v, err)
		}
	}
}

// TestSystemdUnitFamilyIsHonestWhenUnavailable exercises the REAL registered
// "systemd-unit" family (not a fake). On this darwin/arm64 session that is
// persist_apply_other.go's stand-in; on linux it is persist_apply_linux.go's
// real implementation and this test is skipped in favour of the more
// specific persist_apply_linux_test.go coverage.
func TestSystemdUnitFamilyIsHonestWhenUnavailable(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("exercised against the real systemctl path in persist_apply_linux_test.go")
	}
	if _, err := persistApplyVerb("--exec=systemd-unit --payload=/x --name=y --scope=user"); err == nil {
		t.Error("apply succeeded on a platform with no systemd")
	}
	art := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/y.service"}}
	if _, err := persistRevertVerb("--exec=systemd-unit --artefact=" + art.Encode()); err == nil {
		t.Error("revert succeeded on a platform with no systemd")
	}
	out, err := persistVerifyVerb("--exec=systemd-unit --artefact=" + art.Encode())
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if got, ok := persistwire.ParseVerdictReply(out); !ok || got != persistwire.VerdictUnknown {
		t.Errorf("verify on an unsupported platform = %q, want verdict=unknown (a platform that cannot look must not guess)", out)
	}
	hits, serr := execFamilies["systemd-unit"].scan()
	if serr != nil || len(hits) != 0 {
		t.Errorf("scan on an unsupported platform = %v, %v; want no hits, no error", hits, serr)
	}
}

// TestScopeAndNameFromUnitPathAcceptsTheTwoKnownDirectories is the happy
// path scopeAndNameFromUnitPath never had a test for: a locator revert was
// actually given, under either of the two directories apply ever writes to.
//
// MOVED to persist_apply_unix_test.go (//go:build unix): this case asserts
// the exact "/etc/systemd/system/foo.service"-shaped return value against a
// literal forward-slash string. scopeAndNameFromUnitPath lives in this
// untagged file, but it has no caller anywhere except persist_apply_linux.go
// (//go:build linux) — nothing on Windows can reach it — and the paths it
// parses are Linux TARGET paths (where the Linux implant writes a unit),
// never a Windows path, so the assertion is correct for every platform this
// code actually runs on. Keeping it in the untagged file would just make it
// fail on Windows for a reason that has nothing to do with the code: on
// Windows, filepath.Join (used nowhere here, but the principle in this file
// is to never teach a Linux-target-path test to bend toward whatever
// separator the *test binary's own host* happens to use) is \-separated, and
// bending the assertion to tolerate that would stop checking the path SHAPE,
// which is the one thing this test exists to check. See
// TestScopeAndNameFromUnitPathRefusesAnythingOutsideTheKnownDirectories right
// below, which only checks refusal (err != nil) and so needs no such split.

// TestScopeAndNameFromUnitPathRefusesAnythingOutsideTheKnownDirectories is
// the CRITICAL-fix test: a forged or malformed locator must be refused, not
// silently classified as "user" and handed to os.Remove by revert. Each case
// is a distinct way the old prefix-based check let something through.
func TestScopeAndNameFromUnitPathRefusesAnythingOutsideTheKnownDirectories(t *testing.T) {
	t.Setenv("HOME", "/home/op")
	cases := map[string]string{
		"outside both directories entirely":          "/tmp/evil.service",
		"directory merely starts with the prefix":    "/etc/systemd/systemXYZ/evil.service",
		"nested below the system directory":          "/etc/systemd/system/sub/evil.service",
		"nested below the user directory":            "/home/op/.config/systemd/user/sub/evil.service",
		"right shape, but under someone else's home": "/home/other/.config/systemd/user/evil.service",
	}
	for name, locator := range cases {
		t.Run(name, func(t *testing.T) {
			if scope, gotName, err := scopeAndNameFromUnitPath(locator); err == nil {
				t.Errorf("%s: accepted as scope=%s name=%s; revert would os.Remove this path", locator, scope, gotName)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// shell-profile family: pure-logic tests. Cross-platform (no build tag), so
// they run on this darwin/arm64 session the same way the systemd-unit pure
// tests above do — the critical guarantees (injection refusal, exact-locator
// matching, byte-exact append/strip, artefact validity) do not rest on an
// unexecuted test. The family-level tests that need real file I/O
// (TestShellProfileAppendIsIdempotent and its three siblings, named in the
// task brief) live in persist_apply_linux_test.go, gated //go:build linux.
// ---------------------------------------------------------------------------

func TestShellProfileLineIsSingleQuotedBackgroundedAndCarriesTheMarker(t *testing.T) {
	line := shellProfileLine("/opt/implant/run", "deadbeefcafef00d")
	for _, must := range []string{`'/opt/implant/run'`, "&", "# deadbeefcafef00d"} {
		if !strings.Contains(line, must) {
			t.Errorf("line %q missing %q", line, must)
		}
	}
	// I5: the marker must be a bare hex token, not labelled "marker:" —
	// that fixed label was itself a cross-engagement, cross-deployment
	// signature, independent of the hex value after it.
	if strings.Contains(line, "marker:") {
		t.Errorf("line %q still carries the old \"marker:\" label", line)
	}
	if got := extractShellProfileMarker(line); got != "deadbeefcafef00d" {
		t.Errorf("extractShellProfileMarker(%q) = %q", line, got)
	}
}

func TestShellProfileLineWithNoMarkerCarriesNone(t *testing.T) {
	line := shellProfileLine("/opt/implant/run", "")
	if strings.Contains(line, "#") {
		t.Errorf("line %q carries a marker comment despite an empty marker", line)
	}
	if got := extractShellProfileMarker(line); got != "" {
		t.Errorf("extractShellProfileMarker(%q) = %q, want \"\"", line, got)
	}
}

// TestRefuseShellProfileLineInjectionRejectsTheQuoteBreakoutAndLineSplits is
// the narrower counterpart to
// TestRefuseUnitFieldInjectionRejectsWhatWouldChangeTheRenderedUnit: a
// shell-profile line is single-quoted, not double-quoted, so the dangerous
// set is different, and much smaller.
func TestRefuseShellProfileLineInjectionRejectsTheQuoteBreakoutAndLineSplits(t *testing.T) {
	cases := []string{
		`/bin/true' ; rm -rf ~ #`, // closes the single quote early
		"/bin/true\nrm -rf ~",     // a second physical line
		"line one\rline two",      // CR is a control character too
		"line\u2028two",           // Unicode line separator
	}
	for _, v := range cases {
		if err := refuseShellProfileLineInjection("payload", v); err == nil {
			t.Errorf("refuseShellProfileLineInjection accepted %q", v)
		}
	}
}

// TestRefuseShellProfileLineInjectionAcceptsCharactersSafeInsideSingleQuotes
// is the test that justifies the narrower set: everything
// refuseUnitFieldInjection refuses for a DOUBLE-quoted systemd field, except
// the quote character itself, is inert inside the SINGLE quotes
// shellProfileLine actually uses, and refusing it anyway would be refusing
// characters that cannot do anything in this context, not a second line of
// defence.
func TestRefuseShellProfileLineInjectionAcceptsCharactersSafeInsideSingleQuotes(t *testing.T) {
	cases := []string{
		"$HOME/evil",
		"/opt/`whoami`/run",
		"/opt/x; rm -rf ~",
		"/opt/x && rm -rf ~",
		"/opt/x | cat",
		"/opt/x > /dev/null",
		`/opt/x\evil`,
		"(subshell)",
		"100% done",
		"/home/user/My Documents/agent",
	}
	for _, v := range cases {
		if err := refuseShellProfileLineInjection("payload", v); err != nil {
			t.Errorf("refuseShellProfileLineInjection(%q) = %v, want nil (inert inside single quotes)", v, err)
		}
	}
}

// TestShellProfilePathAcceptsBashrcAndZshrcAndRefusesProfileD MOVED to
// persist_apply_unix_test.go (//go:build unix) — same reasoning as
// TestScopeAndNameFromUnitPathAcceptsTheTwoKnownDirectories above: this case
// asserts the literal "/home/op/.bashrc"-shaped return value, which is a
// Linux TARGET path (shellProfilePath's only real caller,
// execFamilies["shell-profile"], is registered exclusively in
// persist_apply_linux.go, //go:build linux). The refusal half right below
// (TestShellProfilePathRefusesAnUnsetHome) only checks err != nil, never a
// literal path, so it stays here and runs on every platform including
// Windows.

func TestShellProfilePathRefusesAnUnsetHome(t *testing.T) {
	t.Setenv("HOME", "")
	if _, err := shellProfilePath("bashrc"); err == nil {
		t.Error("shellProfilePath accepted an unset $HOME rather than refusing to guess")
	}
}

// TestShellProfileFromPathAcceptsTheTwoKnownFiles MOVED to
// persist_apply_unix_test.go (//go:build unix) — same reasoning: it asserts
// the literal "/home/op/.bashrc"-shaped Linux target path, and
// shellProfileFromPath's only real caller is the Linux-only shell-profile
// family.
//
// TestShellProfileFromPathRefusesAnythingOutsideTheKnownFiles is this
// family's version of the CRITICAL-fix test task 7 needed for
// scopeAndNameFromUnitPath: a forged or malformed locator must be refused,
// not silently accepted and handed to a rewrite.
func TestShellProfileFromPathRefusesAnythingOutsideTheKnownFiles(t *testing.T) {
	t.Setenv("HOME", "/home/op")
	cases := map[string]string{
		"outside both files entirely":             "/tmp/evil",
		"path merely starts with the same prefix": "/home/op/.bashrc2",
		"nested below a known file":               "/home/op/.bashrc/evil",
		"right shape, under someone else's home":  "/home/other/.bashrc",
		"profile-d has no known file to match":    "/etc/profile.d/evil.sh",
	}
	for name, locator := range cases {
		t.Run(name, func(t *testing.T) {
			if profile, err := shellProfileFromPath(locator); err == nil {
				t.Errorf("%s: accepted as profile=%s; revert would rewrite this path", locator, profile)
			}
		})
	}
}

func TestShellProfileFromPathRefusesAnUnsetHome(t *testing.T) {
	t.Setenv("HOME", "")
	if _, err := shellProfileFromPath("/home/op/.bashrc"); err == nil {
		t.Error("shellProfileFromPath accepted an unset $HOME rather than refusing to guess")
	}
}

// TestAppendAndStripShellProfileLineRoundTrip covers the three shapes
// original can take — empty, ending in a newline, not ending in one — and
// checks stripShellProfileLine recovers the exact original bytes in every
// case, which is what lets revert restore a file byte for byte without
// ever storing a copy of it.
func TestAppendAndStripShellProfileLineRoundTrip(t *testing.T) {
	line := shellProfileLine("/opt/implant/run", "")
	cases := [][]byte{
		nil,
		[]byte("export PATH=$PATH:/usr/local/bin\n"),
		[]byte("export PATH=$PATH:/usr/local/bin"), // no trailing newline
	}
	for i, original := range cases {
		appended := appendShellProfileLine(original, line)
		got, ok := stripShellProfileLine(appended, line)
		if !ok {
			t.Fatalf("case %d: stripShellProfileLine reported false on exactly what appendShellProfileLine produced", i)
		}
		if !bytes.Equal(got, original) {
			t.Errorf("case %d: round trip = %q, want %q", i, got, original)
		}
	}
}

// TestStripShellProfileLineRefusesWhenTheShapeIsUnexpected is behaviour 3's
// pure half: revert must refuse rather than guess when the file does not
// look like exactly what was installed.
func TestStripShellProfileLineRefusesWhenTheShapeIsUnexpected(t *testing.T) {
	line := shellProfileLine("/opt/implant/run", "")
	cases := map[string][]byte{
		"line is simply absent":                   []byte("export FOO=bar\n"),
		"something was added after our line":      append(appendShellProfileLine([]byte("export FOO=bar\n"), line), []byte("export BAR=baz\n")...),
		"malformed: no separator before the line": []byte(line + "\n"),
	}
	for name, current := range cases {
		t.Run(name, func(t *testing.T) {
			if _, ok := stripShellProfileLine(current, line); ok {
				t.Errorf("stripShellProfileLine accepted an unexpected shape: %q", current)
			}
		})
	}
}

func TestContainsShellProfileLineFindsALineAnywhereNotOnlyTrailing(t *testing.T) {
	line := shellProfileLine("/opt/implant/run", "")
	content := []byte(line + "\nexport FOO=bar\n")
	if !containsShellProfileLine(content, line) {
		t.Error("containsShellProfileLine did not find a line that is present but not trailing")
	}
	if containsShellProfileLine([]byte("export FOO=bar\n"), line) {
		t.Error("containsShellProfileLine found a line that is not there")
	}
}

func TestShellProfilePreviousEncodeDecodeRoundTrips(t *testing.T) {
	cases := []shellProfilePrevious{
		{existed: true, hash: shellProfileContentHash([]byte("export FOO=bar\n")), line: shellProfileLine("/opt/implant/run", "deadbeef")},
		{existed: false, hash: shellProfileContentHash(nil), line: shellProfileLine("/opt/implant/run", "")},
	}
	for _, want := range cases {
		got, err := decodeShellProfilePrevious(want.encode())
		if err != nil {
			t.Fatalf("decode(%q): %v", want.encode(), err)
		}
		if got != want {
			t.Errorf("round trip = %+v, want %+v", got, want)
		}
	}
}

// TestShellProfileArtefactsAlwaysDecodeValidly is lesson 3's test:
// Artefacts.Encode does not validate, so a contradictory descriptor this
// family might emit would only fail later, during the cleanup that acts on
// it. This pins that every shape apply() can produce — existed true or
// false, both always with the top-level PreviousExisted: true, since
// Previous is never empty for this family — survives persistwire's own
// DecodeArtefacts round trip.
func TestShellProfileArtefactsAlwaysDecodeValidly(t *testing.T) {
	for _, existed := range []bool{true, false} {
		prev := shellProfilePrevious{existed: existed, hash: shellProfileContentHash(nil), line: shellProfileLine("/opt/implant/run", "deadbeef")}
		arts := persistwire.Artefacts{{
			Kind:            persistwire.KindSlot,
			Locator:         "/home/op/.bashrc",
			Previous:        prev.encode(),
			PreviousExisted: true,
		}}
		if _, err := persistwire.DecodeArtefacts(arts.Encode()); err != nil {
			t.Errorf("existed=%v: artefact this family would produce did not decode validly: %v", existed, err)
		}
	}
}

func TestPersistPackageDoesNotImportPkgPersist(t *testing.T) {
	// Proof item 1's compile-time half: pkg/command (the implant) must never
	// import the console-side technique catalogue (pkg/persist) — thirty
	// technique definitions would be a large block of plaintext strings
	// (unit names, paths, MITRE IDs) shipped into the implant binary, which
	// is exactly the static surface the build profiles exist to avoid. See
	// pkg/persist/technique.go and pkg/persistwire/artefact.go for the full
	// reasoning. pkg/persistwire (just the descriptor codec, no technique
	// data) is explicitly permitted.
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", nil, 0)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	// Minor: this used to Skip silently if "capstub.go" was not found in
	// the current directory — a check of an unrelated file's presence,
	// keyed on nothing this test itself needs, so renaming or removing
	// that file would silently turn proof item 1's only compile-time
	// enforcement into a no-op. `go test` always runs with the package's
	// own source directory as cwd, so parser.ParseDir(".") always has
	// something to parse here; the pkg["command"] check right below
	// already fails loudly (never skips) if that premise is somehow
	// wrong.
	pkg, ok := pkgs["command"]
	if !ok {
		t.Fatal("package command not found")
	}
	const forbidden = "internal/sync-mesh/pkg/persist"
	for name, file := range pkg.Files {
		for _, imp := range file.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			if path == forbidden {
				t.Errorf("%s imports %s — pkg/command must never import the console-side "+
					"technique catalogue; pkg/persistwire is the permitted alternative", name, path)
			}
		}
	}
}
