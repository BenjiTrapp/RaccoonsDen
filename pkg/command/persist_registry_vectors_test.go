package command

// Conformance vectors for the executor REGISTRY: which families each platform
// carries, what each declares it writes, and what a family answers on a
// platform whose mechanism it is not.
//
// WHY THE REGISTRY NEEDS ITS OWN FILE. Every one of the five `persist apply`
// verbs starts by looking a key up, and what happens when the lookup misses is
// not a detail: `no such executor "dylib-proxy"` tells an operator this binary
// has never heard of the word, while `dylib-proxy requires darwin, running on
// linux` tells them the mechanism exists and this host is the wrong one. Those
// lead to different next steps, and only one of them is true.
//
// THE MATRIX IS EXTRACTED FROM THE SOURCE, not transcribed. Each family
// registers itself from an `init()` in a file behind a build tag, so only some
// of them are ever compiled — exactly the shape that makes a hand-written table
// drift. The emitter parses all six files with go/ast, reads each one's build
// constraint, and works out which keys a given GOOS ends up with. That is also
// what lets this file describe the WINDOWS registry from a Mac, which is the
// quarter of persist no host on this branch can run.
//
// WHAT A PORT GETS WRONG HERE:
//
//   - THE OFF-PLATFORM ANSWER IS NOT AN ERROR ON EVERY VERB. apply and revert
//     fail; `verify` answers UNKNOWN, and `locate` answers with feasible=false
//     and the reason as prose. A port that failed all five would turn
//     "I cannot look" into "it is gone", which is the one reading persistwire's
//     three-state verdict exists to prevent.
//   - `scan` RETURNS NOTHING AND NO ERROR, which the verb turns into
//     `no <family> locators found`. Not an error: the mechanism cannot exist
//     here, so finding none is the correct and complete answer.
//   - EACH REGISTERED KEY DECLARES ITS OWN KIND, even in a stand-in that
//     cannot run apply at all. `dylib-proxy` is discrete and
//     `dylib-proxy-slot` is a slot, off-darwin as much as on it, because the
//     console reads the kind BEFORE an install to decide whether reconfiguring
//     may install before removing.
//   - `shell-profile` HAS NO OFF-PLATFORM STAND-IN AT ALL, and that is correct
//     rather than an omission: its two catalogue techniques are both
//     Linux-only, so there is no platform on which an operator can be sent to
//     it. It is the one family where `no such executor` IS the honest answer.
//
// Regenerate with: go test ./pkg/command/ -run TestRegistryVectorsFileIsCurrent -update-registry

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/persistwire"
)

var updateRegistryVectors = flag.Bool("update-registry", false,
	"rewrite pkg/command/testdata/persist-registry-vectors.json from this implementation")

const registryVectorsPath = "testdata/persist-registry-vectors.json"
const registryVectorsRustCopy = "../../core-rs/testdata/persist-registry-vectors.json"

type registryVectorFile struct {
	Note       string                     `json:"note"`
	Constants  map[string]any             `json:"constants"`
	Registrars []registrarVec             `json:"registrars"`
	Platforms  map[string][]registeredVec `json:"platforms"`
	Stubs      []stubAnswerVec            `json:"stub_answers"`
}

// registrarVec is one `execFamilies["k"] = T{…}` site, with the build
// constraint of the file it sits in.
type registrarVec struct {
	File       string `json:"file"`
	Constraint string `json:"build_constraint"`
	Key        string `json:"key"`
	Type       string `json:"type"`
	Kind       string `json:"kind"`
	Why        string `json:"why"`
}

// registeredVec is one key a given GOOS ends up with.
type registeredVec struct {
	Key    string `json:"key"`
	Kind   string `json:"kind"`
	Native bool   `json:"native"`
	Why    string `json:"why"`
}

// stubAnswerVec pins what a stand-in answers, per verb.
type stubAnswerVec struct {
	Family      string `json:"family"`
	RequiresOS  string `json:"requires_os"`
	OnGOOS      string `json:"on_goos"`
	ApplyError  string `json:"apply_error"`
	RevertError string `json:"revert_error"`
	Verdict     string `json:"verify_verdict"`
	LocateWire  string `json:"locate_wire"`
	ScanReply   string `json:"scan_reply"`
	Derived     bool   `json:"derived"`
	Why         string `json:"why"`
}

// standInAnswers builds a stand-in's five answers for a given platform from the
// one TEMPLATE every stand-in uses.
//
// THIS IS THE DERIVED FORM. The generator overwrites it with a live measurement
// for the host platform and preserves rows already measured on other platforms
// (derived=false in the committed file); any platform not yet measured keeps
// this template row marked derived. TestTheDerivedStandInRowsAgreeWithTheMeasuredOne
// checks every recorded row against this template on every host, so a template
// change that contradicts a preserved measurement reds immediately.
func standInAnswers(family, requires, goos string) stubAnswerVec {
	msg := fmt.Sprintf("%s requires %s, running on %s", family, requires, goos)
	return stubAnswerVec{
		Family:      family,
		RequiresOS:  requires,
		OnGOOS:      goos,
		ApplyError:  msg,
		RevertError: msg,
		Verdict:     string(persistwire.VerdictUnknown),
		LocateWire:  persistwire.EncodeLocateReply(false, false, msg),
		ScanReply:   persistwire.NoLocatorsFoundReply(family),
		Why: "APPLY AND REVERT FAIL, verify answers UNKNOWN and locate answers with " +
			"feasible=false and the reason as prose — a port that failed all five would " +
			"turn \"I cannot look\" into \"it is gone\"",
	}
}

// registrarsFromSource parses every persist_apply_*.go and returns each
// registration site with its file's build constraint.
//
// PARSED, NOT TRANSCRIBED, for the same reason the probe catalogue is: the
// registrations live behind build tags, so a hand-written matrix in a vectors
// file would be a second list that drifts from the first with nothing failing.
func registrarsFromSource(t *testing.T) []registrarVec {
	t.Helper()
	files, err := filepath.Glob("persist_apply*.go")
	if err != nil {
		t.Fatalf("glob: %v", err)
	}
	var out []registrarVec
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatalf("reading %s: %v", file, err)
		}
		constraint := ""
		for _, line := range strings.Split(string(raw), "\n") {
			if rest, ok := strings.CutPrefix(line, "//go:build "); ok {
				constraint = strings.TrimSpace(rest)
				break
			}
			if strings.HasPrefix(line, "package ") {
				break
			}
		}

		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, file, raw, 0)
		if err != nil {
			t.Fatalf("parsing %s: %v", file, err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			assign, ok := n.(*ast.AssignStmt)
			if !ok || len(assign.Lhs) != 1 || len(assign.Rhs) != 1 {
				return true
			}
			idx, ok := assign.Lhs[0].(*ast.IndexExpr)
			if !ok {
				return true
			}
			base, ok := idx.X.(*ast.Ident)
			if !ok || base.Name != "execFamilies" {
				return true
			}
			lit, ok := idx.Index.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			key, err := strconv.Unquote(lit.Value)
			if err != nil {
				return true
			}
			rec := registrarVec{File: file, Constraint: constraint, Key: key}
			// The composite literal's type, and its `kind:` field when it
			// carries one — that is how the two proxy keys each declare their
			// own truth from one struct.
			if comp, ok := assign.Rhs[0].(*ast.CompositeLit); ok {
				if id, ok := comp.Type.(*ast.Ident); ok {
					rec.Type = id.Name
				}
				for _, el := range comp.Elts {
					kv, ok := el.(*ast.KeyValueExpr)
					if !ok {
						continue
					}
					if k, ok := kv.Key.(*ast.Ident); !ok || k.Name != "kind" {
						continue
					}
					if sel, ok := kv.Value.(*ast.SelectorExpr); ok {
						switch sel.Sel.Name {
						case "KindDiscrete":
							rec.Kind = string(persistwire.KindDiscrete)
						case "KindSlot":
							rec.Kind = string(persistwire.KindSlot)
						}
					}
				}
			}
			out = append(out, rec)
			return true
		})
	}
	if len(out) == 0 {
		t.Fatal("no execFamilies registration sites found; the parse is reading the wrong " +
			"thing or the files changed shape")
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Key != out[j].Key {
			return out[i].Key < out[j].Key
		}
		return out[i].File < out[j].File
	})
	return out
}

// constraintHolds evaluates the handful of build constraints these files use:
// no constraint at all, a bare GOOS, or its negation. Deliberately narrow —
// anything more would be a build-constraint interpreter, and a wrong answer
// from one would be worse than a refusal.
//
// AN EMPTY CONSTRAINT IS NOT A GUESS. A Go file with no `//go:build` line is
// built for EVERY platform; that is a fact about the language rather than an
// expression to evaluate, which is why it belongs in a narrow interpreter and
// `linux && amd64` still does not.
//
// IT ARRIVED WITH THE FIRST CROSS-PLATFORM FAMILY. Every family this table knew
// was platform-gated — the two proxy pairs, shell-profile, systemd-unit — so
// the absent case had never occurred, and `vscode-extension` (merged from main)
// is registered in a file with no build line at all. The refusal below did
// exactly what it was written to do: it stopped rather than producing a
// platform matrix that looked right.
func constraintHolds(t *testing.T, constraint, goos string) bool {
	t.Helper()
	switch {
	case constraint == "":
		return true
	case constraint == goos:
		return true
	case constraint == "!"+goos:
		return false
	case strings.HasPrefix(constraint, "!"):
		return constraint[1:] != goos
	default:
		if constraint == "linux" || constraint == "darwin" || constraint == "windows" {
			return false
		}
		t.Fatalf("the vectors cannot evaluate the build constraint %q; it is outside the "+
			"bare-GOOS-or-negation shapes these files use, and guessing would produce a "+
			"matrix that looks right", constraint)
		return false
	}
}

func buildRegistryVectors(t *testing.T) registryVectorFile {
	t.Helper()

	registrars := registrarsFromSource(t)
	why := map[string]string{
		"persist_apply_linux.go":             "the real implementation",
		"persist_apply_other.go":             "the off-platform stand-in",
		"persist_apply_dylibproxy_darwin.go": "the real implementation",
		"persist_apply_dylibproxy_other.go":  "the off-platform stand-in",
		"persist_apply_dllproxy_windows.go":  "the real implementation",
		"persist_apply_dllproxy_other.go":    "the off-platform stand-in",
	}
	for i := range registrars {
		registrars[i].Why = why[registrars[i].File]
	}

	// nativeOn is the platforms where each family is the REAL mechanism rather
	// than a stand-in.
	//
	// A SET AND NOT ONE PLATFORM, which `vscode-extension` is why. Every family
	// this table knew was native on exactly one GOOS, so a `map[string]string`
	// expressed it; a cross-platform family then read as a stand-in EVERYWHERE,
	// which is the opposite of true. Written out per platform rather than
	// derived, because "which platform is this the real thing on" is a claim
	// about the technique and not about the build tags.
	nativeOn := map[string][]string{
		"systemd-unit":     {"linux"},
		"shell-profile":    {"linux"},
		"dylib-proxy":      {"darwin"},
		"dylib-proxy-slot": {"darwin"},
		"dll-proxy":        {"windows"},
		"dll-proxy-slot":   {"windows"},
		"vscode-extension": {"linux", "darwin", "windows"},
	}
	kindOf := map[string]string{
		"systemd-unit":     string(persistwire.KindDiscrete),
		"shell-profile":    string(persistwire.KindSlot),
		"dylib-proxy":      string(persistwire.KindDiscrete),
		"dylib-proxy-slot": string(persistwire.KindSlot),
		"dll-proxy":        string(persistwire.KindDiscrete),
		"dll-proxy-slot":   string(persistwire.KindSlot),
		"vscode-extension": string(persistwire.KindSlot),
	}

	// EVERY REGISTRAR THE SOURCE DECLARES MUST BE IN BOTH MAPS, or the file goes
	// out with an empty kind and a family that looks like a stand-in on every
	// platform. That is what happened when `vscode-extension` arrived: the
	// generator emitted `kind: ""` and the replay then reported "declares kind
	// \"slot\" and the file says \"\"" — a correct complaint about a file this
	// test had just written. These maps cannot be derived (they have to answer
	// for families not registered on the host running this), so the omission is
	// made loud instead.
	for _, r := range registrars {
		if _, ok := kindOf[r.Key]; !ok {
			t.Fatalf("%s registers the family %q and kindOf has no entry for it; the vectors "+
				"would go out with an empty artefact kind. Add it — persistwire.KindDiscrete "+
				"for a family that creates its own artefact, KindSlot for one that takes over "+
				"something that was already there.", r.File, r.Key)
		}
		if _, ok := nativeOn[r.Key]; !ok {
			t.Fatalf("%s registers the family %q and nativeOn has no entry for it; the vectors "+
				"would mark it a stand-in on every platform. Name the platforms where it is "+
				"the real mechanism.", r.File, r.Key)
		}
	}

	platforms := map[string][]registeredVec{}
	for _, goos := range []string{"linux", "darwin", "windows"} {
		seen := map[string]bool{}
		var rows []registeredVec
		for _, r := range registrars {
			if !constraintHolds(t, r.Constraint, goos) || seen[r.Key] {
				continue
			}
			seen[r.Key] = true
			rows = append(rows, registeredVec{
				Key:    r.Key,
				Kind:   kindOf[r.Key],
				Native: slices.Contains(nativeOn[r.Key], goos),
				Why: map[bool]string{
					true:  "the real mechanism on this platform",
					false: "a stand-in that answers \"not applicable here\" rather than guessing",
				}[slices.Contains(nativeOn[r.Key], goos)],
			})
		}
		sort.Slice(rows, func(i, j int) bool { return rows[i].Key < rows[j].Key })
		platforms[goos] = rows
	}

	// shell-profile's absence, stated where a reader will look for it.
	for goos, rows := range platforms {
		has := false
		for _, r := range rows {
			if r.Key == "shell-profile" {
				has = true
			}
		}
		if goos != "linux" && has {
			t.Fatalf("%s registers shell-profile; the file's own claim is that it has no "+
				"off-platform stand-in", goos)
		}
		if goos == "linux" && !has {
			t.Fatal("linux does not register shell-profile")
		}
	}

	// What a stand-in answers, for every platform: measured live on this host,
	// preserved from the committed file when another host already measured it,
	// and template-derived only for a platform not measured yet.
	var stubs []stubAnswerVec
	standIns := []struct{ family, requires string }{
		{"systemd-unit", "linux"},
		{"dylib-proxy", "darwin"},
		{"dll-proxy", "windows"},
	}
	// A ROW MEASURED ON ANOTHER PLATFORM IS PRESERVED, NOT TRADED AWAY.
	// `derived = goos != runtime.GOOS` meant this file could only ever carry
	// ONE platform's measurement — whichever host last regenerated it — so
	// TestTheDerivedStandInRowsAgreeWithTheMeasuredOne could pass only there
	// and failed on the other two BY CONSTRUCTION.
	//
	// MEASURED, NOT REASONED: the committed file carried darwin's two rows
	// measured, and that test failed on Linux (this repo's own checkout, in a
	// container) and on Windows (the lab host) with "no measured stand-in row
	// for <goos>". Each platform now contributes its own rows as it is run, so
	// the derivation accumulates validation instead of trading it.
	//
	// The staleness this introduces is closed in the other direction:
	// TestTheDerivedStandInRowsAgreeWithTheMeasuredOne now checks EVERY row
	// against the live template on EVERY host, so a template change that
	// contradicts another platform's recorded measurement reds on the next run
	// anywhere rather than waiting for somebody to have that platform.
	prior := priorMeasuredStubs(t)
	for _, goos := range []string{"linux", "darwin", "windows"} {
		for _, si := range standIns {
			if si.requires == goos {
				continue // the real one runs there; nothing to stand in
			}
			row := standInAnswers(si.family, si.requires, goos)
			if goos != runtime.GOOS {
				if kept, ok := prior[si.family+"/"+goos]; ok {
					stubs = append(stubs, kept)
					continue
				}
				row.Derived = true
				stubs = append(stubs, row)
				continue
			}
			// MEASURED, by driving the registered stand-in. Every field is
			// overwritten from the live family, so a wrong template fails here
			// rather than producing a plausible-looking row.
			fam, ok := execFamilies[si.family]
			if !ok {
				t.Fatalf("%s is not registered on %s, so its stand-in cannot be measured",
					si.family, runtime.GOOS)
			}
			_, aerr := fam.apply(nil)
			if aerr == nil {
				t.Fatalf("%s's stand-in accepted an apply on %s", si.family, runtime.GOOS)
			}
			row.ApplyError = aerr.Error()
			rerr := fam.revert(nil)
			if rerr == nil {
				t.Fatalf("%s's stand-in accepted a revert on %s", si.family, runtime.GOOS)
			}
			row.RevertError = rerr.Error()
			v, verr := fam.verify(nil)
			if verr != nil {
				t.Fatalf("%s's stand-in failed a verify instead of answering unknown: %v",
					si.family, verr)
			}
			row.Verdict = string(v)
			loc, lerr := fam.locate(nil)
			if lerr != nil {
				t.Fatalf("%s's stand-in failed a locate instead of answering: %v",
					si.family, lerr)
			}
			row.LocateWire = persistwire.EncodeLocateReply(loc.Feasible, loc.Occupied, loc.Reason)
			hits, serr := fam.scan()
			if serr != nil || len(hits) != 0 {
				t.Fatalf("%s's stand-in scan gave (%v,%v); it must find nothing and not fail",
					si.family, hits, serr)
			}
			stubs = append(stubs, row)
		}
	}
	sort.Slice(stubs, func(i, j int) bool {
		if stubs[i].OnGOOS != stubs[j].OnGOOS {
			return stubs[i].OnGOOS < stubs[j].OnGOOS
		}
		return stubs[i].Family < stubs[j].Family
	})

	return registryVectorFile{
		Note: "Conformance vectors for the executor REGISTRY (pkg/command/persist_apply_*.go): " +
			"which families each platform carries, what each declares it writes, and what a " +
			"family answers on a platform whose mechanism it is not. " +
			"NORMATIVE: an implementation is correct when each GOOS in `platforms` registers " +
			"exactly those keys with those kinds, and a stand-in answers every verb the way " +
			"`stub_answers` says. " +
			"THE MATRIX IS EXTRACTED FROM THE SOURCE with go/ast and each file's build " +
			"constraint, not transcribed — the registrations live behind build tags so only " +
			"some are ever compiled, which is exactly the shape that makes a hand-written " +
			"table drift. It is also what lets this file describe the WINDOWS registry from a " +
			"Mac. " +
			"WHAT HAPPENS WHEN A LOOKUP MISSES IS NOT A DETAIL: `no such executor " +
			"\"dylib-proxy\"` tells an operator this binary has never heard of the word, while " +
			"`dylib-proxy requires darwin, running on linux` tells them the mechanism exists " +
			"and this host is the wrong one. Those lead to different next steps and only one " +
			"of them is true. " +
			"THE OFF-PLATFORM ANSWER IS NOT AN ERROR ON EVERY VERB: apply and revert fail, " +
			"`verify` answers UNKNOWN, and `locate` answers with feasible=false and the reason " +
			"as prose. A port that failed all five would turn \"I cannot look\" into \"it is " +
			"gone\", which is the one reading persistwire's three-state verdict exists to " +
			"prevent. `scan` returns NOTHING AND NO ERROR, which the verb renders as " +
			"`no <family> locators found` — the mechanism cannot exist here, so finding none " +
			"is correct and complete. " +
			"EACH REGISTERED KEY DECLARES ITS OWN KIND even in a stand-in that cannot run " +
			"apply at all, because the console reads the kind BEFORE an install to decide " +
			"whether reconfiguring may install before removing. " +
			"`shell-profile` HAS NO OFF-PLATFORM STAND-IN, and that is correct rather than an " +
			"omission: its two catalogue techniques are both Linux-only, so there is no " +
			"platform on which an operator can be sent to it. It is the one family where " +
			"`no such executor` IS the honest answer. " +
			"WHAT THIS FILE DOES NOT DEFINE: any real family's behaviour on its own platform, " +
			"which is platform code; and the five verbs' own parsing, which is " +
			"persist-apply-vectors.json's. " +
			"Regenerate with: go test ./pkg/command/ -run TestRegistryVectorsFileIsCurrent -update-registry",
		Constants: map[string]any{
			// NOT `host_goos: runtime.GOOS`, WHICH IS WHY THE FILE COULD NEVER
			// BE CURRENT ON TWO PLATFORMS AT ONCE. That field recorded which
			// host generated the file, so TestRegistryVectorsFileIsCurrent
			// found it stale on every other host — nothing read it, and it was
			// the only reason the darwin-generated file was "stale" on linux
			// after linux had contributed its own measured rows.
			//
			// This replacement is computed FROM THE ROWS, so it is identical on
			// every host, and it says something the reader actually wants:
			// which platforms have confirmed their stand-in answers by
			// execution rather than by template.
			"stub_rows_measured_on": measuredPlatforms(stubs),
			// DERIVED FROM THE REGISTRARS, not listed. It was a hand-written
			// slice of six, so main's seventh family made this constant wrong
			// while every row around it was right — the same shape as the
			// `host_goos` field this file's own comments describe.
			"families":                       familyKeys(registrars),
			"shell_profile_has_stub":         false,
			"stub_verify_verdict":            string(persistwire.VerdictUnknown),
			"stub_locate_is_an_answer":       true,
			"stub_scan_finds_nothing":        true,
			"unregistered_reply":             `no such executor "<key>"`,
			"stub_reply_shape":               "<family> requires <os>, running on <goos>",
			"stub_rows_are_derived_off_host": len(measuredPlatforms(stubs)) < 3,
		},
		Registrars: registrars,
		Platforms:  platforms,
		Stubs:      stubs,
	}
}

func TestRegistryVectorsFileIsCurrent(t *testing.T) {
	enc, err := json.MarshalIndent(buildRegistryVectors(t), "", "  ")
	if err != nil {
		t.Fatalf("encoding the registry vectors: %v", err)
	}
	enc = append(enc, '\n')

	if *updateRegistryVectors {
		if err := os.MkdirAll(filepath.Dir(registryVectorsPath), 0o755); err != nil {
			t.Fatalf("mkdir testdata: %v", err)
		}
		if err := os.WriteFile(registryVectorsPath, enc, 0o644); err != nil {
			t.Fatalf("writing the registry vectors: %v", err)
		}
		t.Logf("wrote %s (%d bytes); now: cp %s %s",
			registryVectorsPath, len(enc), registryVectorsPath, registryVectorsRustCopy)
		return
	}

	have, err := os.ReadFile(registryVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v — regenerate with -update-registry", registryVectorsPath, err)
	}
	if !bytes.Equal(have, enc) {
		t.Errorf("%s is stale. Regenerate with: go test ./pkg/command/ -run TestRegistryVectorsFileIsCurrent -update-registry",
			registryVectorsPath)
	}
}

// TestRegistryVectorsAreSatisfiedByThisImplementation replays the file. The
// extracted matrix is checked on every host; this host's own registry is
// checked against its own row.
func TestRegistryVectorsAreSatisfiedByThisImplementation(t *testing.T) {
	raw, err := os.ReadFile(registryVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v", registryVectorsPath, err)
	}
	var vf registryVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("parsing %s: %v", registryVectorsPath, err)
	}
	// A FLOOR ON PURPOSE, and the only one left in this package after the
	// 2026-12-04 sweep made the other 104 exact. The message says "at LEAST
	// 10" and means it: two lines below, the registrar list is compared
	// EXACTLY against registrarsFromSource(t), which is the source of truth
	// rather than a number copied into a test. This condition is a sanity
	// bound in front of that comparison, so pinning it to 12 would add a
	// second place to update for no extra guarantee.
	if len(vf.Registrars) < 10 || len(vf.Platforms) != 3 {
		t.Fatalf("the file carries %d registrars and %d platforms; the emitter produces at "+
			"least 10 and exactly 3", len(vf.Registrars), len(vf.Platforms))
	}

	want := registrarsFromSource(t)
	if len(want) != len(vf.Registrars) {
		t.Errorf("the source has %d registration sites and the file carries %d",
			len(want), len(vf.Registrars))
	} else {
		for i := range want {
			if want[i].Key != vf.Registrars[i].Key ||
				want[i].Constraint != vf.Registrars[i].Constraint ||
				want[i].File != vf.Registrars[i].File {
				t.Errorf("registrars[%d]: the source has %+v and the file has %+v",
					i, want[i], vf.Registrars[i])
			}
		}
	}

	// THIS HOST'S OWN REGISTRY against the matrix row for it, which is what
	// makes the extraction trustworthy rather than merely self-consistent.
	rows, ok := vf.Platforms[runtime.GOOS]
	if !ok {
		t.Fatalf("the file carries no matrix row for %s", runtime.GOOS)
	}
	live := make([]string, 0, len(execFamilies))
	for k := range execFamilies {
		live = append(live, k)
	}
	sort.Strings(live)
	expected := make([]string, 0, len(rows))
	for _, r := range rows {
		expected = append(expected, r.Key)
	}
	if strings.Join(live, ",") != strings.Join(expected, ",") {
		t.Errorf("on %s the binary registers %v and the extracted matrix says %v",
			runtime.GOOS, live, expected)
	}
	for _, r := range rows {
		got, ok := FamilyArtefactKind(r.Key)
		if !ok {
			t.Errorf("%s is in the matrix for %s but reports no artefact kind", r.Key, runtime.GOOS)
			continue
		}
		if string(got) != r.Kind {
			t.Errorf("%s declares kind %q and the file says %q", r.Key, got, r.Kind)
		}
	}

	for _, s := range vf.Stubs {
		if s.OnGOOS != runtime.GOOS {
			continue
		}
		fam, ok := execFamilies[s.Family]
		if !ok {
			t.Errorf("%s is not registered on %s", s.Family, runtime.GOOS)
			continue
		}
		if _, err := fam.apply(nil); err == nil || err.Error() != s.ApplyError {
			t.Errorf("stub_answers/%s apply: %v, the file says %q. %s",
				s.Family, err, s.ApplyError, s.Why)
		}
		if err := fam.revert(nil); err == nil || err.Error() != s.RevertError {
			t.Errorf("stub_answers/%s revert: %v, the file says %q", s.Family, err, s.RevertError)
		}
		v, err := fam.verify(nil)
		if err != nil || string(v) != s.Verdict {
			t.Errorf("stub_answers/%s verify: (%q,%v), the file says %q. %s",
				s.Family, v, err, s.Verdict, s.Why)
		}
		loc, err := fam.locate(nil)
		if err != nil {
			t.Errorf("stub_answers/%s locate failed instead of answering: %v", s.Family, err)
			continue
		}
		if got := persistwire.EncodeLocateReply(loc.Feasible, loc.Occupied, loc.Reason); got != s.LocateWire {
			t.Errorf("stub_answers/%s locate: %q, the file says %q", s.Family, got, s.LocateWire)
		}
		hits, err := fam.scan()
		if err != nil || len(hits) != 0 {
			t.Errorf("stub_answers/%s scan: (%v,%v); it must find nothing and not fail",
				s.Family, hits, err)
		}
	}
}

// TestEveryFamilyIsEitherNativeOrStoodInForExceptTheOneThatIsNot pins the
// asymmetries rather than leaving a reader to notice them. THERE ARE THREE
// SHAPES, and the third arrived with main's `vscode-extension`:
//
//   - TWO constraints, a bare GOOS and its negation: the native implementation
//     and an off-platform stand-in, so a lookup never misses on a platform
//     where the mechanism is real somewhere. The four proxy keys and
//     systemd-unit.
//   - ONE constraint, `linux`, and no stand-in: shell-profile, because both its
//     catalogue techniques are Linux-only and there is no platform on which an
//     operator can be sent to it.
//   - NO constraint at all: a family implemented in one file for every
//     platform, where a stand-in would be unreachable code. vscode-extension.
//
// THE THIRD SHAPE MADE THIS TEST'S OWN CLAIM FALSE, and the test said so rather
// than passing: "every family but shell-profile has both a native
// implementation and an off-platform stand-in" was true of six families and
// wrong about the seventh the moment it was merged. A fourth shape still fails
// here, which is the point — the question is not how many shapes there are but
// whether every one of them was a decision.
func TestEveryFamilyIsEitherNativeOrStoodInForExceptTheOneThatIsNot(t *testing.T) {
	registrars := registrarsFromSource(t)
	byKey := map[string][]string{}
	for _, r := range registrars {
		byKey[r.Key] = append(byKey[r.Key], r.Constraint)
	}

	// The two keys whose shape is NOT the two-constraint default, each named
	// with the reason. An unlisted key falls through to the default and a new
	// shape fails, which is how this stays a decision rather than a tally.
	exceptions := map[string]string{
		"shell-profile": "both its catalogue techniques are Linux-only, so there is no " +
			"platform on which an operator can be sent to it and a stand-in would answer " +
			"a question nobody can ask",
		"vscode-extension": "one file for every platform, so a stand-in would be " +
			"unreachable code — VS Code's extension directory is the same mechanism " +
			"everywhere",
	}

	for key, constraints := range byKey {
		sort.Strings(constraints)
		switch key {
		case "shell-profile":
			if len(constraints) != 1 || constraints[0] != "linux" {
				t.Errorf("shell-profile is registered under %v; the claim is that it has NO "+
					"off-platform stand-in, because %s", constraints, exceptions[key])
			}
			continue
		case "vscode-extension":
			if len(constraints) != 1 || constraints[0] != "" {
				t.Errorf("vscode-extension is registered under %v; the claim is that it has "+
					"no build constraint at all, because %s", constraints, exceptions[key])
			}
			continue
		}

		if len(constraints) != 2 {
			t.Errorf("%s is registered under %v, which is none of the three shapes this test "+
				"knows. Two constraints is the default (native plus an off-platform "+
				"stand-in); one bare GOOS and no constraint at all are the two exceptions, "+
				"and each is listed here with its reason. A fourth shape needs a decision "+
				"and a line in `exceptions`, not a wider check.", key, constraints)
			continue
		}
		// One bare GOOS and its negation, so every platform is covered exactly
		// once — no gap and no double registration.
		a, b := constraints[0], constraints[1]
		if !strings.HasPrefix(a, "!") || b != a[1:] {
			t.Errorf("%s's two constraints are %q and %q; they must be a bare GOOS and its "+
				"negation, or some platform gets two registrations or none", key, a, b)
		}
	}

	// AND EVERY EXCEPTION MUST STILL BE ONE, so a family that grows a stand-in
	// later does not keep its exemption silently.
	for key := range exceptions {
		if _, ok := byKey[key]; !ok {
			t.Errorf("`exceptions` names %q, which registers no family any more", key)
		}
	}
}

// measuredPlatforms names the platforms whose stand-in rows were confirmed BY
// EXECUTION rather than built from the template, sorted so the answer is a
// property of the rows and not of the order they were appended in.
//
// This is what `host_goos` should have been. Recording the generating host made
// the file's own contents depend on who last wrote it, which is precisely the
// thing the rest of this file exists to avoid.
func measuredPlatforms(stubs []stubAnswerVec) []string {
	seen := map[string]bool{}
	for _, row := range stubs {
		if !row.Derived {
			seen[row.OnGOOS] = true
		}
	}
	out := make([]string, 0, len(seen))
	for goos := range seen {
		out = append(out, goos)
	}
	sort.Strings(out)
	return out
}

// priorMeasuredStubs reads the stand-in rows ALREADY MEASURED in the committed
// vectors file, keyed "family/goos", so a regeneration on one platform does not
// discard another platform's measurement.
//
// A MISSING OR UNREADABLE FILE YIELDS AN EMPTY MAP, not an error: the first
// generation has nothing to preserve, and that is not a failure.
//
// DERIVED ROWS ARE DELIBERATELY NOT KEPT. A derived row carries nothing this
// run cannot recompute from the template, and preserving one would freeze a
// template that has since moved on.
func priorMeasuredStubs(t *testing.T) map[string]stubAnswerVec {
	t.Helper()
	kept := map[string]stubAnswerVec{}
	raw, err := os.ReadFile(registryVectorsPath)
	if err != nil {
		return kept
	}
	var vf registryVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		return kept
	}
	for _, row := range vf.Stubs {
		if !row.Derived {
			kept[row.Family+"/"+row.OnGOOS] = row
		}
	}
	return kept
}

// TestTheDerivedStandInRowsAgreeWithTheMeasuredOne is what makes the other
// platforms' rows worth anything.
//
// WHAT IT ACTUALLY DOES, corrected. The rows for platforms these tests are not
// running on are built from a template, and this compares EVERY recorded row
// against the template — `standInAnswers(family, requiresOS, onGOOS)`, a pure
// function of the row's own fields. No live stand-in participates in that
// comparison. The paragraph here used to say it "checks the template against
// the LIVE stand-ins on whichever platform IS running", which is a different
// and stronger claim than the loop makes (review A-M8), and the same shape as
// the comment D-I9 corrected in tests/refusal.rs: a mechanism described as a
// behaviour drive where it is a text comparison.
//
// WHAT THE LIVE HALF IS. The second half of the loop checks that THIS host's
// rows are marked measured rather than derived, and `checked == 0` fails when
// this platform has no measured row at all. What ties the template to behaviour
// is TestRegistryVectorsAreSatisfiedByThisImplementation's stub_answers loop,
// which calls apply/revert/verify/locate/scan on the LIVE family for every row
// whose on_goos is this host, and the crate's tests/persist_registry.rs, which
// does the same with the platform as an argument; this test's job is that
// the other platforms' transcriptions cannot contradict the template, which
// TestRegistryVectorsFileIsCurrent cannot see because it compares a preserved
// row to itself.
func TestTheDerivedStandInRowsAgreeWithTheMeasuredOne(t *testing.T) {
	raw, err := os.ReadFile(registryVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v", registryVectorsPath, err)
	}
	var vf registryVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("parsing %s: %v", registryVectorsPath, err)
	}
	checked := 0
	for _, row := range vf.Stubs {
		// EVERY ROW AGAINST THE TEMPLATE, ON EVERY HOST — not only this host's
		// own. Rows measured elsewhere are PRESERVED by the generator rather
		// than recomputed, which is what lets all three platforms be measured
		// at once; it is also the one thing that can go stale, because the
		// staleness check in TestRegistryVectorsFileIsCurrent compares a
		// preserved row to itself. Checking all six here means a template
		// change that contradicts another platform's recorded measurement reds
		// on the next run anywhere, instead of waiting for somebody to have
		// that platform again.
		want := standInAnswers(row.Family, row.RequiresOS, row.OnGOOS)
		if want.ApplyError != row.ApplyError || want.RevertError != row.RevertError ||
			want.Verdict != row.Verdict || want.LocateWire != row.LocateWire ||
			want.ScanReply != row.ScanReply {
			t.Errorf("the template and the recorded row for %s on %s disagree:\n  template %+v\n"+
				"  recorded %+v\nso the rows for the other platforms describe something the "+
				"live stand-ins do not do", row.Family, row.OnGOOS, want, row)
		}
		if row.OnGOOS != runtime.GOOS {
			continue
		}
		if row.Derived {
			t.Errorf("the row for %s on %s is marked derived, but this is the host — it must "+
				"be measured", row.Family, runtime.GOOS)
			continue
		}
		checked++
	}
	if checked == 0 {
		t.Fatalf("no measured stand-in row for %s, so the derivation is unvalidated on this "+
			"host", runtime.GOOS)
	}
}

// The byte-identity guard for this file's Rust copy lives in ONE table now,
// docs/vectorcopies_test.go, together with the twenty-nine others and a check
// that the table names every vectors file the crate carries. Twenty-nine
// hand-written copies of this guard could not notice the thirtieth file, which
// is how persist-facts-vectors.json went unguarded.

// familyKeys is every family key the source registers, sorted and deduplicated.
//
// SORTED SO THE ANSWER IS A PROPERTY OF THE SOURCE and not of the order the
// files were walked in — the same reason measuredPlatforms sorts.
func familyKeys(registrars []registrarVec) []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range registrars {
		if seen[r.Key] {
			continue
		}
		seen[r.Key] = true
		out = append(out, r.Key)
	}
	sort.Strings(out)
	return out
}
