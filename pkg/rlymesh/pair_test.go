// This file carries no build tag, and that is what makes it a guard rather
// than a convention: it reads SOURCE, so it measures both halves of the
// package in whichever build configuration it is run from. The relayalt files
// and their !relayalt counterparts must export the same surface, methods and
// exported struct fields included.
//
// WHY THE SURFACES HAVE TO BE EQUAL, and not merely tidy. The tag is a seam
// cut through one package, and a name that exists on only one side of it
// compiles in only one build configuration. Today pkg/node — which is
// untagged and has to compile either way — names Register, Multiaddr, Mesh and
// (*Mesh).Addr, so only those four would break immediately; the rest would
// break on whatever day a caller reached for them, in that caller's package,
// with nothing here to say why. An equal surface means the untagged build
// compiles for every caller the tagged build admits, and this test fails HERE,
// in the package that moved, the moment the tagged half grows or changes an
// exported name.
//
// This is the fourth copy of the helpers below; pkg/yggmesh/pair_test.go and
// pkg/transport/pair_test.go hold the first two, for the sibling overlay
// transport, and pkg/rlysig/pair_test.go the third. The duplication is
// deliberate rather than unnoticed: a shared helper would have to be a
// non-test package, which would enter this package's TEST CONE, and
// deps_test.go pins that cone as an EXACT set because this package must stay a
// dependency leaf. Twenty lines of copy is cheaper than a hole in that rule.

package rlymesh

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

const (
	onTag  = "//go:build relayalt"
	offTag = "//go:build !relayalt"
)

// typeList renders the types of a parameter list, without the names: the stub
// may leave them out.
func typeList(render func(ast.Node) string, fl *ast.FieldList) string {
	if fl == nil {
		return ""
	}
	var ts []string
	for _, f := range fl.List {
		n := len(f.Names)
		if n == 0 {
			n = 1
		}
		for i := 0; i < n; i++ {
			ts = append(ts, render(f.Type))
		}
	}
	return strings.Join(ts, ", ")
}

// exportedSurface maps a declaration key to its rendered signature. A struct
// shows its EXPORTED FIELDS ONLY: the real Mesh holds an allocator and a
// private key, the stub holds nothing, and no caller can see either — whereas
// Config's fields are the whole of what a caller sets, so those are compared.
//
// A value spec contributes its name and its token, not its value. That is the
// one place the two halves are allowed to differ, and it is load-bearing here:
// DefaultRelayHost's value is the relay hostname, which is the single strongest
// detection signal this transport produces and the reason the tag exists at
// all. The untagged half declares the NAME so that callers compile, and
// deliberately not the value. TestTheUntaggedHalfCarriesNoRelayAPIString is
// what keeps that from being reversed by someone tidying up.
func exportedSurface(t *testing.T, files []string) map[string]string {
	t.Helper()
	out := map[string]string{}
	fset := token.NewFileSet()
	render := func(n ast.Node) string {
		var b bytes.Buffer
		if err := printer.Fprint(&b, fset, n); err != nil {
			t.Fatal(err)
		}
		return strings.Join(strings.Fields(b.String()), " ")
	}
	for _, f := range files {
		file, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", f, err)
		}
		for _, d := range file.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				if !d.Name.IsExported() {
					continue
				}
				key := "func " + d.Name.Name
				if d.Recv != nil {
					recv := render(d.Recv.List[0].Type)
					if !ast.IsExported(strings.TrimLeft(recv, "*")) {
						continue
					}
					key = "func (" + recv + ") " + d.Name.Name
				}
				out[key] = "(" + typeList(render, d.Type.Params) + ") (" + typeList(render, d.Type.Results) + ")"
			case *ast.GenDecl:
				for _, s := range d.Specs {
					switch s := s.(type) {
					case *ast.TypeSpec:
						if !s.Name.IsExported() {
							continue
						}
						sig := render(s.Type)
						if st, ok := s.Type.(*ast.StructType); ok {
							var fields []string
							for _, fl := range st.Fields.List {
								for _, n := range fl.Names {
									if n.IsExported() {
										fields = append(fields, n.Name+" "+render(fl.Type))
									}
								}
							}
							sig = "struct{" + strings.Join(fields, "; ") + "}"
						}
						out["type "+s.Name.Name] = sig
					case *ast.ValueSpec:
						for _, n := range s.Names {
							if n.IsExported() {
								out[d.Tok.String()+" "+n.Name] = ""
							}
						}
					}
				}
			}
		}
	}
	return out
}

// nonTestFiles lists the package's non-test .go files — the set halves has to
// account for. It is a function of its own so that the glob and the
// accounting below cannot drift apart.
func nonTestFiles(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, f := range files {
		if !strings.HasSuffix(f, "_test.go") {
			out = append(out, f)
		}
	}
	return out
}

// halves sorts the package's non-test files by their build constraint, read at
// BYTE 0 of the source. Files with NEITHER constraint — errors.go, which holds
// the two sentinels both builds need — belong to both halves and so to neither
// list.
//
// Reading byte 0 is a deliberately crude test, and it is crude in a direction
// that matters: Go permits comments BEFORE a //go:build line, so a file written
// that way is constrained for the compiler and unclassified here.
// TestEveryNonTestFileIsInAHalfOrNamedExempt is what keeps that from being
// silent; see halvesExempt for why an unclassified file is a hole rather than
// an inconvenience.
func halves(t *testing.T) (on, off []string) {
	t.Helper()
	for _, f := range nonTestFiles(t) {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case strings.HasPrefix(string(src), onTag):
			on = append(on, f)
		case strings.HasPrefix(string(src), offTag):
			off = append(off, f)
		}
	}
	return on, off
}

// halvesExempt names, with its reason, every non-test file of this package that
// belongs to NEITHER half.
//
// WHY AN UNCLASSIFIED FILE IS A HOLE. halves classifies by the build constraint
// at byte 0, so a file whose constraint is preceded by a doc paragraph — legal
// Go, and the shape this very file and deps_test.go are written in — is in
// neither list. Every test here then measures it against nothing: its whole
// exported surface escapes TestRlyMeshHalvesArePaired, its constants escape
// TestTheSharedConstantValuesAgree, and its literals escape
// TestTheUntaggedHalfCarriesNoRelayAPIString, with no failure for anyone to
// read. That is precisely the drift this file exists to stop, arriving through
// the mechanism meant to stop it. So an unclassified file is an error unless it
// is named here with a reason.
//
// The check runs in both directions, like valueMayDiffer: an entry for a file
// that is classified after all, or that no longer exists, is also an error.
var halvesExempt = map[string]string{
	"errors.go": "carries NO build constraint on purpose, which is its whole reason for being a file: ErrNotCompiled and the untagged build's package comment belong to BOTH halves, so the file is in both and in neither list. errors_test.go names the sentinels directly instead, and is untagged for the same reason.",
}

func TestEveryNonTestFileIsInAHalfOrNamedExempt(t *testing.T) {
	files := nonTestFiles(t)
	if len(files) == 0 {
		t.Fatalf("no non-test .go file found here; this guard would pass by having nothing to classify")
	}
	on, off := halves(t)
	constraint := map[string]string{}
	for _, f := range on {
		constraint[f] = onTag
	}
	for _, f := range off {
		constraint[f] = offTag
	}

	present := map[string]bool{}
	for _, f := range files {
		present[f] = true
		if constraint[f] != "" {
			continue
		}
		why, listed := halvesExempt[f]
		switch {
		case !listed:
			t.Errorf("%s is in neither half and is not named in halvesExempt, so its exported surface is measured by nothing. Either put its build constraint on the FIRST line of the file — halves reads byte 0, and a comment above the constraint hides the file from every guard here — or add it to halvesExempt with the reason it needs no counterpart.", f)
		case why == "":
			t.Errorf("halvesExempt names %s with an empty reason; the exemption has to say why that file needs no counterpart, or the next reader cannot tell a decision from an oversight", f)
		}
	}
	for f, why := range halvesExempt {
		switch {
		case !present[f]:
			t.Errorf("halvesExempt names %s (%s), which is no longer a non-test file of this package. Remove the entry.", f, why)
		case constraint[f] != "":
			t.Errorf("halvesExempt names %s (%s), but it now carries %q and is measured as part of a half. Remove the entry.", f, why, constraint[f])
		}
	}
}

func TestRlyMeshHalvesArePaired(t *testing.T) {
	on, off := halves(t)
	if len(on) == 0 || len(off) == 0 {
		t.Fatalf("need files under both %q and %q, found %v and %v", onTag, offTag, on, off)
	}
	onSurf, offSurf := exportedSurface(t, on), exportedSurface(t, off)

	var keys []string
	for k := range onSurf {
		keys = append(keys, k)
	}
	for k := range offSurf {
		if _, ok := onSurf[k]; !ok {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		a, inOn := onSurf[k]
		b, inOff := offSurf[k]
		switch {
		case !inOff:
			t.Errorf("%s is exported by %v but has no counterpart in %v: a build without relayalt would not compile for a caller that named it", k, on, off)
		case !inOn:
			t.Errorf("%s is exported by %v but not by %v", k, off, on)
		case a != b:
			t.Errorf("%s differs between the halves:\n  relayalt:  %s\n  !relayalt: %s", k, a, b)
		}
	}
}

// constValues maps an exported const or var name to its rendered VALUE
// expression, which is the one thing exportedSurface deliberately does not
// compare. Names alone are not enough: a stub that declared ProtocolCode as a
// different number, or LabelLen as a different length, would satisfy parity
// and still give a caller a different answer in each build.
func constValues(t *testing.T, files []string) map[string]string {
	t.Helper()
	out := map[string]string{}
	fset := token.NewFileSet()
	for _, f := range files {
		file, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", f, err)
		}
		for _, d := range file.Decls {
			gd, ok := d.(*ast.GenDecl)
			if !ok || (gd.Tok != token.CONST && gd.Tok != token.VAR) {
				continue
			}
			for _, s := range gd.Specs {
				vs, ok := s.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for i, n := range vs.Names {
					if !n.IsExported() {
						continue
					}
					v := ""
					if i < len(vs.Values) {
						var b bytes.Buffer
						if err := printer.Fprint(&b, fset, vs.Values[i]); err != nil {
							t.Fatal(err)
						}
						v = strings.Join(strings.Fields(b.String()), " ")
					}
					out[gd.Tok.String()+" "+n.Name] = v
				}
			}
		}
	}
	return out
}

// valueMayDiffer records, with its reason, every declaration whose value is
// deliberately NOT the same in both halves. It is an allowlist and not a
// skip-list: a name that is not here must agree, and adding one has to be
// written down next to the reason it is allowed.
var valueMayDiffer = map[string]string{
	"const DefaultRelayHost": "the tagged value is the relay hostname, which is the detection signal the relayalt tag exists to withhold from an untagged build; see alloc_off.go",
}

func TestTheSharedConstantValuesAgree(t *testing.T) {
	on, off := halves(t)
	onVals, offVals := constValues(t, on), constValues(t, off)

	var keys []string
	for k := range onVals {
		if _, ok := offVals[k]; ok {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	if len(keys) == 0 {
		t.Fatalf("no exported const or var is declared by both halves; this guard would pass by having nothing to compare (on=%v off=%v)", on, off)
	}
	for _, k := range keys {
		why, allowed := valueMayDiffer[k]
		switch {
		case onVals[k] == offVals[k] && allowed:
			t.Errorf("%s is listed as deliberately differing (%s) but the two halves now agree: %s. Remove the entry, or restore the difference.", k, why, onVals[k])
		case onVals[k] != offVals[k] && !allowed:
			t.Errorf("%s has a different value in each half:\n  relayalt:  %s\n  !relayalt: %s\nA caller reading it gets a different answer per build. If the difference is deliberate, add it to valueMayDiffer with the reason.", k, onVals[k], offVals[k])
		}
	}
}

// relayAPIStrings are the literals the relayalt tag exists to keep out of an
// untagged build: the relay hostname this package allocates on, and the three
// credential-endpoint strings pkg/rlycreds uses to reach for an anonymous TURN
// credential. Together they are the strongest YARA material the technique
// produces, and the whole justification for the tag — which is about the string
// table and not about binary size, since the pion stack is linked either way.
//
// The bare word "teams" is NOT on the list, deliberately: it is present
// tree-wide for long-shipped features that have nothing to do with this
// transport, so including it would make the guard fire on unrelated code.
var relayAPIStrings = []string{
	"worldaz.relay.teams.microsoft.com",
	"teams.microsoft.com",
	"/api/authsvc/v1.0/authz/visitor",
	"/trap-exp/tokens",
}

// WHAT THIS DOES AND DOES NOT PROVE — read this before relying on it.
//
// It proves one narrow thing: the !relayalt FILES OF THIS PACKAGE declare none
// of the four literals above. That hazard is created by the task that wrote
// those files. Parity asks for a stub named DefaultRelayHost, and the obvious,
// wrong way to write one is to copy the tagged declaration whole — which would
// put the relay hostname into every untagged binary and quietly spend the only
// thing the build tag buys.
//
// It is NOT the artefact gate, and it is not a substitute for one. It reads
// source in one directory; the real requirement is about the BUILT ARTEFACT'S
// STRING TABLE, which no source grep can see — a literal could reach an
// untagged binary from any other untagged package, or be assembled at runtime
// from pieces none of which match. A separate task owns the gate that builds a
// binary and reads its strings. This is the cheap check at the place the
// hazard was introduced.
func TestTheUntaggedHalfCarriesNoRelayAPIString(t *testing.T) {
	_, off := halves(t)
	if len(off) == 0 {
		t.Fatalf("no %q files found; this guard would pass by having nothing to read", offTag)
	}
	for _, f := range off {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, bad := range relayAPIStrings {
			if strings.Contains(string(src), bad) {
				t.Errorf("%s contains %q. The untagged build must not carry it: that string is what the relayalt tag exists to withhold. Parity needs the NAME of a declaration, never its value — see exportedSurface's doc.", f, bad)
			}
		}
	}
}
