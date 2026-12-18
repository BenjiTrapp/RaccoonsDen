// This file carries no build tag, and that is what makes it a guard rather
// than a convention: it reads SOURCE, so it measures both halves of the
// package in whichever build configuration it is run from. The relayalt files
// and their !relayalt counterpart must export the same surface, methods and
// exported struct fields included.
//
// WHY THIS PACKAGE HAS AN UNTAGGED HALF AT ALL, which is not obvious and is
// the thing to understand before editing either side. pkg/rlycreds and
// pkg/rlyback are behind the same tag and have NO untagged files: untagged,
// they are not packages at all, nothing can import them, and so there is no
// surface for anything to be out of parity with. This package would be in that
// same comfortable position but for one field. pkg/rlymesh's untagged half has
// to declare Config — its own parity requires it — and Config.Signaler has the
// type rlysig.Signaler. So an untagged build must be able to IMPORT this
// package and NAME that interface, which means this package needs a !relayalt
// half, which means that half needs the whole exported surface and this test
// to keep it whole.
//
// That gives the rule a measurable form rather than a taste: a package behind
// this tag needs an untagged half exactly when an untagged-reachable exported
// surface NAMES A TYPE FROM IT. Nothing in pkg/rlymesh's or pkg/transport's
// exported surface names a pkg/rlycreds or pkg/rlyback type — the credential
// fetch returns *rlymesh.Creds and the four backends are passed as the
// interface below — which is why those two stay whole-package tagged.
//
// This is the third copy of the helpers below; pkg/yggmesh/pair_test.go and
// pkg/transport/pair_test.go hold the first two, for the sibling overlay
// transport. The duplication is deliberate rather than unnoticed: a shared
// helper would have to be a non-test package, which would enter this package's
// TEST CONE, and deps_test.go pins that cone as an EXACT set because this
// package must stay a dependency leaf.

package rlysig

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
// shows its exported fields only — Record, Inbox and LastErr have none, and
// their stubs are empty structs for that reason, while Frame's four fields are
// the whole of what a caller reads and so are compared.
//
// An interface, by contrast, is rendered WHOLE, parameter names included. That
// is why the Signaler stub is a verbatim copy of the real declaration: it is
// the one exported name in this package an untagged caller genuinely has to
// be able to name, and a method signature that drifted would be a stub that
// compiled while no real backend satisfied it.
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
// the sentinel both builds need to be able to name — belong to both halves and
// so to neither list.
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
// exported surface escapes TestSignalHalvesArePaired and its constants escape
// TestTheSharedConstantValuesAgree, with no failure for anyone to read. That is
// precisely the drift this file exists to stop, arriving through the mechanism
// meant to stop it. So an unclassified file is an error unless it is named here
// with a reason.
//
// The check runs in both directions, like valueMayDiffer: an entry for a file
// that is classified after all, or that no longer exists, is also an error.
var halvesExempt = map[string]string{
	"errors.go": "carries NO build constraint on purpose, which is its whole reason for being a file rather than four lines of signal_off.go: ErrNotCompiled belongs to BOTH halves — declared in one half only it would be the asymmetry this test refuses — so the file is in both and in neither list. errors_test.go names the sentinel directly instead, and is untagged for the same reason.",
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

// constValues maps an exported const or var name to its rendered VALUE
// expression, which is the one thing exportedSurface deliberately does not
// compare. Names alone are not enough here: MaxSealedLen and MaxAddrLen are
// the arithmetic the single-piece property rests on, and a stub that declared
// a different number would satisfy parity while giving a caller a different
// answer in each build.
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
	"const MaxRecordLen": "the tagged half computes it from an unexported record tag the untagged half has no reason to carry, so the untagged half spells the figure (178) instead of the expression; see signal_off.go",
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

func TestSignalHalvesArePaired(t *testing.T) {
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
