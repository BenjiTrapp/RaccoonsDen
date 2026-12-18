package transport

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

// The meshalt files and their !meshalt counterparts must export the same
// surface, methods included (the shape of pkg/yggmesh's
// TestMeshHalvesArePaired). pkg/node names the constructor unconditionally, so
// a name in one half only compiles in one build configuration; and libp2p.Transport
// requires *YggTransport to be a transport.Transport, so a method missing from
// the stub fails libp2p.New with an fx error instead of ErrNotCompiled.
//
// It reads source, so it runs the same in both tag states.

const (
	onTag  = "//go:build meshalt"
	offTag = "//go:build !meshalt"
)

// typeList renders the types of a parameter list, without the names: the
// stub may leave them out.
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
// shows its exported fields only: the real YggTransport holds a mesh and an
// upgrader, the stub holds nothing, and callers can see neither.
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

// nonTestFiles lists the package's non-test .go files — the set the two pairs
// below have to account for between them. It is a function of its own so that
// the glob and the accounting cannot drift apart.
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
// BYTE 0 of the source. The constraints are parameters because this package now
// holds TWO tagged pairs — ygg.go/ygg_off.go under meshalt and rly.go/rly_off.go
// under relayalt, see rly_pair_test.go — and each pair has to be measured
// against its own tag. Files under neither constraint, and files under the
// OTHER pair's, land in neither list.
//
// Reading byte 0 is a deliberately crude test, and it is crude in a direction
// that matters: Go permits comments BEFORE a //go:build line, so a file written
// that way is constrained for the compiler and unclassified here.
// TestEveryNonTestFileIsInAPairOrNamedExempt is what keeps that from being
// silent, and it is the one test here that reads BOTH pairs, so that the other
// pair's half never counts as unclassified. See halvesExempt.
func halves(t *testing.T, onConstraint, offConstraint string) (on, off []string) {
	t.Helper()
	for _, f := range nonTestFiles(t) {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case strings.HasPrefix(string(src), onConstraint):
			on = append(on, f)
		case strings.HasPrefix(string(src), offConstraint):
			off = append(off, f)
		}
	}
	return on, off
}

// halvesExempt names, with its reason, every non-test file of this package that
// belongs to NEITHER tagged pair. A file in one pair is not exempt from the
// other: the test below classifies against both pairs before consulting this
// list, so ygg.go is accounted for while TestRlyHalvesArePaired is running and
// rly_off.go while TestYggHalvesArePaired is.
//
// WHY AN UNCLASSIFIED FILE IS A HOLE. halves classifies by the build constraint
// at byte 0, so a file whose constraint is preceded by a doc paragraph — legal
// Go, and the shape rly_pair_test.go is written in — is in neither pair's
// lists. Both parity tests then measure it against nothing: its whole exported
// surface escapes them with no failure for anyone to read, which is precisely
// the drift they exist to stop, arriving through the mechanism meant to stop
// it. So an unclassified file is an error unless it is named here with a
// reason, and the check runs in both directions — an entry for a file that is
// in a pair after all, or that no longer exists, is also an error.
var halvesExempt = map[string]string{
	"transport.go":  "untagged: UTLSTransport, a THIRD libp2p transport that is in every build because nothing about it is behind a tag — pkg/node names its constructor unconditionally. It is not a half of anything: neither tagged pair reaches into it, and it has no stub because it needs none.",
	"uroundtrip.go": "untagged: UTLSRoundTripper, which pkg/lots and pkg/polling use with neither transport tag set, and pkg/rlycreds with the relay tag set. In every build for that reason, not on one side of a seam.",
	"utls.go":       "untagged: the uTLS ClientHello table and TLS wrapper the round-tripper above is built on. Same reason.",
}

func TestEveryNonTestFileIsInAPairOrNamedExempt(t *testing.T) {
	files := nonTestFiles(t)
	if len(files) == 0 {
		t.Fatalf("no non-test .go file found here; this guard would pass by having nothing to classify")
	}
	constraint := map[string]string{}
	for _, pair := range [][2]string{{onTag, offTag}, {rlyOnTag, rlyOffTag}} {
		on, off := halves(t, pair[0], pair[1])
		if len(on) == 0 || len(off) == 0 {
			t.Fatalf("pair %q/%q has an empty side (%v and %v); a renamed tag or a deleted half shows up here as unclassified FILES, and the tempting fix — exempting them — would hide them from parity for good. Fix the pair, not halvesExempt.", pair[0], pair[1], on, off)
		}
		for _, f := range on {
			constraint[f] = pair[0]
		}
		for _, f := range off {
			constraint[f] = pair[1]
		}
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
			t.Errorf("%s is in neither tagged pair and is not named in halvesExempt, so its exported surface is measured by nothing. Either put its build constraint on the FIRST line of the file — halves reads byte 0, and a comment above the constraint hides the file from both parity tests — or add it to halvesExempt with the reason it needs no counterpart.", f)
		case why == "":
			t.Errorf("halvesExempt names %s with an empty reason; the exemption has to say why that file needs no counterpart, or the next reader cannot tell a decision from an oversight", f)
		}
	}
	for f, why := range halvesExempt {
		switch {
		case !present[f]:
			t.Errorf("halvesExempt names %s (%s), which is no longer a non-test file of this package. Remove the entry.", f, why)
		case constraint[f] != "":
			t.Errorf("halvesExempt names %s (%s), but it now carries %q and is measured as part of a pair. Remove the entry.", f, why, constraint[f])
		}
	}
}

func TestYggHalvesArePaired(t *testing.T) {
	on, off := halves(t, onTag, offTag)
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
			t.Errorf("%s is exported by %v but has no counterpart in %v: a build without meshalt would not compile", k, on, off)
		case !inOn:
			t.Errorf("%s is exported by %v but not by %v", k, off, on)
		case a != b:
			t.Errorf("%s differs between the halves:\n  meshalt:  %s\n  !meshalt: %s", k, a, b)
		}
	}
}
