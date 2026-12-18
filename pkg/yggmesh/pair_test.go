package yggmesh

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
// surface. pkg/node calls it unconditionally, so a name present in one half
// only compiles in one build configuration, which is the mistake this exists
// to catch (the shape of pkg/command's TestCapabilityGroupsArePaired).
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
// shows its exported fields only: the real Mesh holds a node, the stub holds
// nothing, and callers can see neither.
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

// halves sorts the package's non-test files by their build constraint.
func halves(t *testing.T) (on, off []string) {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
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

func TestMeshHalvesArePaired(t *testing.T) {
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
			t.Errorf("%s is exported by %v but has no counterpart in %v: a build without meshalt would not compile", k, on, off)
		case !inOn:
			t.Errorf("%s is exported by %v but not by %v", k, off, on)
		case a != b:
			t.Errorf("%s differs between the halves:\n  meshalt:  %s\n  !meshalt: %s", k, a, b)
		}
	}
}
