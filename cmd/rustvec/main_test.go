package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The vectors file is read by core-rs/tests/golden.rs. Both implementations are
// checked against the FILE, never against each other, so this test is what keeps
// the file honest: it fails when pkg/keyderiv or pkg/node change in a way the
// committed file does not reflect.
//
// Regenerate with: go test ./cmd/rustvec/ -run TestVectorsFileIsCurrent -update

var update = flag.Bool("update", false, "rewrite core-rs/testdata/keyderiv-vectors.json from this implementation")

var vectorsPath = filepath.Join("..", "..", "core-rs", "testdata", "keyderiv-vectors.json")

func TestVectorsFileIsCurrent(t *testing.T) {
	want, err := render()
	if err != nil {
		t.Fatalf("encoding the vectors: %v", err)
	}
	if *update {
		if err := os.MkdirAll(filepath.Dir(vectorsPath), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(vectorsPath, want, 0o644); err != nil {
			t.Fatalf("writing the vectors: %v", err)
		}
		return
	}
	got, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v — regenerate with: go test ./cmd/rustvec/ -run TestVectorsFileIsCurrent -update", vectorsPath, err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s is stale: it no longer matches what pkg/keyderiv and pkg/node emit, so the Rust core "+
			"is being checked against keys the Go peers no longer derive and a green core-rs test proves nothing. "+
			"If the schedule changed on purpose this is a protocol break for every deployed peer; if not, fix the schedule. "+
			"Regenerate (Go only) with: go test ./cmd/rustvec/ -run TestVectorsFileIsCurrent -update", vectorsPath)
	}
}

// TestEmissionHasTheShapeTheRustSideAsserts keeps the emitter itself from
// shrinking. Regenerating after an edit that dropped a PSK would make the stale
// check pass on a file with fewer vectors, and the Rust test would then be
// checking less while staying green.
func TestEmissionHasTheShapeTheRustSideAsserts(t *testing.T) {
	var v vectorFile
	b, err := render()
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.PSKs) != 5 || len(v.Labels) != 19 || len(v.Keys) != 95 {
		t.Errorf("emitted %d PSKs x %d labels = %d keys, want 5 x 19 = 95: the Rust golden test asserts these counts, "+
			"and a smaller file means key purposes or PSK edge cases are no longer checked", len(v.PSKs), len(v.Labels), len(v.Keys))
	}
	seen := map[string]bool{}
	for _, k := range v.Keys {
		if seen[k.Key32] {
			t.Errorf("two (psk,label) pairs share key %s: the vectors cannot tell a wrong label from a right one", k.Key32)
		}
		seen[k.Key32] = true
	}

	// The load-bearing quirk, asserted on the emitted data itself: one topic per
	// non-empty PSK regardless of label, and the label returned verbatim for "".
	byPSK := map[string]map[string]bool{}
	for _, tv := range v.Topics {
		if tv.PSK == "" {
			if tv.Want != tv.Label {
				t.Errorf("empty PSK: DeriveTopic(%q) = %q, want the label back unchanged", tv.Label, tv.Want)
			}
			continue
		}
		if byPSK[tv.PSK] == nil {
			byPSK[tv.PSK] = map[string]bool{}
		}
		byPSK[tv.PSK][tv.Want] = true
	}
	if len(byPSK) != 4 {
		t.Errorf("topics cover %d non-empty PSKs, want 4", len(byPSK))
	}
	for psk, topics := range byPSK {
		if len(topics) != 1 {
			t.Errorf("PSK %q yields %d topics across feed/mesh-alarm/mesh-control, want 1: if DeriveTopic now honours "+
				"its label every Go peer changes topic and the Rust core must change with it", psk, len(topics))
		}
	}
}

// repoRoot is where the tree-wide scan below starts.
var repoRoot = filepath.Join("..", "..")

// scanDeriveProtocolIDCalls parses every non-test Go file under the repo and
// returns the (label, fallback) pair of each node.DeriveProtocolID call site. The
// arguments may be string literals or same-package constants (pkg/engsync passes
// both as constants); anything else cannot be read statically and is an error, so
// a call site that hides its label cannot slip past the guard either.
func scanDeriveProtocolIDCalls(t *testing.T) map[streamLabel][]string {
	t.Helper()
	fset := token.NewFileSet()
	// directory -> package-level string constants/vars declared there
	consts := map[string]map[string]string{}
	type call struct {
		dir  string
		pos  token.Pos
		args []ast.Expr
	}
	var calls []call

	err := filepath.WalkDir(repoRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			// rustvec is skipped because its own call passes loop variables: it is
			// the list under test, not a call site of it.
			case "vendor", "rustvec", "core-rs", "spike-rust-mesh", "node_modules", ".git", ".worktrees", "testdata":
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, perr := parser.ParseFile(fset, path, nil, 0)
		if perr != nil {
			// A file that does not parse (build-tagged generator input, say) cannot
			// hide a call that compiles, so it is not a reason to fail the scan.
			return nil
		}
		dir := filepath.Dir(path)
		if consts[dir] == nil {
			consts[dir] = map[string]string{}
		}
		for _, decl := range f.Decls {
			if gd, ok := decl.(*ast.GenDecl); ok {
				for _, spec := range gd.Specs {
					if vs, ok := spec.(*ast.ValueSpec); ok {
						for i, name := range vs.Names {
							if i < len(vs.Values) {
								if bl, ok := vs.Values[i].(*ast.BasicLit); ok && bl.Kind == token.STRING {
									if s, err := strconv.Unquote(bl.Value); err == nil {
										consts[dir][name.Name] = s
									}
								}
							}
						}
					}
				}
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			ce, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := ce.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "DeriveProtocolID" {
				return true
			}
			if x, ok := sel.X.(*ast.Ident); !ok || x.Name != "node" {
				return true
			}
			calls = append(calls, call{dir: dir, pos: ce.Pos(), args: ce.Args})
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatalf("walking the tree: %v", err)
	}

	resolve := func(c call, e ast.Expr) (string, bool) {
		switch x := e.(type) {
		case *ast.BasicLit:
			s, err := strconv.Unquote(x.Value)
			return s, err == nil
		case *ast.Ident:
			s, ok := consts[c.dir][x.Name]
			return s, ok
		}
		return "", false
	}
	found := map[streamLabel][]string{}
	for _, c := range calls {
		where := fset.Position(c.pos).String()
		if len(c.args) != 3 {
			t.Errorf("%s: DeriveProtocolID call with %d arguments", where, len(c.args))
			continue
		}
		label, ok1 := resolve(c, c.args[1])
		fallback, ok2 := resolve(c, c.args[2])
		if !ok1 || !ok2 {
			t.Errorf("%s: DeriveProtocolID label/fallback is neither a string literal nor a same-package constant, "+
				"so this guard cannot tell what protocol it names; make it one or extend the scan", where)
			continue
		}
		key := streamLabel{Label: label, Fallback: fallback}
		found[key] = append(found[key], where)
	}
	return found
}

// TestStreamLabelsAreEveryCallSiteInTheTree is what keeps the stream-protocol
// vectors honest in the direction no vectors file can: the file proves the Rust
// side matches the labels the emitter LISTS, and says nothing about a label the
// emitter forgot. This test compares that list with the call sites themselves.
func TestStreamLabelsAreEveryCallSiteInTheTree(t *testing.T) {
	found := scanDeriveProtocolIDCalls(t)
	if len(found) < 10 {
		t.Fatalf("the scan found only %d distinct call sites; it is looking in the wrong place, and a scan that finds nothing agrees with any list", len(found))
	}
	listed := map[streamLabel]bool{}
	for _, sl := range streamLabels {
		listed[sl] = true
		if _, ok := found[sl]; !ok {
			t.Errorf("rustvec lists stream label %q (fallback %q) but no DeriveProtocolID call site in the tree uses it: "+
				"the Rust core would register a protocol no Go peer opens, or a fallback that changed", sl.Label, sl.Fallback)
		}
	}
	for sl, where := range found {
		if !listed[sl] {
			t.Errorf("DeriveProtocolID(psk, %q, %q) at %v is missing from rustvec's streamLabels: "+
				"a Rust peer would not register that protocol and the Go feature would find no handler on it",
				sl.Label, sl.Fallback, where)
		}
	}
}

// TestMeshVectorsHaveTheShapeTheRustSideAsserts pins what the Rust mesh test
// leans on in the emitted data itself.
func TestMeshVectorsHaveTheShapeTheRustSideAsserts(t *testing.T) {
	b, err := render()
	if err != nil {
		t.Fatal(err)
	}
	var v vectorFile
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.StreamLabels) != 11 || len(v.Streams) != len(v.PSKs)*11 || len(v.Kad) != len(v.PSKs) {
		t.Errorf("emitted %d stream labels, %d stream vectors, %d kad vectors for %d PSKs; want 11 labels, PSKs x 11 streams, one kad per PSK",
			len(v.StreamLabels), len(v.Streams), len(v.Kad), len(v.PSKs))
	}
	seen := map[string]string{}
	for _, s := range v.Streams {
		if s.PSK == "" {
			if s.Want != s.Fallback {
				t.Errorf("empty PSK: %q derives %q, want its fallback %q", s.Label, s.Want, s.Fallback)
			}
			continue
		}
		if s.Want == s.Fallback {
			t.Errorf("PSK %q label %q returned its fallback: the derivation did not run", s.PSK, s.Label)
		}
		if prev, dup := seen[s.PSK+"\x00"+s.Want]; dup {
			t.Errorf("PSK %q: labels %q and %q derive the same protocol id %q", s.PSK, prev, s.Label, s.Want)
		}
		seen[s.PSK+"\x00"+s.Want] = s.Label
	}
	for _, k := range v.Kad {
		if k.Protocol != "/ipfs"+k.Ext+"/kad/1.0.0" {
			t.Errorf("kad for PSK %q: host advertises %q for extension %q; the Rust side composes /ipfs + ext + /kad/1.0.0", k.PSK, k.Protocol, k.Ext)
		}
	}
}
