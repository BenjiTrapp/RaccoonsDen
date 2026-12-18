package main

import (
	"fmt"
	"go/ast"
	"go/types"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"golang.org/x/tools/go/packages"
)

// THE GATE: nothing reaches a ride session's browser or profile except through
// (*riderSession).Browser(), which refuses a session whose traffic leaves from
// the operator's own address or whose egress was never measured.
//
// It is enforced on RESOLVED TYPES, not on names. Every earlier version matched
// identifiers (files that mention riderSession, selectors called Client) and
// every round of review found a different way past it: a type alias, a helper
// declared in another file, a constructor's return value. A selector is checked
// by asking go/types which field it resolves to; the field is compared by
// identity with riderSession's own Client / ProfileDir, so an alias, an
// embedding, a value that arrived from any function, and a parameter all end at
// the same field, and an unrelated struct that happens to have a Client field
// is a different field and is left alone.
//
// What this does not see: reflection and unsafe, files excluded by build tags
// (it loads the default tag set, so nosqlite and windows-only files are not
// checked), a read from a function inside the allowed set that is itself
// wrong, and a hand-written copy struct converted by pointer: declare
// `type rrCopy struct{...}` with riderSession's fields spelled out again, and
// `(*rrCopy)(s).Client` reads the real session's browser through a field go/types
// treats as rrCopy's own, with no unsafe and no reflection. That one is left
// open on purpose: it takes deliberate effort to write, and it stops compiling
// the moment riderSession gains, loses or reorders a field, so it cannot drift
// in by accident. The near-miss `type T riderSession; (*T)(s).Client` IS
// caught, because a defined type shares riderSession's underlying struct and
// therefore the very same field objects; only re-declaring the fields escapes. The cost is that the test needs `go list` and the type-checked package
// (a few seconds, and the toolchain at test time).

// riderGateAllowed are the only functions that may touch a session's Client or
// ProfileDir: the two that build and tear a session down, and the accessor.
var riderGateAllowed = map[string]bool{
	"riderStartWith":          true,
	"riderEnd":                true,
	"(*riderSession).Browser": true,
}

var riderGatedFields = map[string]bool{"Client": true, "ProfileDir": true}

// riderGateScan returns one description per access to riderSession.Client or
// .ProfileDir outside the allowed functions, and the number of accesses the
// allowed functions made (so a scan that resolves nothing is detectable).
func riderGateScan(pkg *packages.Package) (violations []string, allowedReads int, err error) {
	obj := pkg.Types.Scope().Lookup("riderSession")
	if obj == nil {
		return nil, 0, fmt.Errorf("package %s has no riderSession type; the gate has nothing to guard", pkg.PkgPath)
	}
	st, ok := obj.Type().Underlying().(*types.Struct)
	if !ok {
		return nil, 0, fmt.Errorf("riderSession is not a struct")
	}
	gated := map[types.Object]string{}
	for i := 0; i < st.NumFields(); i++ {
		if f := st.Field(i); riderGatedFields[f.Name()] {
			gated[f] = f.Name()
		}
	}
	if len(gated) != len(riderGatedFields) {
		return nil, 0, fmt.Errorf("riderSession no longer has both Client and ProfileDir; update the gate")
	}

	for _, file := range pkg.Syntax {
		if strings.HasSuffix(pkg.Fset.Position(file.Pos()).Filename, "_test.go") {
			continue
		}
		for _, d := range file.Decls {
			name := "package-level declaration"
			if fd, ok := d.(*ast.FuncDecl); ok {
				name = riderFuncName(fd)
			}
			ast.Inspect(d, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				s := pkg.TypesInfo.Selections[sel]
				if s == nil {
					return true
				}
				field, isGated := gated[s.Obj()]
				if !isGated {
					return true
				}
				if riderGateAllowed[name] {
					allowedReads++
					return true
				}
				violations = append(violations, fmt.Sprintf("%s: %s reads riderSession.%s",
					pkg.Fset.Position(sel.Pos()), name, field))
				return true
			})
		}
	}
	sort.Strings(violations)
	return violations, allowedReads, nil
}

func riderFuncName(fd *ast.FuncDecl) string {
	name := fd.Name.Name
	if fd.Recv != nil && len(fd.Recv.List) == 1 {
		switch rt := fd.Recv.List[0].Type.(type) {
		case *ast.StarExpr:
			if id, ok := rt.X.(*ast.Ident); ok {
				return "(*" + id.Name + ")." + name
			}
		case *ast.Ident:
			return "(" + rt.Name + ")." + name
		}
	}
	return name
}

// riderLoadController type-checks package main in the current directory. The
// *.go files in probeDir (a directory the test created and t.TempDir removes)
// are supplied as an overlay, so they are compiled as part of the
// package without ever being written into the source tree: a probe file left
// behind by a crashed test would break the build of every later run.
func riderLoadController(t *testing.T, probeDir string) *packages.Package {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	overlay := map[string][]byte{}
	if probeDir != "" {
		files, err := filepath.Glob(filepath.Join(probeDir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range files {
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			overlay[filepath.Join(dir, filepath.Base(p))] = b
		}
	}
	cfg := &packages.Config{
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedSyntax |
			packages.NeedTypes | packages.NeedTypesInfo | packages.NeedImports,
		Dir:     dir,
		Overlay: overlay,
	}
	pkgs, err := packages.Load(cfg, ".")
	if err != nil {
		t.Fatalf("load the controller package: %v", err)
	}
	if len(pkgs) != 1 {
		t.Fatalf("loaded %d packages for ., want 1", len(pkgs))
	}
	for _, e := range pkgs[0].Errors {
		t.Errorf("the controller package does not type-check (so the gate cannot be trusted): %v", e)
	}
	if t.Failed() {
		t.FailNow()
	}
	return pkgs[0]
}

func TestNothingReachesTheRideBrowserExceptThroughTheLeakGate(t *testing.T) {
	violations, allowed, err := riderGateScan(riderLoadController(t, ""))
	if err != nil {
		t.Fatal(err)
	}
	if allowed == 0 {
		t.Error("the scan resolved no access to riderSession.Client in the allowed functions; " +
			"it is not looking at the code it thinks it is")
	}
	for _, v := range violations {
		t.Errorf("%s\n\tA ride session's browser (.Client) and profile (.ProfileDir) are reachable only "+
			"through (*riderSession).Browser(), which refuses a session whose traffic leaves from the "+
			"operator's own address or whose egress was never measured. Call s.Browser() and use the "+
			"client it returns; do not read the field.", v)
	}
}

// The probes are real Go files type-checked inside package main. Each one is a
// way of reaching a session that an earlier, name-based gate walked past, and
// each must be reported against its own function.
func TestTheGateCatchesEveryWayOfReachingASession(t *testing.T) {
	dir := t.TempDir()
	probes := map[string]string{
		"zz_probe_ctor.go": `package main

func probeFromConstructor() {
	s, _ := riderStartWith(Egress{}, riderDeps{})
	_ = s.Client
}
`,
		"zz_probe_alias.go": `package main

type probeAlias = riderSession

func probeThroughAlias(a *probeAlias) { _ = a.ProfileDir }
`,
		"zz_probe_param.go": `package main

func probeFromParameter(s *riderSession) { _ = s.Client }
`,
		"zz_probe_helper_decl.go": `package main

func probeHelper() *riderSession { s, _ := riderLookup("x"); return s }
`,
		"zz_probe_helper_use.go": `package main

func probeFromHelperInAnotherFile() { _ = probeHelper().Client }
`,
		"zz_probe_embed.go": `package main

type probeEmbeds struct{ *riderSession }

func probeThroughEmbedding(p probeEmbeds) { _ = p.Client }
`,
		"zz_probe_unrelated.go": `package main

import "net/http"

type probeUnrelated struct {
	Client     int
	ProfileDir string
}

func probeUnrelatedType(u probeUnrelated, h *http.Client) {
	_ = u.Client
	_ = u.ProfileDir
	_ = h.Timeout
}
`,
		"zz_probe_held.go": `package main

type probeHolder struct{ sess *riderSession }

func probeThroughHeldField(h probeHolder) { _ = h.sess.Client }
`,
		"zz_probe_map.go": `package main

func probeFromMapValue() { _ = riderSessions["x"].Client }
`,
		"zz_probe_closure.go": `package main

func probeInLocalClosure(s *riderSession) {
	f := func() { _ = s.ProfileDir }
	f()
}
`,
		"zz_probe_pkgvar.go": `package main

var probePkgFunc = func(s *riderSession) { _ = s.Client }
`,
		"zz_probe_method.go": `package main

type probeOwner struct{ s *riderSession }

func (o *probeOwner) probeMethodOnOtherType() {
	s := o.s
	_ = s.Client
}
`,
		"zz_probe_lookalike.go": `package main

type probeLookalike struct {
	Client     *riderSession
	ProfileDir string
}

func probeLookalikeType(l probeLookalike) {
	_ = l.Client
	_ = l.ProfileDir
}
`,
	}
	for name, src := range probes {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	violations, _, err := riderGateScan(riderLoadController(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(violations, "\n")
	caught := map[string]string{
		"a session obtained from the constructor":        "zz_probe_ctor.go",
		"a session reached through a type alias":         "zz_probe_alias.go",
		"a session passed as a parameter":                "zz_probe_param.go",
		"a session returned by a helper in another file": "zz_probe_helper_use.go",
		"a session reached through an embedding struct":  "zz_probe_embed.go",
		"a session held in another struct's field":       "zz_probe_held.go",
		"a session read inline from the sessions map":    "zz_probe_map.go",
		"a read inside a closure held in a local":        "zz_probe_closure.go",
		"a read inside a package-level func value":       "zz_probe_pkgvar.go",
		"a read in a method on a type holding a session": "zz_probe_method.go",
	}
	funcOf := map[string]string{
		"zz_probe_ctor.go":       "probeFromConstructor",
		"zz_probe_alias.go":      "probeThroughAlias",
		"zz_probe_param.go":      "probeFromParameter",
		"zz_probe_helper_use.go": "probeFromHelperInAnotherFile",
		"zz_probe_embed.go":      "probeThroughEmbedding",
		"zz_probe_held.go":       "probeThroughHeldField",
		"zz_probe_map.go":        "probeFromMapValue",
		"zz_probe_closure.go":    "probeInLocalClosure",
		// A package-level var has no enclosing function, so the gate reports it
		// under this label; matching the label plus the file pins it.
		"zz_probe_pkgvar.go": "package-level declaration",
		"zz_probe_method.go": "(*probeOwner).probeMethodOnOtherType",
	}
	for what, file := range caught {
		found := false
		for _, v := range violations {
			if strings.Contains(v, file) && strings.Contains(v, funcOf[file]) {
				found = true
			}
		}
		if !found {
			t.Errorf("the gate missed %s (%s in %s). Violations reported:\n%s", what, funcOf[file], file, all)
		}
	}
	if strings.Contains(all, "zz_probe_unrelated.go") || strings.Contains(all, "probeUnrelatedType") ||
		strings.Contains(all, "zz_probe_lookalike.go") || strings.Contains(all, "probeLookalikeType") {
		t.Errorf("the gate fired on an unrelated type's Client/ProfileDir field; a gate that blocks "+
			"unrelated code gets deleted:\n%s", all)
	}
	if strings.Contains(all, "probeHelper:") {
		t.Errorf("the helper that only returns a session was flagged though it reads no gated field:\n%s", all)
	}
}
