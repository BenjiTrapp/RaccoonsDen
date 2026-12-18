package dllhunt

// Tests for the probe seam presence.go adds: statProbe and writableProbe,
// the two function values hunt_windows.go will call instead of os.Stat and
// the ACL check (acl_windows.go's DirWritableByUnprivileged) directly.
//
// hunt_windows.go is `//go:build windows` and this console is darwin, so
// nothing in it can be run, let alone watched failing, from here. That is
// exactly the problem this seam exists to close: once the Windows call
// sites go through statProbe/writableProbe instead of calling os.Stat and
// the ACL check inline, Tasks 7 and 8's own decision logic can be driven
// from THIS package's tests with a scripted fake — see
// TestProbeSeamCanBeSubstituted below, which is the half that actually
// proves the seam is usable rather than merely present.
//
// NOTHING IN THIS FILE CARRIES A BUILD TAG, and that is deliberate, not an
// oversight: .github/workflows/ci.yml's test-windows job is DEFINED to run
// `go test ./pkg/dllhunt/` on windows-latest, so every test here is written
// to mean the same thing on Windows as it does here. That job has never
// executed — no GitHub Action can run on this repository at present — so it
// is the reviewable METHOD for a Windows run, not a record of one, and
// nothing in this file should be read as covered by it. A first version of
// this file asserted POSIX permission semantics (chmod(0000) ancestor
// locks, os.Geteuid() root-skips, 0755/0777 mode-bit expectations) with no
// build tag at all, and would have failed that leg outright if it ever ran:
// os.Geteuid() returns -1 on Windows so the root-skip never fires,
// os.Chmod there only toggles FILE_ATTRIBUTE_READONLY so traversal
// survives a "locked" directory, and Mkdir's mode argument is ignored
// there entirely. Everything below is written to mean the same thing on
// every platform Go test could run this package on.

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"testing"
)

// TestProbeSeamDefaultsToRealFilesystem pins statProbe's REAL default
// before anything substitutes it: a real temp dir, a file that exists
// (present), one that does not (absent), and a path that cannot be
// resolved at all (unknown). Three states, never two — folding any of
// these into a neighbour is the exact defect this seam exists to avoid.
//
// The "unknown" trigger is a NUL byte embedded in the path, not a
// chmod(0000) ancestor lock. A NUL byte makes path-to-OS-string conversion
// fail with EINVAL before any OS-specific syscall even runs —
// syscall.BytePtrFromString on unix and syscall.UTF16FromString on Windows
// both document refusing it the same way — which makes this trigger both
// root-proof (root traverses a mode-0000 directory regardless of its bits,
// so a permission-based trigger is vacuous there) AND Windows-proof
// (chmod's bits do not block Windows traversal the POSIX way at all),
// unlike the ancestor-lock this test used before review found this
// package's own suite runs on windows-latest in CI.
func TestProbeSeamDefaultsToRealFilesystem(t *testing.T) {
	dir := t.TempDir()

	// ── present ──
	present := filepath.Join(dir, "present.txt")
	if err := os.WriteFile(present, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, err := statProbe(present); got != PresencePresent || err != nil {
		t.Errorf("statProbe(present) = (%q, %v), want (%q, nil)", got, err, PresencePresent)
	}

	// ── absent ──
	absent := filepath.Join(dir, "absent.txt")
	if got, err := statProbe(absent); got != PresenceAbsent || err != nil {
		t.Errorf("statProbe(absent) = (%q, %v), want (%q, nil) — ENOENT is a confirmed negative, "+
			"not a reported error", got, err, PresenceAbsent)
	}

	// ── unknown ──
	nul := present + "\x00trailing"
	got, err := statProbe(nul)
	if got != PresenceUnknown || err == nil {
		t.Errorf("statProbe(NUL-byte path) = (%q, %v), want (%q, a non-nil error)",
			got, err, PresenceUnknown)
	}
	if err != nil && os.IsNotExist(err) {
		t.Errorf("a NUL-byte path's rejection must not read as IsNotExist — that would collapse " +
			"it into PresenceAbsent instead of PresenceUnknown, inventing a free position nobody " +
			"actually confirmed")
	}
}

// TestProbeSeamCanBeSubstituted is what makes Tasks 7 and 8 testable off
// Windows. hunt_windows.go cannot be compiled or run on this console at
// all — it is `//go:build windows` and this is darwin — so nothing calling
// os.Stat or the ACL check directly could ever be driven from here. But if
// those call sites go through statProbe/writableProbe instead, the exact
// same decision logic those two tasks add becomes exercisable from this
// package's own tests with a scripted fake, no real Windows host and no
// filesystem required. This test proves the substitution itself works —
// the mechanism Tasks 7 and 8 lean on — not any particular decision; and
// it proves the RESTORE half too (the outer assertions after the subtest
// returns), because a seam nobody restores leaks a scripted fake into
// every later test in the package.
func TestProbeSeamCanBeSubstituted(t *testing.T) {
	t.Run("ScriptedFakeDrivesBothProbes", func(t *testing.T) {
		origStat, origWritable := statProbe, writableProbe
		t.Cleanup(func() {
			statProbe = origStat
			writableProbe = origWritable
		})

		statScript := []Presence{PresencePresent, PresenceAbsent, PresenceUnknown}
		var statCalls []string
		statProbe = func(path string) (Presence, error) {
			statCalls = append(statCalls, path)
			p := statScript[len(statCalls)-1]
			if p == PresenceUnknown {
				return p, errors.New("scripted: could not stat this path")
			}
			return p, nil
		}

		type writeResult struct {
			w   Writability
			who []string
			ev  []string
		}
		writeScript := []writeResult{
			{WriteYes, []string{"Everyone"}, []string{"scripted: a NULL DACL grants everyone everything"}},
			{WriteNo, nil, []string{"scripted: no unprivileged principal has write rights"}},
			{WriteUnknown, nil, []string{"scripted: the DACL could not be read"}},
		}
		var writeCalls []string
		writableProbe = func(dir string) (Writability, []string, []string) {
			writeCalls = append(writeCalls, dir)
			r := writeScript[len(writeCalls)-1]
			return r.w, r.who, r.ev
		}

		for i, want := range statScript {
			got, err := statProbe(fmt.Sprintf("scripted-path-%d", i))
			if got != want {
				t.Errorf("statProbe call %d = %q, want %q", i, got, want)
			}
			if (want == PresenceUnknown) != (err != nil) {
				t.Errorf("statProbe call %d: err = %v, want non-nil iff %q", i, err, PresenceUnknown)
			}
		}
		for i, want := range writeScript {
			w, who, ev := writableProbe(fmt.Sprintf("scripted-dir-%d", i))
			if w != want.w {
				t.Errorf("writableProbe call %d writability = %q, want %q", i, w, want.w)
			}
			if fmt.Sprint(who) != fmt.Sprint(want.who) {
				t.Errorf("writableProbe call %d who = %v, want %v", i, who, want.who)
			}
			if fmt.Sprint(ev) != fmt.Sprint(want.ev) {
				t.Errorf("writableProbe call %d evidence = %v, want %v", i, ev, want.ev)
			}
		}
		if len(statCalls) != len(statScript) {
			t.Fatalf("statProbe fake was called %d times, want %d — the scripted sequence was "+
				"not fully driven", len(statCalls), len(statScript))
		}
		if len(writeCalls) != len(writeScript) {
			t.Fatalf("writableProbe fake was called %d times, want %d", len(writeCalls), len(writeScript))
		}
	})

	// The subtest above has already returned by here, so its t.Cleanup has
	// already run and restored both probes — checked explicitly rather than
	// trusted, because a forgotten restore would leak a scripted fake into
	// every later test in this package.
	//
	// statProbe's real behaviour is identical on every platform, so it is
	// asserted exactly. writableProbe's real default is platform-split
	// (presence_writable_windows.go / presence_writable_other.go) and this
	// file carries no build tag, so only its SHAPE is checked here — a
	// valid Writability, not a leftover scripted value; the exact
	// off-Windows value is pinned in presence_writable_other_test.go.
	dir := t.TempDir()
	if got, err := statProbe(filepath.Join(dir, "nope")); got != PresenceAbsent || err != nil {
		t.Errorf("statProbe was not restored after substitution: (%q, %v), want (%q, nil)",
			got, err, PresenceAbsent)
	}
	w, _, _ := writableProbe(dir)
	valid := false
	for _, v := range Writabilities() {
		if w == v {
			valid = true
		}
	}
	if !valid {
		t.Errorf("writableProbe after restoration returned %q, which is not a valid Writability "+
			"at all — the seam is not even calling a real implementation", w)
	}
}

// ─────────────────────────────────────────────────────────────────────────────
//  The contract Task 7 (and, for os.Stat, Task 8) must satisfy
// ─────────────────────────────────────────────────────────────────────────────

// findHunterMethod parses hunt_windows.go's own source text — a plain
// syntax parse via go/parser, which needs no build constraint and no
// compiler, so it works from this darwin console even though the file
// itself is `//go:build windows` and cannot be built or run here — and
// returns the *ast.FuncDecl for the named method of *hunter, or nil if no
// such method exists in that file today.
func findHunterMethod(t *testing.T, f *ast.File, name string) *ast.FuncDecl {
	t.Helper()
	for _, decl := range f.Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if !ok || fd.Name.Name != name {
			continue
		}
		if fd.Recv == nil || len(fd.Recv.List) != 1 {
			continue
		}
		star, ok := fd.Recv.List[0].Type.(*ast.StarExpr)
		if !ok {
			continue
		}
		id, ok := star.X.(*ast.Ident)
		if ok && id.Name == "hunter" {
			return fd
		}
	}
	return nil
}

// callsDirectly reports whether node's subtree contains a call expression
// to want, which is either a bare identifier ("DirWritableByUnprivileged",
// a same-package call) or a "pkg.Name" selector ("os.Stat"). node is
// ast.Node — not *ast.FuncDecl specifically — so the SAME check works for
// a function literal's *ast.BlockStmt too (round 3, Review Important 5):
// a package-level `var x = func(...) {...}` declaration has no
// *ast.FuncDecl at all, only a *ast.FuncLit buried inside a *ast.GenDecl,
// and the reviewer's own proof-of-concept used exactly that shape.
//
// ─── WHERE THIS CHECK STOPS, AND THAT IT STOPS ON PURPOSE ───
//
// This is a SYNTACTIC check over the call's `Fun` expression being a
// NAME: a bare identifier, or a selector whose own base is an
// identifier. It answers "is this function, spelled this way, called
// here". It does not resolve what a name refers to, so a call that
// reaches the same function WITHOUT naming it at the call site is
// outside this check by construction:
//
//	probeFuncs[0](p)   // *ast.IndexExpr — a table of funcs
//	seam.look(p)       // a struct FIELD holding a func value
//	alias(p)           // an identifier bound to it elsewhere
//
// THAT IS A DELIBERATE CEILING, NOT AN OVERSIGHT AWAITING A
// TYPE-CHECKER. Earlier rounds of this file described the residual as
// "needs a small type-checker", which framed it as work pending.
// It is not pending: resolving those shapes means following VALUES, not
// reading names — array elements, struct fields, assignments and scope —
// which is a different kind of tool from an AST-shape test, and this
// file is not going to grow one. What a guard built on this function
// can honestly claim is: every form a person writes NATURALLY when they
// mean "call this function" — a func declaration, a method, a
// package-level func var, a local closure, a FuncLit inside a composite
// literal — is caught. The deliberately indirect forms are not.
//
// WHAT COVERS THE INDIRECT FORMS INSTEAD, for the one question where it
// matters (does hunt_windows.go reach the raw probes behind the seam's
// back): TestHuntWindowsFileHasNoUnallowedRawChecks below does not ask
// about calls at all. It asks whether a primitive's NAME IS REFERENCED
// anywhere in a named declaration — as a call, an element of a func
// table, a struct field value, or the right-hand side of an alias —
// because every one of the three shapes above still has to NAME the
// primitive somewhere in this file to get a value to call. See
// referencesPrimitive for the price that charges.
func callsDirectly(node ast.Node, want string) bool {
	found := false
	ast.Inspect(node, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		switch f := call.Fun.(type) {
		case *ast.Ident:
			if f.Name == want {
				found = true
			}
		case *ast.SelectorExpr:
			if pkg, ok := f.X.(*ast.Ident); ok && pkg.Name+"."+f.Sel.Name == want {
				found = true
			}
		}
		return true
	})
	return found
}

// referencesPrimitive reports whether node's subtree REFERENCES want
// anywhere, in any position — not only as the function of a call.
// want is either a bare identifier ("statProbe") or a "pkg.Name"
// selector ("os.Stat"), the same two spellings callsDirectly accepts.
//
// WHY A REFERENCE SCAN AND NOT A CALL SCAN (round 4): the review showed
// two ways to reach statProbe from analyzeBinary that callsDirectly
// cannot see, because neither NAMES it at the call site —
//
//	probeFuncs := []func(string) (Presence, error){statProbe}
//	side.Presence, _ = probeFuncs[0](sideBySide)
//
//	seam := struct{ look func(string) (Presence, error) }{look: statProbe}
//	side.Presence, _ = seam.look(sideBySide)
//
// — and round 3's own named residual, `var alias = statProbe`, is the
// third of the same family. All three share one property this function
// exploits: TO GET A FUNCTION VALUE TO CALL, THE PRIMITIVE'S NAME HAS TO
// APPEAR SOMEWHERE IN THIS FILE. The value may then travel through a
// slice, a field or an alias, but the mention itself cannot be avoided
// without leaving the file — and leaving the file means going through
// presence.go or dllhunt.go, which is the sanctioned route this guard
// is asking for in the first place.
//
// WHAT THIS COSTS, stated rather than hidden: a reference scan cannot
// tell "aliasing a primitive to call it behind the seam's back" from
// "handing a primitive to the sanctioned wrapper", because both are the
// same syntax — a bare mention of the name as a value. resolveInSearchOrder
// does exactly the legitimate version (`searchTrail(dll, dirs,
// writableProbe)`, for a caller that has no hunter cache to offer) and
// is now on huntWindowsRawCallAllowlist for that reason. That is the
// whole price: one named exception, which the allowlist exists to hold.
// A future legitimate hand-off of a seam var in this file will need its
// own entry and its own sentence, and that is the intended behaviour,
// not friction to be engineered away.
//
// A selector's own Sel is NOT treated as a reference: in `x.statProbe`,
// `statProbe` is a field or method name in x's type, not this package's
// var. Only the selector's base expression is descended into.
func referencesPrimitive(node ast.Node, want string) bool {
	found := false
	ast.Inspect(node, func(n ast.Node) bool {
		if found {
			return false
		}
		switch x := n.(type) {
		case *ast.SelectorExpr:
			if pkg, ok := x.X.(*ast.Ident); ok && pkg.Name+"."+x.Sel.Name == want {
				found = true
				return false
			}
			if referencesPrimitive(x.X, want) {
				found = true
			}
			return false
		case *ast.Ident:
			if x.Name == want {
				found = true
			}
		}
		return true
	})
	return found
}

// namedCallableBody pairs a name attribution with a piece of code that
// name owns: a *ast.FuncDecl's own body, or the whole VALUE EXPRESSION
// of a package-level `var name = …` declaration. Both are "something in
// hunt_windows.go that is reached by a name", and
// TestHuntWindowsFileHasNoUnallowedRawChecks needs both to attribute a
// raw primitive it finds to a name huntWindowsRawCallAllowlist can hold.
type namedCallableBody struct {
	Name string
	Body ast.Node
}

// namedCallableBodies walks f's TOP-LEVEL declarations only — a raw call
// nested inside an already-named body (a local closure, code inside a
// `for` loop) is found by ast.Inspect walking INTO that body the way it
// always has, so it needs no second top-level entry here — and returns
// one entry per declaration shape that can hold a reference to a
// primitive and be reached by a name: every *ast.FuncDecl (function or
// method, receiver or not), AND every package-level `var name = …`
// declaration's value expression.
//
// THE FuncDecl-ONLY SCAN WAS ROUND 2'S GAP (Review Important 5, "NOT
// ADDRESSED... the class is still open, on two axes"). The pre-round-3
// scan iterated f.Decls and type-switched to *ast.FuncDecl ONLY — a
// package-level func var, `var sideBySidePresence = func(p string)
// Presence { pres, _ := statProbe(p); return pres }`, is Go's grammar
// for a *ast.GenDecl (`var x = y` is always a GenDecl, whether y is a
// literal, a call, or — here — a function literal), and was skipped by
// the type switch before ast.Inspect ever got a chance to walk its body
// AT ALL. The reviewer's own falsification used exactly this shape, and
// noted it is the house idiom, not an oddity: statProbe, dirProbe and
// writableProbe are THEMSELVES package-level func vars (presence.go) —
// so a reviewer reading `var x = func(...) {...}` here sees consistency
// with the rest of the package, not evasion, unless they already know
// this scan could not see it.
//
// ROUND 4 EMITS THE WHOLE VALUE EXPRESSION, not the *ast.FuncLits found
// inside it. Round 3 inspected each value for nested FuncLits and
// emitted their bodies, which covered `var x = func(…){…}` and a FuncLit
// buried in a map literal, but left every var whose value is not a
// function literal at all invisible — `var alias = statProbe` (round
// 3's own named residual) and `var probeFuncs = []func(string)(Presence,
// error){statProbe}` (the review's index-expression evasion) both
// declare a reference to a primitive with no FuncLit anywhere to find.
// Emitting the value expression itself is strictly stronger and simpler:
// ast.Inspect descends into any FuncLit nested inside it anyway, so the
// round-3 cases stay covered by the same single entry.
func namedCallableBodies(f *ast.File) []namedCallableBody {
	var out []namedCallableBody
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Body == nil {
				continue
			}
			out = append(out, namedCallableBody{Name: d.Name.Name, Body: d.Body})
		case *ast.GenDecl:
			if d.Tok != token.VAR {
				continue
			}
			for _, spec := range d.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for i, val := range vs.Values {
					if i >= len(vs.Names) {
						continue
					}
					out = append(out, namedCallableBody{Name: vs.Names[i].Name, Body: val})
				}
			}
		}
	}
	return out
}

// TestHuntWindowsTrailCallsTheSeamNotTheRawChecks was a PENDING CONTRACT
// until Task 7 of docs/superpowers/plans/2026-11-07-hijack-hunt-visualisation.md
// landed; it is now the real assertion that pending state converted into.
//
// TestProbeSeamCanBeSubstituted proves the two probes are settable and
// restorable, which `GOOS=windows go vet` already proves at compile time
// just by type-checking an assignment to a var of the right shape. It
// does not prove hunt_windows.go's own trail actually calls them — THIS
// does, by reading hunt_windows.go's source as text (go/parser needs no
// build and no compiler, so this works from a darwin console against a
// `//go:build windows` file) and checking that (*hunter).writable and
// (*hunter).analyzeBinary no longer call DirWritableByUnprivileged /
// os.Stat directly, and go through writableProbe / statProbe instead.
//
// Task 7's actual diff: (*hunter).writable now calls writableProbe(dir)
// in place of the inline DirWritableByUnprivileged(dir) — on Windows
// writableProbe IS that function (presence_writable_windows.go), so this
// is a call-site swap with no behaviour change, only a substitution
// point added. (*hunter).analyzeBinary's side-by-side check now calls
// statProbe(sideBySide) in place of os.Stat(sideBySide); the boolean it
// derives (`present := sidePresence == PresencePresent`) and the
// Kind/Severity decision built on it are UNCHANGED by this task on
// purpose — that collapse of Unknown into the same bucket as Absent is
// Task 8's own task (spec §8.1), not this one's, and pre-flight ruling
// F4 anticipates exactly this: Task 7 converting the call site narrows
// Task 8 to the classification decision alone.
//
// The only UNCONDITIONAL failures here — regardless of what the body
// does — are the BLIND cases: hunt_windows.go fails to parse at all, or
// a method this test inspects has gone missing entirely (renamed,
// deleted, or the trail-building logic moved somewhere else). Either
// means this guard can no longer see what it is supposed to be
// watching, and that is reported loudly rather than quietly skipped
// past — the house habit this package and
// controller/persist_verb_surfaces_test.go both use for "this guard is
// now blind".
//
// THIS TEST ALONE IS EVADABLE BY THE MOST ORDINARY REFACTOR (Review
// Important 6), and the review proved it: extracting the stat into a
// third, differently-named helper function anywhere else in
// hunt_windows.go — no aliasing needed, just a six-line function with
// its own call to os.Stat, pointed to from analyzeBinary instead of
// calling statProbe inline — makes callsDirectly(analyzeBinaryFn,
// "os.Stat") false while the real behaviour has fully regressed, and
// this body-scoped check cannot see it because it only ever inspects
// the two named methods' OWN bodies. This task's own diff is an
// instance of the identical move in the other direction: the walk that
// performs the stats left analyzeBinary entirely and now lives in
// searchTrail (dllhunt.go). BODY-SCOPED INSPECTION PROVES A CALL SITE
// WAS MIGRATED; IT CANNOT PROVE THE WALK WAS NOT SIMPLY MOVED SOMEWHERE
// ELSE IN THE SAME FILE. TestHuntWindowsFileHasNoUnallowedRawChecks,
// below, is what actually closes that gap by scanning every NAMED
// DECLARATION in the file — and, since round 4, scanning for a
// REFERENCE to a raw primitive rather than a call to one — rather than
// two named ones; this test is kept for its specific, by-name
// documentation of Task 7's own diff, not as the thing holding the
// migration to account.
func TestHuntWindowsTrailCallsTheSeamNotTheRawChecks(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "hunt_windows.go", nil, 0)
	if err != nil {
		t.Fatalf("parse hunt_windows.go: %v — this guard is now blind", err)
	}

	checks := []struct {
		method string // (*hunter) method this check inspects
		raw    string // the direct call that must no longer appear in it
		seam   string // the presence.go seam var it must call instead
	}{
		{"writable", "DirWritableByUnprivileged", "writableProbe"},
		{"analyzeBinary", "os.Stat", "statProbe"},
	}

	for _, c := range checks {
		c := c
		t.Run(c.method, func(t *testing.T) {
			fn := findHunterMethod(t, f, c.method)
			if fn == nil {
				t.Fatalf("hunt_windows.go has no func (*hunter) %s any more — this guard is "+
					"now blind and needs to be pointed at wherever the trail-building logic "+
					"moved", c.method)
			}
			if callsDirectly(fn, c.raw) {
				t.Errorf("(*hunter).%s still calls %s directly — Task 7 of "+
					"docs/superpowers/plans/2026-11-07-hijack-hunt-visualisation.md was "+
					"supposed to migrate this call site to the %s seam (presence.go) "+
					"and it has regressed", c.method, c.raw, c.seam)
			}
		})
	}
}

// huntWindowsRawCallAllowlist names every declaration in hunt_windows.go
// (a func, a method, or a package-level `var name = …`) that is
// PERMITTED to reference one of huntWindowsRawPrimitives directly, with
// the reason it is not a search-order or writability measurement that
// has a seam to go through. Anything else in the file referencing a raw
// primitive is, by definition, something this guard was not told about —
// which TestHuntWindowsFileHasNoUnallowedRawChecks below treats as a
// failure, not a silent pass, specifically so a NEW declaration cannot
// be added to evade the two-method check above the way review's
// `sideBySidePresence` proof-of-concept did.
var huntWindowsRawCallAllowlist = map[string]string{
	"collectTriggers": "the --target fallback stats the operator-supplied path directly " +
		"to decide whether to analyse it even when no trigger points at it (the " +
		"`os.Stat(h.opts.Target)` call) — this is not a search-order or writability " +
		"measurement at all, so there is no seam for it to go through",
	"writable": "(*hunter).writable IS the one sanctioned, caching wrapper around " +
		"writableProbe (hunt_windows.go's own doc comment on it says so) — the direct " +
		"counterpart to probeSearchStep/searchTrail wrapping statProbe/dirProbe, just for " +
		"the writability half of the seam instead of the presence half. Every OTHER caller " +
		"in this file reaches writableProbe only by going through this method, which is what " +
		"TestHuntWindowsTrailCallsTheSeamNotTheRawChecks and " +
		"TestAnalyzeBinaryPassesItsCachedWritableNotTheBareSeam both already watch.",
	"resolveInSearchOrder": "it HANDS writableProbe to searchTrail — the sanctioned " +
		"wrapper — rather than measuring anything itself, which is the documented behaviour " +
		"for a caller that has no hunter cache to offer (its own doc comment says so). THIS " +
		"ENTRY IS THE PRICE OF ROUND 4'S REFERENCE SCAN, named rather than hidden: a scan " +
		"that looks for a primitive's NAME cannot tell a legitimate hand-off to the wrapper " +
		"from an alias created to call the primitive behind the wrapper's back, because both " +
		"are the same syntax. The scan catches the alias; this entry pays for the hand-off. " +
		"It also means an evasion planted INSIDE this one function would not be seen — the " +
		"same property every entry in this map has, which is why each one has to be read as " +
		"a claim about a specific function's body and not a general exemption.",
}

// huntWindowsRawPrimitives is what TestHuntWindowsFileHasNoUnallowedRawChecks
// scans every named declaration in hunt_windows.go for. INVERTED, ROUND 3
// (Review Important 5 — "NOT ADDRESSED. You widened the name list; the
// class is still open, on two axes"). Round 2 added statProbe and
// dirProbe themselves to the original pair (os.Stat,
// DirWritableByUnprivileged) — but a name list is only as good as what
// it names, and the reviewer found a SECOND axis round 2 missed
// entirely: `side.Presence, _ = realStatProbe(sideBySide)`, one line
// inside analyzeBinary, calling the CONCRETE implementation BEHIND the
// statProbe seam var rather than the var itself. statProbe IS `var
// statProbe = realStatProbe` (presence.go); dirProbe IS `var dirProbe =
// realDirProbe`; writableProbe's own Windows default IS
// `defaultWritableProbe`, itself `var defaultWritableProbe =
// DirWritableByUnprivileged` (presence_writable_windows.go). Naming only
// the var and not what it points at left every one of those concrete
// names open. The sanctioned route to ANY of them from this file is
// probeSearchStep or searchTrail (dllhunt.go) — everything the seam is
// built from, abstract or concrete, is listed here, not only the two
// original pre-seam primitives and not only the three seam vars.
var huntWindowsRawPrimitives = []string{
	"DirWritableByUnprivileged", "os.Stat",
	"statProbe", "dirProbe", "writableProbe",
	"realStatProbe", "realDirProbe", "defaultWritableProbe",
}

// TestHuntWindowsFileHasNoUnallowedRawChecks is Review Important 6's fix,
// round 2's Important 5 name-widening, round 3's STRUCTURAL widening, and
// round 4's move from CALLS to REFERENCES: it scans EVERY named
// declaration in hunt_windows.go that can hold a reference to a raw
// primitive — not only *ast.FuncDecl, and not only func-literal values,
// via namedCallableBodies above — for any MENTION of a name in
// huntWindowsRawPrimitives, and fails on anything found that is not on
// huntWindowsRawCallAllowlist by name.
//
// THE FuncDecl-ONLY SCAN WAS ITSELF THE GAP ROUND 3 FOUND, independent of
// which names were on the list: the reviewer's own evasion was `var
// sideBySidePresence = func(p string) Presence { pres, _ :=
// statProbe(p); return pres }` — a package-level func var, which Go's
// grammar makes an *ast.GenDecl, a shape the ORIGINAL `for _, decl :=
// range f.Decls { fd, ok := decl.(*ast.FuncDecl) }` loop silently
// skipped, before ast.Inspect ever got a chance to see its body AT ALL.
// Widening the primitive list alone (round 2) could not have closed
// this: the loop never reached the declaration to check it against ANY
// list. namedCallableBodies closes the structural gap; the widened
// huntWindowsRawPrimitives list closes the naming gap; both were needed
// together, which is why round 2 (name-only) left this NOT ADDRESSED.
//
// THE CALL-SHAPED SCAN WAS THE GAP ROUND 4 CLOSED. Round 3 used
// callsDirectly, which asks whether a primitive is the NAMED function of
// a call — and the review reached statProbe twice without naming it at
// the call site at all: once through `probeFuncs[0](sideBySide)`, a
// func-table index, and once through `seam.look(sideBySide)`, a struct
// field holding the func value. Both reproduced the row-0 defect job 3
// exists to surface, both with vet clean for both Windows targets and
// the whole suite green. referencesPrimitive asks the weaker, more
// durable question instead — is the name MENTIONED here, in any
// position — which every one of those shapes must answer yes to in order
// to obtain a function value to call. callsDirectly keeps its own,
// narrower job (and its own boundary note); this guard no longer depends
// on it.
//
// WHAT STILL GETS THROUGH, MEASURED RATHER THAN ASSUMED (round 4) —
// this is the boundary a reader of this guard will actually meet:
//   - A reference planted inside an ALLOWLISTED declaration. `var
//     rawSide func(string) (Presence, error)` (no value, so
//     namedCallableBodies has nothing to emit) assigned `rawSide =
//     statProbe` inside resolveInSearchOrder, then called from
//     analyzeBinary as `rawSide(sideBySide)`, passes this guard and
//     TestAnalyzeBinarySideBySideUsesProbeSearchStepNotBareStatProbe
//     together, with both GOOS=windows vet targets clean. Tried, watched
//     pass, not closed: an allowlist entry is a claim about one
//     function's body, and three of them is the cost of the three
//     legitimate direct uses this file has.
//   - A helper in ANOTHER FILE of this package, per the file scope note
//     below — that is this guard's deliberate perimeter, not a hole in
//     its logic.
//
// Neither is an oversight awaiting a bigger tool, and neither has an
// automated confirmation behind it: hunt_windows.go cannot be executed on
// this console, there is no CI on this repository, and this guard plus
// `GOOS=windows go vet` plus a reader are the whole of what stands behind
// that file's body.
//
// SCOPED TO THIS ONE FILE BY THE HARDCODED FILENAME BELOW, matching the
// test above: probe_windows.go has its own, deliberately different,
// direct os.Stat call (the --verify-load loader probe, a genuinely
// different mechanism — it asks the REAL Windows loader to resolve a
// name, which is not something statProbe's filesystem check could ever
// stand in for), and acl_windows.go's own DirWritableByUnprivileged
// implementation necessarily calls os.Stat itself (nearestExisting) —
// neither is in scope for a guard about hunt_windows.go's OWN call
// sites, and widening this scan to the whole package would require
// allowlisting both for reasons that have nothing to do with this
// file's migration. presence.go's OWN definitions of statProbe/dirProbe/
// probeSearchStep/searchTrail are in a different file for the identical
// reason and are correspondingly out of this scan's scope too.
func TestHuntWindowsFileHasNoUnallowedRawChecks(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "hunt_windows.go", nil, 0)
	if err != nil {
		t.Fatalf("parse hunt_windows.go: %v — this guard is now blind", err)
	}

	callables := namedCallableBodies(f)
	var scanned int
	for _, c := range callables {
		scanned++
		for _, raw := range huntWindowsRawPrimitives {
			if !referencesPrimitive(c.Body, raw) {
				continue
			}
			if reason, ok := huntWindowsRawCallAllowlist[c.Name]; ok {
				t.Logf("%s references %s directly — allowed: %s", c.Name, raw, reason)
				continue
			}
			t.Errorf("%s references %s directly and is not on huntWindowsRawCallAllowlist — "+
				"either route it through the presence.go seam (probeSearchStep/searchTrail, "+
				"dllhunt.go) or add it to the allowlist with a named reason. A MENTION is "+
				"enough to fail this, not only a call: holding a primitive in a func table, a "+
				"struct field or an alias and calling THAT reaches the raw check just as "+
				"effectively, and the name has to appear here either way", c.Name, raw)
		}
	}
	if scanned == 0 {
		t.Fatal("scanned 0 named declarations in hunt_windows.go — this guard is now blind")
	}
}

// ─────────────────────────────────────────────────────────────────────────────
//  Two follow-up-round guards: the cache wiring, and the %WINDIR% gap
// ─────────────────────────────────────────────────────────────────────────────

// callsFunctionWithBareArg reports whether fn's body contains a call to
// funcName where one of the argument expressions is the bare identifier
// argName — the "right call, wrong argument" check callsDirectly cannot
// make, because callsDirectly only ever asks WHICH function was called,
// never with what.
func callsFunctionWithBareArg(fn *ast.FuncDecl, funcName, argName string) bool {
	found := false
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		id, ok := call.Fun.(*ast.Ident)
		if !ok || id.Name != funcName {
			return true
		}
		for _, arg := range call.Args {
			if argID, ok := arg.(*ast.Ident); ok && argID.Name == argName {
				found = true
			}
		}
		return true
	})
	return found
}

// callPositions returns the token.Pos of every call to the bare,
// same-package function name within fn's body, in the order ast.Inspect
// walks the tree (which, for straight-line code with no backward jumps,
// is source order). Used by TestAnalyzeBinaryAppliesTheIndeterminacyCapAfterTheAccountEscalation
// (round 2) to check CALL ORDER, something callsDirectly/callsFunctionWithBareArg
// only ever ask "does this call exist", never "where, relative to another
// one".
func callPositions(fn *ast.FuncDecl, funcName string) []token.Pos {
	var positions []token.Pos
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if id, ok := call.Fun.(*ast.Ident); ok && id.Name == funcName {
			positions = append(positions, call.Pos())
		}
		return true
	})
	return positions
}

// callPositionsWithSelectorArg is callPositions' counterpart for a call
// whose argument is a SELECTOR expression (`x.Field`) rather than a bare
// identifier — callsFunctionWithBareArg/callPositions cannot see
// `sevCap(sev, verdict.MaxSeverity)` at all, because `verdict.MaxSeverity`
// is an *ast.SelectorExpr, not an *ast.Ident. Added in round 2 specifically
// to tie TestAnalyzeBinaryAppliesTheIndeterminacyCapAfterTheAccountEscalation
// to the REAL field read, rather than to an intermediate bare variable a
// reviewer's falsification could reassign (`maxSev := SevCritical`) while
// leaving a bare-arg check satisfied.
//
// SUPERSEDED BY assignPositionsFromCall BELOW (round 3): this function
// only checks that the CALL exists, never what became of its result —
// the reviewer wrote `_ = sevCap(sev, verdict.MaxSeverity)` and this
// check stayed satisfied while `sev` itself was never touched. Kept, not
// deleted: it is still a correct, narrower building block
// (assignPositionsFromCall reimplements its selector-matching logic
// rather than calling it, to keep the two independent) and a future
// guard that only needs "does this call happen" rather than "does its
// result reach a specific variable" can still use it.
func callPositionsWithSelectorArg(fn *ast.FuncDecl, funcName, fieldName string) []token.Pos {
	var positions []token.Pos
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		id, ok := call.Fun.(*ast.Ident)
		if !ok || id.Name != funcName {
			return true
		}
		for _, arg := range call.Args {
			if sel, ok := arg.(*ast.SelectorExpr); ok && sel.Sel.Name == fieldName {
				positions = append(positions, call.Pos())
			}
		}
		return true
	})
	return positions
}

// callResultNames returns the names a call to funcName inside fn's body
// is bound to, one per single-value `name := funcName(...)` or `name =
// funcName(...)` assignment found. Used by
// TestAnalyzeBinaryAppliesTheIndeterminacyCapAfterTheAccountEscalation to
// learn, from the source itself, WHICH local variable holds
// classifyHijack's verdict — so assignPositionsFromCall can insist the
// cap reads `MaxSeverity` off THAT value and not off some other struct
// that merely happens to carry a field of the same name (round 4; see
// that function's own comment for the evasion this defeats). Derived
// rather than hardcoded so renaming the local does not fail the guard
// for a reason that has nothing to do with the behaviour it watches.
func callResultNames(fn *ast.FuncDecl, funcName string) []string {
	var names []string
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		assign, ok := n.(*ast.AssignStmt)
		if !ok || len(assign.Lhs) != len(assign.Rhs) {
			return true
		}
		for i, r := range assign.Rhs {
			call, ok := r.(*ast.CallExpr)
			if !ok {
				continue
			}
			id, ok := call.Fun.(*ast.Ident)
			if !ok || id.Name != funcName {
				continue
			}
			if lhs, ok := assign.Lhs[i].(*ast.Ident); ok && lhs.Name != "_" {
				names = append(names, lhs.Name)
			}
		}
		return true
	})
	return names
}

// assignPositionsFromCall returns the token.Pos of every *ast.AssignStmt
// within fn's body that assigns to the bare identifier lhsName THE RESULT
// OF a call `funcName(lhsName, argBase.fieldName)` — i.e. the whole shape
//
//	sev = sevCap(sev, verdict.MaxSeverity)
//
// and not merely a statement in which those parts all appear somewhere.
// Four things are required, and each one closes a demonstrated evasion:
//
//  1. POSITION PAIRING. The qualifying call must be the right-hand-side
//     expression AT THE SAME INDEX as lhsName on the left-hand side
//     (which also means the assignment must have as many expressions on
//     the right as operands on the left). Round 3's version checked only
//     that lhsName appeared SOMEWHERE on the LHS and a qualifying call
//     SOMEWHERE on the RHS, as two independent conditions, and the
//     reviewer defeated it with `sev, _ = preCapSev, sevCap(sev,
//     verdict.MaxSeverity)`: `sev` is assigned its own PRE-CAP value
//     while the cap's real result goes to `_` — the exact defect this
//     guard exists to catch, reproduced while satisfying every condition
//     the guard checked.
//  2. THE CAPPED VALUE IS lhsName ITSELF, as argument 0 — so
//     `sev = sevCap(SevCritical, verdict.MaxSeverity)`, which silently
//     throws away the account escalation three lines above it, is not
//     the shape either. This also pins the operand ORDER: sevCap's
//     parameters are (value, ceiling), and a swap reads as a cap of the
//     ceiling by the value.
//  3. THE CEILING IS READ OFF argBase, not off any value with a field of
//     the same name. Round 3 matched `sel.Sel.Name == fieldName` alone,
//     so `bogus := struct{ MaxSeverity Severity }{SevCritical}; sev =
//     sevCap(sev, bogus.MaxSeverity)` — a hardcoded unrestricted ceiling
//     wearing the right field name — satisfied it. The caller derives
//     argBase from the source (callResultNames above) instead of
//     hardcoding it.
//  4. THE RESULT IS ASSIGNED AT ALL (round 3's own fix, kept): `_ =
//     sevCap(sev, verdict.MaxSeverity)` is a call in the right place
//     with the right arguments that does nothing, and
//     callPositionsWithSelectorArg above could not tell the difference.
//
// What this does NOT prove, stated plainly, because these are the two
// questions a reader will reach for next:
//   - THAT THE ASSIGNMENT IS REACHED. `if false { sev = sevCap(sev,
//     verdict.MaxSeverity) }` satisfies this guard — tried, watched
//     pass, round 4 — and so would the same line placed after a
//     `continue`. Reachability is control flow, not syntax.
//   - THAT `verdict` STILL HOLDS classifyHijack's OWN RESULT at that
//     point. A rebinding between the two statements is data flow, also
//     not syntax.
//
// Neither is closed here and neither is pending: this file reads shapes.
// What stands behind those two questions is `go vet` for both Windows
// targets plus a reader, and nothing else, because hunt_windows.go
// cannot be executed on this console and there is no CI on this
// repository to execute it anywhere.
func assignPositionsFromCall(fn *ast.FuncDecl, lhsName, funcName, argBase, fieldName string) []token.Pos {
	var positions []token.Pos
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		assign, ok := n.(*ast.AssignStmt)
		if !ok || len(assign.Lhs) != len(assign.Rhs) {
			return true
		}
		for i, l := range assign.Lhs {
			id, ok := l.(*ast.Ident)
			if !ok || id.Name != lhsName {
				continue
			}
			if callCapsInto(assign.Rhs[i], lhsName, funcName, argBase, fieldName) {
				positions = append(positions, assign.Pos())
			}
		}
		return true
	})
	return positions
}

// callCapsInto reports whether expr is EXACTLY the call
// `funcName(argName, argBase.fieldName)` — argName as argument 0, the
// `argBase.fieldName` selector among the rest. It is deliberately exact:
// a call nested inside a larger expression is not this shape, and
// neither is one whose first argument is anything but argName. See
// assignPositionsFromCall's own comment for the four evasions the
// strictness answers, and for the shape a future refactor has to keep
// (or repoint this guard at).
func callCapsInto(expr ast.Expr, argName, funcName, argBase, fieldName string) bool {
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return false
	}
	id, ok := call.Fun.(*ast.Ident)
	if !ok || id.Name != funcName || len(call.Args) < 2 {
		return false
	}
	first, ok := call.Args[0].(*ast.Ident)
	if !ok || first.Name != argName {
		return false
	}
	for _, arg := range call.Args[1:] {
		sel, ok := arg.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != fieldName {
			continue
		}
		if base, ok := sel.X.(*ast.Ident); ok && base.Name == argBase {
			return true
		}
	}
	return false
}

// TestAnalyzeBinaryPassesItsCachedWritableNotTheBareSeam closes Review
// Important 2 (follow-up round): Critical 2's fix made searchTrail take
// writability as a PARAMETER instead of calling the package-level
// writableProbe directly, so analyzeBinary could pass its own cached
// (*hunter).writable — but `GOOS=windows go vet` only type-checks that
// SOME func(string)(Writability,[]string,[]string) is passed at that
// call site, and the whole suite stayed green when review swapped
// h.writable for the bare writableProbe seam there: the parameterisation
// is watched (TestHuntWindowsFileHasNoUnallowedRawChecks and the type
// system together make a raw DirWritableByUnprivileged call impossible to
// reintroduce unnoticed), but WHICH function is actually passed at THIS
// call site was not. This closes exactly that gap: analyzeBinary must not
// pass the bare writableProbe var into searchTrail, which would silently
// reintroduce Critical 2's per-directory, per-import, UNCACHED DACL walk.
func TestAnalyzeBinaryPassesItsCachedWritableNotTheBareSeam(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "hunt_windows.go", nil, 0)
	if err != nil {
		t.Fatalf("parse hunt_windows.go: %v — this guard is now blind", err)
	}
	fn := findHunterMethod(t, f, "analyzeBinary")
	if fn == nil {
		t.Fatal("hunt_windows.go has no func (*hunter) analyzeBinary any more — this guard " +
			"is now blind and needs to be pointed at wherever the trail-building logic moved")
	}
	if callsFunctionWithBareArg(fn, "searchTrail", "writableProbe") {
		t.Error("(*hunter).analyzeBinary passes the bare writableProbe seam into searchTrail " +
			"instead of its own cached h.writable — this reintroduces Critical 2's uncached " +
			"DACL walk per directory per import, the exact cost the parameterisation exists " +
			"to avoid")
	}
}

// findPackageFunc parses hunt_windows.go's own source text, the same way
// findHunterMethod does for a (*hunter) method, and returns the
// *ast.FuncDecl for the named PACKAGE-LEVEL function (no receiver), or nil
// if none exists in the file today.
func findPackageFunc(t *testing.T, f *ast.File, name string) *ast.FuncDecl {
	t.Helper()
	for _, decl := range f.Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if ok && fd.Recv == nil && fd.Name.Name == name {
			return fd
		}
	}
	return nil
}

// huntSurfacesWindirNoteAsGap reports whether fn's body contains an `if`
// statement whose condition (or init clause) calls dllSearchDirs, and
// whose body appends to a field named Gaps — the shape
// `if _, note := dllSearchDirs(); note != "" { rep.Gaps = append(rep.Gaps, note) }`
// takes, without pinning the exact variable names, which would make this
// guard brittle to a harmless rename.
func huntSurfacesWindirNoteAsGap(fn *ast.FuncDecl) bool {
	found := false
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		ifs, ok := n.(*ast.IfStmt)
		if !ok {
			return true
		}
		mentionsDllSearchDirs := false
		ast.Inspect(ifs, func(n2 ast.Node) bool {
			if call, ok := n2.(*ast.CallExpr); ok {
				if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "dllSearchDirs" {
					mentionsDllSearchDirs = true
				}
			}
			return true
		})
		if !mentionsDllSearchDirs {
			return true
		}
		ast.Inspect(ifs.Body, func(n2 ast.Node) bool {
			call, ok := n2.(*ast.CallExpr)
			if !ok {
				return true
			}
			id, ok := call.Fun.(*ast.Ident)
			if !ok || id.Name != "append" || len(call.Args) == 0 {
				return true
			}
			if sel, ok := call.Args[0].(*ast.SelectorExpr); ok && sel.Sel.Name == "Gaps" {
				found = true
			}
			return true
		})
		return true
	})
	return found
}

// TestHuntSurfacesAnUnsetWindirAsAGapNotASilentShortfall closes the
// NEW Important finding introduced by Minor 1's own first fix (follow-up
// round): that fix made orderedSearchDirs refuse the %WINDIR%-derived
// triad by returning nil for the WHOLE list, and nothing checked for an
// empty list anywhere downstream — so the honest refusal became a
// confident false claim one layer up: an empty trail, resolved == "",
// and analyzeBinary classifying the import as KindPhantom/SevHigh with
// evidence saying the DLL "was not found in any directory the loader
// searches", when in truth NOTHING WAS LOOKED AT. The corrected
// orderedSearchDirs (paths.go) keeps the PATH entries and returns a
// non-empty note instead; THIS test is the construction-only guard (the
// windows-tagged body itself cannot be run here) that hunt() actually
// puts that note somewhere an operator sees it — Report.Gaps — rather
// than silently discarding it the way every OTHER caller of
// dllSearchDirs in this file correctly does (they do not need to repeat
// the same sentence per import or per resolution).
func TestHuntSurfacesAnUnsetWindirAsAGapNotASilentShortfall(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "hunt_windows.go", nil, 0)
	if err != nil {
		t.Fatalf("parse hunt_windows.go: %v — this guard is now blind", err)
	}
	fn := findPackageFunc(t, f, "hunt")
	if fn == nil {
		t.Fatal("hunt_windows.go has no package-level func hunt any more — this guard is " +
			"now blind")
	}
	if !huntSurfacesWindirNoteAsGap(fn) {
		t.Error("hunt() no longer surfaces dllSearchDirs' note into Report.Gaps — an unset " +
			"%WINDIR% would once again be an unmeasured triad that reads like a measured " +
			"absence, with nothing anywhere saying so")
	}
}
