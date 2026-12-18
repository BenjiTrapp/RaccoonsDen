package main

// Ruling R88 — probeAll() is build-tagged per platform, so a test that CALLS
// it can only ever see the platform it runs on. On this macOS development
// machine that would check darwin — where the catalogue is empty — and pass
// green while a Linux gap (C2/R84: the catalogue ships zshrc,
// persist_probe_linux.go did not probe it) stayed open. So this guard parses
// the Name: string literals out of all three persist_probe_*.go files via
// go/parser and compares them to persist.Catalogue() filtered by Platform. It
// therefore reads literals, not values: a probe entry whose Name came from a
// constant would be invisible to it. No such entry exists today.
//
// The walk is scoped to the probeAll FuncDecl specifically — the same
// instrument persistSwitchCaseLabels (persist_verb_surfaces_test.go) uses to
// find runPersistMesh/runPersistWebOp before walking inside them — rather
// than the whole file, so a future non-ProbeResult struct literal elsewhere
// in a probe file that happens to also carry a Name: field cannot inject a
// phantom probe name into this guard.
//
// probeNames returns an error instead of calling t.Fatal directly so its
// THREE distinct failure conditions — parse failure, probeAll missing, zero
// names inside probeAll — can each be driven and asserted on by TEXT in
// TestProbeGuardRefusesAnEmptyProbeFile, rather than only proving "some
// Fatal fired". A guard that silently sees nothing is the failure mode
// static/toolsmenu_test.go documents at length (17 of 18 tools counted, with
// no failure); proving WHICH of the three conditions fired is what keeps
// this guard from joining that list under a different disguise.
// probeNamesInFile is the three-line t.Fatal wrapper the real guard
// (TestEveryCatalogueTechniqueIsProbedOnItsPlatform) calls.

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/command"
	"internal/sync-mesh/pkg/persist"
)

// probeNames parses the Go source file at path, finds the probeAll
// FuncDecl, and returns every Name: <string literal> key found in a
// composite literal inside its body — the ProbeResult entries a probeAll()
// builds, read as AST rather than executed.
//
// It returns an error (never panics, never calls anything testing-specific)
// for each of three conditions, so the caller can tell them apart:
//   - the file does not parse as Go at all;
//   - the file has no func probeAll — a renamed or moved probeAll must make
//     this loud, not silently empty, for the same reason the next bullet
//     exists;
//   - probeAll's body contains zero Name: string literals.
func probeNames(path string) (map[string]bool, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}

	var fn *ast.FuncDecl
	for _, decl := range f.Decls {
		if fd, ok := decl.(*ast.FuncDecl); ok && fd.Name.Name == "probeAll" {
			fn = fd
			break
		}
	}
	if fn == nil {
		return nil, fmt.Errorf("%s has no func probeAll — this guard is now blind", path)
	}

	names := map[string]bool{}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		cl, ok := n.(*ast.CompositeLit)
		if !ok {
			return true
		}
		for _, elt := range cl.Elts {
			kv, ok := elt.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			key, ok := kv.Key.(*ast.Ident)
			if !ok || key.Name != "Name" {
				continue
			}
			lit, ok := kv.Value.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				continue
			}
			s, uerr := strconv.Unquote(lit.Value)
			if uerr != nil {
				continue
			}
			names[s] = true
		}
		return true
	})
	if len(names) == 0 {
		return nil, fmt.Errorf("%s: probeAll has zero Name: string literals — this guard "+
			"would silently pass for every catalogue technique on this platform, which is "+
			"the failure mode it exists to prevent", path)
	}
	return names, nil
}

// probeNamesInFile is probeNames' t.Fatal wrapper: the real guard
// (TestEveryCatalogueTechniqueIsProbedOnItsPlatform) cannot continue past
// any of probeNames' three error conditions with a sensible map to compare
// against the catalogue, so it stops the test outright.
func probeNamesInFile(t *testing.T, path string) map[string]bool {
	t.Helper()
	names, err := probeNames(path)
	if err != nil {
		t.Fatalf("%v", err)
	}
	return names
}

// TestProbeGuardRefusesAnEmptyProbeFile drives each of probeNames' three
// failure conditions independently and asserts on the error TEXT, not just
// its presence — "some error came back" cannot tell a zero-names probeAll
// apart from a missing probeAll or unparseable source, and that
// indistinguishability is exactly what would let a regression in one
// condition hide behind a passing assertion meant for another.
func TestProbeGuardRefusesAnEmptyProbeFile(t *testing.T) {
	dir := t.TempDir()

	t.Run("probeAll with zero Name literals", func(t *testing.T) {
		path := filepath.Join(dir, "empty_probe.go")
		src := "package command\n\nfunc probeAll() []int {\n\treturn nil\n}\n"
		if err := os.WriteFile(path, []byte(src), 0o644); err != nil {
			t.Fatalf("write temp file: %v", err)
		}
		names, err := probeNames(path)
		if err == nil {
			t.Fatalf("probeNames did not fail on a probeAll with zero Name: keys (got %v)", names)
		}
		if !strings.Contains(err.Error(), "zero Name") {
			t.Errorf("error %q does not identify the zero-names condition", err)
		}
	})

	t.Run("unparseable source", func(t *testing.T) {
		path := filepath.Join(dir, "broken_probe.go")
		src := "package command\n\nfunc probeAll( {\n"
		if err := os.WriteFile(path, []byte(src), 0o644); err != nil {
			t.Fatalf("write temp file: %v", err)
		}
		names, err := probeNames(path)
		if err == nil {
			t.Fatalf("probeNames did not fail on unparseable source (got %v)", names)
		}
		if !strings.Contains(err.Error(), "parse ") {
			t.Errorf("error %q does not identify the parse-failure condition", err)
		}
	})

	t.Run("probeAll not found", func(t *testing.T) {
		path := filepath.Join(dir, "renamed_probe.go")
		src := "package command\n\nfunc probeSomethingElse() []int {\n\treturn nil\n}\n"
		if err := os.WriteFile(path, []byte(src), 0o644); err != nil {
			t.Fatalf("write temp file: %v", err)
		}
		names, err := probeNames(path)
		if err == nil {
			t.Fatalf("probeNames did not fail when probeAll is missing (got %v)", names)
		}
		if !strings.Contains(err.Error(), "no func probeAll") {
			t.Errorf("error %q does not identify the missing-probeAll condition", err)
		}
	})
}

// TestEveryCatalogueTechniqueIsProbedOnItsPlatform reads the Name: string
// literals out of pkg/command/persist_probe_{linux,darwin,windows}.go via
// go/parser and asserts Catalogue() is a SUBSET of them, per platform. See
// Ruling R88 above for why this is an AST test and not a runtime one.
func TestEveryCatalogueTechniqueIsProbedOnItsPlatform(t *testing.T) {
	probed := map[persist.Platform]map[string]bool{
		persist.PlatformLinux:   probeNamesInFile(t, "../pkg/command/persist_probe_linux.go"),
		persist.PlatformDarwin:  probeNamesInFile(t, "../pkg/command/persist_probe_darwin.go"),
		persist.PlatformWindows: probeNamesInFile(t, "../pkg/command/persist_probe_windows.go"),
	}
	for _, tq := range persist.Catalogue() {
		names, ok := probed[tq.Platform]
		if !ok {
			t.Errorf("%s: catalogue platform %q has no probe file in this guard — add it", tq.ID, tq.Platform)
			continue
		}
		if !names[tq.ID] {
			t.Errorf("%s: in the catalogue for %s but not probed there — the card would advertise a "+
				"technique the tool cannot judge the feasibility of (C2/R84)", tq.ID, tq.Platform)
		}
	}
}

// TestEachProxyTechniqueNamesAnExecutorKeyRegisteredForItsArtefactKind is
// Task 12's own check on the Executor/Family asymmetry spec §8.3 names as
// the design's weakest joint: dll-proxy-replace and dylib-proxy-replace
// name an Executor key ("dll-proxy-slot"/"dylib-proxy-slot") that differs
// from their Family ("dll-proxy"/"dylib-proxy"), specifically so
// FamilyArtefactKind can answer a single truthful value per KEY rather than
// per family (one execFamily implementation genuinely serves two kinds,
// and artefactKind() takes no parameters to tell them apart). This cannot
// live in pkg/persist/technique_test.go: command.FamilyArtefactKind is
// pkg/command's own seam, and pkg/persist must never import pkg/command
// (technique.go's own package doc comment) — even in a test, since this
// file's package is "main" (controller), where that one-way rule does not
// bind, is where the comparison belongs instead.
func TestEachProxyTechniqueNamesAnExecutorKeyRegisteredForItsArtefactKind(t *testing.T) {
	checked := 0
	for _, tq := range persist.Catalogue() {
		if tq.Family != persist.FamilyDllProxy && tq.Family != persist.FamilyDylibProxy {
			continue
		}
		kind, ok := command.FamilyArtefactKind(tq.Executor)
		if !ok {
			t.Errorf("%s: executor key %q is not registered by any execFamily", tq.ID, tq.Executor)
			continue
		}
		checked++
		if kind != tq.Kind {
			t.Errorf("%s: executor key %q answers artefact kind %q, catalogue declares %q", tq.ID, tq.Executor, kind, tq.Kind)
		}
	}
	if checked != 4 {
		t.Fatalf("checked %d proxy-library techniques, want 4 — this test proved nothing about the ones it skipped", checked)
	}
}
