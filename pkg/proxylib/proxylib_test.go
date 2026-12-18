package proxylib

import (
	"go/parser"
	"go/token"
	"strconv"
	"testing"
)

// TestProxylibIsNotImportedFromPkgCommand mirrors
// pkg/command/persist_apply_test.go's TestPersistPackageDoesNotImportPkgPersist.
// proxylib shells out to a C compiler (zig cc, clang) to build the proxy
// library; nothing that ships inside an implant may reach a C compiler, so
// pkg/command must never import this package.
func TestProxylibIsNotImportedFromPkgCommand(t *testing.T) {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, "../command", nil, 0)
	if err != nil {
		t.Fatalf("parse ../command: %v", err)
	}
	pkg, ok := pkgs["command"]
	if !ok {
		t.Fatal("package command not found at ../command")
	}
	const forbidden = "internal/sync-mesh/pkg/proxylib"
	for name, file := range pkg.Files {
		for _, imp := range file.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			if path == forbidden {
				t.Errorf("%s imports %s — pkg/command must never import the generator; it "+
					"shells out to a C compiler, which has no business inside an implant", name, path)
			}
		}
	}
}
