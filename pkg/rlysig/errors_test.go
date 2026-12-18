// This file carries no build tag: the symbol it asserts on lives in errors.go,
// which has none either, and both builds have to keep these properties.

package rlysig

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// capUnavailablePrefix reads the house stub-error prefix out of pkg/command's
// source. It cannot import the package: pkg/command reaches this one through
// pkg/rlyback, pkg/transport and pkg/node, so an in-package test importing it
// is a cycle. pkg/rlymesh/errors_test.go and pkg/yggmesh/errors_test.go read it
// the same way, for the same reason.
func capUnavailablePrefix(t *testing.T) string {
	t.Helper()
	src, err := os.ReadFile("../command/capstub.go")
	if err != nil {
		t.Fatalf("read the house stub definition: %v", err)
	}
	m := regexp.MustCompile(`const CapUnavailablePrefix = "([^"]+)"`).FindSubmatch(src)
	if m == nil {
		t.Fatal("pkg/command/capstub.go no longer defines CapUnavailablePrefix as a string constant")
	}
	return string(m[1])
}

func TestErrNotCompiledMatchesTheHouseStubPrefix(t *testing.T) {
	prefix := capUnavailablePrefix(t)
	if !strings.HasPrefix(ErrNotCompiled.Error(), prefix) {
		t.Errorf("ErrNotCompiled = %q, want prefix %q", ErrNotCompiled, prefix)
	}
	if !strings.Contains(ErrNotCompiled.Error(), "transport rly not compiled into this build") {
		t.Errorf("ErrNotCompiled = %q does not say what is missing", ErrNotCompiled)
	}
}

// The two sentinels an untagged build can hand out for this transport must read
// identically, because an operator cannot be expected to learn that "the
// signaling layer" and "the mesh" are different packages. This reads
// pkg/rlymesh's declaration from source rather than importing it: pkg/rlymesh
// imports this package, so naming it here would be an import cycle — the same
// cycle that makes the two values distinct in the first place, which
// errors.go's doc explains.
func TestTheSentinelReadsTheSameAsTheMeshs(t *testing.T) {
	src, err := os.ReadFile("../rlymesh/errors.go")
	if err != nil {
		t.Fatalf("read the mesh's sentinel: %v", err)
	}
	m := regexp.MustCompile(`var ErrNotCompiled = errors\.New\("([^"]+)"\)`).FindSubmatch(src)
	if m == nil {
		t.Fatal("pkg/rlymesh/errors.go no longer declares ErrNotCompiled as errors.New of a literal")
	}
	if got, want := ErrNotCompiled.Error(), string(m[1]); got != want {
		t.Errorf("this package's sentinel reads %q, the mesh's reads %q.\n"+
			"They are deliberately different VALUES — errors.Is does not cross between them, see errors.go — but an operator meets the text, and two texts for one missing transport is two bug reports.", got, want)
	}
}
