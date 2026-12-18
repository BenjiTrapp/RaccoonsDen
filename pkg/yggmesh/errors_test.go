package yggmesh

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// capUnavailablePrefix reads the house stub-error prefix out of pkg/command's
// source. It cannot import the package: pkg/command reaches this one through
// pkg/transport and pkg/node, so an in-package test importing it is a cycle.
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

func TestErrNotCompiled_MatchesTheHouseStubPrefix(t *testing.T) {
	prefix := capUnavailablePrefix(t)
	if !strings.HasPrefix(ErrNotCompiled.Error(), prefix) {
		t.Errorf("ErrNotCompiled = %q, want prefix %q", ErrNotCompiled, prefix)
	}
	if !strings.Contains(ErrNotCompiled.Error(), "transport ovl not compiled into this build") {
		t.Errorf("ErrNotCompiled = %q does not say what is missing", ErrNotCompiled)
	}
}
