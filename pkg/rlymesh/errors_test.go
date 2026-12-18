// This file carries no build tag: both symbols it asserts on live in
// errors.go, which has none either, and both builds have to keep these
// properties.

package rlymesh

import (
	"errors"
	"os"
	"regexp"
	"strings"
	"testing"
)

// capUnavailablePrefix reads the house stub-error prefix out of pkg/command's
// source. It cannot import the package: pkg/command reaches this one through
// pkg/transport and pkg/node, so an in-package test importing it is a cycle.
// pkg/yggmesh/errors_test.go reads it the same way, for the same reason.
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

// The two sentinels must be distinct values. A caller's
// errors.Is(err, ErrAlreadyRegistered) is how it decides to carry on, and a
// "not compiled" that matched it would be read as a benign repeat and run on
// with no transport.
func TestTheTwoSentinelsAreDistinct(t *testing.T) {
	if errors.Is(ErrNotCompiled, ErrAlreadyRegistered) || errors.Is(ErrAlreadyRegistered, ErrNotCompiled) {
		t.Errorf("ErrNotCompiled (%v) and ErrAlreadyRegistered (%v) match each other", ErrNotCompiled, ErrAlreadyRegistered)
	}
}
