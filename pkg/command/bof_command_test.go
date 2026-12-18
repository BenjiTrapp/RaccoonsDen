//go:build !nocap_bof

package command

// The BOF command's own test, in a file that carries THE SAME BUILD TAG AS THE
// CODE IT TESTS.
//
// It used to live in commands_test.go, which has no tag, while NewBofCommand
// and NewBofFlushCommand are !nocap_bof. Under the `sleeper` capability profile
// — which gates BOF out and is a SHIPPED profile — that is a compile error, and
// a compile error in one test file fails the whole test binary: every test in
// pkg/command stopped existing under that profile, not just this one. The
// binary itself built fine, so nothing pointed at it.
//
// The rule this follows: a test belongs under the build constraint of the thing
// it exercises. Then gating a capability REMOVES its tests instead of BREAKING
// its package.

import (
	"context"
	"strings"
	"testing"
)

func TestBofCommand_List(t *testing.T) {
	// The BOF cache is a package-global shared with other tests; start empty so
	// the "(empty) cache" assertion below is order-independent.
	_, _ = NewBofFlushCommand().Execute(context.Background(), "")
	cmd := NewBofCommand()
	// "list" is a dispatch keyword, NOT a base64 object — it must never reach the
	// COFF decoder (which would fail), and must enumerate the deployable BOFs.
	result, err := cmd.Execute(context.Background(), "list")
	if err != nil {
		t.Fatalf("bof list error: %v", err)
	}
	for _, want := range []string{
		"Deployable BOFs", "in-memory loader:", "execbof", "vncbof", "busybof", "armory list",
		// cache/transfer status (the point of this listing)
		"Cached", "Transfer & cache model", "bof-run", "This rascal binary", "running image:",
	} {
		if !strings.Contains(result, want) {
			t.Errorf("bof list output missing %q; got:\n%s", want, result)
		}
	}
	// With a fresh cache nothing has been transferred yet — it must say so honestly.
	if !strings.Contains(result, "(empty)") {
		t.Errorf("bof list should report an empty cache on a fresh rascal; got:\n%s", result)
	}
	// Case-insensitive keyword.
	if up, err := cmd.Execute(context.Background(), "LIST"); err != nil || !strings.Contains(up, "Deployable BOFs") {
		t.Errorf("bof LIST should also list (err=%v)", err)
	}
}
