//go:build !nocap_bof

package command

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"runtime"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/bof"
)

func TestRunBofIdentity(t *testing.T) {
	c := NewRunBofCommand()
	if c.Name() != "runbof" {
		t.Errorf("Name() = %q, want %q", c.Name(), "runbof")
	}
	if c.Description() == "" {
		t.Error("Description() must be non-empty")
	}
}

func TestRunBofExecuteGuards(t *testing.T) {
	c := NewRunBofCommand()
	cases := map[string]string{
		"empty":      "",
		"bad base64": "!!!not-base64!!!",
		"bad json":   base64.StdEncoding.EncodeToString([]byte("not json")),
		"empty argv": base64.StdEncoding.EncodeToString(mustJSON(t, []string{})),
		"empty prog": base64.StdEncoding.EncodeToString(mustJSON(t, []string{""})),
	}
	for name, arg := range cases {
		if _, err := c.Execute(context.Background(), arg); err == nil {
			t.Errorf("%s: expected error, got nil", name)
		}
	}
}

// TestRunBofExecuteDispatch confirms a well-formed payload runs the target and
// succeeds on EVERY build. Where the BOF loader is active (Linux + cgo) the
// object runs in-memory and appends an exit-code trailer; elsewhere Execute
// degrades to the pure-Go native direct-exec fallback (labeled). Either way,
// `true` exits 0 and the decode→dispatch→exec path is proven wired.
func TestRunBofExecuteDispatch(t *testing.T) {
	c := NewRunBofCommand()
	// `true` isn't on %PATH% on Windows; use a cmd builtin that exits 0 there.
	prog := []string{"true"}
	if runtime.GOOS == "windows" {
		prog = []string{"cmd", "/c", "exit", "0"}
	}
	payload := base64.StdEncoding.EncodeToString(mustJSON(t, prog))
	out, err := c.Execute(context.Background(), payload)
	if err != nil {
		t.Fatalf("exec of %v: %v (out=%q)", prog, err, out)
	}
	// BOF path → "exited 0" trailer; fallback path → the labeled note.
	if !strings.Contains(out, "exited 0") && !strings.Contains(out, "direct-exec fallback") {
		t.Errorf("expected BOF exit-0 trailer or fallback note, got %q", out)
	}
}

// TestRunBofFallbackProducesOutput checks that on builds without the loader the
// fallback both runs the program AND labels itself, so the operator is never
// misled into thinking an in-memory BOF executed.
func TestRunBofFallbackProducesOutput(t *testing.T) {
	if bof.LoaderActive && runtime.GOOS == "linux" {
		t.Skip("loader active on this build — real BOF path taken, not the fallback")
	}
	c := NewRunBofCommand()
	// `echo` is a cmd builtin on Windows (no standalone echo on %PATH%).
	prog := []string{"echo", "raccoon"}
	if runtime.GOOS == "windows" {
		prog = []string{"cmd", "/c", "echo", "raccoon"}
	}
	payload := base64.StdEncoding.EncodeToString(mustJSON(t, prog))
	out, err := c.Execute(context.Background(), payload)
	if err != nil {
		t.Fatalf("fallback exec of %v: %v (out=%q)", prog, err, out)
	}
	if !strings.Contains(out, "direct-exec fallback") {
		t.Errorf("fallback must be honestly labeled, got %q", out)
	}
	if !strings.Contains(out, "raccoon") {
		t.Errorf("fallback must actually run the program, got %q", out)
	}
}

func mustJSON(t *testing.T, v interface{}) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return b
}
