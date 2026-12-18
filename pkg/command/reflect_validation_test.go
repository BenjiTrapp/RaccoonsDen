//go:build !linux

package command

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

// TestRunReflCommandRejectsEmptyELF confirms the shared, platform-independent
// payload validation fires before any platform stub/loader. It runs on every
// non-Linux target (darwin, windows, …); on Linux the real loader path has its
// own coverage.
func TestRunReflCommandRejectsEmptyELF(t *testing.T) {
	blob, _ := json.Marshal(reflectPayload{Argv: []string{"x"}, Name: "x"})
	_, err := (&RunReflCommand{}).Execute(context.Background(), base64.StdEncoding.EncodeToString(blob))
	if err == nil || !strings.Contains(err.Error(), "empty ELF") {
		t.Errorf("expected empty-ELF rejection, got: %v", err)
	}
}
