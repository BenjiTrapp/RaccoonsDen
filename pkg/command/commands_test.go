package command

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestCdCommand_Name(t *testing.T) {
	cmd := NewCdCommand()
	if cmd.Name() != "cd" {
		t.Errorf("Name() = %q, want cd", cmd.Name())
	}
}

func TestCdCommand_Execute_ToTempDir(t *testing.T) {
	// The session table is process-global (one console, one "local" slot), so a
	// test that sets it has to clear it — otherwise the next test reads a
	// directory this one chose. That coupling is what made TestPwdCommand see
	// $HOME after TestCdCommand_Execute_NoArgs ran.
	resetSessionCwdForTest()
	t.Cleanup(resetSessionCwdForTest)
	origDir, _ := os.Getwd()
	defer os.Chdir(origDir)

	tmp := t.TempDir()
	cmd := NewCdCommand()
	result, err := cmd.Execute(context.Background(), tmp)
	if err != nil {
		t.Fatalf("Execute error: %v", err)
	}
	if !strings.Contains(result, "Changed directory") {
		t.Errorf("result = %q, expected 'Changed directory'", result)
	}
	// THE SESSION's directory, not the process's. This used to assert
	// os.Getwd() had moved, which is precisely the behaviour that was removed:
	// os.Chdir moved the whole implant, so one operator's cd relocated
	// everybody else's relative paths. See sessioncwd.go.
	//
	// Resolve symlinks on both sides: on macOS t.TempDir() hands back a /var
	// path that is a symlink to /private/var.
	got, _ := NewPwdCommand().Execute(context.Background(), "")
	gotReal, _ := filepath.EvalSymlinks(strings.TrimSpace(got))
	wantReal, _ := filepath.EvalSymlinks(tmp)
	if gotReal != wantReal {
		t.Errorf("the session's directory is %q, want %q", got, tmp)
	}
	if nowReal, _ := filepath.EvalSymlinks(mustGetwd(t)); nowReal != origReal(t, origDir) {
		t.Errorf("cd moved the PROCESS to %q; it must only move the session", nowReal)
	}
}

func mustGetwd(t *testing.T) string {
	t.Helper()
	d, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func origReal(t *testing.T, d string) string {
	t.Helper()
	r, _ := filepath.EvalSymlinks(d)
	return r
}

func TestCdCommand_Execute_NoArgs(t *testing.T) {
	resetSessionCwdForTest()
	t.Cleanup(resetSessionCwdForTest)
	origDir, _ := os.Getwd()
	defer os.Chdir(origDir)

	cmd := NewCdCommand()
	result, err := cmd.Execute(context.Background(), "")
	if err != nil {
		t.Fatalf("Execute error: %v", err)
	}
	if !strings.Contains(result, "Changed directory") {
		t.Errorf("result = %q, expected 'Changed directory'", result)
	}
}

func TestCdCommand_Execute_NonexistentDir(t *testing.T) {
	cmd := NewCdCommand()
	_, err := cmd.Execute(context.Background(), "/nonexistent/path/that/should/not/exist")
	if err == nil {
		t.Error("expected error for nonexistent directory")
	}
}

func TestPwdCommand_Name(t *testing.T) {
	cmd := NewPwdCommand()
	if cmd.Name() != "pwd" {
		t.Errorf("Name() = %q, want pwd", cmd.Name())
	}
}

func TestPwdCommand_Execute(t *testing.T) {
	// With no `cd` the session falls back to the process directory, which is
	// what this asserts. The reset is what makes that true regardless of which
	// test ran first.
	resetSessionCwdForTest()
	t.Cleanup(resetSessionCwdForTest)
	cmd := NewPwdCommand()
	result, err := cmd.Execute(context.Background(), "")
	if err != nil {
		t.Fatalf("Execute error: %v", err)
	}
	cwd, _ := os.Getwd()
	if filepath.Clean(result) != filepath.Clean(cwd) {
		t.Errorf("result = %q, want %q", result, cwd)
	}
}

func TestLsCommand_Name(t *testing.T) {
	cmd := NewLsCommand()
	if cmd.Name() != "ls" {
		t.Errorf("Name() = %q, want ls", cmd.Name())
	}
}

func TestLsCommand_Execute_TempDir(t *testing.T) {
	tmp := t.TempDir()
	os.WriteFile(filepath.Join(tmp, "file1.txt"), []byte("hello"), 0644)
	os.Mkdir(filepath.Join(tmp, "subdir"), 0755)

	cmd := NewLsCommand()
	result, err := cmd.Execute(context.Background(), tmp)
	if err != nil {
		t.Fatalf("Execute error: %v", err)
	}
	if !strings.Contains(result, "file1.txt") {
		t.Error("expected file1.txt in output")
	}
	if !strings.Contains(result, "subdir/") {
		t.Error("expected subdir/ in output")
	}
	if !strings.Contains(result, "MODE") {
		t.Error("expected header row")
	}
}

func TestLsCommand_Execute_CurrentDir(t *testing.T) {
	cmd := NewLsCommand()
	_, err := cmd.Execute(context.Background(), "")
	if err != nil {
		t.Fatalf("Execute error for current dir: %v", err)
	}
}

func TestLsCommand_Execute_NonexistentDir(t *testing.T) {
	cmd := NewLsCommand()
	_, err := cmd.Execute(context.Background(), "/nonexistent/path")
	if err == nil {
		t.Error("expected error for nonexistent directory")
	}
}

func TestMkdirCommand_Name(t *testing.T) {
	cmd := NewMkdirCommand()
	if cmd.Name() != "mkdir" {
		t.Errorf("Name() = %q, want mkdir", cmd.Name())
	}
}

func TestMkdirCommand_Execute(t *testing.T) {
	tmp := t.TempDir()
	target := filepath.Join(tmp, "newdir", "nested")

	cmd := NewMkdirCommand()
	result, err := cmd.Execute(context.Background(), target)
	if err != nil {
		t.Fatalf("Execute error: %v", err)
	}
	if !strings.Contains(result, "Created directory") {
		t.Errorf("result = %q, expected 'Created directory'", result)
	}
	if _, err := os.Stat(target); os.IsNotExist(err) {
		t.Error("directory was not created")
	}
}

func TestMkdirCommand_Execute_EmptyArg(t *testing.T) {
	cmd := NewMkdirCommand()
	_, err := cmd.Execute(context.Background(), "")
	if err == nil {
		t.Error("expected error for empty path")
	}
}

func TestEnvCommand_Name(t *testing.T) {
	cmd := NewEnvCommand()
	if cmd.Name() != "env" {
		t.Errorf("Name() = %q, want env", cmd.Name())
	}
}

func TestEnvCommand_Execute(t *testing.T) {
	cmd := NewEnvCommand()
	result, err := cmd.Execute(context.Background(), "")
	if err != nil {
		t.Fatalf("Execute error: %v", err)
	}
	if !strings.Contains(result, "PATH") && !strings.Contains(result, "Path") {
		t.Error("expected PATH in environment output")
	}
	lines := strings.Split(result, "\n")
	if len(lines) < 2 {
		t.Error("expected multiple environment variables")
	}
}

func TestInfoCommand_Name(t *testing.T) {
	cmd := NewInfoCommand()
	if cmd.Name() != "info" {
		t.Errorf("Name() = %q, want info", cmd.Name())
	}
}

func TestInfoCommand_Execute(t *testing.T) {
	cmd := NewInfoCommand()
	result, err := cmd.Execute(context.Background(), "")
	if err != nil {
		t.Fatalf("Execute error: %v", err)
	}
	if !strings.Contains(result, runtime.GOOS) {
		t.Errorf("expected OS %q in output", runtime.GOOS)
	}
	if !strings.Contains(result, runtime.GOARCH) {
		t.Errorf("expected arch %q in output", runtime.GOARCH)
	}
	if !strings.Contains(result, "Hostname") {
		t.Error("expected Hostname in output")
	}
	if !strings.Contains(result, "PID") {
		t.Error("expected PID in output")
	}
	// The web UI's /api/node-details parser keys the red elevated-node + bolt
	// badge off this exact line, so info must always emit it (true or false).
	if !strings.Contains(result, "Elevated:") {
		t.Error("expected Elevated line in output")
	}
}

func TestLsJsonCommand_Name(t *testing.T) {
	cmd := NewLsJsonCommand()
	if cmd.Name() != "lsjson" {
		t.Errorf("Name() = %q, want lsjson", cmd.Name())
	}
}

func TestLsJsonCommand_Execute(t *testing.T) {
	tmp := t.TempDir()
	os.WriteFile(filepath.Join(tmp, "test.txt"), []byte("content"), 0644)
	os.Mkdir(filepath.Join(tmp, "mydir"), 0755)

	cmd := NewLsJsonCommand()
	result, err := cmd.Execute(context.Background(), tmp)
	if err != nil {
		t.Fatalf("Execute error: %v", err)
	}

	var parsed LsJsonResult
	if err := json.Unmarshal([]byte(result), &parsed); err != nil {
		t.Fatalf("invalid JSON output: %v", err)
	}

	if len(parsed.Entries) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(parsed.Entries))
	}

	names := map[string]bool{}
	for _, e := range parsed.Entries {
		names[e.Name] = true
		if e.Name == "mydir" && !e.IsDir {
			t.Error("mydir should be a directory")
		}
		if e.Name == "test.txt" && e.IsDir {
			t.Error("test.txt should not be a directory")
		}
	}
	if !names["test.txt"] || !names["mydir"] {
		t.Errorf("expected test.txt and mydir, got %v", names)
	}
}

func TestLsJsonCommand_Execute_EmptyDir(t *testing.T) {
	tmp := t.TempDir()
	cmd := NewLsJsonCommand()
	result, err := cmd.Execute(context.Background(), tmp)
	if err != nil {
		t.Fatalf("Execute error: %v", err)
	}

	var parsed LsJsonResult
	if err := json.Unmarshal([]byte(result), &parsed); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if len(parsed.Entries) != 0 {
		t.Errorf("expected 0 entries, got %d", len(parsed.Entries))
	}
}
