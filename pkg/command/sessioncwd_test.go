package command

// DID I MISS ONE? — the question this file answers mechanically.
//
// `cd` used to call os.Chdir, moving the whole implant. Commands arriving over
// a libp2p direct stream already run in libp2p's own per-stream goroutine, so
// two operators tasking one host raced for the process directory and the
// loser's next relative path landed wherever the winner had gone. On a victim
// that is how you touch a file nobody chose.
//
// The fix routes every operator-supplied path through ResolvePath. The risk of
// a fix like that is a call site nobody updated, and reading the code is not a
// reliable way to find one. So the test puts the SESSION directory and the
// PROCESS directory in different places, hands each command a RELATIVE path,
// and sees which directory it actually went to.
//
// A command that still resolves against the process is caught by name.

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// twoDirs makes a session directory and a process directory, each holding a
// file of the same relative name but different content, and points the process
// at the second one.
func twoDirs(t *testing.T, relName, sessionBody, processBody string) (string, string, context.Context) {
	t.Helper()
	resetSessionCwdForTest()

	sessionDir := t.TempDir()
	processDir := t.TempDir()
	if relName != "" {
		if err := os.WriteFile(filepath.Join(sessionDir, relName), []byte(sessionBody), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(processDir, relName), []byte(processBody), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(processDir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(old); resetSessionCwdForTest() })

	// A mesh-delivered command carries its operator in the context; this is the
	// same key pkg/protocol's handler writes.
	ctx := context.WithValue(context.Background(), "source_peer", "12D3KooWTestOperator")
	SetSessionCwd(ctx, sessionDir)
	return sessionDir, processDir, ctx
}

func TestEveryOperatorPathCommandResolvesAgainstTheSession(t *testing.T) {
	// Each case hands a RELATIVE path and must come back with the session's
	// content, never the process's. The names are in the failure message so a
	// missed call site is identified rather than merely detected.
	cases := []struct {
		name string
		// run gets a relative path and returns the command's output.
		run func(t *testing.T, ctx context.Context, rel string) string
		// want appears in the output when the session directory was used.
		wantSession string
		// deny appears when the process directory was used instead.
		denyProcess string
	}{
		{
			name: "ls",
			run: func(t *testing.T, ctx context.Context, rel string) string {
				out, err := NewLsCommand().Execute(ctx, ".")
				if err != nil {
					t.Fatalf("ls: %v", err)
				}
				return out
			},
			wantSession: "session-marker",
			denyProcess: "process-marker",
		},
		{
			name: "ls-json",
			run: func(t *testing.T, ctx context.Context, rel string) string {
				out, err := NewLsJsonCommand().Execute(ctx, ".")
				if err != nil {
					t.Fatalf("ls-json: %v", err)
				}
				return out
			},
			wantSession: "session-marker",
			denyProcess: "process-marker",
		},
		// "peek" MOVED to sessioncwd_unix_test.go (//go:build unix): that
		// case asserted strings.Contains(out, sessionDir) against peek's
		// JSON-marshaled output, where sessionDir is a raw filesystem path.
		// On Windows sessionDir contains '\' separators, and encoding/json
		// escapes every '\' in a JSON string as '\\', so the raw path is
		// never a substring of peek's own output regardless of whether peek
		// resolved the right file — a test-comparison artifact, not a
		// defect in ResolvePath or peek.go (neither carries a build tag;
		// both compile and, by inspection, behave identically on Windows).
		// See sessioncwd_unix_test.go's own comment for the json.Marshal
		// proof. "ls", "ls-json" and "hash" below assert on bare filenames
		// or digests, never a raw path string, so none of them has this
		// problem and all three stay here, running on every platform.
		{
			name: "hash",
			run: func(t *testing.T, ctx context.Context, rel string) string {
				out, err := NewHashCommand().Execute(ctx, rel)
				if err != nil {
					t.Fatalf("hash: %v", err)
				}
				return out
			},
			// The two files differ, so the digest identifies which was read.
			wantSession: "", // filled below
			denyProcess: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rel := "session-marker"
			if tc.name == "hash" {
				rel = "marker.txt"
			}
			sessionDir, processDir, ctx := twoDirs(t, rel,
				"FROM-THE-SESSION", "FROM-THE-PROCESS")
			if tc.name == "ls" || tc.name == "ls-json" {
				// Distinct NAMES, so a listing shows which directory it read.
				if err := os.WriteFile(filepath.Join(sessionDir, "session-marker"), []byte("x"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(processDir, "process-marker"), []byte("x"), 0o600); err != nil {
					t.Fatal(err)
				}
				_ = os.Remove(filepath.Join(processDir, "session-marker"))
			}

			out := tc.run(t, ctx, rel)

			// Placeholders, because the directories only exist at run time.
			want := strings.ReplaceAll(tc.wantSession, "@SESSION_DIR@", sessionDir)
			deny := strings.ReplaceAll(tc.denyProcess, "@PROCESS_DIR@", processDir)

			if tc.name == "hash" {
				// Same question, asked by content: the digest of the session's
				// file must appear, the process's must not.
				wantHash, err := NewHashCommand().Execute(context.Background(),
					filepath.Join(sessionDir, rel))
				if err != nil {
					t.Fatal(err)
				}
				denyHash, err := NewHashCommand().Execute(context.Background(),
					filepath.Join(processDir, rel))
				if err != nil {
					t.Fatal(err)
				}
				wd := firstHex(wantHash)
				dd := firstHex(denyHash)
				if wd == "" || dd == "" || wd == dd {
					t.Fatalf("the two markers did not produce distinct digests (%q / %q)", wd, dd)
				}
				if !strings.Contains(out, wd) {
					t.Errorf("hash resolved a relative path against the PROCESS directory, "+
						"not the operator's session. Output:\n%s", out)
				}
				if strings.Contains(out, dd) {
					t.Errorf("hash read the process directory's file")
				}
				return
			}

			if !strings.Contains(out, want) {
				t.Errorf("%s resolved a relative path against the PROCESS directory, not "+
					"the operator's session — it needs ResolvePath(ctx, …). Output:\n%s",
					tc.name, out)
			}
			if deny != "" && strings.Contains(out, deny) {
				t.Errorf("%s read the process directory: %s", tc.name, out)
			}
		})
	}
}

// firstHex pulls the first long hex run out of a hash command's output, so the
// test compares digests rather than formatting.
func firstHex(s string) string {
	best := ""
	cur := strings.Builder{}
	flush := func() {
		if cur.Len() > len(best) {
			best = cur.String()
		}
		cur.Reset()
	}
	for _, r := range s {
		if (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F') {
			cur.WriteRune(r)
			continue
		}
		flush()
	}
	flush()
	if len(best) < 16 {
		return ""
	}
	return best
}

// TWO OPERATORS, TWO DIRECTORIES — the race the old code lost.
func TestTwoOperatorsKeepSeparateWorkingDirectories(t *testing.T) {
	resetSessionCwdForTest()
	a := t.TempDir()
	b := t.TempDir()
	t.Cleanup(resetSessionCwdForTest)

	ctxA := context.WithValue(context.Background(), "source_peer", "operator-A")
	ctxB := context.WithValue(context.Background(), "source_peer", "operator-B")

	if _, err := NewCdCommand().Execute(ctxA, a); err != nil {
		t.Fatalf("cd for A: %v", err)
	}
	if _, err := NewCdCommand().Execute(ctxB, b); err != nil {
		t.Fatalf("cd for B: %v", err)
	}

	gotA, err := NewPwdCommand().Execute(ctxA, "")
	if err != nil {
		t.Fatal(err)
	}
	gotB, err := NewPwdCommand().Execute(ctxB, "")
	if err != nil {
		t.Fatal(err)
	}
	// On macOS t.TempDir() hands out /var/... which is a symlink to /private/var,
	// so compare resolved paths rather than the strings.
	if !samePath(gotA, a) {
		t.Errorf("operator A is in %q after cd %q: B's cd moved them", gotA, a)
	}
	if !samePath(gotB, b) {
		t.Errorf("operator B is in %q after cd %q", gotB, b)
	}
	if samePath(gotA, gotB) {
		t.Error("both operators share one directory, which is the hazard this " +
			"replaced: one `cd` moved the whole implant")
	}
}

// `cd` MUST NOT MOVE THE PROCESS. That is the whole point, and it is the one
// thing a reader of the new code could undo without noticing.
func TestCdLeavesTheProcessDirectoryAlone(t *testing.T) {
	resetSessionCwdForTest()
	t.Cleanup(resetSessionCwdForTest)
	before, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.WithValue(context.Background(), "source_peer", "operator-A")
	if _, err := NewCdCommand().Execute(ctx, t.TempDir()); err != nil {
		t.Fatal(err)
	}
	after, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if !samePath(before, after) {
		t.Errorf("cd moved the process from %q to %q: os.Chdir is back, and with it "+
			"the race between operators", before, after)
	}
}

// A path that does not exist, or is a file, must be refused rather than
// recorded — otherwise every later relative path silently resolves under a
// directory that is not there.
func TestCdRefusesWhatIsNotADirectory(t *testing.T) {
	resetSessionCwdForTest()
	t.Cleanup(resetSessionCwdForTest)
	dir := t.TempDir()
	file := filepath.Join(dir, "f")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := context.WithValue(context.Background(), "source_peer", "operator-A")

	if _, err := NewCdCommand().Execute(ctx, file); err == nil {
		t.Error("cd accepted a FILE as a working directory")
	}
	if _, err := NewCdCommand().Execute(ctx, filepath.Join(dir, "nope")); err == nil {
		t.Error("cd accepted a path that does not exist")
	}
	// And a refusal must not have moved the session either.
	got, err := NewPwdCommand().Execute(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got, "nope") {
		t.Errorf("a refused cd still recorded the directory: %s", got)
	}
}

func samePath(a, b string) bool {
	ra, err1 := filepath.EvalSymlinks(strings.TrimSpace(a))
	rb, err2 := filepath.EvalSymlinks(strings.TrimSpace(b))
	if err1 != nil || err2 != nil {
		return strings.TrimSpace(a) == strings.TrimSpace(b)
	}
	return ra == rb
}
