package teamsc2

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testPSK = "reader-test-psk"

// writeMessage appends a Teams-log-style line embedding a sealed command for cmd
// under CmdID id. jsonEscaped mimics Teams storing the HTML with escaped quotes
// (aria-label=\"...\") to exercise the regex's optional-backslash branch.
func writeMessage(t *testing.T, path, id, cmd string, jsonEscaped bool) {
	t.Helper()
	sealed, err := EncodeCommand(Command{OpID: "op1", CmdID: id, Cmd: cmd}, testPSK)
	if err != nil {
		t.Fatal(err)
	}
	html := BuildMessageHTML("cover text", sealed)
	if jsonEscaped {
		html = strings.ReplaceAll(html, `"`, `\"`)
	}
	line := "2026-09-05T10:00:00Z INFO chat message received: " + html + "\n"

	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(line); err != nil {
		t.Fatal(err)
	}
}

func TestReaderPollDecodesCommand(t *testing.T) {
	tmp := t.TempDir()
	log := filepath.Join(tmp, "MSTeams_1.log")
	writeMessage(t, log, "cmd-a", "whoami", false)

	r := newReader(testPSK, time.Second, []string{log})
	cmds, err := r.Poll(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(cmds) != 1 || cmds[0].Cmd != "whoami" || cmds[0].CmdID != "cmd-a" {
		t.Fatalf("unexpected commands: %+v", cmds)
	}
}

func TestReaderPollJSONEscaped(t *testing.T) {
	tmp := t.TempDir()
	log := filepath.Join(tmp, "MSTeams_1.log")
	writeMessage(t, log, "cmd-esc", "hostname", true)

	r := newReader(testPSK, time.Second, []string{log})
	cmds, err := r.Poll(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(cmds) != 1 || cmds[0].Cmd != "hostname" {
		t.Fatalf("escaped payload not decoded: %+v", cmds)
	}
}

func TestReaderTailFollowAndDedup(t *testing.T) {
	tmp := t.TempDir()
	log := filepath.Join(tmp, "MSTeams_1.log")
	writeMessage(t, log, "cmd-1", "one", false)

	r := newReader(testPSK, time.Second, []string{log})

	first, _ := r.Poll(context.Background())
	if len(first) != 1 {
		t.Fatalf("first poll: %+v", first)
	}
	// Re-poll with no new data: nothing (tail offset advanced, dedup by CmdID).
	if again, _ := r.Poll(context.Background()); len(again) != 0 {
		t.Fatalf("re-poll returned already-seen commands: %+v", again)
	}
	// Append a new command: only the new one comes back.
	writeMessage(t, log, "cmd-2", "two", false)
	second, _ := r.Poll(context.Background())
	if len(second) != 1 || second[0].CmdID != "cmd-2" {
		t.Fatalf("tail-follow: %+v", second)
	}
}

func TestReaderIgnoresNonCommandLines(t *testing.T) {
	tmp := t.TempDir()
	log := filepath.Join(tmp, "MSTeams_1.log")
	// A real accessibility aria-label and plain noise must not decode.
	lines := "INFO aria-label=\"Send a message to the channel\" clicked\n" +
		"DEBUG heartbeat ok\n"
	if err := os.WriteFile(log, []byte(lines), 0o644); err != nil {
		t.Fatal(err)
	}
	r := newReader(testPSK, time.Second, []string{log})
	cmds, err := r.Poll(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(cmds) != 0 {
		t.Fatalf("non-command lines decoded: %+v", cmds)
	}
}

func TestReaderRotationReset(t *testing.T) {
	tmp := t.TempDir()
	log := filepath.Join(tmp, "MSTeams_1.log")
	// A few messages so the pre-rotation file is clearly larger than one line.
	writeMessage(t, log, "cmd-old1", "old1", false)
	writeMessage(t, log, "cmd-old2", "old2", false)
	writeMessage(t, log, "cmd-old3", "old3", false)

	r := newReader(testPSK, time.Second, []string{log})
	if got, _ := r.Poll(context.Background()); len(got) != 3 {
		t.Fatalf("pre-rotation: %+v", got)
	}

	// Rotate: truncate and write a single fresh command. Size < stored offset
	// must trigger a re-read from the start.
	if err := os.WriteFile(log, []byte{}, 0o644); err != nil {
		t.Fatal(err)
	}
	writeMessage(t, log, "cmd-new", "new", false)
	got, _ := r.Poll(context.Background())
	if len(got) != 1 || got[0].CmdID != "cmd-new" {
		t.Fatalf("rotation reset failed: %+v", got)
	}
}

func TestReaderRunInvokesCallback(t *testing.T) {
	tmp := t.TempDir()
	log := filepath.Join(tmp, "MSTeams_1.log")
	writeMessage(t, log, "cmd-run", "echo hi", false)

	r := newReader(testPSK, 10*time.Millisecond, []string{log})
	ctx, cancel := context.WithCancel(context.Background())
	got := make(chan Command, 1)
	go r.Run(ctx, func(c Command) {
		select {
		case got <- c:
		default:
		}
	})
	select {
	case c := <-got:
		cancel()
		if c.CmdID != "cmd-run" {
			t.Fatalf("callback got %+v", c)
		}
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("Run did not deliver the command")
	}
}
