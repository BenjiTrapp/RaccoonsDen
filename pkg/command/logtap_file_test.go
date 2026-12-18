//go:build !nocap_tap

package command

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// readLines drains up to want newline-delimited lines from the source within the
// deadline, returning what it got. It never blocks past the deadline so a buggy
// follower (that never yields) fails the test instead of hanging it.
func readLines(t *testing.T, src *logSource, want int, deadline time.Duration) []string {
	t.Helper()
	type res struct {
		lines []string
	}
	done := make(chan res, 1)
	go func() {
		sc := bufio.NewScanner(src.reader)
		var out []string
		for len(out) < want && sc.Scan() {
			out = append(out, sc.Text())
		}
		done <- res{out}
	}()
	select {
	case r := <-done:
		return r.lines
	case <-time.After(deadline):
		return nil
	}
}

func TestStartFileSource_TailAndFollow(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.log")
	// Seed a few existing lines (small file → whole thing is in the backlog).
	seed := "install libfoo:arm64\nconfigure libbar\nupgrade baz 1.2\n"
	if err := os.WriteFile(path, []byte(seed), 0o644); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	src, err := startFileSource(ctx, logtapOpts{source: "file", path: path})
	if err != nil {
		t.Fatalf("startFileSource: %v", err)
	}
	if src.label != "file" {
		t.Fatalf("label = %q, want file", src.label)
	}
	defer src.stop()

	// The three seeded lines must stream out (bounded tail of a small file = whole file).
	got := readLines(t, src, 3, 3*time.Second)
	if len(got) != 3 || got[0] != "install libfoo:arm64" || got[2] != "upgrade baz 1.2" {
		t.Fatalf("initial backlog = %#v, want the 3 seeded lines", got)
	}

	// Append more lines; the follower must pick them up live.
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintln(f, "remove quux")
	fmt.Fprintln(f, "install tls-cert")
	f.Close()

	more := readLines(t, src, 2, 3*time.Second)
	if len(more) != 2 || more[0] != "remove quux" || more[1] != "install tls-cert" {
		t.Fatalf("followed lines = %#v, want remove quux / install tls-cert", more)
	}
}

func TestStartFileSource_SinceAllReadsWholeFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "big.log")
	// A file larger than the bounded backlog so the DEFAULT would skip the head,
	// but "--since all" must still deliver the very first line.
	var b strings.Builder
	for i := 0; i < 20000; i++ {
		fmt.Fprintf(&b, "line-%05d padding-padding-padding-padding\n", i)
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	src, err := startFileSource(ctx, logtapOpts{source: "file", path: path, since: "all"})
	if err != nil {
		t.Fatalf("startFileSource: %v", err)
	}
	defer src.stop()

	got := readLines(t, src, 1, 3*time.Second)
	if len(got) != 1 || got[0] != "line-00000 padding-padding-padding-padding" {
		t.Fatalf("--since all first line = %#v, want line-00000", got)
	}
}

func TestStartFileSource_BoundedTailSkipsHead(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "big.log")
	var b strings.Builder
	for i := 0; i < 20000; i++ {
		fmt.Fprintf(&b, "line-%05d padding-padding-padding-padding\n", i)
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Default (no --since): start ~fileTailBacklog before EOF, drop the partial
	// first line → the very first full line must NOT be line-00000.
	src, err := startFileSource(ctx, logtapOpts{source: "file", path: path})
	if err != nil {
		t.Fatalf("startFileSource: %v", err)
	}
	defer src.stop()

	got := readLines(t, src, 1, 3*time.Second)
	if len(got) != 1 {
		t.Fatalf("expected a line, got %#v", got)
	}
	if got[0] == "line-00000 padding-padding-padding-padding" {
		t.Fatalf("bounded tail delivered the file head; expected a later line, got %q", got[0])
	}
	if !strings.HasPrefix(got[0], "line-") {
		t.Fatalf("partial first line not discarded: %q", got[0])
	}
}

func TestStartFileSource_MissingPath(t *testing.T) {
	ctx := context.Background()
	if _, err := startFileSource(ctx, logtapOpts{source: "file"}); err == nil {
		t.Fatal("expected error when --path is empty")
	}
	if _, err := startFileSource(ctx, logtapOpts{source: "file", path: filepath.Join(t.TempDir(), "nope.log")}); err == nil {
		t.Fatal("expected error opening a nonexistent file")
	}
}

func TestParseLogtapStart_FileSource(t *testing.T) {
	o, err := parseLogtapStart([]string{"file", "--path", "/var/log/dpkg.log", "--since", "all"})
	if err != nil {
		t.Fatal(err)
	}
	if o.source != "file" || o.path != "/var/log/dpkg.log" || o.since != "all" {
		t.Fatalf("parsed = %+v, want source=file path=/var/log/dpkg.log since=all", o)
	}
}
