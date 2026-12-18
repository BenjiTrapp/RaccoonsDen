package main

// THE BUILD-OUTPUT PUMP, under the two conditions that are not a clean EOF.
//
// MEASURED DEFECT. pumpProcess looped `for scanner.Scan()` and then called
// `cmd.Wait()`, as if the loop could only end at EOF. It ends on an ERROR too —
// `bufio.ErrTooLong` for a line past the 4 MiB cap, or any read failure — and
// the old code could not tell the two apart. On an error it stopped draining the
// child's pipe while the child was still writing, so the child blocked on a full
// pipe and `Wait` blocked on the child: a build that hung forever with a stage
// still marked running, no error and no further output.

import (
	"context"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// A CHILD THAT WRITES ONE LINE PAST THE SCANNER'S CAP, AND THEN KEEPS WRITING.
//
// This is the exact shape that used to hang: the oversized line ends the scan
// loop with ErrTooLong, and the megabytes behind it are what the child is still
// trying to push into a pipe nobody reads any more. If pumpProcess returns at
// all, the drain works.
func TestAnOversizedLineDoesNotHangTheBuild(t *testing.T) {
	// 5 MiB on one line (cap is 4 MiB), then 8 MiB more behind it — comfortably
	// past any pipe buffer, so an undrained pipe really does block the child.
	script := `
printf 'starting\n'
awk 'BEGIN{for(i=0;i<5242880;i++)printf "A"}'
printf '\n'
awk 'BEGIN{for(i=0;i<8388608;i++)printf "B"; printf "\n"}'
printf 'done\n'
`
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "sh", "-c", script)

	var lines []string
	done := make(chan error, 1)
	go func() { done <- pumpProcess(cmd, func(l string) { lines = append(lines, l) }) }()

	select {
	case err := <-done:
		// An error is the CORRECT outcome — the log genuinely was truncated.
		// What must not happen is no outcome at all.
		if err == nil {
			t.Log("pumpProcess returned nil; the oversized line was handled without an error")
		} else if !strings.Contains(err.Error(), "output") {
			t.Errorf("pumpProcess failed, but not with a message about the output: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("pumpProcess did not return within 60s: the scan loop stopped on ErrToolong " +
			"and left the child blocked writing into a pipe nobody drains — the hang this test exists for")
	}

	// AND THE OPERATOR IS TOLD. A silently short log is the half of this defect
	// that survives a successful drain.
	if !strings.Contains(strings.Join(lines, "\n"), "truncated") {
		t.Errorf("the log never says it was truncated, so an operator reads an incomplete build "+
			"log as a complete one. Got %d lines: %q", len(lines), firstN(lines, 3))
	}
}

// THE ORDINARY PATH still works: a clean child's lines all arrive, in order, and
// the call returns nil. Without this, the test above could be satisfied by a
// pumpProcess that always failed.
func TestACleanChildStreamsEveryLineAndSucceeds(t *testing.T) {
	cmd := exec.CommandContext(context.Background(), "sh", "-c",
		`printf 'one\ntwo\nthree\n'`)
	var lines []string
	if err := pumpProcess(cmd, func(l string) { lines = append(lines, l) }); err != nil {
		t.Fatalf("a clean child failed: %v", err)
	}
	if got := strings.Join(lines, ","); got != "one,two,three" {
		t.Errorf("lines = %q, want one,two,three", got)
	}
}

// A NON-ZERO EXIT is still reported as an error, with the exit status — the
// behaviour the Evasion Builder shows as "✗ build exited with error".
func TestANonZeroExitIsStillAnError(t *testing.T) {
	cmd := exec.CommandContext(context.Background(), "sh", "-c", `printf 'nope\n'; exit 3`)
	var lines []string
	err := pumpProcess(cmd, func(l string) { lines = append(lines, l) })
	if err == nil {
		t.Fatal("a child that exited 3 was reported as a success")
	}
	if !strings.Contains(err.Error(), "exited with error") {
		t.Errorf("error does not name the exit: %v", err)
	}
	if len(lines) != 1 || lines[0] != "nope" {
		t.Errorf("the output before the failure was lost: %q", lines)
	}
}

func firstN(s []string, n int) []string {
	if len(s) < n {
		return s
	}
	return s[:n]
}
