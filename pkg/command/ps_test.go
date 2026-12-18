package command

import (
	"runtime"
	"strings"
	"testing"
)

func TestMarkSelfProcessUnix(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix ps aux layout")
	}
	out := strings.Join([]string{
		"USER       PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND",
		"root         1  0.0  0.1 168080 11500 ?        Ss   09:00   0:01 /sbin/init",
		"user      4242  1.2  0.5 123456 20000 ?        Sl   09:01   0:10 ./rascal",
		"user      4243  0.0  0.1  12345  2000 ?        S    09:01   0:00 sleep",
	}, "\n")

	got := markSelfProcess(out, 4242)
	lines := strings.Split(got, "\n")
	if !strings.HasSuffix(lines[2], "(self)") {
		t.Fatalf("expected pid 4242 row tagged, got %q", lines[2])
	}
	// No other row must be tagged.
	for i, l := range lines {
		if i != 2 && strings.HasSuffix(l, "(self)") {
			t.Fatalf("row %d wrongly tagged: %q", i, l)
		}
	}
}

func TestMarkSelfProcessNoMatch(t *testing.T) {
	out := "USER PID COMMAND\nroot 1 init\n"
	got := markSelfProcess(out, 99999)
	if strings.Contains(got, "(self)") {
		t.Fatalf("no row should be tagged when pid absent: %q", got)
	}
}

func TestMarkSelfProcessTagIsAnsiFree(t *testing.T) {
	out := "USER PID COMMAND\nuser 4242 ./rascal\n"
	got := markSelfProcess(out, 4242)
	if strings.ContainsRune(got, '\x1b') {
		t.Fatalf("self tag must not contain ANSI escapes: %q", got)
	}
}

func TestLineIsPID(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix field layout")
	}
	// GNU/procps layout: PID is the 2nd column.
	if !lineIsPID("user      4242  1.2  0.5 ./rascal", "4242", 1) {
		t.Fatal("expected 2nd-field pid match")
	}
	// A pid appearing only in a later column (e.g. memory) must NOT match when
	// the PID column is known to be field 1.
	if lineIsPID("user      1  1.2  0.5 4242", "4242", 1) {
		t.Fatal("pid must match only the 2nd field when pidCol=1")
	}
	// BusyBox layout: PID is the 1st column.
	if !lineIsPID("    1 root      0:01 rascal --relay", "1", 0) {
		t.Fatal("expected 1st-field pid match for busybox layout")
	}
}

func TestFindPIDColumn(t *testing.T) {
	// GNU/procps header.
	procps := []string{"USER       PID %CPU %MEM COMMAND", "root 1 0.0 0.1 init"}
	if got := findPIDColumn(procps); got != 1 {
		t.Fatalf("procps PID column = %d, want 1", got)
	}
	// BusyBox header.
	busybox := []string{"PID   USER     TIME  COMMAND", "    1 root 0:01 rascal"}
	if got := findPIDColumn(busybox); got != 0 {
		t.Fatalf("busybox PID column = %d, want 0", got)
	}
	// No header → -1.
	if got := findPIDColumn([]string{"root 1 0.0 init"}); got != -1 {
		t.Fatalf("no-header PID column = %d, want -1", got)
	}
}

func TestMarkSelfProcessBusybox(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("busybox layout")
	}
	out := strings.Join([]string{
		"PID   USER     TIME  COMMAND",
		"    1 root      0:01 rascal --relay",
		"   19 root      0:00 ps aux",
	}, "\n")
	got := markSelfProcess(out, 1)
	lines := strings.Split(got, "\n")
	if !strings.HasSuffix(lines[1], "(self)") {
		t.Fatalf("expected busybox PID-1 row tagged, got %q", lines[1])
	}
	if strings.HasSuffix(lines[2], "(self)") {
		t.Fatalf("ps aux child row must not be tagged: %q", lines[2])
	}
}
