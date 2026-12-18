//go:build windows

package command

import (
	"bytes"
	"testing"
)

func TestLimitWriter_UnderLimit(t *testing.T) {
	var buf bytes.Buffer
	lw := &limitWriter{buf: &buf, n: 100}

	n, err := lw.Write([]byte("hello"))
	if err != nil {
		t.Fatalf("Write error: %v", err)
	}
	if n != 5 {
		t.Errorf("n = %d, want 5", n)
	}
	if buf.String() != "hello" {
		t.Errorf("buf = %q, want %q", buf.String(), "hello")
	}
}

func TestLimitWriter_ExactLimit(t *testing.T) {
	var buf bytes.Buffer
	lw := &limitWriter{buf: &buf, n: 5}

	n, err := lw.Write([]byte("12345"))
	if err != nil {
		t.Fatalf("Write error: %v", err)
	}
	if n != 5 {
		t.Errorf("n = %d, want 5", n)
	}
	if buf.String() != "12345" {
		t.Errorf("buf = %q, want %q", buf.String(), "12345")
	}
}

func TestLimitWriter_OverLimit(t *testing.T) {
	var buf bytes.Buffer
	lw := &limitWriter{buf: &buf, n: 5}

	n, err := lw.Write([]byte("1234567890"))
	if err != nil {
		t.Fatalf("Write error: %v", err)
	}
	if n != 5 {
		t.Errorf("n = %d, want 5 (truncated write)", n)
	}
	if buf.String() != "12345" {
		t.Errorf("buf = %q, want %q", buf.String(), "12345")
	}
}

func TestLimitWriter_MultipleWrites(t *testing.T) {
	var buf bytes.Buffer
	lw := &limitWriter{buf: &buf, n: 10}

	lw.Write([]byte("hello"))
	lw.Write([]byte("world!"))

	if buf.Len() != 10 {
		t.Errorf("buf.Len() = %d, want 10", buf.Len())
	}
	if buf.String() != "helloworld" {
		t.Errorf("buf = %q, want %q", buf.String(), "helloworld")
	}
}

func TestLimitWriter_AfterLimitReached(t *testing.T) {
	var buf bytes.Buffer
	lw := &limitWriter{buf: &buf, n: 3}

	lw.Write([]byte("abc"))
	n, err := lw.Write([]byte("def"))
	if err != nil {
		t.Fatalf("Write error: %v", err)
	}
	if n != 3 {
		t.Errorf("n = %d, want 3 (silently discards)", n)
	}
	if buf.String() != "abc" {
		t.Errorf("buf = %q, want %q", buf.String(), "abc")
	}
}

func TestLimitWriter_ZeroLimit(t *testing.T) {
	var buf bytes.Buffer
	lw := &limitWriter{buf: &buf, n: 0}

	n, err := lw.Write([]byte("anything"))
	if err != nil {
		t.Fatalf("Write error: %v", err)
	}
	if n != 8 {
		t.Errorf("n = %d, want 8", n)
	}
	if buf.Len() != 0 {
		t.Errorf("buf.Len() = %d, want 0", buf.Len())
	}
}
