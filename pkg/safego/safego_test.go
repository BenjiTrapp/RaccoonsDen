package safego

import (
	"sync/atomic"
	"testing"
	"time"
)

func TestGoOnce_RecoversPanic(t *testing.T) {
	var recovered atomic.Bool
	done := make(chan struct{})

	GoOnce("test-panic", func() {
		defer func() { close(done) }()
		recovered.Store(true)
		panic("boom")
	})

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("timeout")
	}
	if !recovered.Load() {
		t.Fatal("func did not run")
	}
}

func TestGoOnce_NormalReturn(t *testing.T) {
	done := make(chan struct{})
	GoOnce("test-normal", func() {
		close(done)
	})
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("timeout")
	}
}
