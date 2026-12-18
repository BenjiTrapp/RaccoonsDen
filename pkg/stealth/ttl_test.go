package stealth

import (
	"testing"
	"time"
)

func TestTTLWatcherTouch(t *testing.T) {
	w := NewTTLWatcher(TTLConfig{
		MaxSilence: 10 * time.Second,
	})
	defer w.Stop()

	before := w.lastContact.Load()
	if before == 0 {
		t.Fatal("lastContact should be set after NewTTLWatcher")
	}

	time.Sleep(10 * time.Millisecond)
	w.Touch()
	after := w.lastContact.Load()
	if after < before {
		t.Fatal("Touch should update lastContact")
	}
}

func TestTTLWatcherDefaultDeployTime(t *testing.T) {
	before := time.Now()
	w := NewTTLWatcher(TTLConfig{})
	defer w.Stop()

	if w.cfg.DeployTime.Before(before) {
		t.Fatal("DeployTime should default to now")
	}
}

func TestTTLWatcherStop(t *testing.T) {
	w := NewTTLWatcher(TTLConfig{
		MaxLifetime: 1 * time.Hour,
	})
	w.Start()
	w.Stop()
	w.Stop() // double-stop should not panic
}

func TestTTLConfigZeroValues(t *testing.T) {
	w := NewTTLWatcher(TTLConfig{})
	defer w.Stop()
	// With zero MaxLifetime and MaxSilence, the watcher should not trigger
	if w.cfg.MaxLifetime != 0 || w.cfg.MaxSilence != 0 {
		t.Fatal("zero config should stay zero")
	}
}
