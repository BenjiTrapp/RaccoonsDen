package main

import (
	"testing"
	"time"
)

func TestBuildConfig_FromEnv(t *testing.T) {
	t.Setenv("RD_STAGE_PAYLOAD_URL", "https://example.com/o/p.enc")
	t.Setenv("RD_STAGE_KEY_URL", "https://example.com/o/k.enc")
	t.Setenv("MESH_PSK", "correct horse battery staple")
	t.Setenv("RD_STAGE_ARGV0", "systemd-worker")
	t.Setenv("RD_STAGE_TIMEOUT", "45s")

	cfg, ch, timeout, err := buildConfig()
	if err != nil {
		t.Fatalf("buildConfig: %v", err)
	}
	if ch.PayloadURL != "https://example.com/o/p.enc" || ch.KeyURL != "https://example.com/o/k.enc" {
		t.Fatalf("channel URLs not wired: %+v", ch)
	}
	if cfg.PSK != "correct horse battery staple" {
		t.Fatalf("PSK = %q", cfg.PSK)
	}
	if len(cfg.RascalArgv) != 1 || cfg.RascalArgv[0] != "systemd-worker" {
		t.Fatalf("RascalArgv = %v", cfg.RascalArgv)
	}
	if timeout != 45*time.Second {
		t.Fatalf("timeout = %v, want 45s", timeout)
	}
	if cfg.Channel == nil {
		t.Fatal("Channel is nil")
	}
}

func TestBuildConfig_DefaultTimeout(t *testing.T) {
	t.Setenv("RD_STAGE_PAYLOAD_URL", "https://x/p")
	t.Setenv("RD_STAGE_KEY_URL", "https://x/k")
	t.Setenv("MESH_PSK", "k")
	t.Setenv("RD_STAGE_TIMEOUT", "not-a-duration")

	_, _, timeout, err := buildConfig()
	if err != nil {
		t.Fatalf("buildConfig: %v", err)
	}
	if timeout != 90*time.Second {
		t.Fatalf("timeout = %v, want default 90s", timeout)
	}
}

func TestBuildConfig_MissingConfigErrors(t *testing.T) {
	// No baked vars and no env → ErrNoChannel (opsec-quiet: nothing to leak).
	t.Setenv("RD_STAGE_PAYLOAD_URL", "")
	t.Setenv("RD_STAGE_KEY_URL", "")
	t.Setenv("MESH_PSK", "")

	if _, _, _, err := buildConfig(); err == nil {
		t.Fatal("expected error with no config, got nil")
	}
}

func TestStubAuthHeader(t *testing.T) {
	t.Setenv("LOTS_TOKEN", "")
	if h := stubAuthHeader(); h != nil {
		t.Fatalf("expected nil header, got %v", h)
	}
	t.Setenv("LOTS_TOKEN", "tok")
	if got := stubAuthHeader().Get("Authorization"); got != "Bearer tok" {
		t.Fatalf("Authorization = %q", got)
	}
}
