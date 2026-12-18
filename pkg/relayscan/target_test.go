package relayscan

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestExpandCIDR(t *testing.T) {
	got, err := ExpandTargets([]string{"10.0.0.0/30"})
	if err != nil {
		t.Fatalf("expand: %v", err)
	}
	// /30 = 4 addrs; network + broadcast dropped → .1 and .2.
	want := []string{"10.0.0.1", "10.0.0.2"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("CIDR /30 = %v, want %v", got, want)
	}
}

func TestExpandRange(t *testing.T) {
	got, err := ExpandTargets([]string{"10.0.0.10-12"})
	if err != nil {
		t.Fatalf("expand: %v", err)
	}
	want := []string{"10.0.0.10", "10.0.0.11", "10.0.0.12"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("range = %v, want %v", got, want)
	}

	// Full dotted end form.
	got2, err := ExpandTargets([]string{"10.0.0.254-10.0.1.1"})
	if err != nil {
		t.Fatalf("expand dotted: %v", err)
	}
	want2 := []string{"10.0.0.254", "10.0.0.255", "10.0.1.0", "10.0.1.1"}
	if !reflect.DeepEqual(got2, want2) {
		t.Fatalf("dotted range = %v, want %v", got2, want2)
	}
}

func TestExpandDedupSortAndHostnames(t *testing.T) {
	got, err := ExpandTargets([]string{"dc01.corp.local", "10.0.0.5", "10.0.0.5", "app.corp"})
	if err != nil {
		t.Fatalf("expand: %v", err)
	}
	// IPs sort first (numeric), then hostnames lexically; the dup collapses.
	want := []string{"10.0.0.5", "app.corp", "dc01.corp.local"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("mixed = %v, want %v", got, want)
	}
}

func TestExpandFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "targets.txt")
	content := "# comment\n10.0.0.0/31\n\nhost.local\n"
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ExpandTargets([]string{"@" + p})
	if err != nil {
		t.Fatalf("expand file: %v", err)
	}
	// /31 keeps both addrs (no network/broadcast drop).
	want := []string{"10.0.0.0", "10.0.0.1", "host.local"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("file = %v, want %v", got, want)
	}
}

func TestExpandRejectsBadRange(t *testing.T) {
	if _, err := ExpandTargets([]string{"10.0.0.20-10"}); err == nil {
		t.Fatal("expected error for end-before-start range")
	}
}
