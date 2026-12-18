//go:build !nocap_relay

package command

import (
	"bufio"
	"net"
	"strings"
	"testing"
	"time"

	"internal/sync-mesh/pkg/relay"
)

// TestRelayCaptureOnlyRejectsTarget: capture-only must not be combined with a
// relay target — the modes are mutually exclusive.
func TestRelayCaptureOnlyRejectsTarget(t *testing.T) {
	c := NewRelayCommand()
	_, err := execRelay(t, c, "capture start --listen 127.0.0.1:0 --capture-only --target http://x/")
	if err == nil || !strings.Contains(err.Error(), "capture-only") {
		t.Fatalf("expected capture-only/target conflict, got %v", err)
	}
}

// TestRelayCaptureOnlyLifecycle drives the command surface: start in capture-only
// mode, confirm the listener is really serving an NTLM prompt, confirm no
// hijackable session appears, then exercise the hash ledger + stop.
func TestRelayCaptureOnlyLifecycle(t *testing.T) {
	c := NewRelayCommand()

	out, err := execRelay(t, c, "capture start --listen 127.0.0.1:0 --capture-only --proto http")
	if err != nil {
		t.Fatalf("capture start --capture-only: %v", err)
	}
	if !strings.Contains(out, "capture-only") {
		t.Fatalf("capture-only start output: %s", out)
	}
	if c.captureLn == nil {
		t.Fatal("capture-only start did not bind a listener")
	}
	defer execRelay(t, c, "capture stop")

	// The front-end must answer an unauthenticated request with the NTLM prompt.
	conn, err := net.DialTimeout("tcp", c.captureLn.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial capture-only listener: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n")); err != nil {
		t.Fatalf("write prompt request: %v", err)
	}
	resp, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatalf("read prompt response: %v", err)
	}
	if !strings.Contains(resp, "401") {
		t.Fatalf("capture-only prompt status line: %q", resp)
	}

	// status shows the mode; there are no hijackable sessions.
	st := mustStatus(t, c)
	if !strings.Contains(st, "CAPTURE-ONLY") {
		t.Fatalf("status missing capture-only mode:\n%s", st)
	}
	if out, err := execRelay(t, c, "socks start --listen 127.0.0.1:0"); err == nil || !strings.Contains(err.Error(), "no sessions") {
		t.Fatalf("socks in capture-only: out=%q err=%v", out, err)
	}
	// Empty ledger.
	if out, _ := execRelay(t, c, "hashes"); !strings.Contains(out, "no NetNTLMv2") {
		t.Fatalf("empty hashes: %s", out)
	}

	// Drop a capture straight into the ledger (the protocol path is proven in
	// pkg/relay) and confirm the command-level ledger surface.
	c.ledger.Add(relay.NetNTLMv2{
		User: "alice", Domain: "CORP",
		Challenge:  [8]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88},
		NTProofStr: []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10},
		Blob:       []byte{0x01, 0x01, 0x00, 0x00},
		Source:     "http", Victim: "10.0.0.5:1234",
	})
	listed, _ := execRelay(t, c, "hashes")
	if !strings.Contains(listed, "alice") || !strings.Contains(listed, "CORP") {
		t.Fatalf("hashes list: %s", listed)
	}
	exp, _ := execRelay(t, c, "hashes export")
	if !strings.Contains(exp, "hashcat -m 5600") || !strings.Contains(exp, "alice::CORP:1122334455667788:") {
		t.Fatalf("hashes export:\n%s", exp)
	}
	if strings.Contains(exp, "victim=") {
		t.Fatalf("export must be a bare crack list, got:\n%s", exp)
	}

	// The ledger survives a capture stop.
	if _, err := execRelay(t, c, "capture stop"); err != nil {
		t.Fatalf("capture stop: %v", err)
	}
	if out, _ := execRelay(t, c, "hashes"); !strings.Contains(out, "alice") {
		t.Fatalf("ledger lost after stop: %s", out)
	}
}
