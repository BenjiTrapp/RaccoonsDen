package lots

import (
	"context"
	"sync"
	"testing"
)

// fakeBackend is an in-memory Backend: Post appends content, Read returns all
// content posted so far. It models a shared trusted-site channel both ends see.
type fakeBackend struct {
	mu       sync.Mutex
	contents []string
}

func (f *fakeBackend) Name() string { return "fake" }

func (f *fakeBackend) Post(_ context.Context, content string) error {
	f.mu.Lock()
	f.contents = append(f.contents, content)
	f.mu.Unlock()
	return nil
}

func (f *fakeBackend) Read(_ context.Context) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.contents...), nil
}

func TestChannel_SendRecv(t *testing.T) {
	ch := NewChannel(&fakeBackend{}, testPSK)
	if err := ch.Send(context.Background(), []byte("hello")); err != nil {
		t.Fatalf("Send: %v", err)
	}
	got, err := ch.Recv(context.Background())
	if err != nil {
		t.Fatalf("Recv: %v", err)
	}
	if len(got) != 1 || string(got[0]) != "hello" {
		t.Fatalf("Recv = %q, want [hello]", got)
	}
}

func TestChannel_SkipsForeignContent(t *testing.T) {
	be := &fakeBackend{}
	ch := NewChannel(be, testPSK)
	if err := ch.Send(context.Background(), []byte("real")); err != nil {
		t.Fatalf("Send: %v", err)
	}
	// Inject unrelated chatter and a message from a DIFFERENT-PSK deployment,
	// which frames under its own (different) PSK-derived marker.
	be.Post(context.Background(), "just a normal chat message, nothing here")
	intruder := NewChannel(be, "different-key")
	if err := intruder.Send(context.Background(), []byte("intruder")); err != nil {
		t.Fatalf("intruder Send: %v", err)
	}

	got, err := ch.Recv(context.Background())
	if err != nil {
		t.Fatalf("Recv: %v", err)
	}
	if len(got) != 1 || string(got[0]) != "real" {
		t.Fatalf("Recv = %q, want only [real]", got)
	}
}

func TestChannel_ExtractWhitespaceTolerant(t *testing.T) {
	open, close, _ := markersFor(testPSK)
	ch := NewChannel(&fakeBackend{}, testPSK)
	content := "prefix " + open + "AAAA" + close + " middle " + open + "BB\n BB" + close + " suffix"
	toks := ch.extract(content)
	if len(toks) != 2 || toks[0] != "AAAA" || toks[1] != "BBBB" {
		t.Fatalf("extract = %v, want [AAAA BBBB]", toks)
	}
}

// TestChannel_DisabledWithoutPSK verifies LoTS has no static-marker fallback:
// a channel built without a PSK refuses to Send/Recv (blueprint Sprint 0.4).
func TestChannel_DisabledWithoutPSK(t *testing.T) {
	ch := NewChannel(&fakeBackend{}, "")
	if ch.Enabled() {
		t.Fatal("channel with empty PSK should be disabled")
	}
	if err := ch.Send(context.Background(), []byte("x")); err == nil {
		t.Fatal("Send on disabled channel should error")
	}
	if _, err := ch.Recv(context.Background()); err == nil {
		t.Fatal("Recv on disabled channel should error")
	}
}

func TestBeaconOperator_EndToEnd(t *testing.T) {
	// Operator and beacon share one channel/backend, as they would share a
	// Slack channel or spreadsheet.
	be := &fakeBackend{}
	ctx := context.Background()

	op := NewOperator(NewChannel(be, testPSK))
	beacon := NewBeacon(BeaconConfig{Channel: NewChannel(be, testPSK), AgentID: "agent-1"})

	// Operator tasks agent-1; a command for another agent must be ignored.
	if err := op.QueueCommand(ctx, "agent-1", "c1", "whoami"); err != nil {
		t.Fatalf("QueueCommand: %v", err)
	}
	if err := op.QueueCommand(ctx, "agent-2", "c2", "hostname"); err != nil {
		t.Fatalf("QueueCommand other agent: %v", err)
	}

	beacon.tick() // post nothing, fetch commands
	var got []Command
	for {
		select {
		case c := <-beacon.Commands():
			got = append(got, c)
			continue
		default:
		}
		break
	}
	if len(got) != 1 || got[0].CmdID != "c1" || got[0].Payload != "whoami" {
		t.Fatalf("commands = %+v, want only c1/whoami", got)
	}

	// Re-tick must not redeliver the same command (dedup).
	beacon.tick()
	select {
	case c := <-beacon.Commands():
		t.Fatalf("redelivered command %+v", c)
	default:
	}

	// Agent replies; operator reads exactly one fresh result.
	beacon.SendResult("c1", "root")
	beacon.tick() // flushes the queued result
	results, err := op.ReadResults(ctx)
	if err != nil {
		t.Fatalf("ReadResults: %v", err)
	}
	if len(results) != 1 || results[0].CmdID != "c1" || results[0].AgentID != "agent-1" || results[0].Payload != "root" {
		t.Fatalf("results = %+v, want c1/agent-1/root", results)
	}

	// Second read returns nothing new (operator dedup).
	if r, _ := op.ReadResults(ctx); len(r) != 0 {
		t.Fatalf("second ReadResults = %+v, want none", r)
	}
}

func TestBeacon_ResultRequeuedOnPostFailure(t *testing.T) {
	// A backend that fails Post should leave the result queued for retry.
	fb := &failingBackend{}
	beacon := NewBeacon(BeaconConfig{Channel: NewChannel(fb, testPSK), AgentID: "a"})
	beacon.SendResult("c1", "out")

	beacon.tick() // Post fails -> requeued
	if n := beacon.pendingCount(); n != 1 {
		t.Fatalf("pending after failed post = %d, want 1", n)
	}

	fb.ok = true
	beacon.tick() // now succeeds
	if n := beacon.pendingCount(); n != 0 {
		t.Fatalf("pending after successful post = %d, want 0", n)
	}
	if len(fb.posted) != 1 {
		t.Fatalf("posted = %d messages, want 1", len(fb.posted))
	}
}

// pendingCount reports queued results (test helper).
func (b *Beacon) pendingCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.results)
}

type failingBackend struct {
	ok     bool
	posted []string
}

func (f *failingBackend) Name() string { return "failing" }
func (f *failingBackend) Post(_ context.Context, content string) error {
	if !f.ok {
		return context.DeadlineExceeded
	}
	f.posted = append(f.posted, content)
	return nil
}
func (f *failingBackend) Read(_ context.Context) ([]string, error) { return nil, nil }
