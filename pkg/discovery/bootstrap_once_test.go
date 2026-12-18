package discovery

import (
	"bytes"
	"context"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"internal/sync-mesh/pkg/logger"
	"internal/sync-mesh/pkg/node"
)

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func captureLog(t *testing.T) *syncBuffer {
	t.Helper()
	buf := &syncBuffer{}
	logger.SetOutput(buf)
	logger.SetLevel(logger.LevelDebug)
	t.Cleanup(func() {
		logger.SetOutput(os.Stderr)
		logger.SetLevel(logger.LevelInfo)
	})
	return buf
}

const connectFailedLine = "Bootstrap peer connect failed"

// AddAddrs dials its fresh addresses once. Under a supervisor (safego.Go) the
// dial re-ran every ~2s plus jitter for the life of the process: a periodic
// network signature, and a leaked goroutine per call. Retrying is
// reconnectLoop's job, on its own 30-90s jittered interval, and only after
// Start.
func TestBootstrap_AddAddrsDialsOnce(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	n, err := node.NewNode(ctx, node.NodeConfig{})
	if err != nil {
		cancel()
		t.Fatalf("NewNode: %v", err)
	}
	t.Cleanup(func() {
		n.Host().Close()
		cancel()
	})
	buf := captureLog(t)

	b := NewBootstrapDiscovery(n, nil)
	t.Cleanup(b.Stop)
	// Fails to parse, so each attempt fails at once and logs one line.
	b.AddAddrs([]string{"/no-such-protocol/x"})

	attempts := func() int { return strings.Count(buf.String(), connectFailedLine) }

	// First attempt: within the 200-1500ms jitter.
	deadline := time.Now().Add(5 * time.Second)
	for attempts() == 0 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if attempts() != 1 {
		t.Fatalf("first attempt: %d connect failures logged, want 1", attempts())
	}

	// A supervisor would restart after 2s, then jitter up to 1.5s: a 6s
	// window covers at least one restart with room to spare.
	time.Sleep(6 * time.Second)
	if got := attempts(); got != 1 {
		t.Fatalf("AddAddrs dialled %d times over 6s, want once", got)
	}
}
