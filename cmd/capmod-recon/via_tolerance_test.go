package main

// WHAT THE via TEST IS ALLOWED TO FORGIVE, held to exactly that.
//
// TestWinRMVIAThroughTheAgentClientDialsTheChain was the last red test in CI,
// and it failed twice with two different symptoms:
//
//	run 44715772520  via_test.go  invalid character '\x00' looking for
//	                              beginning of value
//	run 44757076361  via_test.go  ServeHost: write |1: broken pipe
//
// Thirty consecutive local runs never reproduced either, so the fix had to come
// from reading rather than from a reproduction — which is why it is pinned here
// rather than trusted. Only ONE of the two was a benign race, and a change that
// forgave both would have hidden a defect:
//
//   - the broken pipe IS benign, under three conditions together. The module
//     sends its result frame and exits, closing the far end of the pipe
//     ServeHost's pumps are still flushing into. See benignPipeCloseAfterResult.
//   - the '\x00' was NOT. frameSplitter.Read classified "this frame does not
//     parse as JSON" and "this frame is the result" as the same outcome, so a
//     corrupt or partial frame became the result and surfaced far below as a
//     malformed result rather than as the unreadable frame it was.
//
// These two tests exist so that re-merging either distinction fails by name
// instead of returning the tree to a once-a-week red job.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"testing"

	"internal/sync-mesh/pkg/capmod"
)

// All three conditions are required, and each row says what goes wrong if that
// one is dropped.
func TestOnlyAPipeCloseAfterADeliveredResultIsForgiven(t *testing.T) {
	result := []byte(`{"ok":true}`)

	for _, tc := range []struct {
		name   string
		err    error
		result []byte
		want   bool
		why    string
	}{
		{"a pipe close with the result delivered", syscall.EPIPE, result, true,
			"the measured benign case: run 44757076361, module exited 0, result in hand"},
		{"a closed file with the result delivered", os.ErrClosed, result, true,
			"the same shape through os.ErrClosed rather than the raw errno"},
		{"wrapped, as ServeHost actually returns it", fmt.Errorf("write |1: %w", syscall.EPIPE), result, true,
			"the error arrives wrapped — errors.Is, not a string match, is what makes this hold"},
		{"a pipe close with NO result", syscall.EPIPE, nil, false,
			"the module dying mid-exchange. Forgiving this would turn the test this " +
				"file guards into one that cannot fail"},
		{"some other error with the result delivered", errors.New("connection reset"), result, false,
			"only a CLOSED PIPE is the module finishing; anything else is a fault"},
		{"a timeout with the result delivered", context.DeadlineExceeded, result, false,
			"a deadline means the exchange did not complete in time, which is a failure " +
				"however much arrived"},
		{"no error at all", nil, result, false,
			"nothing to forgive; the caller must not take this as 'tolerated'"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := benignPipeCloseAfterResult(tc.err, tc.result); got != tc.want {
				t.Errorf("benignPipeCloseAfterResult(%v, result=%v) = %v, want %v — %s",
					tc.err, tc.result != nil, got, tc.want, tc.why)
			}
		})
	}
}

// frameSplitter.Read must not call an unreadable frame a result.
func TestAnUnparseableFrameIsAnErrorAndNotAResult(t *testing.T) {
	frame := func(payload string) io.Reader {
		var buf strings.Builder
		if err := capmod.WriteFrame(writerFunc(func(p []byte) (int, error) { return buf.Write(p) }),
			[]byte(payload)); err != nil {
			t.Fatalf("building a frame for %q: %v", payload, err)
		}
		return strings.NewReader(buf.String())
	}

	t.Run("a frame that is not JSON", func(t *testing.T) {
		s := &frameSplitter{src: frame("\x00\x00 not json at all")}
		_, err := s.Read(make([]byte, 64))
		if !errors.Is(err, errNotAFrame) {
			t.Errorf("Read returned %v, want errNotAFrame — before this split, an "+
				"unparseable frame became s.result and the only symptom was the via "+
				"test's own json.Unmarshal failing with `invalid character '\\x00'`, "+
				"which names the wrong culprit", err)
		}
		if s.result != nil {
			t.Errorf("s.result = %q, want nil: an unreadable frame is not a result", s.result)
		}
		if s.badFrame == nil {
			t.Error("s.badFrame is nil, so the frame that could not be read is not " +
				"available to report")
		}
	})

	t.Run("a JSON frame with neither svc nor dial is still the result", func(t *testing.T) {
		s := &frameSplitter{src: frame(`{"ok":true,"out":"whoami"}`)}
		_, err := s.Read(make([]byte, 64))
		if !errors.Is(err, io.EOF) {
			t.Errorf("Read returned %v, want io.EOF — the result frame is signalled "+
				"in band by EOF, and narrowing the unparseable case must not have "+
				"broken that", err)
		}
		if string(s.result) != `{"ok":true,"out":"whoami"}` {
			t.Errorf("s.result = %q, want the frame itself", s.result)
		}
		if s.badFrame != nil {
			t.Errorf("s.badFrame = %q, want nil: this frame parsed fine", s.badFrame)
		}
	})
}
