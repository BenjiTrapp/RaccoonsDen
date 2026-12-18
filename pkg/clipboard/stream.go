package clipboard

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"sync"
	"time"

	"internal/sync-mesh/pkg/logger"
	"internal/sync-mesh/pkg/node"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/protocol"
)

// ClipStreamProtocolID is the no-PSK fallback for the clipboard-monitor stream.
// With a PSK the real ID is PSK-derived (node.DeriveProtocolID), removing the
// shared, framework-attributing literal — same posture as the screen stream.
const ClipStreamProtocolID = "/app/clip/1.0.0"

func streamProtocolID(n *node.Node) protocol.ID {
	return protocol.ID(node.DeriveProtocolID(n.Config().PSK, "clip", ClipStreamProtocolID))
}

const (
	frameEntry byte = 0x01
	frameStop  byte = 0x02

	maxEntrySize = 1 << 20 // 1 MiB per streamed clipboard entry
)

// Entry is one clipboard change pushed up the monitor stream.
type Entry struct {
	Ts      int64  `json:"ts"`             // unix millis (operator-clock free; stamped on the target)
	Kind    string `json:"kind"`           // text | image | empty
	Preview string `json:"preview"`        // single-line, length-bounded rendering for the feed
	Text    string `json:"text,omitempty"` // full captured text (bounded); empty for images in monitor mode
	Bytes   int    `json:"bytes"`          // size of the captured content
	Note    string `json:"note,omitempty"` // honesty note (e.g. image skipped in monitor mode)
}

type streamConfig struct {
	Peer     string `json:"p"`
	Interval int    `json:"i"` // seconds
}

// EntryCallback is invoked on the operator side for each received entry (raw
// JSON bytes), mirroring screen.FrameCallback.
type EntryCallback func(peerID string, entryJSON []byte)

// StreamHandler runs on the OPERATOR'S rascal: it accepts monitor streams from
// targets and hands each entry to the callback (which relays it over IPC).
type StreamHandler struct {
	node     *node.Node
	callback EntryCallback
	mu       sync.RWMutex
}

func NewStreamHandler(n *node.Node) *StreamHandler {
	sh := &StreamHandler{node: n}
	n.Host().SetStreamHandler(streamProtocolID(n), sh.handleStream)
	return sh
}

func (sh *StreamHandler) SetEntryCallback(cb EntryCallback) {
	sh.mu.Lock()
	sh.callback = cb
	sh.mu.Unlock()
}

func (sh *StreamHandler) handleStream(s network.Stream) {
	defer s.Close()
	remotePeer := s.Conn().RemotePeer().String()

	dec := json.NewDecoder(s)
	var cfg streamConfig
	if err := dec.Decode(&cfg); err != nil {
		logger.Error("Clipboard stream config: %v", err)
		return
	}
	logger.Debug("Clipboard monitor stream (interval %ds) from %s", cfg.Interval, remotePeer)

	for {
		var hdr [5]byte
		if _, err := io.ReadFull(s, hdr[:]); err != nil {
			return
		}
		if hdr[0] == frameStop {
			return
		}
		n := binary.BigEndian.Uint32(hdr[1:5])
		if n > maxEntrySize {
			logger.Warn("Clipboard entry too large: %d", n)
			return
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(s, buf); err != nil {
			return
		}
		if hdr[0] == frameEntry {
			sh.mu.RLock()
			cb := sh.callback
			sh.mu.RUnlock()
			if cb != nil {
				cb(remotePeer, buf)
			}
		}
	}
}

// StartMonitor runs on the TARGET: it opens a stream to the operator peer and
// pushes a clipboard Entry every time the clipboard changes, until ctx is done
// or maxEntries have been sent (0 = unbounded). intervalSec is the poll cadence.
// nowMillis lets the caller inject a monotonic clock (the node's), keeping this
// package free of a hard time.Now dependency for the timestamp source.
func StartMonitor(ctx context.Context, n *node.Node, operatorPeerID string, intervalSec, maxEntries int) error {
	target, err := n.PeerManager().ParsePeer(operatorPeerID)
	if err != nil {
		return fmt.Errorf("invalid peer: %w", err)
	}
	if intervalSec <= 0 {
		intervalSec = 5
	}

	dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	s, err := n.Host().NewStream(dialCtx, target, streamProtocolID(n))
	cancel()
	if err != nil {
		return fmt.Errorf("open stream: %w", err)
	}

	if err := json.NewEncoder(s).Encode(streamConfig{Peer: n.ID().String(), Interval: intervalSec}); err != nil {
		s.Close()
		return fmt.Errorf("send config: %w", err)
	}

	go monitorLoop(ctx, s, intervalSec, maxEntries)
	return nil
}

func monitorLoop(ctx context.Context, s network.Stream, intervalSec, maxEntries int) {
	defer s.Close()
	ticker := time.NewTicker(time.Duration(intervalSec) * time.Second)
	defer ticker.Stop()

	var prev uint64
	first := true
	sent := 0

	for {
		select {
		case <-ctx.Done():
			s.Write([]byte{frameStop, 0, 0, 0, 0})
			return
		case <-ticker.C:
			cur := ChangeToken()
			if cur == prev && !first {
				continue
			}
			prev = cur
			// Skip the very first tick's content: it is the pre-existing clipboard,
			// not a change observed during monitoring. (The operator can grab it
			// with a one-shot `clipboard get`.)
			if first {
				first = false
				continue
			}

			snap, _ := Read()
			e := Entry{
				Ts:      time.Now().UnixMilli(),
				Kind:    snap.Kind,
				Bytes:   snap.Bytes,
				Preview: preview(snap, 240),
			}
			switch snap.Kind {
			case KindText:
				// Bound the streamed text so a huge paste can't blow the frame cap.
				if len(snap.Text) > maxEntrySize/2 {
					e.Text = snap.Text[:maxEntrySize/2]
					e.Note = "text truncated for streaming"
				} else {
					e.Text = snap.Text
				}
			case KindImage:
				// Images are not streamed in monitor mode (a large blob would
				// dominate the feed); the operator can grab one with `clipboard get`.
				e.Note = "image change detected — not streamed in monitor mode; use `clipboard get` for the bytes"
			}

			if !writeEntry(s, e) {
				return
			}
			sent++
			if maxEntries > 0 && sent >= maxEntries {
				s.Write([]byte{frameStop, 0, 0, 0, 0})
				return
			}
		}
	}
}

func writeEntry(s network.Stream, e Entry) bool {
	payload, err := json.Marshal(e)
	if err != nil {
		return true // skip this entry, keep monitoring
	}
	if len(payload) > maxEntrySize {
		payload = payload[:maxEntrySize]
	}
	hdr := make([]byte, 5)
	hdr[0] = frameEntry
	binary.BigEndian.PutUint32(hdr[1:], uint32(len(payload)))
	if _, err := s.Write(hdr); err != nil {
		return false
	}
	if _, err := s.Write(payload); err != nil {
		return false
	}
	return true
}
