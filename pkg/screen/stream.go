package screen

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

// StreamProtocolID is the no-PSK fallback for the screen-stream protocol. When
// a PSK is set the actual ID is PSK-derived (node.DeriveProtocolID) to remove
// the shared, framework-attributing "/app/stream/1.0.0" literal.
const StreamProtocolID = "/app/stream/1.0.0"

// streamProtocolID returns the PSK-derived stream protocol ID for a node.
func streamProtocolID(n *node.Node) protocol.ID {
	return protocol.ID(node.DeriveProtocolID(n.Config().PSK, "stream", StreamProtocolID))
}

const (
	FrameVideo byte = 0x01
	FrameStop  byte = 0x02
)

const maxFrameSize = 4 * 1024 * 1024

type StreamConfig struct {
	Peer    string `json:"p"`
	Width   int    `json:"w"`
	Height  int    `json:"h"`
	Quality int    `json:"q"`
}

type FrameCallback func(peerID string, jpeg []byte)

type StreamHandler struct {
	node     *node.Node
	callback FrameCallback
	mu       sync.RWMutex
}

func NewStreamHandler(n *node.Node) *StreamHandler {
	sh := &StreamHandler{node: n}
	n.Host().SetStreamHandler(streamProtocolID(n), sh.handleStream)
	return sh
}

func (sh *StreamHandler) SetFrameCallback(cb FrameCallback) {
	sh.mu.Lock()
	defer sh.mu.Unlock()
	sh.callback = cb
}

func (sh *StreamHandler) handleStream(s network.Stream) {
	defer s.Close()
	remotePeer := s.Conn().RemotePeer().String()
	logger.Info("Screen stream opened by %s", remotePeer)

	decoder := json.NewDecoder(s)
	var cfg StreamConfig
	if err := decoder.Decode(&cfg); err != nil {
		logger.Error("Screen stream config: %v", err)
		return
	}
	logger.Debug("Screen stream %dx%d q%d from %s", cfg.Width, cfg.Height, cfg.Quality, remotePeer)

	for {
		var hdr [5]byte
		if _, err := io.ReadFull(s, hdr[:]); err != nil {
			logger.Debug("Screen stream ended: %v", err)
			return
		}

		if hdr[0] == FrameStop {
			logger.Debug("Screen stream stopped by peer")
			return
		}

		frameLen := binary.BigEndian.Uint32(hdr[1:5])
		if frameLen > maxFrameSize {
			logger.Warn("Screen frame too large: %d", frameLen)
			return
		}

		frame := make([]byte, frameLen)
		if _, err := io.ReadFull(s, frame); err != nil {
			return
		}

		if hdr[0] == FrameVideo {
			sh.mu.RLock()
			cb := sh.callback
			sh.mu.RUnlock()
			if cb != nil {
				cb(remotePeer, frame)
			}
		}
	}
}

// StartCapture captures the local screen and streams JPEG frames to targetPeer.
// Called on the peer side when it receives a "screen" command from the operator.
func StartCapture(ctx context.Context, n *node.Node, targetPeerID string, quality, intervalMs int) error {
	target, err := n.PeerManager().ParsePeer(targetPeerID)
	if err != nil {
		return fmt.Errorf("invalid peer: %w", err)
	}

	streamCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	s, err := n.Host().NewStream(streamCtx, target, streamProtocolID(n))
	cancel()
	if err != nil {
		return fmt.Errorf("open stream: %w", err)
	}

	w, h := ScreenSize()
	cfg := StreamConfig{
		Peer:    n.ID().String(),
		Width:   w,
		Height:  h,
		Quality: quality,
	}
	if err := json.NewEncoder(s).Encode(cfg); err != nil {
		s.Close()
		return fmt.Errorf("send config: %w", err)
	}

	go captureLoop(ctx, s, quality, intervalMs)
	return nil
}

func captureLoop(ctx context.Context, s network.Stream, quality, intervalMs int) {
	defer s.Close()
	ticker := time.NewTicker(time.Duration(intervalMs) * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			s.Write([]byte{FrameStop, 0, 0, 0, 0})
			return
		case <-ticker.C:
			jpeg, _, _, err := CaptureJPEG(quality)
			if err != nil {
				continue
			}
			hdr := make([]byte, 5)
			hdr[0] = FrameVideo
			binary.BigEndian.PutUint32(hdr[1:], uint32(len(jpeg)))
			if _, err := s.Write(hdr); err != nil {
				return
			}
			if _, err := s.Write(jpeg); err != nil {
				return
			}
		}
	}
}
