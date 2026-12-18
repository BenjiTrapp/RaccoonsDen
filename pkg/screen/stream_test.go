package screen

import (
	"encoding/json"
	"testing"
)

func TestStreamConfig_JSON_Roundtrip(t *testing.T) {
	cfg := StreamConfig{
		Peer:    "12D3KooW...",
		Width:   1920,
		Height:  1080,
		Quality: 75,
	}

	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}

	var decoded StreamConfig
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}

	if decoded.Peer != cfg.Peer {
		t.Errorf("Peer = %q, want %q", decoded.Peer, cfg.Peer)
	}
	if decoded.Width != cfg.Width {
		t.Errorf("Width = %d, want %d", decoded.Width, cfg.Width)
	}
	if decoded.Height != cfg.Height {
		t.Errorf("Height = %d, want %d", decoded.Height, cfg.Height)
	}
	if decoded.Quality != cfg.Quality {
		t.Errorf("Quality = %d, want %d", decoded.Quality, cfg.Quality)
	}
}

func TestStreamConfig_JSON_ShortKeys(t *testing.T) {
	data, _ := json.Marshal(StreamConfig{Peer: "x", Width: 1, Height: 2, Quality: 3})
	raw := make(map[string]interface{})
	json.Unmarshal(data, &raw)

	for _, key := range []string{"p", "w", "h", "q"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("expected JSON key %q, not found in %s", key, string(data))
		}
	}
}

func TestFrameConstants(t *testing.T) {
	if FrameVideo != 0x01 {
		t.Errorf("FrameVideo = 0x%02x, want 0x01", FrameVideo)
	}
	if FrameStop != 0x02 {
		t.Errorf("FrameStop = 0x%02x, want 0x02", FrameStop)
	}
}

func TestMaxFrameSize(t *testing.T) {
	if maxFrameSize != 4*1024*1024 {
		t.Errorf("maxFrameSize = %d, want 4MB", maxFrameSize)
	}
}

func TestStreamProtocolID(t *testing.T) {
	if StreamProtocolID != "/app/stream/1.0.0" {
		t.Errorf("StreamProtocolID = %q", StreamProtocolID)
	}
}
