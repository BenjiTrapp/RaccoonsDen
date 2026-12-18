package protocol

import (
	"bytes"
	"sync"
	"testing"
	"time"
)

func TestPadMessage_Roundtrip(t *testing.T) {
	original := []byte("hello world")
	padded := PadMessage(original)
	recovered, err := UnpadMessage(padded)
	if err != nil {
		t.Fatalf("UnpadMessage: %v", err)
	}
	if !bytes.Equal(recovered, original) {
		t.Errorf("roundtrip mismatch: got %q, want %q", recovered, original)
	}
}

func TestPadMessage_BlockAligned(t *testing.T) {
	for _, size := range []int{1, 50, 100, 123, 127, 128, 200, 500, 1000} {
		data := make([]byte, size)
		padded := PadMessage(data)
		if len(padded)%padBlockSize != 0 {
			t.Errorf("PadMessage(%d bytes) = %d bytes, not aligned to %d", size, len(padded), padBlockSize)
		}
	}
}

func TestPadMessage_LargerThanInput(t *testing.T) {
	data := []byte("short")
	padded := PadMessage(data)
	if len(padded) <= len(data) {
		t.Errorf("padded %d should be larger than input %d", len(padded), len(data))
	}
}

func TestPadMessage_DifferentSizesSameBlock(t *testing.T) {
	// Messages with slightly different sizes should pad to the same block
	d1 := make([]byte, 10)
	d2 := make([]byte, 50)
	p1 := PadMessage(d1)
	p2 := PadMessage(d2)
	if len(p1) != len(p2) {
		t.Errorf("10 bytes padded to %d, 50 bytes padded to %d — expected same block", len(p1), len(p2))
	}
}

func TestUnpadMessage_TooShort(t *testing.T) {
	_, err := UnpadMessage([]byte{1, 2})
	if err == nil {
		t.Error("expected error for too-short data")
	}
}

func TestUnpadMessage_CorruptLength(t *testing.T) {
	data := make([]byte, 128)
	// Set real length to 999 which exceeds buffer
	data[0] = 0
	data[1] = 0
	data[2] = 0x03
	data[3] = 0xE7
	_, err := UnpadMessage(data)
	if err == nil {
		t.Error("expected error for corrupt length field")
	}
}

func TestPadMessage_EmptyInput(t *testing.T) {
	padded := PadMessage([]byte{})
	recovered, err := UnpadMessage(padded)
	if err != nil {
		t.Fatalf("UnpadMessage: %v", err)
	}
	if len(recovered) != 0 {
		t.Errorf("expected empty, got %d bytes", len(recovered))
	}
}

func TestPadMessage_MaxSize(t *testing.T) {
	data := make([]byte, maxPadSize+100)
	padded := PadMessage(data)
	recovered, err := UnpadMessage(padded)
	if err != nil {
		t.Fatalf("UnpadMessage: %v", err)
	}
	if !bytes.Equal(recovered, data) {
		t.Error("large message roundtrip failed")
	}
}

func TestGenerateCoverTraffic(t *testing.T) {
	cover := generateCoverTraffic()
	if len(cover) < padBlockSize {
		t.Errorf("cover traffic too small: %d", len(cover))
	}
	if !IsCoverTraffic(cover) {
		t.Error("IsCoverTraffic should return true for generated cover traffic")
	}
}

func TestIsCoverTraffic_RealMessage(t *testing.T) {
	padded := PadMessage([]byte("real data"))
	if IsCoverTraffic(padded) {
		t.Error("IsCoverTraffic should return false for real messages")
	}
}

func TestIsCoverTraffic_TooShort(t *testing.T) {
	if IsCoverTraffic([]byte{0xFF}) {
		t.Error("IsCoverTraffic should return false for short data")
	}
}

func TestIsCoverTraffic_WrongFlag(t *testing.T) {
	data := make([]byte, 128)
	data[0] = 0x01
	if IsCoverTraffic(data) {
		t.Error("IsCoverTraffic should return false for wrong flag byte")
	}
}

func TestCryptoRandDuration(t *testing.T) {
	min := 100 * time.Millisecond
	max := 500 * time.Millisecond
	for range 50 {
		d := cryptoRandDuration(min, max)
		if d < min || d > max {
			t.Errorf("cryptoRandDuration = %v, out of [%v, %v]", d, min, max)
		}
	}
}

func TestCryptoRandDuration_EqualMinMax(t *testing.T) {
	d := cryptoRandDuration(100*time.Millisecond, 100*time.Millisecond)
	if d != 100*time.Millisecond {
		t.Errorf("expected exactly 100ms, got %v", d)
	}
}

func TestCryptoRandInt(t *testing.T) {
	for range 50 {
		n := cryptoRandInt(10, 20)
		if n < 10 || n >= 20 {
			t.Errorf("cryptoRandInt = %d, out of [10, 20)", n)
		}
	}
}

func TestShaper_Enqueue_Emits(t *testing.T) {
	var mu sync.Mutex
	var received [][]byte

	cfg := ShaperConfig{
		HeartbeatMin: 10 * time.Second,
		HeartbeatMax: 20 * time.Second,
		SendInterval: 1 * time.Millisecond,
	}

	s := NewShaper(cfg, func(data []byte) {
		mu.Lock()
		received = append(received, data)
		mu.Unlock()
	})
	s.Start()

	s.Enqueue([]byte("msg1"))
	s.Enqueue([]byte("msg2"))

	time.Sleep(100 * time.Millisecond)
	s.Stop()

	mu.Lock()
	defer mu.Unlock()

	realCount := 0
	for _, r := range received {
		if !IsCoverTraffic(r) {
			realCount++
		}
	}
	if realCount < 2 {
		t.Errorf("expected at least 2 real messages emitted, got %d (total %d)", realCount, len(received))
	}
}

func TestShaper_Stop(t *testing.T) {
	cfg := ShaperConfig{
		HeartbeatMin: 5 * time.Millisecond,
		HeartbeatMax: 10 * time.Millisecond,
		SendInterval: 1 * time.Millisecond,
	}

	s := NewShaper(cfg, func(data []byte) {})
	s.Start()
	s.Stop()
}

func TestShaper_Heartbeat_EmitsCover(t *testing.T) {
	var mu sync.Mutex
	var received [][]byte

	cfg := ShaperConfig{
		HeartbeatMin: 5 * time.Millisecond,
		HeartbeatMax: 15 * time.Millisecond,
		SendInterval: 50 * time.Millisecond,
	}

	s := NewShaper(cfg, func(data []byte) {
		mu.Lock()
		received = append(received, data)
		mu.Unlock()
	})
	s.Start()

	time.Sleep(100 * time.Millisecond)
	s.Stop()

	mu.Lock()
	defer mu.Unlock()

	coverCount := 0
	for _, r := range received {
		if IsCoverTraffic(r) {
			coverCount++
		}
	}
	if coverCount < 1 {
		t.Errorf("expected at least 1 cover traffic message, got %d (total %d)", coverCount, len(received))
	}
}

func TestDefaultShaperConfig(t *testing.T) {
	cfg := DefaultShaperConfig()
	if cfg.HeartbeatMin <= 0 || cfg.HeartbeatMax <= 0 || cfg.SendInterval <= 0 {
		t.Error("default config has zero/negative values")
	}
	if cfg.HeartbeatMin >= cfg.HeartbeatMax {
		t.Error("HeartbeatMin should be less than HeartbeatMax")
	}
}
