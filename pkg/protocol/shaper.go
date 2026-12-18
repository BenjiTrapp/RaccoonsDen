package protocol

import (
	"crypto/rand"
	"encoding/binary"
	"math/big"
	"sync"
	"time"

	"internal/sync-mesh/pkg/logger"
	"internal/sync-mesh/pkg/safego"
)

const (
	padBlockSize    = 128
	maxPadSize      = 2048
	shaperQueueSize = 256
)

type ShaperConfig struct {
	HeartbeatMin time.Duration // minimum heartbeat interval
	HeartbeatMax time.Duration // maximum heartbeat interval
	SendInterval time.Duration // minimum interval between outgoing messages
}

func DefaultShaperConfig() ShaperConfig {
	return ShaperConfig{
		HeartbeatMin: 15 * time.Second,
		HeartbeatMax: 45 * time.Second,
		SendInterval: 50 * time.Millisecond,
	}
}

type Shaper struct {
	cfg    ShaperConfig
	queue  chan []byte
	emit   func([]byte)
	stopCh chan struct{}
	wg     sync.WaitGroup
}

func NewShaper(cfg ShaperConfig, emit func([]byte)) *Shaper {
	return &Shaper{
		cfg:    cfg,
		queue:  make(chan []byte, shaperQueueSize),
		emit:   emit,
		stopCh: make(chan struct{}),
	}
}

func (s *Shaper) Start() {
	s.wg.Add(2)
	safego.GoOnce("shaper-drain", s.drainLoop)
	safego.GoOnce("shaper-heartbeat", s.heartbeatLoop)
}

func (s *Shaper) Stop() {
	close(s.stopCh)
	s.wg.Wait()
}

func (s *Shaper) Enqueue(data []byte) {
	select {
	case s.queue <- data:
	default:
		logger.Debug("Shaper queue full, sending directly")
		s.emit(data)
	}
}

func (s *Shaper) drainLoop() {
	defer s.wg.Done()
	for {
		select {
		case <-s.stopCh:
			return
		case data := <-s.queue:
			s.emit(data)
			jitter := cryptoRandDuration(s.cfg.SendInterval/2, s.cfg.SendInterval*2)
			select {
			case <-time.After(jitter):
			case <-s.stopCh:
				return
			}
		}
	}
}

func (s *Shaper) heartbeatLoop() {
	defer s.wg.Done()
	for {
		interval := cryptoRandDuration(s.cfg.HeartbeatMin, s.cfg.HeartbeatMax)
		select {
		case <-time.After(interval):
			cover := generateCoverTraffic()
			s.emit(cover)
		case <-s.stopCh:
			return
		}
	}
}

func PadMessage(data []byte) []byte {
	padded := padToBlock(data, padBlockSize, maxPadSize)
	return padded
}

func UnpadMessage(data []byte) ([]byte, error) {
	return unpadFromBlock(data)
}

func padToBlock(data []byte, blockSize, maxSize int) []byte {
	realLen := len(data)
	paddedLen := ((realLen + 4 + blockSize - 1) / blockSize) * blockSize
	if paddedLen > maxSize {
		paddedLen = maxSize
	}
	if paddedLen < realLen+4 {
		paddedLen = realLen + 4
	}

	buf := make([]byte, paddedLen)
	binary.BigEndian.PutUint32(buf[:4], uint32(realLen))
	copy(buf[4:], data)

	if paddedLen > realLen+4 {
		rand.Read(buf[realLen+4:])
	}
	return buf
}

func unpadFromBlock(data []byte) ([]byte, error) {
	if len(data) < 4 {
		return nil, errShortRead
	}
	realLen := binary.BigEndian.Uint32(data[:4])
	if int(realLen) > len(data)-4 {
		return nil, errShortRead
	}
	return data[4 : 4+realLen], nil
}

// coverFlag tags a padding-only frame (flag byte 0xFF, real-length field 0) so
// the receiver drops it instead of treating it as a message. This marker lives
// INSIDE the shaped payload, which is itself carried over the Noise-encrypted
// (and optionally uTLS/obfs) stream — so it is not visible to a passive network
// observer, and cover traffic still defeats external flow/volume correlation as
// intended. Rest-gap (documented, LOW): an already-authenticated mesh peer CAN
// distinguish cover from real frames by this flag. That is by design — cover
// traffic hides the mesh from outsiders, not from peers that already share the
// session — so the marker is intentionally not obfuscated per-deployment.
const coverFlag byte = 0xFF

func generateCoverTraffic() []byte {
	size := cryptoRandInt(padBlockSize, padBlockSize*4)
	buf := make([]byte, size)
	rand.Read(buf)
	buf[0] = coverFlag
	binary.BigEndian.PutUint32(buf[1:5], 0)
	return buf
}

func IsCoverTraffic(data []byte) bool {
	if len(data) < 5 {
		return false
	}
	return data[0] == coverFlag && binary.BigEndian.Uint32(data[1:5]) == 0
}

func cryptoRandDuration(min, max time.Duration) time.Duration {
	diff := max - min
	if diff <= 0 {
		return min
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(diff)))
	if err != nil {
		return min
	}
	return min + time.Duration(n.Int64())
}

func cryptoRandInt(min, max int) int {
	diff := max - min
	if diff <= 0 {
		return min
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(diff)))
	if err != nil {
		return min
	}
	return min + int(n.Int64())
}
