package relayscan

import (
	"sort"
	"sync"
	"time"
)

// Severity ranks a host's relay attractiveness.
type Severity int

const (
	SevNone Severity = iota
	SevInfo
	SevMedium
	SevHigh
)

func (s Severity) String() string {
	switch s {
	case SevHigh:
		return "HIGH"
	case SevMedium:
		return "MEDIUM"
	case SevInfo:
		return "INFO"
	default:
		return "NONE"
	}
}

// Finding is the per-host scan result.
type Finding struct {
	Host      string           `json:"host"`
	SMB       *SMB2Result      `json:"smb,omitempty"`
	HTTP      []*HTTPResult    `json:"http,omitempty"`
	Coercion  []CoercionSignal `json:"coercion,omitempty"`
	Relayable bool             `json:"relayable"`
	Severity  Severity         `json:"-"`
	SevLabel  string           `json:"severity"`
	Reasons   []string         `json:"reasons,omitempty"`
	Gaps      []string         `json:"gaps,omitempty"` // honest "not-probed / not-confirmed" notes
}

// Config controls a scan. The SMB and coercion probes run by default; set the
// Skip* flags to disable them (a scanner should probe unless told otherwise).
type Config struct {
	Threads      int           // concurrent host workers (default 10)
	Timeout      time.Duration // per-probe timeout (default 5s)
	HTTPPaths    []string      // URLs/paths to probe per host for NTLM (default none)
	SkipSMB      bool          // disable the SMB2 signing probe
	SkipCoercion bool          // disable coercion-surface probers
	HTTPScheme   string        // "http" or "https" when building per-host URLs (default "http")
}

func (c *Config) applyDefaults() {
	if c.Threads <= 0 {
		c.Threads = 10
	}
	if c.Timeout <= 0 {
		c.Timeout = 5 * time.Second
	}
	if c.HTTPScheme == "" {
		c.HTTPScheme = "http"
	}
}

// Scan probes every host and returns findings sorted by severity (highest
// first). Hosts are processed by a bounded worker pool.
func Scan(hosts []string, cfg Config) []Finding {
	cfg.applyDefaults()

	out := make([]Finding, len(hosts))
	sem := make(chan struct{}, cfg.Threads)
	var wg sync.WaitGroup

	for i, h := range hosts {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, host string) {
			defer wg.Done()
			defer func() { <-sem }()
			out[i] = scanHost(host, cfg)
		}(i, h)
	}
	wg.Wait()

	sort.SliceStable(out, func(i, j int) bool { return out[i].Severity > out[j].Severity })
	return out
}

func scanHost(host string, cfg Config) Finding {
	f := Finding{Host: host}

	if !cfg.SkipSMB {
		if res, err := ProbeSMB2Signing(host, cfg.Timeout); err == nil {
			f.SMB = res
			if res.Relayable() {
				f.Relayable = true
				f.Reasons = append(f.Reasons, "SMB2 signing NOT required → SMB relay target")
			} else {
				f.Reasons = append(f.Reasons, "SMB2 signing required → not SMB-relayable")
			}
		}
	}

	for _, path := range cfg.HTTPPaths {
		url := buildURL(cfg.HTTPScheme, host, path)
		if res, err := ProbeHTTPNTLM(url, cfg.Timeout); err == nil && res.Relayable() {
			f.HTTP = append(f.HTTP, res)
			f.Relayable = true
			f.Reasons = append(f.Reasons,
				"HTTP NTLM endpoint "+url+" → relayable pending EPA")
			f.Gaps = append(f.Gaps, "EPA/channel-binding enforcement at "+url+" not confirmed remotely")
		}
	}

	if !cfg.SkipCoercion {
		for _, p := range DefaultProbers() {
			sig, err := p.Probe(host, cfg.Timeout)
			if err == ErrNotImplemented {
				f.Gaps = append(f.Gaps, string(p.Vector())+": "+sig.Note)
				continue
			}
			if err != nil {
				continue
			}
			if sig.Present {
				f.Coercion = append(f.Coercion, sig)
			}
		}
	}

	f.Severity = severityOf(&f)
	f.SevLabel = f.Severity.String()
	return f
}

// severityOf ranks a finding. SMB-relayable is the strongest signal (a
// signing-disabled host is a turn-key relay target); an NTLM HTTP endpoint is
// medium (EPA unknown); coercion-only candidacy is informational.
func severityOf(f *Finding) Severity {
	if f.SMB != nil && f.SMB.Relayable() {
		return SevHigh
	}
	if len(f.HTTP) > 0 {
		return SevMedium
	}
	if len(f.Coercion) > 0 {
		return SevInfo
	}
	return SevNone
}

func buildURL(scheme, host, path string) string {
	if len(path) > 0 && (len(path) < 4 || path[:4] != "http") {
		if path[0] != '/' {
			path = "/" + path
		}
		return scheme + "://" + host + path
	}
	return path // path was already a full URL
}
