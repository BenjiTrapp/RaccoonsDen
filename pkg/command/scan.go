package command

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// errSynUnsupported is returned by synScan when a raw SYN scan cannot be
// performed (unsupported platform, or insufficient privileges). The scan
// command falls back to a connect scan in that case.
var errSynUnsupported = errors.New("SYN scan unavailable (needs Linux + CAP_NET_RAW/root)")

// ScanResult holds the result of a single host probe.
type ScanResult struct {
	IP        string `json:"ip"`
	Alive     bool   `json:"alive"`
	OpenPorts []int  `json:"open_ports,omitempty"`
	Latency   int64  `json:"latency_ms,omitempty"` // TCP connect latency to first open port
	Hostname  string `json:"hostname,omitempty"`
}

// scanOptions controls the scan behaviour, including the Module N OPSEC knobs.
type scanOptions struct {
	ports       []int
	timeout     time.Duration
	concurrency int
	jitterMin   time.Duration // minimum sleep before each probe
	jitterMax   time.Duration // maximum sleep before each probe (0 = no jitter)
	shuffle     bool          // randomise host order to defeat sequential-sweep signatures
	randSrc     bool          // randomise the TCP source port per connection
	syn         bool          // half-open SYN scan (Linux + CAP_NET_RAW only)
	synDropRST  bool          // suppress kernel RSTs via a scoped nftables rule (needs CAP_NET_ADMIN + nft)
}

func defaultScanOptions() scanOptions {
	return scanOptions{
		ports:       []int{22, 80, 135, 443, 445, 3389, 5985, 8080},
		timeout:     1500 * time.Millisecond,
		concurrency: 128,
	}
}

// applyStealthPreset dials the scan down to a low-and-slow OPSEC profile:
// few concurrent probes, randomised timing, shuffled host order and randomised
// source ports. Explicit flags still override these afterwards.
func applyStealthPreset(o *scanOptions) {
	o.concurrency = 8
	o.jitterMin = 250 * time.Millisecond
	o.jitterMax = 1200 * time.Millisecond
	o.shuffle = true
	o.randSrc = true
	if o.timeout < 2*time.Second {
		o.timeout = 2 * time.Second
	}
}

// ScanCommand performs a TCP ping sweep on a CIDR range.
type ScanCommand struct{}

func NewScanCommand() *ScanCommand { return &ScanCommand{} }

func (c *ScanCommand) Name() string { return "scan" }
func (c *ScanCommand) Description() string {
	return "TCP ping sweep on a CIDR range (OPSEC: --stealth/--jitter/--shuffle/--rand-src-port/--syn)"
}

// Execute expects args in the form: "<cidr> [ports] [flags]"
//
//	scan 192.168.1.0/24                    → probes default ports
//	scan 192.168.1.0/24 22,80              → probes specified ports
//	scan 10.0.0.0/24 1-1024                → probes port range
//	scan 10.0.0.0/24 --stealth             → low-and-slow OPSEC preset
//	scan 10.0.0.0/24 22,443 --jitter 200-900 --shuffle --rand-src-port
//	scan 10.0.0.0/24 --syn                 → half-open SYN scan (Linux/root; falls back to connect)
func (c *ScanCommand) Execute(ctx context.Context, args string) (string, error) {
	cidr, opts, err := parseScanArgs(args)
	if err != nil {
		return "", err
	}

	ips, err := expandCIDR(cidr)
	if err != nil {
		return "", fmt.Errorf("invalid CIDR: %w", err)
	}

	// Cap to /16 to prevent accidental huge scans
	if len(ips) > 65536 {
		return "", fmt.Errorf("CIDR range too large (%d hosts, max 65536)", len(ips))
	}

	if opts.shuffle {
		shuffleIPs(ips)
	}

	var results []ScanResult
	if opts.syn {
		r, serr := synScan(ctx, ips, opts.ports, opts)
		if serr != nil {
			// Honest fallback — never claim a SYN scan ran when it didn't.
			emitProgress(ctx, "scan: "+serr.Error()+" — falling back to TCP connect scan")
			results = scanHosts(ctx, ips, opts)
		} else {
			results = r
		}
	} else {
		results = scanHosts(ctx, ips, opts)
	}

	data, _ := json.Marshal(results)
	return string(data), nil
}

// parseScanArgs parses "<cidr> [ports] [flags]" into a CIDR and scanOptions.
// Explicitly-set flags override the --stealth preset regardless of order.
func parseScanArgs(args string) (string, scanOptions, error) {
	opts := defaultScanOptions()
	toks := strings.Fields(args)
	if len(toks) == 0 {
		return "", opts, fmt.Errorf("usage: scan <cidr> [ports] [--stealth] [--jitter min-max] [--shuffle] [--rand-src-port] [--syn] [--syn-drop-rst] [--timeout ms] [--concurrency n]")
	}
	cidr := toks[0]

	var (
		stealth  bool
		portsSet bool
		shuffleP *bool
		randSrcP *bool
		timeoutP *time.Duration
		concP    *int
		jitMinP  *time.Duration
		jitMaxP  *time.Duration
	)

	needVal := func(i int, flag string) (string, error) {
		if i+1 >= len(toks) {
			return "", fmt.Errorf("%s requires a value", flag)
		}
		return toks[i+1], nil
	}

	for i := 1; i < len(toks); i++ {
		t := toks[i]
		if !strings.HasPrefix(t, "--") {
			if !portsSet {
				p, e := parsePorts(t)
				if e != nil {
					return "", opts, fmt.Errorf("invalid ports: %w", e)
				}
				opts.ports = p
				portsSet = true
				continue
			}
			return "", opts, fmt.Errorf("unexpected argument %q", t)
		}
		switch t {
		case "--stealth":
			stealth = true
		case "--syn":
			opts.syn = true
		case "--syn-drop-rst":
			opts.syn = true // implies a SYN scan
			opts.synDropRST = true
		case "--shuffle":
			v := true
			shuffleP = &v
		case "--no-shuffle":
			v := false
			shuffleP = &v
		case "--rand-src-port":
			v := true
			randSrcP = &v
		case "--ports":
			val, e := needVal(i, t)
			if e != nil {
				return "", opts, e
			}
			p, pe := parsePorts(val)
			if pe != nil {
				return "", opts, fmt.Errorf("invalid ports: %w", pe)
			}
			opts.ports = p
			portsSet = true
			i++
		case "--timeout":
			val, e := needVal(i, t)
			if e != nil {
				return "", opts, e
			}
			ms, pe := strconv.Atoi(val)
			if pe != nil || ms <= 0 {
				return "", opts, fmt.Errorf("invalid --timeout %q (want milliseconds)", val)
			}
			d := time.Duration(ms) * time.Millisecond
			timeoutP = &d
			i++
		case "--concurrency", "--rate":
			val, e := needVal(i, t)
			if e != nil {
				return "", opts, e
			}
			n, pe := strconv.Atoi(val)
			if pe != nil || n < 1 {
				return "", opts, fmt.Errorf("invalid %s %q", t, val)
			}
			concP = &n
			i++
		case "--jitter":
			val, e := needVal(i, t)
			if e != nil {
				return "", opts, e
			}
			lo, hi, pe := parseJitter(val)
			if pe != nil {
				return "", opts, pe
			}
			jitMinP, jitMaxP = &lo, &hi
			i++
		default:
			return "", opts, fmt.Errorf("unknown flag %q", t)
		}
	}

	// Compose: defaults → stealth preset → explicit overrides.
	if stealth {
		applyStealthPreset(&opts)
	}
	if shuffleP != nil {
		opts.shuffle = *shuffleP
	}
	if randSrcP != nil {
		opts.randSrc = *randSrcP
	}
	if timeoutP != nil {
		opts.timeout = *timeoutP
	}
	if concP != nil {
		opts.concurrency = *concP
	}
	if jitMinP != nil {
		opts.jitterMin = *jitMinP
	}
	if jitMaxP != nil {
		opts.jitterMax = *jitMaxP
	}

	return cidr, opts, nil
}

// parseJitter parses "min-max" or a single "max" (in milliseconds).
func parseJitter(spec string) (time.Duration, time.Duration, error) {
	if strings.Contains(spec, "-") {
		var lo, hi int
		if _, err := fmt.Sscanf(spec, "%d-%d", &lo, &hi); err != nil {
			return 0, 0, fmt.Errorf("invalid --jitter %q (want min-max in ms)", spec)
		}
		if lo < 0 || hi < lo {
			return 0, 0, fmt.Errorf("invalid --jitter range %q", spec)
		}
		return time.Duration(lo) * time.Millisecond, time.Duration(hi) * time.Millisecond, nil
	}
	v, err := strconv.Atoi(spec)
	if err != nil || v < 0 {
		return 0, 0, fmt.Errorf("invalid --jitter %q (want ms or min-max)", spec)
	}
	return 0, time.Duration(v) * time.Millisecond, nil
}

// emitProgress sends an out-of-band status line to the operator, if the
// executing context carries a progress callback.
func emitProgress(ctx context.Context, msg string) {
	if cb, ok := ctx.Value("progress_callback").(func(string)); ok && cb != nil {
		cb(msg)
	}
}

// secureIntn returns a uniform random int in [0, n) using crypto/rand.
func secureIntn(n int) int {
	if n <= 0 {
		return 0
	}
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0
	}
	return int(v.Int64())
}

// shuffleIPs performs an in-place crypto-random Fisher-Yates shuffle.
func shuffleIPs(ips []net.IP) {
	for i := len(ips) - 1; i > 0; i-- {
		j := secureIntn(i + 1)
		ips[i], ips[j] = ips[j], ips[i]
	}
}

// randomSourcePort returns a random ephemeral-range TCP port.
func randomSourcePort() int { return 1024 + secureIntn(65535-1024) }

// jitterSleep pauses for a crypto-random duration in [jitterMin, jitterMax]
// before a probe, defeating regular scan cadence. Aborts on context cancel.
func jitterSleep(ctx context.Context, opts scanOptions) {
	if opts.jitterMax <= 0 {
		return
	}
	d := opts.jitterMin
	if span := opts.jitterMax - opts.jitterMin; span > 0 {
		d += time.Duration(secureIntn(int(span/time.Millisecond)+1)) * time.Millisecond
	}
	if d <= 0 {
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	}
}

// expandCIDR returns all host IPs in a CIDR range.
func expandCIDR(cidr string) ([]net.IP, error) {
	ip, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		// Maybe it's a single IP
		single := net.ParseIP(cidr)
		if single == nil {
			return nil, err
		}
		return []net.IP{single}, nil
	}

	var ips []net.IP
	for cur := ip.Mask(ipNet.Mask); ipNet.Contains(cur); inc(cur) {
		cp := make(net.IP, len(cur))
		copy(cp, cur)
		ips = append(ips, cp)
	}
	// Remove network and broadcast addresses for /24+
	if len(ips) > 2 {
		ips = ips[1 : len(ips)-1]
	}
	return ips, nil
}

func inc(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] > 0 {
			break
		}
	}
}

// parsePorts parses port specs like "22,80,443" or "1-1024" or "22,80,100-200"
func parsePorts(spec string) ([]int, error) {
	var ports []int
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if strings.Contains(part, "-") {
			var lo, hi int
			if _, err := fmt.Sscanf(part, "%d-%d", &lo, &hi); err != nil {
				return nil, fmt.Errorf("bad range %q", part)
			}
			if lo > hi || lo < 1 || hi > 65535 {
				return nil, fmt.Errorf("bad range %d-%d", lo, hi)
			}
			for p := lo; p <= hi; p++ {
				ports = append(ports, p)
			}
		} else {
			var p int
			if _, err := fmt.Sscanf(part, "%d", &p); err != nil {
				return nil, fmt.Errorf("bad port %q", part)
			}
			if p < 1 || p > 65535 {
				return nil, fmt.Errorf("bad port %d", p)
			}
			ports = append(ports, p)
		}
	}
	return ports, nil
}

// scanHosts probes all IPs concurrently and returns only alive hosts.
func scanHosts(ctx context.Context, ips []net.IP, opts scanOptions) []ScanResult {
	jobs := make(chan net.IP, opts.concurrency)
	var results []ScanResult
	var mu sync.Mutex
	var wg sync.WaitGroup

	// Workers
	for i := 0; i < opts.concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range jobs {
				if ctx.Err() != nil {
					return
				}
				r := probeHost(ctx, ip, opts)
				if r.Alive {
					mu.Lock()
					results = append(results, r)
					mu.Unlock()
				}
			}
		}()
	}

	// Feed jobs
	for _, ip := range ips {
		select {
		case jobs <- ip:
		case <-ctx.Done():
		}
	}
	close(jobs)
	wg.Wait()

	return results
}

// probeHost tries to TCP-connect to each port on the host.
func probeHost(ctx context.Context, ip net.IP, opts scanOptions) ScanResult {
	result := ScanResult{IP: ip.String()}

	for _, port := range opts.ports {
		if ctx.Err() != nil {
			break
		}
		jitterSleep(ctx, opts)
		latency, ok := dialProbe(ctx, ip, port, opts)
		if ok {
			result.Alive = true
			result.OpenPorts = append(result.OpenPorts, port)
			if result.Latency == 0 || latency < result.Latency {
				result.Latency = latency
			}
		}
	}

	// Reverse DNS lookup disabled by default — it generates DNS queries
	// that are visible to network monitors and EDR.  The operator can
	// re-enable it in the future via a flag if needed.

	return result
}

// dialProbe performs a single TCP connect attempt, optionally from a
// randomised source port. Returns the connect latency and whether it succeeded.
func dialProbe(ctx context.Context, ip net.IP, port int, opts scanOptions) (int64, bool) {
	addr := net.JoinHostPort(ip.String(), strconv.Itoa(port))
	d := net.Dialer{Timeout: opts.timeout}
	if opts.randSrc {
		d.LocalAddr = &net.TCPAddr{Port: randomSourcePort()}
		d.Control = reusePortControl
	}
	start := time.Now()
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return 0, false
	}
	latency := time.Since(start).Milliseconds()
	conn.Close()
	return latency, true
}

// isICMPReachable performs a raw ICMP echo (requires privileges on most OS).
// Unused in default scan but available for future enhancement.
func isICMPReachable(ip net.IP, timeout time.Duration) bool {
	conn, err := net.DialTimeout("ip4:icmp", ip.String(), timeout)
	if err != nil {
		return false
	}
	defer conn.Close()

	conn.SetDeadline(time.Now().Add(timeout))

	// Build ICMP echo request
	msg := make([]byte, 8)
	msg[0] = 8 // Echo request
	msg[1] = 0
	msg[4] = 0 // ID
	msg[5] = 1
	msg[6] = 0 // Seq
	msg[7] = 1

	// Checksum
	cs := icmpChecksum(msg)
	binary.BigEndian.PutUint16(msg[2:4], cs)

	if _, err := conn.Write(msg); err != nil {
		return false
	}

	buf := make([]byte, 1500)
	_, err = conn.Read(buf)
	return err == nil
}

// icmpChecksum computes the standard 16-bit one's-complement Internet checksum.
// Reused for IP/TCP header checksums in the SYN scanner.
func icmpChecksum(data []byte) uint16 {
	var sum uint32
	for i := 0; i < len(data)-1; i += 2 {
		sum += uint32(data[i])<<8 | uint32(data[i+1])
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	sum = (sum >> 16) + (sum & 0xffff)
	sum += sum >> 16
	return ^uint16(sum)
}

// sortInts is a tiny helper kept local so SYN results stay ordered.
func sortInts(s []int) { sort.Ints(s) }
