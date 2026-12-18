//go:build linux

package command

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// synScan performs a half-open TCP SYN scan using raw sockets. IPv4 targets go
// through an AF_INET raw socket with a hand-built IP+TCP header; IPv6 targets
// go through an AF_INET6 raw socket where the kernel builds the IPv6 header and
// (via IPV6_CHECKSUM) computes the TCP checksum for us.
//
// It requires CAP_NET_RAW (typically root). If a raw socket for a family that
// has targets cannot be opened, synScan returns errSynUnsupported so the caller
// falls back to a full connect scan — the honesty contract: we never report a
// SYN scan that did not fully run, and we never silently drop a family.
//
// Kernel-RST behaviour: the host kernel has no socket state for our hand-crafted
// flow, so it answers each SYN-ACK with its own RST. This does not affect scan
// results (we record the port from the SYN-ACK before the RST is emitted) — it
// is purely an on-wire footprint. Opt-in suppression via opts.synDropRST
// installs a scoped nftables OUTPUT-drop rule for our source port (both address
// families) with guaranteed teardown; see suppressRST. Without it — or if the
// rule cannot be installed — the RST is left in place and we say so.
func synScan(ctx context.Context, ips []net.IP, ports []int, opts scanOptions) ([]ScanResult, error) {
	v4, v6 := partitionByFamily(ips)
	if len(v4) == 0 && len(v6) == 0 {
		return nil, fmt.Errorf("%w (no targets)", errSynUnsupported)
	}

	// One source port for the whole scan so a single nft rule covers every probe.
	srcPort := uint16(randomSourcePort())

	// Opt-in RST suppression, scoped to our source port and torn down on return.
	if opts.synDropRST {
		cleanup, err := suppressRST(ctx, srcPort)
		if err != nil {
			// Honest: the scan still runs correctly, we just leave the RSTs.
			emitProgress(ctx, "scan: RST suppression unavailable ("+err.Error()+") — kernel RSTs left in place")
		} else {
			defer cleanup()
		}
	}

	var results []ScanResult
	// A per-family failure aborts to a full connect-scan fallback rather than
	// returning a partial (family-incomplete) SYN result set.
	if len(v4) > 0 {
		r, err := synScan4(ctx, v4, ports, opts, srcPort)
		if err != nil {
			return nil, err
		}
		results = append(results, r...)
	}
	if len(v6) > 0 {
		r, err := synScan6(ctx, v6, ports, opts, srcPort)
		if err != nil {
			return nil, err
		}
		results = append(results, r...)
	}
	return results, nil
}

// partitionByFamily splits targets into IPv4 and IPv6 buckets. Anything that is
// neither a parseable v4 nor v6 address is dropped.
func partitionByFamily(ips []net.IP) (v4, v6 []net.IP) {
	for _, ip := range ips {
		if ip.To4() != nil {
			v4 = append(v4, ip)
		} else if ip.To16() != nil {
			v6 = append(v6, ip)
		}
	}
	return v4, v6
}

// synScan4 is the IPv4 half-open scan over an AF_INET raw socket. srcPort is the
// shared scan source port chosen by the dispatcher.
func synScan4(ctx context.Context, ips []net.IP, ports []int, opts scanOptions, srcPort uint16) ([]ScanResult, error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_TCP)
	if err != nil {
		return nil, fmt.Errorf("%w (%v)", errSynUnsupported, err)
	}
	defer syscall.Close(fd)

	if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_HDRINCL, 1); err != nil {
		return nil, fmt.Errorf("%w (IP_HDRINCL: %v)", errSynUnsupported, err)
	}
	// Bounded receive timeout keeps the reader loop responsive to shutdown.
	tv := syscall.Timeval{Sec: 0, Usec: 200000}
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)

	// Build the target list, resolving the outbound source IP per host.
	type tgt struct {
		ip    net.IP
		port  int
		srcIP net.IP
	}
	var targets []tgt
	srcCache := map[string]net.IP{}
	for _, ip := range ips {
		v4 := ip.To4()
		if v4 == nil {
			continue
		}
		key := v4.String()
		src, ok := srcCache[key]
		if !ok {
			src = localSourceIP(v4)
			srcCache[key] = src
		}
		if src == nil || src.To4() == nil {
			continue
		}
		for _, p := range ports {
			targets = append(targets, tgt{ip: v4, port: p, srcIP: src.To4()})
		}
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("%w (no IPv4 route to targets)", errSynUnsupported)
	}

	open := map[string]bool{} // "ip:port" -> open
	var mu sync.Mutex

	deadline := time.Now().Add(opts.timeout + 2*time.Second)
	done := make(chan struct{})
	var rwg sync.WaitGroup
	rwg.Add(1)
	go func() {
		defer rwg.Done()
		buf := make([]byte, 1500)
		for {
			select {
			case <-done:
				return
			default:
			}
			if time.Now().After(deadline) {
				return
			}
			n, _, rerr := syscall.Recvfrom(fd, buf, 0)
			if rerr != nil {
				continue // timeout / EAGAIN
			}
			srcIP, sp, _, flags, ok := parseIPv4TCP(buf[:n])
			if !ok || flags&0x12 != 0x12 { // want SYN(0x02)+ACK(0x10)
				continue
			}
			// The reply's dst port must be our scan source port.
			if _, dp, dpOK := replyDstPort(buf[:n]); !dpOK || dp != srcPort {
				continue
			}
			key := srcIP.String() + ":" + strconv.Itoa(int(sp))
			mu.Lock()
			open[key] = true
			mu.Unlock()
		}
	}()

	// Emit SYNs with optional inter-probe jitter.
	for _, t := range targets {
		if ctx.Err() != nil {
			break
		}
		jitterSleep(ctx, opts)
		pkt := buildSYN(t.srcIP, t.ip, srcPort, uint16(t.port))
		var sa syscall.SockaddrInet4
		copy(sa.Addr[:], t.ip)
		sa.Port = t.port
		_ = syscall.Sendto(fd, pkt, 0, &sa)
	}

	waitForReplies(ctx, opts, done, &rwg)
	return assembleResults(open, &mu), nil
}

// synScan6 is the IPv6 half-open scan over an AF_INET6 raw socket. The kernel
// builds the IPv6 header; IPV6_CHECKSUM lets it compute the TCP checksum (which
// depends on the kernel-chosen source address), so we only craft the TCP
// segment. Unlike IPv4 raw, received packets carry no IP header — the source
// address comes from the recvfrom sockaddr.
func synScan6(ctx context.Context, ips []net.IP, ports []int, opts scanOptions, srcPort uint16) ([]ScanResult, error) {
	fd, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_RAW, syscall.IPPROTO_TCP)
	if err != nil {
		return nil, fmt.Errorf("%w (IPv6: %v)", errSynUnsupported, err)
	}
	defer syscall.Close(fd)

	// Offset 16 = the TCP checksum field; the kernel fills it using its chosen
	// source address, so we do not build an IPv6 pseudo-header ourselves.
	if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, syscall.IPV6_CHECKSUM, 16); err != nil {
		return nil, fmt.Errorf("%w (IPV6_CHECKSUM: %v)", errSynUnsupported, err)
	}
	tv := syscall.Timeval{Sec: 0, Usec: 200000}
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)

	// A v6 target is reachable only if the host has a v6 source route to it.
	type tgt struct {
		ip   net.IP
		port int
	}
	var targets []tgt
	for _, ip := range ips {
		v16 := ip.To16()
		if v16 == nil || ip.To4() != nil {
			continue
		}
		if localSourceIP(v16) == nil {
			continue // no v6 route to this host
		}
		for _, p := range ports {
			targets = append(targets, tgt{ip: v16, port: p})
		}
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("%w (no IPv6 route to targets)", errSynUnsupported)
	}

	open := map[string]bool{}
	var mu sync.Mutex

	deadline := time.Now().Add(opts.timeout + 2*time.Second)
	done := make(chan struct{})
	var rwg sync.WaitGroup
	rwg.Add(1)
	go func() {
		defer rwg.Done()
		buf := make([]byte, 1500)
		for {
			select {
			case <-done:
				return
			default:
			}
			if time.Now().After(deadline) {
				return
			}
			n, from, rerr := syscall.Recvfrom(fd, buf, 0)
			if rerr != nil {
				continue
			}
			// IPPROTO_TCP raw v6 delivers the bare TCP segment.
			sp, flags, ok := parseTCPSegment(buf[:n])
			if !ok || flags&0x12 != 0x12 {
				continue
			}
			if _, dp, dpOK := replyTCPPorts(buf[:n]); !dpOK || dp != srcPort {
				continue
			}
			sa6, ok := from.(*syscall.SockaddrInet6)
			if !ok {
				continue
			}
			srcIP := make(net.IP, 16)
			copy(srcIP, sa6.Addr[:])
			key := "[" + srcIP.String() + "]:" + strconv.Itoa(int(sp))
			mu.Lock()
			open[key] = true
			mu.Unlock()
		}
	}()

	for _, t := range targets {
		if ctx.Err() != nil {
			break
		}
		jitterSleep(ctx, opts)
		seg := buildSYN6(srcPort, uint16(t.port))
		var sa syscall.SockaddrInet6
		copy(sa.Addr[:], t.ip.To16())
		_ = syscall.Sendto(fd, seg, 0, &sa)
	}

	waitForReplies(ctx, opts, done, &rwg)
	return assembleResults(open, &mu), nil
}

// waitForReplies gives late replies a chance to arrive, then stops the reader.
func waitForReplies(ctx context.Context, opts scanOptions, done chan struct{}, rwg *sync.WaitGroup) {
	waitTil := time.Now().Add(opts.timeout)
	for time.Now().Before(waitTil) && ctx.Err() == nil {
		time.Sleep(50 * time.Millisecond)
	}
	close(done)
	rwg.Wait()
}

// assembleResults turns the "host:port -> open" set into per-host ScanResults.
// The key host may be an IPv4 dotted address or a bracketed IPv6 address.
func assembleResults(open map[string]bool, mu *sync.Mutex) []ScanResult {
	byIP := map[string]*ScanResult{}
	mu.Lock()
	for key := range open {
		host, portStr, err := net.SplitHostPort(key)
		if err != nil {
			continue
		}
		p, _ := strconv.Atoi(portStr)
		r := byIP[host]
		if r == nil {
			r = &ScanResult{IP: host, Alive: true}
			byIP[host] = r
		}
		r.OpenPorts = append(r.OpenPorts, p)
	}
	mu.Unlock()

	var out []ScanResult
	for _, r := range byIP {
		sortInts(r.OpenPorts)
		out = append(out, *r)
	}
	return out
}

// suppressRST installs a scoped nftables rule that drops outbound TCP RSTs whose
// source port is our scan source port, so the kernel's unsolicited RST to each
// SYN-ACK never reaches the target. It uses a dedicated `inet` table (covering
// both IPv4 and IPv6) so teardown is a single atomic table delete — the returned
// cleanup removes everything we added, even if ctx was cancelled.
//
// Requires the `nft` binary and CAP_NET_ADMIN; if either is missing the add
// fails and the caller keeps scanning without suppression (honest: we only claim
// suppression when the rule is actually in place). Legacy iptables-only hosts
// are a documented rest-gap. Note: shelling out to `nft` is itself a host
// artifact (process creation) — the cost of opting in.
func suppressRST(ctx context.Context, srcPort uint16) (func(), error) {
	table := "rd_synscan"
	for _, args := range nftRSTDropArgs(table, srcPort) {
		out, err := exec.CommandContext(ctx, "nft", args...).CombinedOutput()
		if err != nil {
			// Best-effort teardown of anything partially created.
			_ = exec.Command("nft", "delete", "table", "inet", table).Run()
			return nil, fmt.Errorf("nft %s: %v (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
	}
	return func() {
		// Plain exec (not ctx-bound) so cleanup runs even after cancellation.
		_ = exec.Command("nft", "delete", "table", "inet", table).Run()
	}, nil
}

// nftRSTDropArgs returns the ordered `nft` argument vectors that create a scoped
// table+chain and a rule dropping outbound RSTs from the given source port. Kept
// pure (no exec) so it is unit-testable without nft or privileges.
func nftRSTDropArgs(table string, srcPort uint16) [][]string {
	sp := strconv.Itoa(int(srcPort))
	return [][]string{
		{"add", "table", "inet", table},
		{"add", "chain", "inet", table, "out", "{", "type", "filter", "hook", "output", "priority", "0", ";", "}"},
		{"add", "rule", "inet", table, "out", "tcp", "sport", sp, "tcp", "flags", "&", "rst", "==", "rst", "drop"},
	}
}

// localSourceIP determines the outbound source IP the kernel would use to
// reach dst, by opening (but not sending on) a UDP socket.
func localSourceIP(dst net.IP) net.IP {
	c, err := net.Dial("udp", net.JoinHostPort(dst.String(), "9"))
	if err != nil {
		return nil
	}
	defer c.Close()
	if ua, ok := c.LocalAddr().(*net.UDPAddr); ok {
		return ua.IP
	}
	return nil
}

// buildSYN constructs a complete IPv4 + TCP SYN packet with valid checksums.
func buildSYN(src, dst net.IP, srcPort, dstPort uint16) []byte {
	src4, dst4 := src.To4(), dst.To4()

	ip := make([]byte, 20)
	ip[0] = 0x45                                // IPv4, IHL=5
	binary.BigEndian.PutUint16(ip[2:4], 40)     // total length (IP+TCP)
	binary.BigEndian.PutUint16(ip[6:8], 0x4000) // Don't Fragment
	ip[8] = 64                                  // TTL
	ip[9] = syscall.IPPROTO_TCP
	copy(ip[12:16], src4)
	copy(ip[16:20], dst4)
	binary.BigEndian.PutUint16(ip[10:12], icmpChecksum(ip))

	tcp := buildSYNSegment(srcPort, dstPort)
	binary.BigEndian.PutUint16(tcp[16:18], tcpChecksum(src4, dst4, tcp))

	return append(ip, tcp...)
}

// buildSYN6 builds the bare TCP SYN segment for an IPv6 raw socket. The checksum
// field is left zero: with IPV6_CHECKSUM set the kernel computes it using its
// chosen source address.
func buildSYN6(srcPort, dstPort uint16) []byte {
	return buildSYNSegment(srcPort, dstPort)
}

// buildSYNSegment builds a 20-byte TCP SYN header (no options) with a random
// sequence number and a zero checksum field.
func buildSYNSegment(srcPort, dstPort uint16) []byte {
	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], uint32(secureIntn(1<<30))<<2) // random seq
	tcp[12] = 0x50                                                     // data offset 5, no options
	tcp[13] = 0x02                                                     // SYN
	binary.BigEndian.PutUint16(tcp[14:16], 64240)                      // window
	return tcp
}

// tcpChecksum computes the TCP checksum over the IPv4 pseudo-header + segment.
func tcpChecksum(src, dst net.IP, tcp []byte) uint16 {
	pseudo := make([]byte, 12+len(tcp))
	copy(pseudo[0:4], src.To4())
	copy(pseudo[4:8], dst.To4())
	pseudo[9] = syscall.IPPROTO_TCP
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(tcp)))
	copy(pseudo[12:], tcp)
	return icmpChecksum(pseudo)
}

// parseIPv4TCP extracts (srcIP, srcPort, dstIP-unused, flags) from a raw IPv4
// packet carrying TCP. ok is false if the buffer is not a parseable TCP/IPv4.
func parseIPv4TCP(b []byte) (srcIP net.IP, srcPort uint16, dstIP net.IP, flags byte, ok bool) {
	if len(b) < 20 {
		return nil, 0, nil, 0, false
	}
	ihl := int(b[0]&0x0f) * 4
	if ihl < 20 || len(b) < ihl+20 {
		return nil, 0, nil, 0, false
	}
	if b[9] != syscall.IPPROTO_TCP {
		return nil, 0, nil, 0, false
	}
	src := make(net.IP, 4)
	dst := make(net.IP, 4)
	copy(src, b[12:16])
	copy(dst, b[16:20])
	t := b[ihl:]
	return src, binary.BigEndian.Uint16(t[0:2]), dst, t[13], true
}

// parseTCPSegment reads (srcPort, flags) from a bare TCP segment — used for the
// header-less packets an IPv6 raw IPPROTO_TCP socket delivers.
func parseTCPSegment(t []byte) (srcPort uint16, flags byte, ok bool) {
	if len(t) < 20 {
		return 0, 0, false
	}
	return binary.BigEndian.Uint16(t[0:2]), t[13], true
}

// replyDstPort returns the TCP (src, dst) ports of a raw IPv4/TCP packet.
func replyDstPort(b []byte) (uint16, uint16, bool) {
	if len(b) < 20 {
		return 0, 0, false
	}
	ihl := int(b[0]&0x0f) * 4
	if ihl < 20 || len(b) < ihl+4 {
		return 0, 0, false
	}
	t := b[ihl:]
	return binary.BigEndian.Uint16(t[0:2]), binary.BigEndian.Uint16(t[2:4]), true
}

// replyTCPPorts returns the (src, dst) ports of a bare TCP segment.
func replyTCPPorts(t []byte) (uint16, uint16, bool) {
	if len(t) < 4 {
		return 0, 0, false
	}
	return binary.BigEndian.Uint16(t[0:2]), binary.BigEndian.Uint16(t[2:4]), true
}
