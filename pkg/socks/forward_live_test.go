package socks_test

// End-to-end test of the local port-forward: two real libp2p nodes, the SOCKS
// exit handler on one, a forward listener on the other, and bytes spliced
// between them.
//
// WHY THIS IS THE TEST THAT MATTERS. The forward exists so that RDP works with a
// real client, after the console spent its life offering an "RDP Viewer" that
// spoke no RDP. The claim is therefore not "a TCP proxy works" but "a genuine
// RDP client could use this", so the default target is a real RDP service and
// the assertion is a real RDP handshake: an X.224 Connection Request in, a
// Connection Confirm back. Nothing about the protocol is implemented here — that
// is the point. The bytes are an actual client's bytes.
//
// It also proves something about deployment: the exit side runs the EXISTING
// SOCKS exit handler, untouched. A forward writes exactly the bytes a SOCKS
// circuit writes, so a fleet of already-deployed rascals can carry one with no
// upgrade.
//
//	RD_RDP_HOST=192.168.64.4:3389 go test -run TestForward -v ./pkg/socks/
//
// With no RD_RDP_HOST it falls back to a local echo server, which still proves
// the splice but not the RDP claim, and says so.

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"internal/sync-mesh/pkg/node"
	"internal/sync-mesh/pkg/socks"
)

func mkNode(t *testing.T) *node.Node {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	n, err := node.NewNode(ctx, node.NodeConfig{})
	if err != nil {
		cancel()
		t.Skipf("cannot create a libp2p node here: %v", err)
	}
	t.Cleanup(func() {
		_ = n.Host().Close()
		cancel()
	})
	return n
}

// link connects two nodes directly so the forward has a reachable exit.
func link(t *testing.T, from, to *node.Node) {
	t.Helper()
	addrs := to.Addrs()
	if len(addrs) == 0 {
		t.Skip("peer has no dialable address")
	}
	full := addrs[0].String() + "/p2p/" + to.ID().String()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := from.Connect(ctx, full); err != nil {
		t.Skipf("cannot connect the two test nodes: %v", err)
	}
}

// x224ConnectionRequest is what every RDP client sends first: a TPKT header
// wrapping an X.224 Connection Request. A server that speaks RDP answers with a
// Connection Confirm (X.224 code 0xD0); anything else is not RDP.
func x224ConnectionRequest() []byte {
	// TPKT: version 3, reserved 0, length 19. X.224: LI 14, CR 0xE0, dst/src 0,
	// class 0, then the RDP Negotiation Request (type 1, flags 0, len 8,
	// requested protocols = 0 i.e. Standard RDP Security).
	return []byte{
		0x03, 0x00, 0x00, 0x13,
		0x0E, 0xE0, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
	}
}

// echoServer is the fallback target: proves the splice without claiming RDP.
func echoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				io.Copy(c, c)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestForwardCarriesARealRDPHandshakeThroughTheMesh(t *testing.T) {
	target := os.Getenv("RD_RDP_HOST")
	rdp := target != ""
	if !rdp {
		target = echoServer(t)
		t.Logf("RD_RDP_HOST unset — falling back to a local echo server at %s. This "+
			"proves the splice but NOT that an RDP client would work; set "+
			"RD_RDP_HOST=host:3389 for that.", target)
	}

	host, portStr, _ := net.SplitHostPort(target)
	var port int
	fmt.Sscanf(portStr, "%d", &port)

	exitNode := mkNode(t)
	opNode := mkNode(t)
	link(t, opNode, exitNode)

	// THE EXIT SIDE IS THE SHIPPED SOCKS HANDLER, unmodified. If a forward needed
	// its own exit code, every deployed rascal would have to be replaced to use
	// one.
	socks.RegisterExitHandler(exitNode)

	fwd, err := socks.Start(opNode, socks.ProxyConfig{
		ExitPeer:    exitNode.ID().String(),
		ForwardHost: host,
		ForwardPort: port,
		BindAddr:    "127.0.0.1",
	})
	if err != nil {
		t.Fatalf("Start(forward): %v", err)
	}
	defer fwd.Stop()
	t.Logf("forward %s → %s via exit %s", fwd.Addr(), target, exitNode.ID().String()[:16])

	conn, err := net.DialTimeout("tcp", fwd.Addr(), 10*time.Second)
	if err != nil {
		t.Fatalf("dial the local forward: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(20 * time.Second))

	if !rdp {
		// Echo: the splice is what is under test.
		probe := []byte("forward-splice-probe")
		if _, err := conn.Write(probe); err != nil {
			t.Fatalf("write: %v", err)
		}
		got := make([]byte, len(probe))
		if _, err := io.ReadFull(conn, got); err != nil {
			t.Fatalf("read back: %v", err)
		}
		if !bytes.Equal(got, probe) {
			t.Errorf("echo came back as %q, want %q", got, probe)
		}
		// The live-accounting check has to run on THIS path too: it is the one
		// that runs without RD_RDP_HOST, i.e. in CI, so leaving it to the RDP
		// branch would hide the regression exactly where it should be caught.
		assertLiveBytes(t, fwd)
		return
	}

	// REAL RDP. Send what mstsc/xfreerdp send first and require the server's
	// Connection Confirm. These are a client's bytes, not an imitation.
	if _, err := conn.Write(x224ConnectionRequest()); err != nil {
		t.Fatalf("write X.224 Connection Request: %v", err)
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		t.Fatalf("no TPKT header back from %s through the forward: %v", target, err)
	}
	if hdr[0] != 0x03 {
		t.Fatalf("first byte %#x is not TPKT version 3 — the far end is not RDP", hdr[0])
	}
	total := int(hdr[2])<<8 | int(hdr[3])
	if total < 7 || total > 512 {
		t.Fatalf("TPKT length %d is implausible", total)
	}
	rest := make([]byte, total-4)
	if _, err := io.ReadFull(conn, rest); err != nil {
		t.Fatalf("truncated X.224 response: %v", err)
	}
	// rest[1] is the X.224 code: 0xD0 = Connection Confirm.
	if rest[1] != 0xD0 {
		t.Fatalf("X.224 code %#x, want 0xD0 (Connection Confirm) — %#x would be a "+
			"Disconnect Request", rest[1], rest[1])
	}
	t.Logf("RDP Connection Confirm received through the mesh forward (%d bytes): "+
		"a real client would proceed from here", total)

	// The RDP Negotiation Response that follows the X.224 header says what the
	// server wants, and it is worth printing rather than asserting: a hardened
	// host answers type 0x03 (failure) with code 0x05,
	// SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER, because this probe deliberately asks
	// for Standard RDP Security. That is a correct answer, not a transport
	// problem, and seeing it is how one knows the bytes arrived intact — mstsc
	// would simply retry with TLS+CredSSP. Asserting a particular negotiation
	// outcome would make the test fail on a differently-configured server.
	if len(rest) >= 9 {
		switch negType := rest[7]; negType {
		case 0x02:
			t.Logf("negotiation: server accepted, selected protocol %#x", rest[11])
		case 0x03:
			code := uint32(rest[11]) | uint32(rest[12])<<8 | uint32(rest[13])<<16 | uint32(rest[14])<<24
			why := "see MS-RDPBCGR 2.2.1.2.2"
			if code == 5 {
				why = "SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER — NLA is enforced, " +
					"which is what a hardened host answers to this probe"
			}
			t.Logf("negotiation: server declined standard RDP security, code %d (%s)", code, why)
		default:
			t.Logf("negotiation: response type %#x", negType)
		}
	}

	if st := fwd.Stats(); st.TotalConns == 0 {
		t.Error("the forward reports no connections despite having carried one")
	}

	assertLiveBytes(t, fwd)
	conn.Close()
}

// assertLiveBytes requires a byte figure while the session is STILL OPEN.
//
// It exists because this assertion failed twice before the cause was understood:
// accounting used to land when relay() unwound, i.e. when BOTH directions ended,
// and an interactive peer (an RDP server) holds its half open for as long as the
// operator works. So a live session reported 0 bytes in `forward status` and
// `socks status`, and --rotate-bytes — decided from the same counter — could not
// fire during a session at all.
//
// The caller must NOT close the connection first; that is the whole point.
func assertLiveBytes(t *testing.T, fwd *socks.Proxy) {
	t.Helper()
	st := fwd.Stats()
	if st.TotalBytes == 0 {
		t.Errorf("traffic that has demonstrably round-tripped is accounted as 0 bytes "+
			"while the connection is open (conns=%d); --rotate-bytes reads this "+
			"counter, so a byte limit would never fire during a long session",
			st.TotalConns)
		return
	}
	t.Logf("live accounting during the open session: %d bytes", st.TotalBytes)
}

// --rotate-bytes must take effect DURING a session, not after it.
//
// WHY THIS IS THE TEST THE FIX WAS FOR. The byte counter was only written when
// relay() unwound, and checkByteRotation reads that counter — so for a long
// session, which is precisely where a byte limit earns its keep, rotation could
// never trigger. The longer a circuit was used, the less `--rotate-bytes` meant.
// That is backwards, and no amount of documentation fixes it.
//
// The test holds one connection open, pushes more than the limit through it, and
// requires the exit peer to have changed while the connection is STILL OPEN.
// Rotation applies to future circuits — the live connection keeps its stream,
// which is the honest semantics — so the observable is Stats().ExitPeer.
func TestRotateBytesFiresDuringAnOpenSession(t *testing.T) {
	exitNode := mkNode(t)
	backupNode := mkNode(t)
	opNode := mkNode(t)
	link(t, opNode, exitNode)
	link(t, opNode, backupNode)

	socks.RegisterExitHandler(exitNode)
	socks.RegisterExitHandler(backupNode)

	target := echoServer(t)
	host, portStr, _ := net.SplitHostPort(target)
	var port int
	fmt.Sscanf(portStr, "%d", &port)

	const limit = 64 * 1024
	fwd, err := socks.Start(opNode, socks.ProxyConfig{
		ExitPeer:    exitNode.ID().String(),
		BackupExits: []string{backupNode.ID().String()},
		RotateBytes: limit,
		ForwardHost: host,
		ForwardPort: port,
		BindAddr:    "127.0.0.1",
	})
	if err != nil {
		t.Fatalf("Start(forward): %v", err)
	}
	defer fwd.Stop()

	before := fwd.Stats().ExitPeer
	if before != exitNode.ID().String() {
		t.Fatalf("starting exit is %s, want %s", before, exitNode.ID().String())
	}

	conn, err := net.DialTimeout("tcp", fwd.Addr(), 10*time.Second)
	if err != nil {
		t.Fatalf("dial the local forward: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(30 * time.Second))

	// Push well past the limit over ONE connection that stays open. The echo
	// server returns everything, so both directions count — the reader has to
	// keep up or the relay blocks.
	chunk := bytes.Repeat([]byte("R"), 8*1024)
	done := make(chan struct{})
	go func() {
		defer close(done)
		io.CopyN(io.Discard, conn, int64(len(chunk))*24)
	}()
	for i := 0; i < 24; i++ {
		if _, err := conn.Write(chunk); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
	}
	<-done

	// Still open, deliberately.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if now := fwd.Stats().ExitPeer; now != before {
			t.Logf("circuit rotated mid-session after >%d bytes: exit %s… → %s…",
				limit, before[:16], now[:16])
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	st := fwd.Stats()
	t.Errorf("exit is still %s… after %d bytes with --rotate-bytes=%d and a backup "+
		"available: a byte limit that only applies once the session ends is no limit",
		before[:16], st.TotalBytes, limit)
}

// The documented default local port must be the real one.
//
// WHY THIS IS A TEST AND NOT A COMMENT. `forward`'s usage first claimed the
// default was "a free one, reported", which was invented: ProxyConfig.defaults()
// sets 1080, the same port `socks` defaults to. An operator reading that would
// expect two forwards, or a forward alongside a proxy, to coexist — and would
// instead get a bind error with no idea why. The number is asserted here so the
// help cannot drift from the behaviour.
func TestForwardDefaultPortIsTheDocumentedOne(t *testing.T) {
	exitNode := mkNode(t)
	opNode := mkNode(t)
	link(t, opNode, exitNode)
	socks.RegisterExitHandler(exitNode)

	target := echoServer(t)
	host, portStr, _ := net.SplitHostPort(target)
	var port int
	fmt.Sscanf(portStr, "%d", &port)

	fwd, err := socks.Start(opNode, socks.ProxyConfig{
		ExitPeer:    exitNode.ID().String(),
		ForwardHost: host,
		ForwardPort: port,
		BindAddr:    "127.0.0.1",
		// Port deliberately unset.
	})
	if err != nil {
		t.Skipf("cannot bind the default port here (%v) — which is itself the point: "+
			"the default is shared with `socks`, so it is not always free", err)
	}
	defer fwd.Stop()

	const documented = "127.0.0.1:1080"
	if got := fwd.Addr(); got != documented {
		t.Errorf("a forward with no --port listens on %s, but the help says %s; the "+
			"operator would point a client at the wrong place", got, documented)
	}
}

// `--port any` has to produce a real, reportable port.
//
// WHY IT EXISTS AT ALL: the in-console RDP viewer opens a forward of its own to
// reach a host only a peer can see, and it cannot pick a local port without
// racing whoever else is probing for a free one. A negative Port asks the kernel
// and Addr() reports the answer.
func TestNegativePortAsksTheKernelForAFreeOne(t *testing.T) {
	exitNode := mkNode(t)
	opNode := mkNode(t)
	link(t, opNode, exitNode)
	socks.RegisterExitHandler(exitNode)

	target := echoServer(t)
	host, portStr, _ := net.SplitHostPort(target)
	var port int
	fmt.Sscanf(portStr, "%d", &port)

	fwd, err := socks.Start(opNode, socks.ProxyConfig{
		ExitPeer:    exitNode.ID().String(),
		ForwardHost: host,
		ForwardPort: port,
		BindAddr:    "127.0.0.1",
		Port:        -1,
	})
	if err != nil {
		t.Fatalf("Start with Port -1: %v", err)
	}
	defer fwd.Stop()

	_, lp, ok := strings.Cut(fwd.Addr(), ":")
	if !ok {
		t.Fatalf("Addr() = %q, which carries no port", fwd.Addr())
	}
	n, cerr := strconv.Atoi(lp)
	if cerr != nil || n <= 0 {
		t.Fatalf("Addr() reports port %q; a caller that asked for \"any\" has nothing to "+
			"connect to", lp)
	}
	if n == 1080 {
		t.Errorf("an ephemeral request landed on the DEFAULT port 1080, which means the " +
			"negative value was treated as unset and would collide with `socks`")
	}

	// It must actually carry traffic, not merely bind.
	conn, derr := net.DialTimeout("tcp", fwd.Addr(), 10*time.Second)
	if derr != nil {
		t.Fatalf("dial the ephemeral forward: %v", derr)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(15 * time.Second))
	probe := []byte("ephemeral-probe")
	if _, werr := conn.Write(probe); werr != nil {
		t.Fatalf("write: %v", werr)
	}
	got := make([]byte, len(probe))
	if _, rerr := io.ReadFull(conn, got); rerr != nil {
		t.Fatalf("read back: %v", rerr)
	}
	if !bytes.Equal(got, probe) {
		t.Errorf("echo came back as %q, want %q", got, probe)
	}
}
