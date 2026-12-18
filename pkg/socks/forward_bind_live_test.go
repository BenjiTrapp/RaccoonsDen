package socks_test

// WHERE A FORWARD LISTENS, and why that is the whole of "RDP from a Mac with no
// rascal on it".
//
// `forward` opens the local port on the rascal that runs it — that is its
// design, and the output says so. What was missing is a choice of ADDRESS:
// socks.ProxyConfig.BindAddr existed and defaulted to 127.0.0.1, and no command
// ever set it. So a rascal inside a container could only ever be reached from
// inside that container: publishing the port with `docker run -p` forwards to
// the container's 0.0.0.0, and nothing was listening there.
//
// These tests measure the difference the only way it can be measured — by
// dialling from an address that is NOT loopback.

import (
	"context"
	"fmt"
	"net"
	"regexp"
	"strings"
	"testing"
	"time"

	"internal/sync-mesh/pkg/command"
	"internal/sync-mesh/pkg/node"
	"internal/sync-mesh/pkg/socks"
)

// nonLoopbackIPv4 returns an address of this host that is not 127.0.0.1, which
// is what a container's published port, or an operator on the host, arrives on.
func nonLoopbackIPv4(t *testing.T) string {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Skipf("cannot enumerate interfaces: %v", err)
	}
	for _, a := range addrs {
		ipnet, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip4 := ipnet.IP.To4()
		if ip4 == nil || ip4.IsLoopback() || !ip4.IsGlobalUnicast() {
			continue
		}
		return ip4.String()
	}
	t.Skip("this host has no non-loopback IPv4 address, so there is nothing to " +
		"dial a bound forward from")
	return ""
}

func liveNode(t *testing.T) *node.Node {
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

// startForward brings up a forward to an echo target through a real one-hop
// circuit and returns its listening address.
func startForward(t *testing.T, bind string) (*socks.Proxy, string, int) {
	return startForwardAllow(t, bind, nil)
}

func startForwardAllow(t *testing.T, bind string, allow []*net.IPNet) (*socks.Proxy, string, int) {
	t.Helper()

	// The target. Bound to every interface so that reaching it is never the
	// thing that fails — this test is about the FORWARD's bind address.
	ln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 64)
				n, rerr := c.Read(buf)
				if rerr == nil {
					c.Write(buf[:n])
				}
			}(c)
		}
	}()
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var tport int
	fmt.Sscanf(portStr, "%d", &tport)

	exitNode := liveNode(t)
	opNode := liveNode(t)

	addrs := exitNode.Addrs()
	if len(addrs) == 0 {
		t.Skip("the exit node has no dialable address")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if cerr := opNode.Connect(ctx,
		addrs[0].String()+"/p2p/"+exitNode.ID().String()); cerr != nil {
		t.Skipf("cannot connect the two test nodes: %v", cerr)
	}
	socks.RegisterExitHandler(exitNode)

	fwd, err := socks.Start(opNode, socks.ProxyConfig{
		ExitPeer:    exitNode.ID().String(),
		ForwardHost: "127.0.0.1",
		ForwardPort: tport,
		BindAddr:    bind,
		AllowFrom:   allow,
		// A free port, not the 1080 default: a developer machine may well have
		// a real proxy on 1080 and the failure would look like this feature.
		Port: 0,
	})
	if err != nil {
		t.Fatalf("Start(forward, bind=%q): %v", bind, err)
	}
	t.Cleanup(fwd.Stop)

	_, lp, _ := net.SplitHostPort(fwd.Addr())
	var lport int
	fmt.Sscanf(lp, "%d", &lport)
	return fwd, fwd.Addr(), lport
}

// echoes reports whether the forward at addr carries a byte through to the
// target and back.
func echoes(t *testing.T, addr string) bool {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return false
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(15 * time.Second))
	if _, werr := c.Write([]byte("rd")); werr != nil {
		return false
	}
	buf := make([]byte, 2)
	n, rerr := c.Read(buf)
	return rerr == nil && n == 2 && string(buf[:2]) == "rd"
}

// The default stays loopback-only. That is the safe default and it must not
// drift: a forward reachable from the target's network is an unauthenticated
// tunnel into the mesh for anyone who finds the port.
func TestTheDefaultForwardIsReachableOnlyFromLoopback(t *testing.T) {
	host := nonLoopbackIPv4(t)
	_, addr, lport := startForward(t, "")

	if !echoes(t, addr) {
		t.Fatalf("the forward does not carry traffic at all on %s; nothing below "+
			"can be concluded", addr)
	}
	outside := fmt.Sprintf("%s:%d", host, lport)
	if echoes(t, outside) {
		t.Errorf("the default forward answered on %s — it is supposed to be bound to "+
			"127.0.0.1, so anyone on this host's network would have a tunnel", outside)
	}
}

// With --bind 0.0.0.0 it is reachable from the host's own address, which is what
// a published container port needs. Without this the capability existed in
// socks.ProxyConfig and no command could set it.
func TestABoundForwardIsReachableFromTheHostsOwnAddress(t *testing.T) {
	host := nonLoopbackIPv4(t)
	_, addr, lport := startForward(t, "0.0.0.0")

	if !echoes(t, addr) {
		t.Fatalf("the forward does not carry traffic on its own address %s", addr)
	}
	outside := fmt.Sprintf("%s:%d", host, lport)
	if !echoes(t, outside) {
		t.Errorf("a forward bound to 0.0.0.0 did not answer on %s; a container's "+
			"published port arrives exactly there, so it would still be unreachable "+
			"from the host", outside)
	}
}

// THROUGH THE COMMAND, not through the config struct.
//
// The two tests above prove that socks.Start honours BindAddr. They say nothing
// about `forward --bind`, and the gap between those two is exactly one line:
// a flag that is parsed, validated and then not assigned passes every test in
// pkg/command, because without a mesh node the command cannot get far enough to
// listen.
//
// This runs the real ForwardCommand against a real node and dials the result
// from the host's own address. It lives here rather than in pkg/command because
// the node harness is here — and because an external test package may import
// pkg/command even though pkg/command imports pkg/socks.
func TestForwardCommandBindReachesTheHostsOwnAddress(t *testing.T) {
	host := nonLoopbackIPv4(t)

	ln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 64)
				if n, rerr := c.Read(buf); rerr == nil {
					c.Write(buf[:n])
				}
			}(c)
		}
	}()
	_, tportStr, _ := net.SplitHostPort(ln.Addr().String())

	exitNode := liveNode(t)
	opNode := liveNode(t)
	addrs := exitNode.Addrs()
	if len(addrs) == 0 {
		t.Skip("the exit node has no dialable address")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if cerr := opNode.Connect(ctx,
		addrs[0].String()+"/p2p/"+exitNode.ID().String()); cerr != nil {
		t.Skipf("cannot connect the two test nodes: %v", cerr)
	}
	socks.RegisterExitHandler(exitNode)

	cmd := command.NewForwardCommand(opNode)
	// --allow 0.0.0.0/0 says "anyone", explicitly: binding beyond loopback now
	// requires an allowlist, and this test is about reachability rather than
	// about who is admitted.
	out, err := cmd.Execute(context.Background(), fmt.Sprintf(
		"start 127.0.0.1:%s %s --bind 0.0.0.0 --allow 0.0.0.0/0 --port any",
		tportStr, exitNode.ID().String()))
	if err != nil {
		t.Fatalf("forward start --bind 0.0.0.0: %v", err)
	}
	t.Cleanup(func() { cmd.Execute(context.Background(), "stop all") })

	m := regexp.MustCompile(`forward: \S*?:(\d+) `).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("cannot find the listening port in the command's own output:\n%s", out)
	}

	// The operator has to be TOLD that this is reachable from the network, in
	// the output they are looking at.
	if !strings.Contains(out, "LISTENING ON EVERY INTERFACE") {
		t.Errorf("binding to 0.0.0.0 was not announced in the output:\n%s", out)
	}
	// THE DIAL HINT, measured where it actually appears. The mstsc/xfreerdp
	// lines are only printed for an RDP target, so checking for them against
	// this echo server's random port asserted nothing at all — a vacuous check
	// that looked like a guard. A second forward, this one to 3389, is where
	// the hint exists to be read.
	rdpOut, rerr := cmd.Execute(context.Background(), fmt.Sprintf(
		"start 127.0.0.1:3389 %s --bind 0.0.0.0 --allow 0.0.0.0/0 --port any",
		exitNode.ID().String()))
	if rerr != nil {
		t.Fatalf("forward start to an RDP port: %v", rerr)
	}
	if !strings.Contains(rdpOut, "mstsc /v:") {
		t.Errorf("no client hint for an RDP target:\n%s", rdpOut)
	}
	for _, bad := range []string{"mstsc /v:0.0.0.0", "mstsc /v:[::]"} {
		if strings.Contains(rdpOut, bad) {
			t.Errorf("the output tells the operator to dial %q, which is not an "+
				"address a client can be pointed at:\n%s", bad, rdpOut)
		}
	}

	outside := host + ":" + m[1]
	if !echoes(t, outside) {
		t.Errorf("`forward --bind 0.0.0.0` reported %s but did not answer on %s; the "+
			"flag is parsed and then not used", out, outside)
	}
}

// WHO MAY WALK THROUGH THE DOOR.
//
// `--bind 0.0.0.0` puts an unauthenticated entrance to the mesh on a reachable
// address, and there is no password to put in front of it: the clients the
// forward exists for — mstsc above all — have nowhere to type one. A source
// address allowlist is the only control that works with a plain TCP forward, so
// that is the control, and the commands refuse to bind wider without one.
//
// Measured by dialling from this host's own address with the allowlist both
// including and excluding it. Loopback is used as the "wrong" source in the
// first case because it is the one other address this test can reliably dial
// from.
func TestAnAllowListDecidesWhoReachesABoundForward(t *testing.T) {
	host := nonLoopbackIPv4(t)

	// Allow only this host's own address: loopback must then be refused, even
	// though the listener is bound to everything.
	_, hostOnly, _ := net.ParseCIDR(host + "/32")
	fwd, addr, lport := startForwardAllow(t, "0.0.0.0", []*net.IPNet{hostOnly})

	if !echoes(t, fmt.Sprintf("%s:%d", host, lport)) {
		t.Fatalf("the allowed address %s:%d was refused; nothing below can be "+
			"concluded", host, lport)
	}
	if echoes(t, fmt.Sprintf("127.0.0.1:%d", lport)) {
		t.Errorf("127.0.0.1:%d answered although only %s/32 is allowed", lport, host)
	}

	st := fwd.Stats()
	if st.RefusedConns == 0 {
		t.Error("a connection was refused but the counter says none; a refusal " +
			"nobody can see is not a control, it is a gap in the log")
	}
	if st.LastRefused == "" {
		t.Error("the refusal was counted but not attributed; the operator cannot " +
			"tell their own blocked client from somebody else probing the port")
	} else if !strings.HasPrefix(st.LastRefused, "127.0.0.1:") {
		t.Errorf("the last refusal is attributed to %q, want a loopback source",
			st.LastRefused)
	}
	_ = addr
}

// An empty allowlist keeps the historical behaviour — anyone who reaches the
// listener. That is what makes the loopback default safe, and what makes the
// commands' refusal to bind wider without a list necessary rather than
// decorative.
func TestAnEmptyAllowListAdmitsWhateverReachesTheListener(t *testing.T) {
	host := nonLoopbackIPv4(t)
	_, _, lport := startForwardAllow(t, "0.0.0.0", nil)

	for _, from := range []string{fmt.Sprintf("%s:%d", host, lport),
		fmt.Sprintf("127.0.0.1:%d", lport)} {
		if !echoes(t, from) {
			t.Errorf("%s was refused although no allowlist was set", from)
		}
	}
}

// `forward status` has to tell the truth about WHERE it listens and WHO it
// turned away. Both halves were wrong or missing before: the status line
// hardcoded 127.0.0.1, which is the opposite of the truth for a bound forward,
// and a refused connection was invisible — indistinguishable from a tunnel that
// simply does not work.
func TestForwardStatusReportsTheBoundAddressAndRefusals(t *testing.T) {
	host := nonLoopbackIPv4(t)

	ln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			c.Close()
		}
	}()
	_, tportStr, _ := net.SplitHostPort(ln.Addr().String())

	exitNode := liveNode(t)
	opNode := liveNode(t)
	addrs := exitNode.Addrs()
	if len(addrs) == 0 {
		t.Skip("the exit node has no dialable address")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if cerr := opNode.Connect(ctx,
		addrs[0].String()+"/p2p/"+exitNode.ID().String()); cerr != nil {
		t.Skipf("cannot connect the two test nodes: %v", cerr)
	}
	socks.RegisterExitHandler(exitNode)

	cmd := command.NewForwardCommand(opNode)
	out, err := cmd.Execute(context.Background(), fmt.Sprintf(
		"start 127.0.0.1:%s %s --bind 0.0.0.0 --allow %s/32 --port any",
		tportStr, exitNode.ID().String(), host))
	if err != nil {
		t.Fatalf("forward start: %v", err)
	}
	t.Cleanup(func() { cmd.Execute(context.Background(), "stop all") })

	m := regexp.MustCompile(`forward: (\S+?):(\d+) `).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("cannot find the listening address in the output:\n%s", out)
	}
	lport := m[2]

	// A refusal, from loopback, which the allowlist excludes.
	c, derr := net.DialTimeout("tcp", "127.0.0.1:"+lport, 3*time.Second)
	if derr == nil {
		// The listener accepts the TCP connection and then closes it; reading
		// is what observes the refusal.
		c.SetDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 1)
		c.Read(buf)
		c.Close()
	}

	st, serr := cmd.Execute(context.Background(), "status")
	if serr != nil {
		t.Fatal(serr)
	}
	if strings.Contains(st, "forward 127.0.0.1:"+lport) {
		t.Errorf("status claims the forward listens on 127.0.0.1 while it is bound "+
			"to every interface:\n%s", st)
	}
	if !strings.Contains(st, lport) {
		t.Errorf("status does not name the listening port %s:\n%s", lport, st)
	}
	if !strings.Contains(st, "refused by --allow") {
		t.Errorf("status does not report the refused connection:\n%s", st)
	}
	if !strings.Contains(st, "last from 127.0.0.1:") {
		t.Errorf("status reports a refusal without saying where it came from:\n%s", st)
	}
}
