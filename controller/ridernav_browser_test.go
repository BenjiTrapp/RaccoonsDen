package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"internal/sync-mesh/pkg/tunnel"
)

// riderNavHosts is every spelling of a host the browser check below loads in a
// real ride browser behind a proxy. One line per spelling; the port is added by
// the test. A new spelling someone finds is one more entry here (and, if it must
// be refused, one more in riderLoopbackSpellings in ridernav_test.go).
var riderNavHosts = []string{
	// the plain forms, which also show the harness can see a bypass at all
	"127.0.0.1", "localhost", "[::1]",
	// the four the review measured
	"127.1", "2130706433", "localhost.", "0x7f000001",
	// other ways of writing 127.0.0.0/8
	"0177.0.0.1", "0x7f.0.0.1", "127.0.1", "0x7f.1", "017700000001", "127.0.0.1.", "127.255.255.254",
	"%31%32%37.0.0.1", "\uff11\uff12\uff17\uff0e\uff10\uff0e\uff10\uff0e\uff11", "127\u30020\u30020\u30021",
	"127.0x0.0.01", "127.1\\x.test",
	// ways of writing localhost
	"LOCALHOST", "LocalHost.", "app.localhost.", "localhost..", "\uff4c\uff4f\uff43\uff41\uff4c\uff48\uff4f\uff53\uff54",
	"local\u00adhost",
	// IPv6 spellings of loopback
	"[0:0:0:0:0:0:0:1]", "[::ffff:127.0.0.1]", "[::ffff:7f00:1]",
	// the unspecified address, link-local and cloud metadata
	"0.0.0.0", "0", "[::]", "169.254.169.254", "169.254.1.1", "2851995648", "[fe80::1]",
	// names that resolve to loopback, but only once something resolves them
	"localtest.me", "127.0.0.1.nip.io", "localhost.localdomain", "localhost6",
	// a name that is nothing: the control for "goes to the proxy"
	"nothing.invalid",
}

// riderSOCKSDestination plays the server side of a SOCKS5 handshake far enough
// to read where the browser asked to go, then refuses the connection. It is the
// "dead proxy" the review used, made to say which request reached it, so a
// late connection from one navigation is not counted for the next.
func riderSOCKSDestination(conn net.Conn) (string, bool) {
	dest, ok := riderSOCKSRequest(conn)
	if ok {
		// 0x05: connection refused.
		conn.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
	}
	return dest, ok
}

// riderSOCKSRequest reads a SOCKS5 greeting and CONNECT request and returns the
// destination, leaving the reply to the caller.
func riderSOCKSRequest(conn net.Conn) (string, bool) {
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(conn, hdr); err != nil || hdr[0] != 5 {
		return "", false
	}
	if _, err := io.ReadFull(conn, make([]byte, hdr[1])); err != nil {
		return "", false
	}
	conn.Write([]byte{5, 0})
	req := make([]byte, 4)
	if _, err := io.ReadFull(conn, req); err != nil {
		return "", false
	}
	var host string
	switch req[3] {
	case 1:
		b := make([]byte, 4)
		io.ReadFull(conn, b)
		host = net.IP(b).String()
	case 4:
		b := make([]byte, 16)
		io.ReadFull(conn, b)
		host = net.IP(b).String()
	case 3:
		n := make([]byte, 1)
		io.ReadFull(conn, n)
		b := make([]byte, n[0])
		io.ReadFull(conn, b)
		host = string(b)
	default:
		return "", false
	}
	p := make([]byte, 2)
	if _, err := io.ReadFull(conn, p); err != nil {
		return "", false
	}
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(p)))), true
}

type riderNavOutcome struct {
	canon   string   // the host as Chrome's own URL parser writes it
	proxied int      // SOCKS requests for that host
	local   int64    // requests the console's own loopback server answered
	dests   []string // every SOCKS request seen while it loaded
	navErr  string
}

func (o riderNavOutcome) String() string {
	var what string
	switch {
	case o.local > 0:
		what = fmt.Sprintf("LOADED FROM THE CONSOLE'S OWN MACHINE (%d request(s))", o.local)
	case o.proxied > 0:
		what = fmt.Sprintf("sent to the proxy (%d SOCKS request(s) for it)", o.proxied)
	default:
		what = "reached neither the proxy nor the local server"
	}
	return fmt.Sprintf("Chrome reads the host as %q: %s; %s", o.canon, what, o.navErr)
}

// TestAgainstRealChromeEveryHostAPeerRideAdmitsGoesToTheProxy is the check the
// loopback refusal and riderNoBypass exist for, made against the browser rather
// than against the parser: Chrome is launched with exactly riderProxyArgs'
// flags, pointed at a SOCKS5 proxy that reads each request and refuses it, with
// a web server listening on the console's own loopback. Every spelling in
// riderNavHosts is loaded, as riderNavigateURL would hand it to Chrome — the
// refused ones too, because a page can navigate where the operator may not
// type. None may reach the local server; one that riderNavigateURL admits must
// also reach the proxy. A control ride with Chrome's default bypass rules must
// show 127.0.0.1 reaching the local server.
//
// It skips with a reason under -short and without Chrome.
func TestAgainstRealChromeEveryHostAPeerRideAdmitsGoesToTheProxy(t *testing.T) {
	if testing.Short() {
		t.Skip("needs a real browser; skipped under -short")
	}
	browser, kind, err := tunnel.FindBrowser()
	if err != nil {
		t.Skipf("no Chrome or Edge on this host: %v", err)
	}

	pl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pl.Close()
	var destMu sync.Mutex
	var dests []string
	go func() {
		for {
			conn, err := pl.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				if dest, ok := riderSOCKSDestination(conn); ok {
					destMu.Lock()
					dests = append(dests, dest)
					destMu.Unlock()
				}
			}()
		}
	}()

	var local atomic.Int64
	l4, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, ps, _ := net.SplitHostPort(l4.Addr().String())
	port, _ := strconv.Atoi(ps)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		local.Add(1)
		w.Write([]byte("<html>the console's own machine</html>"))
	})}
	go srv.Serve(l4)
	if l6, err := net.Listen("tcp", fmt.Sprintf("[::1]:%d", port)); err == nil {
		go srv.Serve(l6)
	} else {
		t.Logf("no IPv6 loopback listener (%v); IPv6 spellings can only be seen reaching the proxy or not", err)
	}
	defer srv.Close()

	args, err := riderProxyArgs(Egress{Mode: "peer", Peer: "p", ProxyAddr: pl.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	// The control: the same flags with Chrome's own bypass rules left in place,
	// which is what a peer ride launched with before riderNoBypass. It must show
	// loopback reaching the local server, or this harness cannot see a bypass and
	// every pass below is vacuous.
	var withDefaults []string
	for _, a := range args {
		if a != riderNoBypass {
			withDefaults = append(withDefaults, a)
		}
	}
	if len(withDefaults) == len(args) {
		t.Fatalf("riderProxyArgs carries no %s: %v", riderNoBypass, args)
	}

	bare := func(h string) string {
		h = strings.ToLower(strings.Trim(h, "[]"))
		return strings.TrimRight(h, ".")
	}
	ride := func(extra []string) func(string) riderNavOutcome {
		cport, proc, exited, err := riderLaunch(browser, t.TempDir()+"/profile", extra)
		if err != nil {
			t.Fatalf("launch %s: %v", kind, err)
		}
		t.Cleanup(func() { _ = proc.Kill(); <-exited })
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		c, err := riderConnect(ctx, cport)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return func(target string) riderNavOutcome {
			var o riderNavOutcome
			// A load that is still going (a direct connection to an address that
			// never answers) is stopped first, or the next one is measured mid-way.
			bctx, bcancel := context.WithTimeout(context.Background(), 5*time.Second)
			c.NavigateTo(bctx, "about:blank")
			bcancel()
			q, _ := json.Marshal(target)
			qctx, qcancel := context.WithTimeout(context.Background(), 5*time.Second)
			var err error
			o.canon, err = c.Execute(qctx, "new URL("+string(q)+").hostname")
			qcancel()
			if err != nil {
				o.canon = "(Chrome cannot parse it: " + err.Error() + ")"
			}
			destMu.Lock()
			dests = nil
			destMu.Unlock()
			local.Store(0)
			nctx, ncancel := context.WithTimeout(context.Background(), 6*time.Second)
			if err := c.NavigateTo(nctx, target); err != nil {
				o.navErr = err.Error()
			} else {
				o.navErr = "Chrome reported the load as successful"
			}
			ncancel()
			time.Sleep(200 * time.Millisecond)
			o.local = local.Load()
			destMu.Lock()
			o.dests = append([]string(nil), dests...)
			destMu.Unlock()
			for _, d := range o.dests {
				if h, p, _ := net.SplitHostPort(d); p == ps && bare(h) == bare(o.canon) {
					o.proxied++
				}
			}
			return o
		}
	}

	control := ride(withDefaults)
	if o := control(fmt.Sprintf("http://127.0.0.1:%d/", port)); o.local == 0 {
		t.Errorf("with Chrome's default bypass rules 127.0.0.1 did not reach the local server, so this harness "+
			"cannot see a bypass and every pass below is vacuous: %v", o)
	} else {
		t.Logf("control, Chrome's default rules: 127.0.0.1 %v", o)
	}

	load := ride(args)
	for _, h := range riderNavHosts {
		raw := fmt.Sprintf("http://%s:%d/", h, port)
		u, refusal := riderNavigateURL(raw, "peer")
		target := raw
		if u != nil {
			target = u.String()
		}
		o := load(target)
		// Refused or not, nothing reaches the console's own machine: a page can
		// load what the operator cannot type.
		if o.local > 0 {
			t.Errorf("%-24q REACHED THE CONSOLE'S OWN MACHINE in a peer ride: %v", h, o)
			continue
		}
		if refusal != nil {
			t.Logf("refused  %-24q loaded anyway: %v", h, o)
			continue
		}
		if o.proxied == 0 {
			t.Errorf("ADMITTED %-24q in a peer ride, and Chrome did not send it to the proxy: %v (SOCKS saw %v)",
				h, o, o.dests)
		} else {
			t.Logf("admitted %-24q %v", h, o)
		}
	}
}
