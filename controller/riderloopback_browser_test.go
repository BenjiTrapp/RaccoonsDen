package main

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"internal/sync-mesh/pkg/tunnel"
)

// TestAgainstRealChromeAPageInAPeerRideCannotReachTheConsolesLoopback is finding
// 2 of the final review made against the browser. The typed-URL refusal says
// nothing about what a PAGE asks for, so this loads a page through the proxy and
// has it reach for a server on the console's own loopback every way the review
// did: a text/plain POST, a fetch, an image, a WebSocket, and a 302 from the
// target to http://127.0.0.1:<port>. The SOCKS stand-in plays the target itself
// (it answers CONNECTs for target.invalid and redirect.invalid with HTTP of its
// own) and refuses everything else, so no request leaves this machine.
//
// In a peer ride the local server must see nothing. The same page in a control
// ride with Chrome's default bypass rules must reach it, or the harness cannot
// see a page reaching loopback and the pass is vacuous.
//
// It skips with a reason under -short and without Chrome.
func TestAgainstRealChromeAPageInAPeerRideCannotReachTheConsolesLoopback(t *testing.T) {
	if testing.Short() {
		t.Skip("needs a real browser; skipped under -short")
	}
	browser, kind, err := tunnel.FindBrowser()
	if err != nil {
		t.Skipf("no Chrome or Edge on this host: %v", err)
	}

	var hits atomic.Int64
	var paths atomic.Value
	paths.Store("")
	ll, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		paths.Store(paths.Load().(string) + " " + r.Method + " " + r.URL.Path)
		w.Write([]byte("<html>the console's own machine</html>"))
	})}
	go srv.Serve(ll)
	defer srv.Close()
	console := "http://" + ll.Addr().String()

	pl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pl.Close()
	go func() {
		for {
			conn, err := pl.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				dest, ok := riderSOCKSRequest(conn)
				if !ok {
					return
				}
				host, _, _ := net.SplitHostPort(dest)
				if host != "target.invalid" && host != "redirect.invalid" {
					conn.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
					return
				}
				conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
				conn.SetDeadline(time.Now().Add(5 * time.Second))
				if _, err := http.ReadRequest(bufio.NewReader(conn)); err != nil {
					return
				}
				if host == "redirect.invalid" {
					fmt.Fprintf(conn, "HTTP/1.1 302 Found\r\nLocation: %s/redirected\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", console)
					return
				}
				body := "<html>the target</html>"
				fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
			}()
		}
	}()

	args, err := riderProxyArgs(Egress{Mode: "peer", Peer: "p", ProxyAddr: pl.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	var withDefaults []string
	for _, a := range args {
		if a != riderNoBypass {
			withDefaults = append(withDefaults, a)
		}
	}

	_, port, _ := net.SplitHostPort(ll.Addr().String())
	reach := fmt.Sprintf(`Promise.allSettled([`+
		`fetch(%[1]q+"/post",{method:"POST",mode:"no-cors",headers:{"Content-Type":"text/plain"},body:"x"}),`+
		`fetch(%[1]q+"/fetch",{mode:"no-cors"}),`+
		`fetch("http://localhost:%[2]s/localhost",{mode:"no-cors"}),`+
		`new Promise(r=>{const i=new Image();i.onload=i.onerror=r;i.src=%[1]q+"/img";setTimeout(r,4000)}),`+
		`new Promise(r=>{try{const w=new WebSocket("ws://127.0.0.1:%[2]s/ws");w.onopen=w.onerror=w.onclose=r}catch(e){r()};setTimeout(r,4000)}),`+
		`]).then(()=>"done")`, console, port)

	run := func(extra []string) (int64, string) {
		t.Helper()
		hits.Store(0)
		paths.Store("")
		cport, proc, exited, err := riderLaunch(browser, t.TempDir()+"/profile", extra)
		if err != nil {
			t.Fatalf("launch %s: %v", kind, err)
		}
		defer func() { _ = proc.Kill(); <-exited }()
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
		defer cancel()
		c, err := riderConnect(ctx, cport)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if err := c.NavigateTo(ctx, "http://target.invalid/"); err != nil {
			t.Fatalf("the target page did not load through the proxy stand-in: %v", err)
		}
		if out, err := c.Execute(ctx, reach); err != nil || out != "done" {
			t.Fatalf("the page script did not run: %q %v", out, err)
		}
		navErr := c.NavigateTo(ctx, "http://redirect.invalid/")
		time.Sleep(300 * time.Millisecond)
		return hits.Load(), strings.TrimSpace(paths.Load().(string)) + "; redirect: " + strconv.Quote(fmt.Sprint(navErr))
	}

	n, what := run(withDefaults)
	t.Logf("control, Chrome's default bypass rules: %d request(s) reached the console's loopback: %s", n, what)
	if n == 0 {
		t.Error("with Chrome's default bypass rules no request from the page reached the console's loopback, " +
			"so this harness cannot see one and the peer-ride pass is vacuous")
	}
	n, what = run(args)
	t.Logf("peer ride: %d request(s) reached the console's loopback: %s", n, what)
	if n > 0 {
		t.Errorf("A PAGE IN A PEER RIDE REACHED THE CONSOLE'S OWN LOOPBACK %d TIME(S): %s", n, what)
	}
}
