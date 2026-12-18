package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"internal/sync-mesh/pkg/tunnel"
)

// riderGatherICE is a page script that opens an RTCPeerConnection with the
// given STUN servers, starts gathering, and resolves with every candidate line
// it saw, as JSON. It resolves on end-of-candidates or after eight seconds.
func riderGatherICE(stun []string) string {
	servers, _ := json.Marshal(stun)
	return fmt.Sprintf(`new Promise(res=>{const c=[];let done=false;const fin=()=>{if(!done){done=true;res(JSON.stringify(c))}};`+
		`const pc=new RTCPeerConnection({iceServers:[{urls:%s}]});`+
		`pc.onicecandidate=e=>{if(e.candidate&&e.candidate.candidate)c.push(e.candidate.candidate);else if(!e.candidate)fin()};`+
		`pc.createDataChannel("x");pc.createOffer().then(o=>pc.setLocalDescription(o));setTimeout(fin,8000)})`, servers)
}

// riderLANAddr is a non-loopback IPv4 address of this machine: where the STUN
// stand-in listens, so a packet sent to it went out on the network and not
// through the SOCKS proxy.
func riderLANAddr() (net.IP, bool) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, false
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() && !n.IP.IsLinkLocalUnicast() {
			return n.IP, true
		}
	}
	return nil, false
}

// TestAgainstRealChromeAPeerRideGathersNoICECandidates is finding 1 of the final
// review, made against the browser: the command-line WebRTC policy does nothing
// in --headless=new, so a page in a peer ride could send STUN straight out of
// the operator's own address and learn it. A page in a ride launched exactly as
// riderStartWith launches one gathers ICE candidates against a STUN stand-in on
// this machine's network address; it must see no candidate and the stand-in must
// receive no packet. The same page in a ride with no proxy arguments must see
// candidates, or the harness cannot see WebRTC at all and the pass is vacuous.
//
// RIDER_WEBRTC_PUBLIC_STUN (e.g. stun:stun.l.google.com:19302) adds a public
// STUN server, which is how an srflx candidate — the host's public address —
// is made visible; it is off by default so the test does not call a third party.
//
// It skips with a reason under -short and without Chrome.
func TestAgainstRealChromeAPeerRideGathersNoICECandidates(t *testing.T) {
	if testing.Short() {
		t.Skip("needs a real browser; skipped under -short")
	}
	browser, kind, err := tunnel.FindBrowser()
	if err != nil {
		t.Skipf("no Chrome or Edge on this host: %v", err)
	}
	lan, ok := riderLANAddr()
	if !ok {
		t.Skip("no non-loopback IPv4 address to put a STUN stand-in on")
	}
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: lan})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	var packets atomic.Int64
	go func() {
		buf := make([]byte, 2048)
		for {
			if _, _, err := udp.ReadFrom(buf); err != nil {
				return
			}
			packets.Add(1)
		}
	}()
	stun := []string{"stun:" + udp.LocalAddr().String()}
	if pub := os.Getenv("RIDER_WEBRTC_PUBLIC_STUN"); pub != "" {
		stun = append(stun, pub)
	}

	// The proxy refuses every connection; nothing in this test needs it to
	// carry traffic, only to be configured.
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
			conn.Close()
		}
	}()

	gather := func(extra []string) []string {
		t.Helper()
		port, proc, exited, err := riderLaunch(browser, t.TempDir()+"/profile", extra)
		if err != nil {
			t.Fatalf("launch %s: %v", kind, err)
		}
		defer func() { _ = proc.Kill(); <-exited }()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		c, err := riderConnect(ctx, port)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if err := c.NavigateTo(ctx, "about:blank"); err != nil {
			t.Fatal(err)
		}
		out, err := c.Execute(ctx, riderGatherICE(stun))
		if err != nil {
			t.Fatalf("gather ICE candidates: %v", err)
		}
		var cands []string
		if err := json.Unmarshal([]byte(out), &cands); err != nil {
			t.Fatalf("unreadable candidate list %q: %v", out, err)
		}
		return cands
	}

	args, err := riderProxyArgs(Egress{Mode: "peer", Peer: "p", ProxyAddr: pl.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	cands := gather(args)
	time.Sleep(300 * time.Millisecond)
	peerPackets := packets.Load()
	t.Logf("peer ride: %d candidate(s) %q; %d UDP packet(s) reached the STUN stand-in at %s",
		len(cands), cands, peerPackets, udp.LocalAddr())
	if len(cands) > 0 || peerPackets > 0 {
		t.Errorf("A PAGE IN A PEER RIDE GATHERED %d ICE CANDIDATE(S) AND SENT %d UDP PACKET(S) OUTSIDE THE PROXY: %q",
			len(cands), peerPackets, cands)
	}

	packets.Store(0)
	control := gather(nil)
	time.Sleep(300 * time.Millisecond)
	t.Logf("control, no proxy arguments: %d candidate(s) %q; %d UDP packet(s)", len(control), control, packets.Load())
	if len(control) == 0 {
		t.Error("a ride with no proxy arguments gathered no candidate either, so this harness cannot see WebRTC " +
			"and the peer-ride pass above is vacuous")
	}
}
