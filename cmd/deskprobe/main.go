// Command deskprobe answers one question without a browser: does a desktop
// session actually come up over this path, and how far does it get?
//
// WHY IT EXISTS. The RDP and VNC viewers render into a canvas, so "it works" is
// normally established by looking at a screenshot — which cannot distinguish a
// working session from a black canvas with a broken decoder, and cannot run in
// CI or in a demo's self-check at all. deskprobe drives the SAME packages the
// viewers use (pkg/rdp, and a minimal RFB client for VNC) and reports the stages
// it completed plus the pixels it actually received.
//
// It is the self-check behind demos/rdp-mesh, where both protocols are reached
// through a pivot rascal rather than directly, so a pass also proves the mesh
// forward carried them.
//
// Read-only: it connects, pulls one frame, and disconnects. It sends no input.
package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"internal/sync-mesh/pkg/rdp"
)

func main() {
	if len(os.Args) < 3 {
		usage()
	}
	switch os.Args[1] {
	case "rdp":
		if len(os.Args) < 5 {
			usage()
		}
		if err := probeRDP(os.Args[2], os.Args[3], os.Args[4], domainArg()); err != nil {
			fmt.Println("FAIL:", err)
			os.Exit(1)
		}
	case "vnc":
		if err := probeVNC(os.Args[2]); err != nil {
			fmt.Println("FAIL:", err)
			os.Exit(1)
		}
	default:
		usage()
	}
}

func domainArg() string {
	if len(os.Args) >= 6 {
		return os.Args[5]
	}
	return ""
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage:\n"+
		"  deskprobe rdp <host:port> <user> <pass> [domain]\n"+
		"  deskprobe vnc <host:port>")
	os.Exit(2)
}

// probeRDP walks the connect sequence the in-console viewer uses and waits for
// real pixels. The CredSSP stage is conditional on the SERVER's choice, which is
// the whole point of the exercise: Dial offers Hybrid *or* SSL, and a host with
// NLA disabled answers SSL — where Authenticate must be skipped rather than
// attempted. Running it unconditionally is the fault this probe found.
func probeRDP(addr, user, pass, domain string) error {
	fmt.Printf("rdp %s as %q\n", addr, user)
	c, err := rdp.Dial(rdp.Config{
		Addr: addr, Username: user, Password: pass, Domain: domain,
		Width: 1024, Height: 768, Timeout: 20 * time.Second,
	})
	if err != nil {
		return fmt.Errorf("dial: %w", err)
	}
	defer c.Close()

	fmt.Printf("  protocol    %s\n", protocolName(c.SelectedProtocol()))
	fmt.Printf("  tls         %s\n", c.TLSVersion())
	fmt.Printf("  cert sha256 %s\n", c.ServerCertFingerprint())

	if c.CredSSPSelected() {
		if err := c.Authenticate(); err != nil {
			return fmt.Errorf("authenticate (NLA): %w", err)
		}
		fmt.Printf("  nla         yes (credssp v%d)\n", c.CredSSPVersion())
	} else {
		// Worth stating rather than passing over: without NLA the password is
		// not consumed by a CredSSP exchange, it travels in the Client Info PDU
		// — inside TLS, but to a server whose self-signed certificate nobody
		// verified.
		fmt.Printf("  nla         no — credentials ride in Client Info inside TLS\n")
	}

	if err := c.Connect(); err != nil {
		return fmt.Errorf("mcs connect: %w", err)
	}
	if err := c.Activate(); err != nil {
		return fmt.Errorf("activate: %w", err)
	}
	w, h := c.DesktopSize()
	fmt.Printf("  desktop     %dx%d (active=%v)\n", w, h, c.Active())

	if err := c.WaitForPixels(30 * time.Second); err != nil {
		return fmt.Errorf("no pixels: %w", err)
	}
	fb := c.Framebuffer()
	fw, fh := fb.Size()
	gen, rects, bytesIn := fb.Stats()
	fmt.Printf("OK rdp: framebuffer %dx%d, %d rects, gen %d, %d bytes decoded\n",
		fw, fh, rects, gen, bytesIn)
	return nil
}

func protocolName(p uint32) string {
	switch p {
	case 0:
		return "protocolRDP (legacy standard security)"
	case 1:
		return "protocolSSL (TLS, NLA disabled on the server)"
	case 2, 3:
		return "protocolHybrid (CredSSP/NLA)"
	}
	return fmt.Sprintf("unknown (%d)", p)
}

// probeVNC performs the RFB 3.8 handshake the controller's viewer performs
// (security type None, Raw encoding) and pulls ONE full framebuffer update.
//
// It is a deliberate re-implementation rather than a call into pkg/vncview:
// that package's entry point is an HTTP/WebSocket handler, so using it would
// mean standing up a browser to prove a transport works. The handshake is
// twenty lines and this keeps the probe honest about what it checked.
func probeVNC(addr string) error {
	fmt.Printf("vnc %s\n", addr)
	conn, err := net.DialTimeout("tcp", addr, 15*time.Second)
	if err != nil {
		return fmt.Errorf("dial: %w", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))

	// ProtocolVersion: the server greets first.
	ver := make([]byte, 12)
	if _, err := io.ReadFull(conn, ver); err != nil {
		return fmt.Errorf("read server version: %w", err)
	}
	fmt.Printf("  server      %q\n", string(ver[:11]))
	if _, err := conn.Write([]byte("RFB 003.008\n")); err != nil {
		return fmt.Errorf("write client version: %w", err)
	}

	// Security: a count, then that many types. We require None (1), which is
	// what the in-memory BOF offers and what an unauthenticated x11vnc offers.
	var nTypes [1]byte
	if _, err := io.ReadFull(conn, nTypes[:]); err != nil {
		return fmt.Errorf("read security count: %w", err)
	}
	if nTypes[0] == 0 {
		// A zero count means failure, followed by a reason string.
		return fmt.Errorf("server refused the connection during security negotiation")
	}
	types := make([]byte, nTypes[0])
	if _, err := io.ReadFull(conn, types); err != nil {
		return fmt.Errorf("read security types: %w", err)
	}
	var haveNone bool
	for _, t := range types {
		if t == 1 {
			haveNone = true
		}
	}
	fmt.Printf("  security    offered %v\n", types)
	if !haveNone {
		return fmt.Errorf("server does not offer security type None (got %v); this probe and "+
			"the controller's viewer both implement None only", types)
	}
	if _, err := conn.Write([]byte{1}); err != nil {
		return fmt.Errorf("select security None: %w", err)
	}
	res := make([]byte, 4)
	if _, err := io.ReadFull(conn, res); err != nil {
		return fmt.Errorf("read security result: %w", err)
	}
	if binary.BigEndian.Uint32(res) != 0 {
		return fmt.Errorf("security handshake failed (result %d)", binary.BigEndian.Uint32(res))
	}

	// ClientInit: shared desktop, so an operator watching does not evict us.
	if _, err := conn.Write([]byte{1}); err != nil {
		return fmt.Errorf("client init: %w", err)
	}
	si := make([]byte, 24)
	if _, err := io.ReadFull(conn, si); err != nil {
		return fmt.Errorf("read server init: %w", err)
	}
	w := binary.BigEndian.Uint16(si[0:2])
	h := binary.BigEndian.Uint16(si[2:4])
	bpp := si[4]
	nameLen := binary.BigEndian.Uint32(si[20:24])
	name := make([]byte, nameLen)
	if _, err := io.ReadFull(conn, name); err != nil {
		return fmt.Errorf("read desktop name: %w", err)
	}
	fmt.Printf("  desktop     %dx%d @ %dbpp, name %q\n", w, h, bpp, string(name))
	if w == 0 || h == 0 {
		return fmt.Errorf("server reported a %dx%d desktop", w, h)
	}

	// SetEncodings(Raw) then a full, non-incremental update request.
	enc := []byte{2, 0, 0, 1, 0, 0, 0, 0}
	if _, err := conn.Write(enc); err != nil {
		return fmt.Errorf("set encodings: %w", err)
	}
	req := make([]byte, 10)
	req[0] = 3 // FramebufferUpdateRequest
	req[1] = 0 // incremental = false
	binary.BigEndian.PutUint16(req[6:8], w)
	binary.BigEndian.PutUint16(req[8:10], h)
	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("framebuffer update request: %w", err)
	}

	// The reply: message type 0, padding, rect count, then each rect's header
	// followed by its pixels. One rect's worth of real bytes is the proof.
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return fmt.Errorf("read update header: %w", err)
	}
	if hdr[0] != 0 {
		return fmt.Errorf("expected a FramebufferUpdate (type 0), got message type %d", hdr[0])
	}
	nRects := binary.BigEndian.Uint16(hdr[2:4])
	if nRects == 0 {
		return fmt.Errorf("server sent an update with no rectangles")
	}

	bytesPerPixel := int(bpp) / 8
	var pixels int
	for i := 0; i < int(nRects); i++ {
		rh := make([]byte, 12)
		if _, err := io.ReadFull(conn, rh); err != nil {
			return fmt.Errorf("read rect %d header: %w", i, err)
		}
		rw := int(binary.BigEndian.Uint16(rh[4:6]))
		rhh := int(binary.BigEndian.Uint16(rh[6:8]))
		encoding := int32(binary.BigEndian.Uint32(rh[8:12]))
		if encoding != 0 {
			return fmt.Errorf("rect %d uses encoding %d; this probe asked for Raw (0) only",
				i, encoding)
		}
		n := rw * rhh * bytesPerPixel
		if _, err := io.CopyN(io.Discard, conn, int64(n)); err != nil {
			return fmt.Errorf("read rect %d pixels (%d bytes): %w", i, n, err)
		}
		pixels += rw * rhh
	}
	fmt.Printf("OK vnc: %d rect(s), %d pixels, %d bytes of Raw framebuffer\n",
		nRects, pixels, pixels*bytesPerPixel)
	return nil
}
