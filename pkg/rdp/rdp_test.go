package rdp

// Tests for the parts of the RDP client that can be checked without a server,
// pinned to bytes a real Windows 11 host actually sent.
//
// EVERY FIXTURE HERE IS A MEASUREMENT, not an invention. The two tile fixtures
// were captured from a live session, and each one encodes a bug that cost real
// time to find: the run-length extension and the MEGA length rule. A
// hand-written RLE stream would have agreed with whatever the decoder did.

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"image/color"
	"os"
	"strings"
	"testing"
)

// ---------------------------------------------------------------------------
// TPKT / X.224
// ---------------------------------------------------------------------------

func TestTPKTRoundTrips(t *testing.T) {
	var buf bytes.Buffer
	payload := []byte("hello-rdp")
	if err := writeTPKT(&buf, payload); err != nil {
		t.Fatalf("writeTPKT: %v", err)
	}
	if got := buf.Bytes()[0]; got != 3 {
		t.Errorf("first byte = %#x, want 3 (TPKT version)", got)
	}
	if n := int(binary.BigEndian.Uint16(buf.Bytes()[2:4])); n != 4+len(payload) {
		t.Errorf("declared length %d, want %d (header included)", n, 4+len(payload))
	}
	back, err := readTPKT(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("readTPKT: %v", err)
	}
	if !bytes.Equal(back, payload) {
		t.Errorf("round trip gave %q, want %q", back, payload)
	}
}

// A far end that is not RDP must be named as such on the FIRST byte. Without
// this, an HTTP server's "HTTP/1.1 …" is decoded as a nonsense length and the
// failure appears several layers later.
func TestNonRDPFarEndIsNamedImmediately(t *testing.T) {
	_, err := readTPKT(strings.NewReader("HTTP/1.1 200 OK\r\n\r\n"))
	if err == nil {
		t.Fatal("an HTTP response was accepted as a TPKT frame")
	}
	if !strings.Contains(err.Error(), "not speaking RDP") {
		t.Errorf("error %q does not say the far end is not RDP", err)
	}
}

// The X.224 negotiation failure codes are the single most common way an RDP
// connection ends, and code 5 is not even an error — it is a hardened host
// saying "use NLA". A bare number sends the operator to a search engine.
func TestNegotiationFailuresExplainThemselves(t *testing.T) {
	cases := map[uint32]string{
		1: "protocolSSL",
		2: "legacy standard RDP security",
		5: "NLA",
	}
	for code, want := range cases {
		err := negotiationFailure(code)
		if err == nil {
			t.Errorf("code %d produced no error", code)
			continue
		}
		if !strings.Contains(err.Error(), want) {
			t.Errorf("code %d says %q, want it to mention %q", code, err, want)
		}
	}
	// An unknown code must still point at the table rather than printing a bare
	// number.
	if e := negotiationFailure(0x4242); !strings.Contains(e.Error(), "MS-RDPBCGR") {
		t.Errorf("unknown code says %q, want a pointer to the specification", e)
	}
}

func TestConnectionConfirmRejectsADisconnectRequest(t *testing.T) {
	// 0x80 is a Disconnect Request, which is what a server sends when it will not
	// talk to this client at all.
	_, err := parseConnectionConfirm([]byte{6, 0x80, 0, 0, 0, 0, 0})
	if err == nil {
		t.Fatal("a Disconnect Request was accepted as a Connection Confirm")
	}
	if !strings.Contains(err.Error(), "Connection Confirm") {
		t.Errorf("error %q does not say what was expected", err)
	}
}

// ---------------------------------------------------------------------------
// Interleaved RLE
// ---------------------------------------------------------------------------

// A 23-byte tile captured from a live session. It decodes to exactly 4096
// pixels and consumes exactly 23 bytes — "exactly, to the byte" is what settles
// whether a length rule is right.
//
// THIS IS THE FIXTURE THAT FOUND THE RUN-LENGTH EXTENSION. A five-bit length of
// zero does not mean zero pixels: it means the length is in the next byte, plus
// 32 for the regular runs. Without that bias the same stream yields 4065 pixels
// and ends mid-order.
const liveTile64x64 = "001c840000000000000000f0bc0f840000000000000000"

func TestRLEDecodesALiveTileExactly(t *testing.T) {
	src, err := hex.DecodeString(liveTile64x64)
	if err != nil {
		t.Fatal(err)
	}
	pix, decoded, derr := decompressInterleaved16(src, 64, 64)
	if derr != nil {
		t.Fatalf("decompress: %v", derr)
	}
	if decoded != 64*64 {
		t.Errorf("decoded %d of %d pixels from a tile a real server sent; a decoder that "+
			"stops short has mis-read a run length", decoded, 64*64)
	}
	if len(pix) != 64*64 {
		t.Fatalf("buffer is %d pixels, want %d", len(pix), 64*64)
	}
}

// A large tile from the same live session, as a whole-decoder regression: 5737
// compressed bytes must expand to exactly one 64x64 tile.
//
// IT DOES NOT PROVE THE MEGA RULE, and an earlier version of this test claimed
// it did — by scanning the body for the byte 0xF7. That byte occurs constantly
// as pixel data and as mask bytes, so the check passed on a fixture that never
// reaches the order at all, and the test stayed green under a falsification that
// restored the bug. TestMegaFGBGLengthIsAlreadyInPixels below builds a stream
// that genuinely contains the order.
func TestLargeLiveTileDecodesCompletely(t *testing.T) {
	src, err := os.ReadFile("testdata/tile_mega_fgbg.bin")
	if err != nil {
		t.Skipf("fixture missing: %v", err)
	}
	_, decoded, derr := decompressInterleaved16(src, 64, 64)
	if derr != nil {
		t.Fatalf("a tile a real server sent failed to decode: %v", derr)
	}
	if decoded != 64*64 {
		t.Errorf("decoded %d of %d pixels", decoded, 64*64)
	}
}

// MEGA_MEGA_SET_FGBG_IMAGE carries its length ALREADY IN PIXELS. The
// times-eight rule belongs to the regular and lite encodings, where the 5- or
// 4-bit field counts groups of eight.
//
// The stream below is built so the difference is unmistakable: one MEGA SET_FGBG
// order for 64 pixels (2 length bytes, 2 pixel bytes, 8 mask bytes) followed by
// a MEGA COLOR_RUN for the other 64. Applying the multiply makes the first order
// read 512 pixels and swallow 64 mask bytes that do not exist, so the second
// order is never reached and the tile comes up short.
func TestMegaFGBGLengthIsAlreadyInPixels(t *testing.T) {
	const w, h = 16, 8 // 128 pixels

	var src []byte
	src = append(src, 0xF7)                             // MEGA_MEGA_SET_FGBG_IMAGE
	src = append(src, 64, 0)                            // length: 64 PIXELS
	src = append(src, 0xFF, 0x07)                       // the new foreground pixel
	src = append(src, bytes.Repeat([]byte{0xAA}, 8)...) // 64 bits of mask
	src = append(src, 0xF3)                             // MEGA_MEGA_COLOR_RUN
	src = append(src, 64, 0)                            // length: 64 pixels
	src = append(src, 0x1F, 0x00)                       // the colour

	_, decoded, err := decompressInterleaved16(src, w, h)
	if err != nil {
		t.Fatalf("decompress: %v", err)
	}
	if decoded != w*h {
		t.Errorf("decoded %d of %d pixels; a times-eight on the MEGA length makes the "+
			"first order claim 512 pixels and eat 64 mask bytes that are not there, so "+
			"the rest of the stream is never read", decoded, w*h)
	}
}

// An order byte in the 0xA0..0xBF range is code id 5, which the specification
// does not assign. Reaching one means the stream is misaligned, and saying so
// beats painting whatever the misalignment produces — a corrupt tile looks
// plausible and a refusal does not.
func TestUnassignedRLEOrderIsRefused(t *testing.T) {
	_, _, err := decompressInterleaved16([]byte{0xBF, 0x00, 0x00, 0x00}, 8, 8)
	if err == nil {
		t.Fatal("an unassigned order was decoded instead of refused")
	}
	if !strings.Contains(err.Error(), "unknown RLE order") {
		t.Errorf("error %q does not name the problem", err)
	}
}

// A truncated stream must return the pixels that DID arrive rather than failing
// the whole rectangle: discarding a correct partial update is worse than showing
// it, and the caller is told how many pixels landed.
func TestTruncatedRLEKeepsWhatArrived(t *testing.T) {
	// COLOR_RUN of 10 pixels, then a second order with its pixel missing.
	src := []byte{0x6A, 0x11, 0x22, 0x6A}
	_, decoded, err := decompressInterleaved16(src, 16, 4)
	if err != nil {
		t.Fatalf("a truncated stream was rejected outright: %v", err)
	}
	if decoded != 10 {
		t.Errorf("decoded %d pixels, want the 10 that were complete", decoded)
	}
}

// ---------------------------------------------------------------------------
// Framebuffer
// ---------------------------------------------------------------------------

// RDP scanlines arrive in REVERSE screen order. A decoder that ignores it
// produces a vertically mirrored desktop: recognisable, obviously wrong once
// noticed, and easy to stare past.
func TestFramebufferFlipsTheBottomUpScanlines(t *testing.T) {
	fb := newFramebuffer(2, 2)
	// Wire order: first scanline decoded is the BOTTOM row. Mark it red and the
	// other one blue; red must end up at the bottom.
	red, blue := uint16(0xF800), uint16(0x001F)
	fb.applyRect(0, 0, 2, 2, []uint16{red, red, blue, blue})

	img := fb.ToRGBA()
	gotTop := img.RGBAAt(0, 0)
	gotBottom := img.RGBAAt(0, 1)
	if gotTop.B != 0xFF {
		t.Errorf("top row is %v, want blue — the bottom-up flip is missing or doubled", gotTop)
	}
	if gotBottom.R != 0xFF {
		t.Errorf("bottom row is %v, want red", gotBottom)
	}
}

// RGB565 must be expanded by replicating the high bits, not by shifting alone.
// Shifting makes white 0xF8F8F8 instead of 0xFFFFFF, so every screenshot comes
// out very slightly grey — small enough to survive review.
func TestRGB565WhiteIsActuallyWhite(t *testing.T) {
	fb := newFramebuffer(1, 1)
	fb.applyRect(0, 0, 1, 1, []uint16{0xFFFF})
	got := fb.ToRGBA().RGBAAt(0, 0)
	want := color.RGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF}
	if got != want {
		t.Errorf("0xFFFF expands to %v, want %v; a shift-only expansion gives 0xF8F8F8 and "+
			"every screenshot is faintly grey", got, want)
	}
	fb2 := newFramebuffer(1, 1)
	fb2.applyRect(0, 0, 1, 1, []uint16{0x0000})
	if got := fb2.ToRGBA().RGBAAt(0, 0); got != (color.RGBA{A: 0xFF}) {
		t.Errorf("0x0000 expands to %v, want opaque black", got)
	}
}

// Dirty regions must be reported once and then cleared, or a viewer re-sends the
// same tiles for ever.
func TestDirtyRegionsAreReportedOnce(t *testing.T) {
	fb := newFramebuffer(64, 64)
	fb.applyRect(0, 0, 8, 8, make([]uint16, 64))
	fb.applyRect(16, 16, 8, 8, make([]uint16, 64))
	first := fb.TakeDirty()
	if len(first) != 2 {
		t.Fatalf("TakeDirty returned %d regions, want 2", len(first))
	}
	if second := fb.TakeDirty(); second != nil {
		t.Errorf("a second TakeDirty returned %d regions; the viewer would re-send "+
			"unchanged tiles for ever", len(second))
	}
}

// ---------------------------------------------------------------------------
// Capability sets and PDU headers
// ---------------------------------------------------------------------------

// Each capability set declares its own length. A declared length that disagrees
// with the bytes is answered by Windows with error info 0x10EA
// (ERRINFO_BADCAPABILITIES) and a dropped session — no hint which set.
func TestCapabilitySetLengthsMatchTheirBytes(t *testing.T) {
	c := &Client{cfg: Config{Width: 1280, Height: 800}}
	caps, count := c.capabilitySets()
	seen := 0
	for off := 0; off+4 <= len(caps); {
		typ := binary.LittleEndian.Uint16(caps[off:])
		ln := int(binary.LittleEndian.Uint16(caps[off+2:]))
		if ln < 4 {
			t.Fatalf("capability set %d (type %d) declares length %d", seen, typ, ln)
		}
		if off+ln > len(caps) {
			t.Fatalf("capability set type %d claims %d bytes but only %d remain",
				typ, ln, len(caps)-off)
		}
		off += ln
		seen++
	}
	if seen != count {
		t.Errorf("walked %d capability sets but the Confirm Active PDU announces %d; "+
			"Windows rejects the mismatch with ERRINFO_BADCAPABILITIES", seen, count)
	}
}

// bitmapCompressionFlag MUST be TRUE. The specification says so — "support for
// compressed bitmaps is required for a connection to proceed" — and a client
// that sets it to zero to avoid writing a decoder is answered with
// ERRINFO_BADCAPABILITIES. That shortcut was tried.
func TestBitmapCapabilityClaimsCompressionSupport(t *testing.T) {
	c := &Client{cfg: Config{Width: 800, Height: 600}}
	caps, _ := c.capabilitySets()
	for off := 0; off+4 <= len(caps); {
		typ := binary.LittleEndian.Uint16(caps[off:])
		ln := int(binary.LittleEndian.Uint16(caps[off+2:]))
		if typ == capBitmap {
			if ln < 28 {
				t.Fatalf("bitmap capability set is %d bytes, want 28", ln)
			}
			if got := binary.LittleEndian.Uint16(caps[off+20:]); got != 1 {
				t.Errorf("bitmapCompressionFlag = %d, want 1; zero is refused with "+
					"ERRINFO_BADCAPABILITIES and the session never starts", got)
			}
			if bpp := binary.LittleEndian.Uint16(caps[off+4:]); bpp != 16 {
				t.Errorf("preferredBitsPerPixel = %d, want 16 — the decoder handles 16 "+
					"and a mismatch arrives as \"bitmap rectangle is N bits per pixel\"", bpp)
			}
			return
		}
		off += ln
	}
	t.Fatal("no bitmap capability set was sent")
}

// uncompressedLength in the Share Data Header counts BOTH headers. Measured from
// the server's own PDUs: a 4-byte payload arrives with totalLength 22 and
// uncompressedLength 22, i.e. 6 + 12 + 4.
func TestShareDataHeaderLengthCountsBothHeaders(t *testing.T) {
	c := &Client{userID: 1004, shareID: 0x103EA}
	payload := []byte{1, 2, 3, 4}
	pdu := c.shareData(pduType2Input, payload)

	total := int(binary.LittleEndian.Uint16(pdu))
	if total != 6+12+len(payload) {
		t.Errorf("totalLength = %d, want %d", total, 6+12+len(payload))
	}
	uncompressed := int(binary.LittleEndian.Uint16(pdu[12:]))
	if uncompressed != total {
		t.Errorf("uncompressedLength = %d but totalLength = %d; the server answers the "+
			"mismatch with an error-info PDU and drops the session", uncompressed, total)
	}
	if pdu[14] != pduType2Input {
		t.Errorf("pduType2 = %d, want %d", pdu[14], pduType2Input)
	}
}

// The Client Info PDU's cb* fields exclude the terminating NUL while the strings
// that follow include it. Getting that backwards shifts every later field by two
// bytes and the logon fails with nothing said.
func TestClientInfoLengthsExcludeTheTerminator(t *testing.T) {
	c := &Client{cfg: Config{Username: "tdc", Domain: "", Password: "secret"}}
	pdu := c.clientInfoPDU()

	// security header (4) + CodePage (4) + flags (4) = 12, then the five lengths.
	cbDomain := int(binary.LittleEndian.Uint16(pdu[12:]))
	cbUser := int(binary.LittleEndian.Uint16(pdu[14:]))
	cbPass := int(binary.LittleEndian.Uint16(pdu[16:]))

	if cbDomain != 0 {
		t.Errorf("cbDomain = %d for a local account, want 0", cbDomain)
	}
	if cbUser != len("tdc")*2 {
		t.Errorf("cbUserName = %d, want %d (UTF-16 bytes without the NUL)", cbUser, len("tdc")*2)
	}
	if cbPass != len("secret")*2 {
		t.Errorf("cbPassword = %d, want %d", cbPass, len("secret")*2)
	}
	if binary.LittleEndian.Uint16(pdu) != secInfoPkt {
		t.Error("the Client Info PDU does not carry SEC_INFO_PKT, which is how the server " +
			"knows which PDU it is")
	}
	// AUTOLOGON must be set or the session stops at a logon screen the operator
	// has already answered.
	if flags := binary.LittleEndian.Uint32(pdu[8:]); flags&0x00000008 == 0 {
		t.Error("INFO_AUTOLOGON is not set; the session would sit at a credential prompt")
	}
}

// The Refresh Rect PDU is what makes an idle desktop paint at all. numberOfAreas
// is one byte followed by THREE pad bytes; writing two shifted the rectangle and
// the server answered ERRINFO_INVALIDREFRESHRECTPDU and painted nothing.
func TestRefreshRectHasFourBytesBeforeTheRectangle(t *testing.T) {
	body := refreshRectBody(0, 0, 1279, 799)
	if len(body) != 12 {
		t.Fatalf("refresh body is %d bytes, want 12 (1 + 3 pad + an 8-byte rectangle)", len(body))
	}
	if body[0] != 1 {
		t.Errorf("numberOfAreas = %d, want 1", body[0])
	}
	right := binary.LittleEndian.Uint16(body[8:])
	bottom := binary.LittleEndian.Uint16(body[10:])
	if right != 1279 || bottom != 799 {
		t.Errorf("rectangle ends at %d,%d; the fields are INCLUSIVE so a 1280x800 desktop "+
			"asks for 1279,799 — asking for 1280,800 is refused and nothing is painted",
			right, bottom)
	}
}

// Fast-path and slow-path output are distinguished by the low two bits of the
// first byte, by design: value 3 is both FASTPATH_INPUT_ACTION_X224 and the TPKT
// version byte. Guessing from the length instead would be wrong on the first
// large update.
func TestPathDiscriminationIsUnambiguous(t *testing.T) {
	if tpktVersion&0x03 != fpActionX224 {
		t.Error("the TPKT version byte no longer matches the X.224 fast-path action, " +
			"so the receive loop cannot tell the two paths apart")
	}
	for _, b := range []byte{0x00, 0x04, 0x08} {
		if b&0x03 == fpActionX224 {
			t.Errorf("byte %#x would be mistaken for slow path", b)
		}
	}
}

// CredSSPSelected is the bit a caller needs to decide whether to run
// Authenticate at all, and getting it wrong costs an entire class of host.
//
// WHY IT IS TESTED HERE. Dial asks for protocolHybrid|protocolSSL on purpose, so
// the server's answer decides the next step. pkg/rdpclient used to call
// Authenticate() unconditionally, which returns a hard error for a non-Hybrid
// session — so every RDP server with NLA disabled (xrdp and most Linux RDP
// servers by default, and any Windows host with "Require NLA" unticked) failed
// with "there is nothing to authenticate at this layer" even though the rest of
// the stack handled it fine. Measured against a real xrdp container: skipping
// the stage, Connect/Activate/pixels all worked unchanged.
func TestCredSSPSelectedDistinguishesTheTwoKindsOfServer(t *testing.T) {
	for _, tc := range []struct {
		name     string
		selected uint32
		want     bool
	}{
		{"legacy standard RDP security", protocolRDP, false},
		{"TLS without NLA (xrdp's default)", protocolSSL, false},
		{"CredSSP/NLA", protocolHybrid, true},
		// A server may echo both bits; Hybrid present means CredSSP runs.
		{"Hybrid and SSL both set", protocolHybrid | protocolSSL, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &Client{selectedProtocol: tc.selected}
			if got := c.CredSSPSelected(); got != tc.want {
				t.Errorf("CredSSPSelected() = %v, want %v for selected protocol %d",
					got, tc.want, tc.selected)
			}
			// And the predicate must agree with what Authenticate actually does,
			// or a caller that trusts it still breaks.
			err := c.Authenticate()
			refused := err != nil && strings.Contains(err.Error(), "nothing to authenticate")
			if tc.want && refused {
				t.Error("CredSSPSelected() says yes but Authenticate refuses the layer")
			}
			if !tc.want && !refused {
				t.Errorf("CredSSPSelected() says no but Authenticate did not refuse the "+
					"layer (err = %v) — a caller skipping the stage would be wrong", err)
			}
		})
	}
}

// Drawing orders are COUNTED when dropped, not silently ignored.
//
// WHY THIS MATTERS MORE THAN IT LOOKS. The Order capability set advertises no
// orders, so a conforming server sends none — measured as exactly zero across
// every session against Windows 11. But that is an argument from what was
// advertised, not an observation, and a server that sent them anyway would
// leave regions unpainted with nothing to explain the holes. The counter turns
// that into a number a caller can print.
//
// This test exists because the alternative was briefly in the tree: a `case`
// that returned nil and said nothing.
func TestIgnoredDrawingOrdersAreCounted(t *testing.T) {
	before := IgnoredOrderUpdates()

	c := &Client{fb: newFramebuffer(64, 64), active: true}
	// A slow-path data PDU carrying an orders update: share control (6) + share
	// data (12) headers, then updateType = UPDATETYPE_ORDERS.
	pdu := make([]byte, 20)
	binary.LittleEndian.PutUint16(pdu, 20)
	binary.LittleEndian.PutUint16(pdu[2:], pduTypeData|0x10)
	pdu[14] = pduType2Update
	binary.LittleEndian.PutUint16(pdu[18:], updateTypeOrders)

	if err := c.handleDataPDU(pdu); err != nil {
		t.Fatalf("handleDataPDU: %v", err)
	}
	if got := IgnoredOrderUpdates() - before; got != 1 {
		t.Errorf("counter moved by %d, want 1 — a dropped orders update that leaves no "+
			"trace is a hole in the picture with no explanation", got)
	}
}

// A decode shortfall must be counted too: the unpainted tail of a tile looks
// exactly like missing content, and on a white background it is invisible as a
// fault.
func TestDecodeShortfallsAreCounted(t *testing.T) {
	beforeTiles, beforePixels := DecodeShortfalls()

	c := &Client{fb: newFramebuffer(64, 64), active: true}
	// One 8x8 rectangle, 16bpp, compressed, whose stream stops after 10 pixels.
	body := []byte{0x6A, 0x11, 0x22} // COLOR_RUN of 10 pixels
	rect := make([]byte, 0, 2+18+len(body))
	rect = binary.LittleEndian.AppendUint16(rect, 1) // numberRectangles
	hdr := make([]byte, 18)
	binary.LittleEndian.PutUint16(hdr[4:], 7)  // destRight
	binary.LittleEndian.PutUint16(hdr[6:], 7)  // destBottom
	binary.LittleEndian.PutUint16(hdr[8:], 8)  // width
	binary.LittleEndian.PutUint16(hdr[10:], 8) // height
	binary.LittleEndian.PutUint16(hdr[12:], 16)
	binary.LittleEndian.PutUint16(hdr[14:], bitmapCompression|noBitmapCompressionHdr)
	binary.LittleEndian.PutUint16(hdr[16:], uint16(len(body)))
	rect = append(rect, hdr...)
	rect = append(rect, body...)

	if err := c.handleBitmapUpdate(rect); err != nil {
		t.Fatalf("handleBitmapUpdate: %v", err)
	}
	tiles, pixels := DecodeShortfalls()
	if tiles-beforeTiles != 1 {
		t.Errorf("shortfall tiles moved by %d, want 1", tiles-beforeTiles)
	}
	if got := pixels - beforePixels; got != 64-10 {
		t.Errorf("unpainted pixels counted as %d, want %d", got, 64-10)
	}
}
