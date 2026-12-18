package static

// The PNG carrier is the one raccdrop method whose correctness cannot be eyeballed: the
// payload lives in pixel values, so a single off-by-one in the header layout or a codec
// that does not round-trip RGB exactly produces a file that looks fine and delivers
// nothing. With a REMOTE carrier that failure moves onto somebody else's CDN, where the
// operator cannot see it at all.
//
// So this runs the SHIPPED pngCarrier()/pngExtractor() from raccdrop.html in node, with
// the browser's canvas replaced by a stub backed by a REAL PNG encoder/decoder (node's
// built-in zlib). That makes the test cover the thing that actually matters — does an
// 8-bit RGB PNG round-trip these bytes — rather than only my own header arithmetic.
//
// HONEST LIMIT: the stub is a real PNG codec but not *the browser's*. It encodes
// non-interlaced, 8-bit RGBA, filter 0, which is what the carrier writer produces. It does
// not prove Chrome's decoder behaves identically — notably premultiplied alpha, which is
// why the writer pins alpha to 255 and the extractor ignores the alpha channel.

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// pngCodecJS is a minimal, real PNG implementation used as the canvas stub's backing
// store: putImageData -> encode -> bytes, and drawImage/getImageData -> decode.
const pngCodecJS = `
const zlib = require('zlib');

function crc32(buf) {
  let c, crc = 0xffffffff;
  for (let n = 0; n < buf.length; n++) {
    c = (crc ^ buf[n]) & 0xff;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    crc = c ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}
function chunk(type, data) {
  const len = Buffer.alloc(4); len.writeUInt32BE(data.length);
  const td = Buffer.concat([Buffer.from(type, 'ascii'), data]);
  const crc = Buffer.alloc(4); crc.writeUInt32BE(crc32(td));
  return Buffer.concat([len, td, crc]);
}
// Encode w*h RGBA (Uint8Array, 4 bytes/px) as a non-interlaced 8-bit RGBA PNG.
function pngEncode(rgba, w, h) {
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(w, 0); ihdr.writeUInt32BE(h, 4);
  ihdr[8] = 8; ihdr[9] = 6; ihdr[10] = 0; ihdr[11] = 0; ihdr[12] = 0;
  const raw = Buffer.alloc(h * (1 + w * 4));
  for (let y = 0; y < h; y++) {
    raw[y * (1 + w * 4)] = 0;                       // filter: none
    Buffer.from(rgba.buffer, rgba.byteOffset + y * w * 4, w * 4)
      .copy(raw, y * (1 + w * 4) + 1);
  }
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk('IHDR', ihdr), chunk('IDAT', zlib.deflateSync(raw)), chunk('IEND', Buffer.alloc(0)),
  ]);
}
function pngDecode(buf) {
  let off = 8, w = 0, h = 0;
  const idat = [];
  while (off < buf.length) {
    const len = buf.readUInt32BE(off);
    const type = buf.toString('ascii', off + 4, off + 8);
    const data = buf.subarray(off + 8, off + 8 + len);
    if (type === 'IHDR') { w = data.readUInt32BE(0); h = data.readUInt32BE(4); }
    else if (type === 'IDAT') idat.push(data);
    off += 12 + len;
  }
  const raw = zlib.inflateSync(Buffer.concat(idat));
  const out = new Uint8Array(w * h * 4);
  for (let y = 0; y < h; y++) {
    const f = raw[y * (1 + w * 4)];
    if (f !== 0) throw new Error('unexpected PNG filter ' + f);
    raw.copy(Buffer.from(out.buffer), y * w * 4, y * (1 + w * 4) + 1, y * (1 + w * 4) + 1 + w * 4);
  }
  return { data: out, width: w, height: h };
}
`

// canvasStubJS stands in for the browser APIs the two functions touch.
const canvasStubJS = `
// The single carrier image this stub holds, as a real PNG.
let CARRIER = null;

globalThis.document = {
  createElement(tag) {
    if (tag !== 'canvas') return { style: {}, addEventListener() {} };
    const cv = {
      width: 0, height: 0,
      getContext() {
        return {
          createImageData: (w, h) => ({ data: new Uint8Array(w * h * 4), width: w, height: h }),
          putImageData: (img) => { CARRIER = pngEncode(img.data, img.width, img.height); },
          drawImage: () => {},
          getImageData: () => {
            if (TAINTED) { const e = new Error('tainted'); e.name = 'SecurityError'; throw e; }
            return pngDecode(CARRIER);
          },
        };
      },
      toDataURL: () => 'data:image/png;base64,' + CARRIER.toString('base64'),
    };
    return cv;
  },
  // The extractor looks the <img> up by id; hand it a stand-in whose natural size
  // comes from the decoded PNG.
  getElementById: () => {
    const d = pngDecode(CARRIER);
    return { complete: true, naturalWidth: d.width, naturalHeight: d.height, addEventListener() {} };
  },
};
let TAINTED = false;
`

func extractRaccdropFunc(t *testing.T, page, name string) string {
	t.Helper()
	re := regexp.MustCompile(`(?m)^\s*function ` + regexp.QuoteMeta(name) + `\s*\(`)
	at := re.FindStringIndex(page)
	if at == nil {
		t.Fatalf("function %s() is gone from raccdrop.html", name)
	}
	// Brace-match to the end of the function.
	depth, start := 0, -1
	for i := at[0]; i < len(page); i++ {
		switch page[i] {
		case '{':
			if start < 0 {
				start = i
			}
			depth++
		case '}':
			depth--
			if depth == 0 && start >= 0 {
				return page[at[0] : i+1]
			}
		}
	}
	t.Fatalf("could not brace-match %s()", name)
	return ""
}

func runNode(t *testing.T, script string) string {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	f := filepath.Join(t.TempDir(), "c.js")
	if err := os.WriteFile(f, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(node, f).CombinedOutput()
	if err != nil {
		t.Fatalf("node failed: %s", out)
	}
	return string(out)
}

// carrierHarness assembles the shipped functions plus the stubs.
func carrierHarness(t *testing.T) string {
	t.Helper()
	page := string(RaccDropHTML)
	var b strings.Builder
	b.WriteString(pngCodecJS)
	b.WriteString(canvasStubJS)
	for _, fn := range []string{"fnv1a", "pngCarrier", "pngExtractor"} {
		b.WriteString(extractRaccdropFunc(t, page, fn))
		b.WriteString("\n")
	}
	return b.String()
}

func TestPNGCarrierRoundTripsThroughARealPNGCodec(t *testing.T) {
	script := carrierHarness(t) + `
const crypto = require('crypto');
const payload = new Uint8Array(crypto.randomBytes(5000));
const magic = [...crypto.randomBytes(4)];

const c = pngCarrier(payload, magic);
// Run the extractor source the generated page would run.
const extract = new Function('return (async () => ' + pngExtractor('x', magic) + ')();');
extract().then(bytes => {
  const same = bytes.length === payload.length && bytes.every((b, i) => b === payload[i]);
  console.log(JSON.stringify({
    w: c.w, h: c.h, dataURL: c.url.slice(0, 22),
    recovered: bytes.length, expected: payload.length, identical: same,
  }));
}).catch(e => { console.log(JSON.stringify({ error: e.message })); });
`
	var r struct {
		W, H      int
		DataURL   string `json:"dataURL"`
		Recovered int
		Expected  int
		Identical bool
		Error     string
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(runNode(t, script))), &r); err != nil {
		t.Fatalf("harness output: %v", err)
	}
	if r.Error != "" {
		t.Fatalf("extraction failed: %s", r.Error)
	}
	if !r.Identical {
		t.Errorf("carrier round-trip lost data: recovered %d of %d bytes", r.Recovered, r.Expected)
	}
	if r.DataURL != "data:image/png;base64," {
		t.Errorf("carrier is not a PNG data URL: %q", r.DataURL)
	}
	if r.W <= 0 || r.H <= 0 {
		t.Errorf("carrier has no dimensions: %dx%d", r.W, r.H)
	}
}

// A re-encoding host is the dominant remote-carrier failure, and the carrier header exists
// to make it loud. Gravatar and avatars.githubusercontent.com both send CORS and both
// re-render per ?s= — they return a perfectly valid PNG with different pixels. Flipping a
// byte stands in for that.
func TestCarrierRejectsModifiedPixels(t *testing.T) {
	for _, tc := range []struct{ name, mutate, wantErr string }{
		{"magic byte changed", "px.data[0] ^= 0xff;", "magic"},
		{"length field changed", "px.data[4*1] ^= 0xff;", ""}, // magic or length, both acceptable
		{"payload byte changed", "px.data[4*20] ^= 0x01;", "checksum"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			script := carrierHarness(t) + `
const crypto = require('crypto');
const payload = new Uint8Array(crypto.randomBytes(900));
const magic = [...crypto.randomBytes(4)];
pngCarrier(payload, magic);

// Decode, mutate a pixel the way a re-encoding CDN would, re-encode.
const px = pngDecode(CARRIER);
` + tc.mutate + `
CARRIER = pngEncode(px.data, px.width, px.height);

const extract = new Function('return (async () => ' + pngExtractor('x', magic) + ')();');
extract().then(() => console.log(JSON.stringify({ error: '' })))
         .catch(e => console.log(JSON.stringify({ error: e.message })));
`
			var r struct{ Error string }
			if err := json.Unmarshal([]byte(strings.TrimSpace(runNode(t, script))), &r); err != nil {
				t.Fatalf("harness output: %v", err)
			}
			if r.Error == "" {
				t.Fatal("modified pixels were accepted — a re-encoding host would deliver silent garbage")
			}
			if tc.wantErr != "" && !strings.Contains(r.Error, tc.wantErr) {
				t.Errorf("error %q does not mention %q", r.Error, tc.wantErr)
			}
		})
	}
}

// A tainted canvas is the other remote-carrier failure: the host sent no CORS header, or
// the <img> lacked crossorigin. getImageData throws SecurityError, and the extractor must
// turn that into something an operator can act on rather than a bare browser message.
func TestCarrierReportsATaintedCanvas(t *testing.T) {
	script := carrierHarness(t) + `
const crypto = require('crypto');
const magic = [...crypto.randomBytes(4)];
pngCarrier(new Uint8Array(crypto.randomBytes(300)), magic);
TAINTED = true;
const extract = new Function('return (async () => ' + pngExtractor('x', magic) + ')();');
extract().then(() => console.log(JSON.stringify({ error: '' })))
         .catch(e => console.log(JSON.stringify({ error: e.message })));
`
	var r struct{ Error string }
	if err := json.Unmarshal([]byte(strings.TrimSpace(runNode(t, script))), &r); err != nil {
		t.Fatalf("harness output: %v", err)
	}
	if !strings.Contains(r.Error, "CORS") {
		t.Errorf("a tainted canvas produced %q; it should name CORS so the operator knows the host is the problem", r.Error)
	}
}

// The point of remote mode is that the HTML stops carrying the payload. If the generator
// ever embeds the data URL in remote mode, the feature silently does nothing except add a
// second artifact — so pin the branch.
func TestRemoteCarrierModeEmitsAReferenceNotThePayload(t *testing.T) {
	page := string(RaccDropHTML)
	at := strings.Index(page, "if (carrierMode === 'remote') {")
	if at < 0 {
		t.Fatal("the remote-carrier branch is gone")
	}
	end := strings.Index(page[at:], "} else {")
	if end < 0 {
		t.Fatal("could not delimit the remote-carrier branch")
	}
	branch := page[at : at+end]

	// crossorigin is required even when the host sends ACAO: without the attribute the
	// browser does not issue a CORS request and the canvas is tainted regardless.
	if !strings.Contains(branch, `crossorigin="anonymous"`) {
		t.Error("the remote <img> has no crossorigin attribute, so the canvas will be tainted even on a correctly configured host")
	}
	if !strings.Contains(branch, "carrierURL") {
		t.Error("the remote branch does not use the operator's carrier URL")
	}
	if strings.Contains(branch, "c.url") {
		t.Error("remote mode still embeds the carrier data URL — the HTML would carry the payload anyway")
	}
	// The URL is operator input that lands in an attribute.
	if !strings.Contains(branch, "escapeHTML(carrierURL)") {
		t.Error("the carrier URL is not HTML-escaped on its way into the src attribute")
	}

	// An empty URL must be refused up front rather than producing an <img src="">.
	if !strings.Contains(page, "Remote carrier selected but no URL given") {
		t.Error("remote mode does not validate that a URL was given")
	}

	// And the verifier must exist, because it is the only thing that catches a
	// re-encoding host before delivery.
	for _, want := range []string{"async function verifyCarrier()", "canvas is tainted", "checksum mismatch"} {
		if !strings.Contains(page, want) {
			t.Errorf("the carrier verifier is missing %q", want)
		}
	}
}

// The carrier controls are only meaningful for the canvas method, so they are hidden
// otherwise — and the remote URL field only for remote mode. The browser panel cannot
// operate a <select>, so this pins the wiring instead of clicking it.
func TestCarrierControlsAreWiredToTheMethodSelect(t *testing.T) {
	page := string(RaccDropHTML)

	for _, want := range []string{
		`<div id="carrierOpts">`,
		`<select id="carrierMode">`,
		`<div id="carrierRemote">`,
		`<input type="text" id="carrierURL"`,
		`onclick="verifyCarrier()"`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the carrier UI is missing %q", want)
		}
	}

	// Hidden by default: the method select starts on something other than canvas, so a
	// block that defaults to visible would be wrong and would also be the kind of thing
	// nobody notices.
	if !regexp.MustCompile(`(?s)#carrierOpts\s*\{[^}]*display:\s*none`).MatchString(page) {
		t.Error("#carrierOpts is not hidden by default")
	}
	if !regexp.MustCompile(`(?s)#carrierRemote\s*\{[^}]*display:\s*none`).MatchString(page) {
		t.Error("#carrierRemote is not hidden by default")
	}

	// Shown for the canvas method, and the URL field for remote mode.
	if !strings.Contains(page, `getElementById('carrierOpts').style.display = this.value === 'canvas'`) {
		t.Error("the carrier block is not revealed by selecting the canvas method")
	}
	if !strings.Contains(page, `getElementById('carrierRemote').style.display = this.value === 'remote'`) {
		t.Error("the remote URL field is not revealed by selecting remote mode")
	}

	// The honest note has to name the two measured failure cases, because they are the
	// whole difference between a working carrier and a silent one.
	for _, want := range []string{"Access-Control-Allow-Origin", "byte-exact", "gravatar.com", "raw.githubusercontent.com"} {
		if !strings.Contains(page, want) {
			t.Errorf("the carrier note no longer mentions %q", want)
		}
	}
}
