package main

// Endpoint tests for the capabilities that were built, executed on real hosts,
// and then reachable only from a Go test.
//
// THESE RUN THE REAL PACKAGES. No fixtures, no fakes: /api/scgen/build actually
// generates darwin/arm64 bytes, seals them, packs them and — where a compiler is
// present — wraps them. The point of wiring an endpoint is that the thing on the
// other side works, so a test with a stub behind it would prove nothing.

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/scgen"
)

func scPostJSON(t *testing.T, h http.HandlerFunc, body any) map[string]any {
	t.Helper()
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	h(rec, httptest.NewRequest("POST", "/", bytes.NewReader(b)))
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("response is not JSON: %v\n%s", err, rec.Body.String())
	}
	return out
}

func scGetJSON(t *testing.T, h http.HandlerFunc) map[string]any {
	t.Helper()
	rec := httptest.NewRecorder()
	h(rec, httptest.NewRequest("GET", "/", nil))
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("response is not JSON: %v\n%s", err, rec.Body.String())
	}
	return out
}

// /info must hand the UI the whole matrix, from the packages rather than from a
// copy. A copy of the platform matrix in the page is the one that must not
// drift, because it is what stops a payload going into the wrong container.
func TestSCGenInfoCarriesTheWholeMatrix(t *testing.T) {
	out := scGetJSON(t, handleSCGenInfo)
	for _, key := range []string{"targets", "containers", "formats", "facts", "payloads", "tools", "notes", "restGaps"} {
		if _, ok := out[key]; !ok {
			t.Errorf("/info is missing %q, so the UI would have to hardcode it", key)
		}
	}
	targets, _ := out["targets"].([]any)
	if len(targets) != len(scgen.Targets()) {
		t.Errorf("/info reports %d targets, pkg/scgen has %d", len(targets), len(scgen.Targets()))
	}
	// Every target must carry its verification tier through the wire: that word
	// is the whole reason the tier exists.
	for _, tg := range targets {
		m, _ := tg.(map[string]any)
		if v, _ := m["verified"].(string); v == "" {
			t.Errorf("target %v crossed the wire without its verification tier", m["os"])
		}
	}
	containers, _ := out["containers"].([]any)
	if len(containers) < 10 {
		t.Errorf("/info reports %d containers; the matrix has more", len(containers))
	}
	// The unimplemented row must survive the wire too — it is listed BECAUSE it
	// does not exist.
	var sawMSI bool
	for _, c := range containers {
		m, _ := c.(map[string]any)
		if m["id"] == "msi" {
			sawMSI = true
			if gap, _ := m["gap"].(string); !strings.Contains(gap, "NOT IMPLEMENTED") {
				t.Error("the msi row reached the UI without saying it is not implemented")
			}
		}
	}
	if !sawMSI {
		t.Error("the msi row was dropped on the way to the UI, so nothing tells an operator it " +
			"does not exist")
	}
}

// The whole chain through one request: generate, seal, pack, render.
func TestSCGenBuildRunsTheChainAndReportsEachStage(t *testing.T) {
	out := scPostJSON(t, handleSCGenBuild, map[string]any{
		"os": "darwin", "arch": "arm64", "payload": "exec", "command": "id",
		"sealKinds":  []string{"hostname"},
		"sealValues": map[string]string{"hostname": "testhost"},
		"format":     "c", "varName": "buf",
	})
	if out["error"] != nil {
		t.Fatalf("build failed: %v", out["error"])
	}
	stages, _ := out["stages"].([]any)
	if len(stages) < 3 {
		t.Fatalf("only %d stages reported; generate, seal and render should each say so: %v",
			len(stages), stages)
	}
	joined := strings.ToLower(strings.Join(toStrings(stages), " | "))
	for _, want := range []string{"generated", "sealed", "rendered"} {
		if !strings.Contains(joined, want) {
			t.Errorf("the stage report does not mention %q: %v", want, stages)
		}
	}
	// Sealing must change the bytes, or it did nothing.
	plain, _ := out["plainLen"].(float64)
	final, _ := out["bytes"].(float64)
	if final <= plain {
		t.Errorf("sealed output is %v bytes against %v plain — the keying added no header", final, plain)
	}
	text, _ := out["text"].(string)
	if !strings.Contains(text, "unsigned char buf[]") {
		t.Errorf("the C rendering does not look like a C array: %.60s", text)
	}
	// The listing and the rest-gaps must travel: they are the honesty payload.
	if l, _ := out["listing"].([]any); len(l) == 0 {
		t.Error("no instruction listing reached the UI, so the bytes can only be trusted")
	}
	if g, _ := out["restGaps"].([]any); len(g) < 5 {
		t.Errorf("only %d rest-gaps crossed the wire", len(g))
	}
}

// A cross-platform container request must come back with the MATRIX's sentence,
// not a compiler error and not a success.
func TestSCGenBuildRefusesACrookedContainer(t *testing.T) {
	out := scPostJSON(t, handleSCGenBuild, map[string]any{
		"os": "darwin", "arch": "arm64", "command": "id",
		"container": "xll",
	})
	if out["ok"] == true {
		t.Fatal("a darwin/arm64 payload was accepted into a Windows XLL")
	}
	msg, _ := out["error"].(string)
	if !strings.Contains(msg, "cannot execute") {
		t.Errorf("the refusal is not the matrix's reason: %q", msg)
	}
	// And the generation that already happened must still be reported, so the
	// operator does not think the payload failed.
	if l, _ := out["listing"].([]any); len(l) == 0 {
		t.Error("the refusal threw away the listing of the payload that WAS generated")
	}
}

// An unimplemented container must refuse by name.
func TestSCGenBuildRefusesAnUnimplementedContainer(t *testing.T) {
	out := scPostJSON(t, handleSCGenBuild, map[string]any{
		"os": "darwin", "arch": "arm64", "command": "id", "container": "msi",
	})
	if out["ok"] == true {
		t.Fatal("msi was accepted; nothing in this tree builds one")
	}
	if msg, _ := out["error"].(string); !strings.Contains(msg, "not implemented") {
		t.Errorf("the refusal does not say it is unimplemented: %q", msg)
	}
}

// Bad bytes must be parsed strictly: a silently dropped entry means the report
// says "clean" about a delivery path that is not.
func TestBadByteParsingIsStrict(t *testing.T) {
	good, err := parseBadBytes("00, 0x0a;20\n\\x7f")
	if err != nil {
		t.Fatalf("a valid list was rejected: %v", err)
	}
	if !bytes.Equal(good, []byte{0x00, 0x0a, 0x20, 0x7f}) {
		t.Errorf("parsed % x", good)
	}
	if _, err := parseBadBytes(""); err != nil {
		t.Errorf("an empty list should be no bad bytes, not an error: %v", err)
	}
	for _, bad := range []string{"zz", "100", "0xgg", "1234"} {
		if _, err := parseBadBytes(bad); err == nil {
			t.Errorf("%q was accepted as a byte value", bad)
		}
	}
}

// Bad bytes reported through the endpoint must match the offsets the package
// found, and the payload must come back UNCHANGED.
func TestSCGenBuildReportsBadBytesWithoutRewriting(t *testing.T) {
	out := scPostJSON(t, handleSCGenBuild, map[string]any{
		"os": "darwin", "arch": "arm64", "command": "id",
		"badBytes": "00", "format": "hex",
	})
	if out["error"] != nil {
		t.Fatalf("build failed: %v", out["error"])
	}
	found, _ := out["badFound"].(map[string]any)
	at, ok := found["0x00"].([]any)
	if !ok || len(at) == 0 {
		t.Fatal("this payload is full of NULs and none were reported")
	}
	// The hex rendering must still contain them.
	text, _ := out["text"].(string)
	if !strings.Contains(text, "00") {
		t.Error("the rendered payload has no 00 in it; something rewrote the bytes")
	}
}

// The HTA endpoint must carry the "this is not shellcode" warning through to the
// UI, because that is the whole category error it exists to prevent.
func TestHTAEndpointCarriesItsWarnings(t *testing.T) {
	out := scPostJSON(t, handleInitAccessHTA, map[string]any{
		"command": `powershell -c "echo hi"`, "engine": "jscript", "hidden": true,
	})
	if out["error"] != nil {
		t.Fatalf("hta failed: %v", out["error"])
	}
	html, _ := out["html"].(string)
	if !strings.Contains(html, "hta:application") {
		t.Error("the generated HTA has no hta:application element; the script would run in the " +
			"Internet zone and ActiveXObject would be blocked")
	}
	// The command carries a double quote; it must be escaped, not left raw.
	if strings.Contains(html, `+ "powershell -c "echo hi""`) {
		t.Error("the command was embedded unescaped and closes the JS literal early")
	}
	gaps := strings.Join(toStrings(out["restGaps"].([]any)), " ")
	if !strings.Contains(gaps, "NOT SHELLCODE") {
		t.Error("the rest-gaps reaching the UI do not say an HTA cannot carry shellcode")
	}
	if out["attack"] != "T1218.005" {
		t.Errorf("ATT&CK id is %v", out["attack"])
	}
}

// The WiX endpoint must refuse to be mistaken for an MSI builder.
func TestWiXEndpointDeniesBeingAnMSI(t *testing.T) {
	out := scPostJSON(t, handleInitAccessWiX, map[string]any{
		"productName": "Updater", "payloadName": "p.exe", "runCommand": "p.exe",
	})
	if out["error"] != nil {
		t.Fatalf("wix failed: %v", out["error"])
	}
	if out["isMSI"] != false {
		t.Error("the response does not state that this is NOT an MSI")
	}
	src, _ := out["source"].(string)
	if !strings.Contains(src, "NOT AN MSI") {
		t.Error("the generated file does not say it is source rather than a package")
	}
	for _, want := range []string{`Execute="deferred"`, `Impersonate="no"`} {
		if !strings.Contains(src, want) {
			t.Errorf("the custom action is missing %s, so it would not run as SYSTEM", want)
		}
	}
	if b, _ := out["buildWith"].(string); !strings.Contains(b, "wixl") {
		t.Error("the response does not say how to compile it")
	}
}

// The stego endpoints must round-trip, and the embed must report what the
// DETECTOR says about the artefact it just produced.
func TestStegoEndpointsRoundTripAndSelfScan(t *testing.T) {
	cover := makeTestPNG(t, 64, 64)
	payload := []byte("RD-STEGO-ENDPOINT-PAYLOAD")

	emb := scPostJSON(t, handleStegoEmbed, map[string]any{
		"carrier":    "png",
		"coverB64":   base64.StdEncoding.EncodeToString(cover),
		"payloadB64": base64.StdEncoding.EncodeToString(payload),
	})
	if emb["error"] != nil {
		t.Fatalf("embed failed: %v", emb["error"])
	}
	if _, ok := emb["selfScan"]; !ok {
		t.Error("the embed response does not report what the detector says about its own output — " +
			"an operator should see how loud their carrier is before it travels")
	}
	if emb["fillPct"] == nil {
		t.Error("the fill ratio is missing; it is the number that matters for detection")
	}
	carrierB64, _ := emb["dataB64"].(string)

	ext := scPostJSON(t, handleStegoExtract, map[string]any{
		"carrier": "png", "carrierB64": carrierB64,
	})
	if ext["error"] != nil {
		t.Fatalf("extract failed: %v", ext["error"])
	}
	gotB64, _ := ext["dataB64"].(string)
	got, err := base64.StdEncoding.DecodeString(gotB64)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Errorf("the round-trip changed the payload: %q", got)
	}
	// And the reported digest must match the bytes, not be computed from
	// something else.
	sum, _ := ext["sha256"].(string)
	if want := sha256Hex(payload); sum != want {
		t.Errorf("sha256 is %s, want %s", sum, want)
	}

	// Analyse must work on a carrier the caller did not make.
	an := scPostJSON(t, handleStegoAnalyse, map[string]any{
		"carrier": "png", "carrierB64": carrierB64,
	})
	if an["error"] != nil {
		t.Fatalf("analyse failed: %v", an["error"])
	}
	a, _ := an["analysis"].(map[string]any)
	if _, ok := a["verdict"]; !ok {
		t.Error("the analysis reached the UI without its verdict sentence")
	}
}

// A malformed upload must be refused, not half-processed.
func TestStegoRefusesMalformedUploads(t *testing.T) {
	for _, body := range []map[string]any{
		{"carrier": "png", "coverB64": "", "payloadB64": "AAAA"},
		{"carrier": "png", "coverB64": "not-base64!!", "payloadB64": "AAAA"},
		{"carrier": "zip", "coverB64": "AAAA", "payloadB64": "AAAA"},
	} {
		out := scPostJSON(t, handleStegoEmbed, body)
		if out["error"] == nil {
			t.Errorf("embed accepted %v", body["carrier"])
		}
	}
}

func toStrings(xs []any) []string {
	out := make([]string, 0, len(xs))
	for _, x := range xs {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// makeTestPNG builds a real PNG with enough pixels to hold a short payload.
//
// A SYNTHETIC COVER ON PURPOSE: a checked-in photo would be a third-party asset,
// and a gradient is also the WORST case for LSB steganography — smooth areas
// have highly correlated low bits, so a payload stands out more than it would in
// a noisy photograph. If the round-trip works here it works on a real image.
func makeTestPNG(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.Set(x, y, color.NRGBA{
				R: uint8((x * 4) % 256), G: uint8((y * 4) % 256),
				B: uint8((x + y) % 256), A: 255,
			})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// The container path through the endpoint, on a host that can compile for the
// target. Gated because it shells out to a compiler; skipped with a reason
// elsewhere rather than passing quietly.
func TestSCGenBuildWrapsAContainerOnThisHost(t *testing.T) {
	if runtime.GOOS != "darwin" || runtime.GOARCH != "arm64" {
		t.Skipf("the darwin/arm64 containers need that host; running on %s/%s",
			runtime.GOOS, runtime.GOARCH)
	}
	if !haveTool("clang") {
		t.Skip("no clang; a darwin container cannot be built here")
	}
	out := scPostJSON(t, handleSCGenBuild, map[string]any{
		"os": "darwin", "arch": "arm64", "command": "id",
		"container": "macho-exe",
	})
	if out["error"] != nil {
		t.Fatalf("container build failed: %v", out["error"])
	}
	c, _ := out["container"].(map[string]any)
	if c == nil {
		t.Fatal("no container in the response")
	}
	if ft, _ := c["fileType"].(string); !strings.Contains(ft, "Mach-O") {
		t.Errorf("the artefact describes itself as %q, not a Mach-O", ft)
	}
	// The generated C must travel so it can be read rather than trusted.
	if src, _ := c["source"].(string); !strings.Contains(src, "MAP_JIT") {
		t.Error("the generated wrapper source did not reach the UI")
	}
	// And the bytes must actually be there.
	b64, _ := c["dataB64"].(string)
	blob, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(blob) < 1000 {
		t.Fatalf("the artefact bytes are missing or tiny (%d)", len(blob))
	}
	if !bytes.HasPrefix(blob, []byte{0xCF, 0xFA, 0xED, 0xFE}) {
		t.Errorf("the download does not start with a 64-bit Mach-O magic: % x", blob[:4])
	}
	// The container's own rest-gaps must be appended, not swallowed.
	gaps := strings.Join(toStrings(out["restGaps"].([]any)), " ")
	if !strings.Contains(gaps, "ANONYMOUS EXECUTABLE MEMORY") {
		t.Error("the container's rest-gaps did not reach the UI")
	}
}
