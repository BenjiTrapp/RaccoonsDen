package stego

// Round-trip proofs for the carriers.
//
// THE ONLY CLAIM WORTH MAKING OFFLINE is that the bytes come back exactly, and
// that every way of losing them fails LOUDLY rather than handing a loader
// plausible garbage. That is what these tests check. What they cannot check is
// whether a particular CDN, mail gateway or chat client preserves a carrier —
// that is a property of the host, not of this code, and the package documents it
// as the limit it is.
//
// Covers are GENERATED here, which is fine for a test and wrong in the field:
// the package refuses to invent one for a real build, because a noise image
// defeats the entire point of hiding in something that belongs where it is.

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
	"math/rand"
	"strings"
	"testing"
)

// coverPNG builds a plausible-ish cover: a smooth gradient with a little noise,
// so the low bits are not already uniform (which would make the fill-ratio
// reasoning meaningless).
func coverPNG(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	rng := rand.New(rand.NewSource(1))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.SetNRGBA(x, y, color.NRGBA{
				R: uint8((x*255/w + rng.Intn(3)) % 256),
				G: uint8((y*255/h + rng.Intn(3)) % 256),
				B: uint8(((x + y) * 127 / (w + h)) % 256),
				A: 255,
			})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// coverWAV builds a minimal 16-bit PCM RIFF/WAVE with `samples` frames.
func coverWAV(t *testing.T, samples int, bits int) []byte {
	t.Helper()
	dataLen := samples * 2
	var b bytes.Buffer
	b.WriteString("RIFF")
	binary.Write(&b, binary.LittleEndian, uint32(36+dataLen))
	b.WriteString("WAVE")
	b.WriteString("fmt ")
	binary.Write(&b, binary.LittleEndian, uint32(16))
	binary.Write(&b, binary.LittleEndian, uint16(1))     // PCM
	binary.Write(&b, binary.LittleEndian, uint16(2))     // stereo
	binary.Write(&b, binary.LittleEndian, uint32(44100)) // rate
	binary.Write(&b, binary.LittleEndian, uint32(44100*2*2))
	binary.Write(&b, binary.LittleEndian, uint16(4))
	binary.Write(&b, binary.LittleEndian, uint16(bits))
	b.WriteString("data")
	binary.Write(&b, binary.LittleEndian, uint32(dataLen))
	rng := rand.New(rand.NewSource(2))
	for i := 0; i < samples; i++ {
		binary.Write(&b, binary.LittleEndian, int16(rng.Intn(20000)-10000))
	}
	return b.Bytes()
}

// The claim: the bytes come back exactly.
func TestPNGRoundTripIsByteExact(t *testing.T) {
	cover := coverPNG(t, 200, 150)
	capacity, err := PNGCapacity(cover)
	if err != nil {
		t.Fatal(err)
	}
	// 200*150*3 bits / 8 - header
	if want := 200*150*3/8 - headerLen; capacity != want {
		t.Errorf("capacity %d, want %d", capacity, want)
	}

	payload := make([]byte, 4096)
	rand.New(rand.NewSource(3)).Read(payload)

	res, err := EmbedPNG(cover, payload)
	if err != nil {
		t.Fatal(err)
	}
	if res.Used != len(payload) || res.Capacity != capacity {
		t.Errorf("result reports used=%d capacity=%d", res.Used, res.Capacity)
	}
	// The carrier must still be a PNG anything can open.
	if _, err := png.Decode(bytes.NewReader(res.Bytes)); err != nil {
		t.Fatalf("the carrier is no longer a decodable PNG: %v", err)
	}
	// And the payload must not be findable as a contiguous run — if it were,
	// the bytes were appended rather than embedded.
	if bytes.Contains(res.Bytes, payload) {
		t.Error("the payload appears verbatim in the carrier; it was not spread across low bits")
	}

	got, err := ExtractPNG(res.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("round trip returned %d bytes, want %d", len(got), len(payload))
	}
}

// ALPHA IS NEVER TOUCHED, because a changed alpha low bit shows as a faint edge
// on anything composited, and an opaque image whose alpha is not uniformly 255
// is itself an anomaly.
func TestPNGLeavesAlphaAlone(t *testing.T) {
	cover := coverPNG(t, 64, 64)
	res, err := EmbedPNG(cover, bytes.Repeat([]byte{0xA5}, 256))
	if err != nil {
		t.Fatal(err)
	}
	img, err := png.Decode(bytes.NewReader(res.Bytes))
	if err != nil {
		t.Fatal(err)
	}
	b := img.Bounds()
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			if _, _, _, a := img.At(x, y).RGBA(); a>>8 != 255 {
				t.Fatalf("alpha at %d,%d is %d — the embedder touched it", x, y, a>>8)
			}
		}
	}
	// And no colour channel may move by more than one step.
	src, _ := png.Decode(bytes.NewReader(cover))
	for y := 0; y < 64; y++ {
		for x := 0; x < 64; x++ {
			r1, g1, b1, _ := src.At(x, y).RGBA()
			r2, g2, b2, _ := img.At(x, y).RGBA()
			for i, pair := range [][2]uint32{{r1, r2}, {g1, g2}, {b1, b2}} {
				d := int(pair[0]>>8) - int(pair[1]>>8)
				if d < -1 || d > 1 {
					t.Fatalf("channel %d at %d,%d moved by %d — more than one step", i, x, y, d)
				}
			}
		}
	}
}

// Every way of losing the payload must fail LOUDLY. A loader handed garbage
// shellcode crashes on the target with no explanation, so the failure belongs
// here, with a sentence that names the likely cause.
func TestLosingThePayloadFailsLoudly(t *testing.T) {
	cover := coverPNG(t, 120, 90)
	res, err := EmbedPNG(cover, bytes.Repeat([]byte{0x42}, 1024))
	if err != nil {
		t.Fatal(err)
	}

	// 1. An innocent image holds nothing, and must say so rather than returning
	//    the low bits of a photograph.
	if _, err := ExtractPNG(cover); err == nil {
		t.Error("an untouched cover was reported as holding a payload")
	} else if !strings.Contains(err.Error(), "no payload") {
		t.Errorf("the empty-carrier error does not say so: %v", err)
	}

	// 2. A RE-ENCODE destroys the low bits. This is the dominant real-world
	//    failure — a CDN that re-renders, a gateway that recompresses — so it is
	//    simulated here by quantising every channel, which is what any lossy
	//    step effectively does.
	img, _ := png.Decode(bytes.NewReader(res.Bytes))
	b := img.Bounds()
	re := image.NewNRGBA(b)
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			r, g, bl, a := img.At(x, y).RGBA()
			re.SetNRGBA(x, y, color.NRGBA{
				R: uint8(r>>8) & 0xFC, G: uint8(g>>8) & 0xFC, B: uint8(bl>>8) & 0xFC, A: uint8(a >> 8),
			})
		}
	}
	var requant bytes.Buffer
	png.Encode(&requant, re)
	if _, err := ExtractPNG(requant.Bytes()); err == nil {
		t.Error("a re-encoded carrier still extracted — the checksum is not being honoured")
	} else if !strings.Contains(err.Error(), "re-encoded") && !strings.Contains(err.Error(), "no payload") {
		t.Errorf("the re-encode error does not name the likely cause: %v", err)
	}

	// 3. Not an image at all.
	if _, err := ExtractPNG([]byte("this is not a png")); err == nil {
		t.Error("arbitrary bytes were accepted as a carrier")
	}

	// 4. A payload larger than the cover is refused BEFORE anything is written,
	//    with the capacity named so the operator can pick a bigger cover.
	_, err = EmbedPNG(cover, bytes.Repeat([]byte{1}, 1<<20))
	if err == nil {
		t.Fatal("an oversized payload was accepted")
	}
	for _, want := range []string{"holds", "larger cover"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the capacity error does not mention %q: %v", want, err)
		}
	}
}

func TestWAVRoundTripAndTheEightBitRefusal(t *testing.T) {
	cover := coverWAV(t, 40000, 16)
	capacity, err := WAVCapacity(cover)
	if err != nil {
		t.Fatal(err)
	}
	if want := 40000/8 - headerLen; capacity != want {
		t.Errorf("capacity %d, want %d", capacity, want)
	}

	payload := make([]byte, 2048)
	rand.New(rand.NewSource(4)).Read(payload)
	res, err := EmbedWAV(cover, payload)
	if err != nil {
		t.Fatal(err)
	}
	// The file must stay the same size: only low bits changed, no chunk added.
	if len(res.Bytes) != len(cover) {
		t.Errorf("the carrier grew from %d to %d bytes — something was appended",
			len(cover), len(res.Bytes))
	}
	got, err := ExtractWAV(res.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("the WAV round trip changed the payload")
	}
	// No sample may move by more than one step.
	for i := 0; i < 40000; i++ {
		o := 44 + i*2
		a := int16(binary.LittleEndian.Uint16(cover[o : o+2]))
		b := int16(binary.LittleEndian.Uint16(res.Bytes[o : o+2]))
		if d := int(a) - int(b); d < -1 || d > 1 {
			t.Fatalf("sample %d moved by %d", i, d)
		}
	}

	// 8-bit is refused, and the reason is audibility rather than a type error.
	if _, err := EmbedWAV(coverWAV(t, 1000, 8), []byte("x")); err == nil {
		t.Error("an 8-bit WAV was accepted")
	} else if !strings.Contains(err.Error(), "audible") {
		t.Errorf("the 8-bit refusal does not explain why: %v", err)
	}

	// Not a RIFF file.
	if _, err := WAVCapacity([]byte("RIFFnope")); err == nil {
		t.Error("a non-WAVE RIFF stub was accepted")
	}
}

// The fill ratio is the detection story, so it has to be reported and the
// wording has to change with it: a nearly full carrier's low-bit plane is
// essentially uniform random, which is what chi-square analysis measures.
func TestTheFillRatioIsReportedAndItsWordingFollowsIt(t *testing.T) {
	cover := coverPNG(t, 64, 64)
	cap64, _ := PNGCapacity(cover)

	full, err := EmbedPNG(cover, bytes.Repeat([]byte{7}, cap64))
	if err != nil {
		t.Fatal(err)
	}
	if full.FillPct < 95 {
		t.Errorf("a carrier filled to capacity reports %d%%", full.FillPct)
	}
	if !strings.Contains(strings.ToLower(strings.Join(full.Notes, " ")), "loudest") {
		t.Errorf("a full carrier is not reported as the loudest setting: %v", full.Notes)
	}

	light, err := EmbedPNG(cover, bytes.Repeat([]byte{7}, cap64/10))
	if err != nil {
		t.Fatal(err)
	}
	if light.FillPct > 15 {
		t.Errorf("a tenth-full carrier reports %d%%", light.FillPct)
	}
	all := strings.ToLower(strings.Join(light.Notes, " "))
	if !strings.Contains(all, "quietest") {
		t.Errorf("a lightly filled carrier is not described as such: %v", light.Notes)
	}
	// Even the quiet case must not be sold as undetectable.
	if !strings.Contains(all, "still detectable") {
		t.Error("the quiet case omits that LSB embedding is still detectable")
	}
}

// The honesty surface has to state the two things an operator would otherwise
// assume: that this protects the payload, and that it survives transit.
func TestNotesStateThatThisIsTransportAndThatReEncodingKillsIt(t *testing.T) {
	all := strings.ToLower(strings.Join(Notes(), " "))
	for _, want := range []string{
		"transport, not secrecy",
		"any re-encoding destroys it",
		"low-bit plane is where analysts look",
		"t1027.003",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("the notes do not state %q", want)
		}
	}
	if len(Carriers()) != 2 {
		t.Fatalf("%d carriers offered, want 2", len(Carriers()))
	}
	for _, c := range Carriers() {
		if strings.TrimSpace(c.Note) == "" {
			t.Errorf("carrier %q has no note saying what it costs", c.Key)
		}
	}
	// Each carrier must name the thing that breaks it.
	notes := strings.ToLower(Carriers()[0].Note + " " + Carriers()[1].Note)
	for _, want := range []string{"re-encoding destroys", "transcode"} {
		if !strings.Contains(notes, want) {
			t.Errorf("the carrier notes do not mention %q", want)
		}
	}
}

// Empty input is refused rather than producing a carrier that holds a zero-byte
// payload, which would extract "successfully" and deliver nothing.
func TestEmptyPayloadsAreRefused(t *testing.T) {
	if _, err := EmbedPNG(coverPNG(t, 32, 32), nil); err == nil {
		t.Error("an empty payload was embedded into a PNG")
	}
	if _, err := EmbedWAV(coverWAV(t, 1000, 16), nil); err == nil {
		t.Error("an empty payload was embedded into a WAV")
	}
}

// The paired detection has to actually separate a filled carrier from the cover
// it was made from — otherwise it is a number that reassures nobody.
func TestTheAnalyserSeparatesAFilledCarrierFromItsCover(t *testing.T) {
	cover := coverPNG(t, 160, 120)
	capacity, _ := PNGCapacity(cover)

	base, err := AnalysePNG(cover)
	if err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, capacity)
	rand.New(rand.NewSource(9)).Read(payload)
	res, err := EmbedPNG(cover, payload)
	if err != nil {
		t.Fatal(err)
	}
	filled, err := AnalysePNG(res.Bytes)
	if err != nil {
		t.Fatal(err)
	}

	if sep := filled.Entropy - base.Entropy; sep < 0.05 {
		t.Errorf("a full carrier scores %.3f bits and its cover %.3f — %.4f bits of separation is "+
			"not a screen at all", filled.Entropy, base.Entropy, sep)
	}
	if filled.Entropy < 7.9 {
		t.Errorf("a carrier filled with random bytes scores only %.3f bits", filled.Entropy)
	}
	// The 1-bit ratio of a random payload must sit on a fair coin.
	if d := filled.OneRatio - 0.5; d > 0.02 || d < -0.02 {
		t.Errorf("the filled plane's 1-bit ratio is %.4f, not ~0.5", filled.OneRatio)
	}
	// And both verdicts must hedge. A confident sentence here would be a lie:
	// a noisy photograph scores like a full carrier.
	for _, a := range []*Analysis{base, filled} {
		low := strings.ToLower(a.Verdict)
		if !strings.Contains(low, "also") && !strings.Contains(low, "would also") &&
			!strings.Contains(low, "cannot") {
			t.Errorf("the verdict %q does not admit its ambiguity", a.Verdict)
		}
	}
	t.Logf("cover %.3f bits / ratio %.4f  →  filled %.3f bits / ratio %.4f",
		base.Entropy, base.OneRatio, filled.Entropy, filled.OneRatio)

	// The WAV side too.
	wcover := coverWAV(t, 32000, 16)
	wbase, err := AnalyseWAV(wcover)
	if err != nil {
		t.Fatal(err)
	}
	wcap, _ := WAVCapacity(wcover)
	wpay := make([]byte, wcap)
	rand.New(rand.NewSource(10)).Read(wpay)
	wres, err := EmbedWAV(wcover, wpay)
	if err != nil {
		t.Fatal(err)
	}
	wfilled, err := AnalyseWAV(wres.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	// DELIBERATELY A WEAK ASSERTION, because the measurement is weak: on a
	// noise-filled cover the separation was 0.003 bits — three thousandths. The
	// direction is all that can honestly be claimed here, and the package's own
	// notes carry the number so nobody reads this screen as a detector.
	if wfilled.Entropy < wbase.Entropy {
		t.Errorf("WAV: filling the carrier LOWERED the entropy (%.4f from %.4f), which would mean "+
			"the measure points the wrong way", wfilled.Entropy, wbase.Entropy)
	}
	if sep := wfilled.Entropy - wbase.Entropy; sep > 0.05 {
		t.Logf("WAV separation is %.4f bits — better than the 0.003 measured on the noisy cover; "+
			"if this holds, the package note should be updated with the new figure", sep)
	}
	t.Logf("wav cover %.3f bits  →  filled %.3f bits", wbase.Entropy, wfilled.Entropy)
}
