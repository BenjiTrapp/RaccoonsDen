// Package stego hides a payload inside a carrier file that an ordinary tool
// opens as an ordinary file: a PNG image or a WAV recording.
//
// WHAT THIS IS FOR, AND THE ONE THING IT IS NOT. The point is that the thing on
// disk — or on a web server, or in a mail attachment — is a VALID image or
// recording that renders and plays. An inspector who opens it sees a picture.
// What it is NOT is encryption: the payload is placed in the carrier, it is not
// protected by being there. Anyone who suspects the carrier and knows the codec
// reads it straight out. Seal the payload first (pkg/shellcode does that under
// an environmentally-derived key) and treat this as transport, never as secrecy.
//
// # Why LSB and not a custom chunk
//
// A PNG can carry arbitrary bytes in a private ancillary chunk, and that is
// trivially easy and trivially findable: an unknown four-letter chunk in an
// otherwise normal PNG is a one-line detection, and the file size jumps by the
// payload size for no visible reason. Writing into the LOW BIT of each colour
// channel costs nothing in file structure, changes each channel by at most one
// step out of 256, and leaves a file whose chunk layout is exactly what the
// encoder would have produced anyway.
//
// # The limits, which decide whether this is usable at all
//
//   - ANY RE-ENCODING DESTROYS IT. A CDN that re-renders, a mail gateway that
//     recompresses, a chat client that strips metadata and re-saves — each of
//     those rewrites pixel values, and the low bits are the first thing to go.
//     This codec needs a host that serves the file BYTE-EXACT. The resilient
//     alternative is pkg/discovery's image dead-drop, which survives resizing
//     and JPEG by spending almost all of its capacity on redundancy (768 bytes
//     total). This package makes the opposite trade: ~3 bits per pixel, and no
//     tolerance for a single changed byte.
//   - THE LSB PLANE IS WHERE ANALYSTS LOOK. Chi-square and RS analysis on the
//     low-bit plane detect LSB embedding without knowing the codec, because a
//     natural image's low bits are not uniformly random and a payload's are.
//     Filling only part of the capacity helps; this package reports how much of
//     the carrier it used so the operator can see it, and the paired detection
//     rule keys on exactly this.
//   - THE CARRIER HAS TO BE A REAL FILE. A generated noise image defeats the
//     purpose: the cover must be something that belongs where it is being put.
//     This package will not invent one.
//   - IT IS A DOCUMENTED TECHNIQUE (T1027.003), not a blind spot. Mail gateways
//     and some EDRs already score attachments on LSB entropy.
package stego

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"image"
	"image/color"
	"image/png"
	"math"
)

// magic marks an embedded payload so extraction fails loudly on a carrier that
// holds nothing, instead of returning the low bits of an innocent photograph.
//
// Deliberately not ASCII: a word in the LSB plane is a word a strings-like scan
// over the extracted plane would find.
var magic = [4]byte{0x7D, 0x2A, 0x51, 0x02}

const (
	// header: magic(4) | version(1) | reserved(1) | length(4) | crc32(4)
	headerLen = 14
	version   = 1
)

// Carrier names a supported container.
type Carrier string

const (
	CarrierPNG Carrier = "png"
	CarrierWAV Carrier = "wav"
)

// Result describes what was produced, so the operator can see the cost rather
// than being told it worked.
type Result struct {
	Carrier Carrier `json:"carrier"`
	// Bytes is the finished carrier file.
	Bytes []byte `json:"-"`
	// Capacity is how many payload bytes this carrier could hold, and Used is
	// how many it does. The RATIO is the thing that matters for detection: a
	// carrier filled to 95 % has an LSB plane that is almost pure payload, and
	// that is what chi-square analysis measures.
	Capacity int `json:"capacity"`
	Used     int `json:"used"`
	// FillPct is reported rather than left for the caller to compute, because
	// it is the number an operator should be looking at.
	FillPct int      `json:"fillPct"`
	Notes   []string `json:"notes"`
}

// Carriers lists what is supported, with what each costs.
func Carriers() []struct{ Key, Label, Note string } {
	return []struct{ Key, Label, Note string }{
		{string(CarrierPNG), "PNG image",
			"Three bits per pixel (one per colour channel). A 1920x1080 photograph carries about " +
				"760 KB. The image still renders identically to the eye — each channel moves by at " +
				"most 1/256 — but any re-encoding destroys the payload, and the low-bit plane is " +
				"exactly where steganalysis looks."},
		{string(CarrierWAV), "WAV recording",
			"One bit per 16-bit sample. A minute of 44.1 kHz stereo carries about 660 KB. Survives " +
				"being played and copied; destroyed by any transcode (to MP3, AAC, or a different " +
				"sample rate). An 8-bit WAV is refused — one bit of 256 levels is audible."},
	}
}

// Notes is the honesty surface for a card.
func Notes() []string {
	return []string{
		"THIS IS TRANSPORT, NOT SECRECY. The payload is hidden, not protected: anyone who suspects the carrier and knows the codec reads it straight out. Seal it first (the Shellcode tab's environmental keying) and treat the carrier as delivery.",
		"ANY RE-ENCODING DESTROYS IT. A CDN that re-renders, a mail gateway that recompresses, a chat client that re-saves — the low bits are the first thing to go. This needs a host that serves the file byte-exact. For a codec that survives resizing and JPEG at the cost of almost all its capacity, see pkg/discovery's image dead-drop (768 bytes total).",
		"THE LOW-BIT PLANE IS WHERE ANALYSTS LOOK. Chi-square and RS analysis detect LSB embedding without knowing the codec, because a natural image's low bits are not uniformly random and a payload's are. The fill ratio is reported for exactly that reason — the fuller the carrier, the louder it is.",
		"THE COVER MUST BE A REAL FILE THAT BELONGS WHERE IT IS GOING. A generated noise image defeats the point, so this package will not invent one.",
		"T1027.003 is a documented technique. Mail gateways and some EDRs already score attachments on low-bit entropy; this is not a blind spot.",
		"THE PAIRED DETECTION IS STATISTICAL, AND IT IS WEAK — measured, not estimated. A byte-pattern rule cannot find this codec at all, because the framing is spread one bit per channel with no contiguous magic in the file; shipping a YARA rule that cannot fire would be worse than shipping none. So AnalysePNG/AnalyseWAV ship instead, and their separation on the covers tested was 0.13 bits for PNG and 0.003 bits for WAV. A high score is a reason to look, never a finding.",
	}
}

// header builds the framing that makes a wrong extraction fail loudly.
func header(payload []byte) []byte {
	h := make([]byte, headerLen)
	copy(h, magic[:])
	h[4] = version
	binary.BigEndian.PutUint32(h[6:10], uint32(len(payload)))
	binary.BigEndian.PutUint32(h[10:14], crc32.ChecksumIEEE(payload))
	return h
}

func parseHeader(b []byte) (n int, sum uint32, err error) {
	if len(b) < headerLen {
		return 0, 0, errors.New("stego: carrier holds no payload header")
	}
	if [4]byte{b[0], b[1], b[2], b[3]} != magic {
		return 0, 0, errors.New("stego: no payload in this carrier (or it was re-encoded, " +
			"which destroys the low bits)")
	}
	if b[4] != version {
		return 0, 0, fmt.Errorf("stego: payload version %d is not supported", b[4])
	}
	return int(binary.BigEndian.Uint32(b[6:10])), binary.BigEndian.Uint32(b[10:14]), nil
}

// ── bit plumbing ─────────────────────────────────────────────────────────────

// bitWriter walks a payload one bit at a time, most significant first, so the
// extracted order is the written order without a second convention.
type bitWriter struct {
	data []byte
	pos  int // bit index
}

func (w *bitWriter) next() (bit byte, ok bool) {
	if w.pos >= len(w.data)*8 {
		return 0, false
	}
	b := w.data[w.pos/8]
	bit = (b >> (7 - uint(w.pos%8))) & 1
	w.pos++
	return bit, true
}

type bitReader struct {
	out []byte
	pos int
}

func (r *bitReader) put(bit byte) {
	if r.pos/8 >= len(r.out) {
		return
	}
	if bit&1 == 1 {
		r.out[r.pos/8] |= 1 << (7 - uint(r.pos%8))
	}
	r.pos++
}

// ── PNG ──────────────────────────────────────────────────────────────────────

// PNGCapacity reports how many payload bytes a cover image can hold.
func PNGCapacity(cover []byte) (int, error) {
	img, err := png.Decode(bytes.NewReader(cover))
	if err != nil {
		return 0, fmt.Errorf("stego: cover is not a decodable PNG: %w", err)
	}
	b := img.Bounds()
	bits := b.Dx() * b.Dy() * 3
	n := bits/8 - headerLen
	if n < 0 {
		n = 0
	}
	return n, nil
}

// EmbedPNG writes payload into the low bit of every colour channel of cover and
// returns a new PNG.
//
// THE OUTPUT IS ALWAYS RE-ENCODED AS 8-BIT RGBA, and that is a deliberate
// flattening rather than an accident: a palette (PLTE) PNG has no per-pixel
// channels to write into, and a 16-bit PNG would have its low bits stripped by
// anything that converts it to 8-bit. Converting once, here, means the file an
// operator ships is the file this codec can read back.
func EmbedPNG(cover, payload []byte) (*Result, error) {
	if len(payload) == 0 {
		return nil, errors.New("stego: nothing to embed")
	}
	src, err := png.Decode(bytes.NewReader(cover))
	if err != nil {
		return nil, fmt.Errorf("stego: cover is not a decodable PNG: %w", err)
	}
	b := src.Bounds()
	capBytes := b.Dx()*b.Dy()*3/8 - headerLen
	if capBytes < len(payload) {
		return nil, fmt.Errorf("stego: payload is %d bytes, this cover holds %d "+
			"(%dx%d pixels x 3 bits). Use a larger cover — do NOT generate one, it has to be "+
			"a file that belongs where this is going",
			len(payload), capBytes, b.Dx(), b.Dy())
	}

	w := &bitWriter{data: append(header(payload), payload...)}
	out := image.NewNRGBA(image.Rect(0, 0, b.Dx(), b.Dy()))
	for y := 0; y < b.Dy(); y++ {
		for x := 0; x < b.Dx(); x++ {
			r, g, bl, a := src.At(b.Min.X+x, b.Min.Y+y).RGBA()
			// RGBA() returns 16-bit alpha-premultiplied values; take the high
			// byte back to 8-bit, which is what the output will store.
			c := color.NRGBA{R: uint8(r >> 8), G: uint8(g >> 8), B: uint8(bl >> 8), A: uint8(a >> 8)}
			// ALPHA IS NEVER TOUCHED. A changed alpha low bit is visible as a
			// faint edge on anything composited, and a fully opaque image whose
			// alpha is not uniformly 255 is itself an anomaly.
			for i, ch := range []*uint8{&c.R, &c.G, &c.B} {
				_ = i
				if bit, ok := w.next(); ok {
					*ch = (*ch & 0xFE) | bit
				}
			}
			out.SetNRGBA(x, y, c)
		}
	}

	var buf bytes.Buffer
	// BestCompression, not Default: the operator ships this file, and a smaller
	// file is one less thing to explain. Compression level does not affect the
	// pixel values, so it cannot disturb the payload.
	enc := png.Encoder{CompressionLevel: png.BestCompression}
	if err := enc.Encode(&buf, out); err != nil {
		return nil, err
	}
	fill := 0
	if capBytes > 0 {
		fill = len(payload) * 100 / capBytes
	}
	return &Result{
		Carrier: CarrierPNG, Bytes: buf.Bytes(),
		Capacity: capBytes, Used: len(payload), FillPct: fill,
		Notes: fillNotes(fill),
	}, nil
}

// ExtractPNG reads a payload back out.
func ExtractPNG(carrier []byte) ([]byte, error) {
	img, err := png.Decode(bytes.NewReader(carrier))
	if err != nil {
		return nil, fmt.Errorf("stego: not a decodable PNG: %w", err)
	}
	b := img.Bounds()
	total := b.Dx() * b.Dy() * 3 / 8
	r := &bitReader{out: make([]byte, total)}
	for y := 0; y < b.Dy(); y++ {
		for x := 0; x < b.Dx(); x++ {
			cr, cg, cb, _ := img.At(b.Min.X+x, b.Min.Y+y).RGBA()
			for _, v := range []uint32{cr, cg, cb} {
				r.put(uint8(v >> 8))
			}
		}
	}
	return unframe(r.out)
}

// ── WAV ──────────────────────────────────────────────────────────────────────

// wavInfo locates the PCM sample data inside a RIFF/WAVE file.
//
// Parsed by hand rather than with a library, which is the house style here (see
// pkg/isoweapon) and in this case also the safer option: the only thing that
// must be exactly right is where the sample bytes start and end, and a
// dependency that silently normalises chunks would move them.
type wavInfo struct {
	dataOff, dataLen int
	bitsPerSample    int
	channels         int
	sampleRate       int
}

func parseWAV(b []byte) (*wavInfo, error) {
	if len(b) < 44 || string(b[0:4]) != "RIFF" || string(b[8:12]) != "WAVE" {
		return nil, errors.New("stego: not a RIFF/WAVE file")
	}
	info := &wavInfo{}
	off := 12
	for off+8 <= len(b) {
		id := string(b[off : off+4])
		sz := int(binary.LittleEndian.Uint32(b[off+4 : off+8]))
		body := off + 8
		if sz < 0 || body+sz > len(b) {
			// A truncated final chunk is common in recordings that were cut;
			// clamp rather than refuse, but never read past the buffer.
			sz = len(b) - body
		}
		switch id {
		case "fmt ":
			if sz < 16 {
				return nil, errors.New("stego: fmt chunk is too short")
			}
			info.channels = int(binary.LittleEndian.Uint16(b[body+2 : body+4]))
			info.sampleRate = int(binary.LittleEndian.Uint32(b[body+4 : body+8]))
			info.bitsPerSample = int(binary.LittleEndian.Uint16(b[body+14 : body+16]))
		case "data":
			info.dataOff, info.dataLen = body, sz
		}
		// Chunks are word-aligned: an odd size is followed by a pad byte.
		off = body + sz
		if sz%2 == 1 {
			off++
		}
	}
	if info.dataOff == 0 || info.dataLen == 0 {
		return nil, errors.New("stego: no data chunk in this WAV")
	}
	if info.bitsPerSample != 16 {
		return nil, fmt.Errorf("stego: %d-bit WAV is refused — one bit out of %d levels is "+
			"audible. Use 16-bit PCM", info.bitsPerSample, 1<<info.bitsPerSample)
	}
	return info, nil
}

// WAVCapacity reports how many payload bytes a recording can hold.
func WAVCapacity(cover []byte) (int, error) {
	info, err := parseWAV(cover)
	if err != nil {
		return 0, err
	}
	n := (info.dataLen/2)/8 - headerLen
	if n < 0 {
		n = 0
	}
	return n, nil
}

// EmbedWAV writes payload into the low bit of each 16-bit sample.
//
// THE LOW BYTE OF EACH SAMPLE IS THE ONE TOUCHED, which is the whole reason
// 16-bit is required: one step out of 65 536 is below the noise floor of any
// real recording, while the same change in an 8-bit file is one step out of 256
// and audible as hiss.
func EmbedWAV(cover, payload []byte) (*Result, error) {
	if len(payload) == 0 {
		return nil, errors.New("stego: nothing to embed")
	}
	info, err := parseWAV(cover)
	if err != nil {
		return nil, err
	}
	samples := info.dataLen / 2
	capBytes := samples/8 - headerLen
	if capBytes < len(payload) {
		return nil, fmt.Errorf("stego: payload is %d bytes, this recording holds %d "+
			"(%d samples). A minute of 44.1 kHz stereo carries about 660 KB",
			len(payload), capBytes, samples)
	}

	out := append([]byte(nil), cover...)
	w := &bitWriter{data: append(header(payload), payload...)}
	for i := 0; i < samples; i++ {
		// Little-endian 16-bit: the low byte comes first.
		p := info.dataOff + i*2
		bit, ok := w.next()
		if !ok {
			break
		}
		out[p] = (out[p] & 0xFE) | bit
	}
	fill := 0
	if capBytes > 0 {
		fill = len(payload) * 100 / capBytes
	}
	return &Result{
		Carrier: CarrierWAV, Bytes: out,
		Capacity: capBytes, Used: len(payload), FillPct: fill,
		Notes: fillNotes(fill),
	}, nil
}

// ExtractWAV reads a payload back out of a recording.
func ExtractWAV(carrier []byte) ([]byte, error) {
	info, err := parseWAV(carrier)
	if err != nil {
		return nil, err
	}
	samples := info.dataLen / 2
	r := &bitReader{out: make([]byte, samples/8)}
	for i := 0; i < samples; i++ {
		r.put(carrier[info.dataOff+i*2])
	}
	return unframe(r.out)
}

// ── shared ───────────────────────────────────────────────────────────────────

func unframe(plane []byte) ([]byte, error) {
	n, sum, err := parseHeader(plane)
	if err != nil {
		return nil, err
	}
	if n < 0 || headerLen+n > len(plane) {
		return nil, fmt.Errorf("stego: header claims %d payload bytes, the carrier holds %d",
			n, len(plane)-headerLen)
	}
	out := plane[headerLen : headerLen+n]
	// CHECKED, NOT TRUSTED. A carrier that was re-encoded, cropped or converted
	// yields a header that may still parse and a payload that is garbage. A
	// loader handed garbage shellcode crashes on the target with no
	// explanation, so the failure belongs here.
	if got := crc32.ChecksumIEEE(out); got != sum {
		return nil, fmt.Errorf("stego: payload checksum mismatch (have %08x, want %08x) — the "+
			"carrier was almost certainly re-encoded, resized or converted somewhere in transit",
			got, sum)
	}
	return append([]byte(nil), out...), nil
}

// fillNotes turns the fill ratio into the sentence it deserves.
//
// The ratio is the detection story: a nearly full carrier has an LSB plane that
// is essentially uniform random, which is what chi-square analysis measures. A
// quarter-full one leaves most of the plane natural.
func fillNotes(fill int) []string {
	switch {
	case fill >= 80:
		return []string{fmt.Sprintf("%d%% of the carrier's low-bit capacity is used. That plane is "+
			"now almost pure payload, which is the loudest possible setting for chi-square or RS "+
			"steganalysis. Use a larger cover if one is available.", fill)}
	case fill >= 40:
		return []string{fmt.Sprintf("%d%% of capacity used. Detectable by low-bit statistics if "+
			"anybody looks at this file specifically.", fill)}
	default:
		return []string{fmt.Sprintf("%d%% of capacity used — most of the low-bit plane is still the "+
			"cover's own noise, which is the quietest this technique gets. It is still LSB "+
			"embedding, and still detectable by someone looking for it.", fill)}
	}
}

// ── the detection side ───────────────────────────────────────────────────────

// Analysis is what a defender can measure about a carrier without knowing the
// codec — and what an operator should look at before shipping one.
type Analysis struct {
	// OneRatio is the share of 1-bits in the low-bit plane. A natural image's
	// low bits are NOT a fair coin: they correlate with the channel above them
	// and with their neighbours, so the ratio drifts from 0.5. An encrypted
	// payload is a fair coin by construction, so a filled plane sits on 0.5.
	OneRatio float64 `json:"oneRatio"`
	// Entropy is the Shannon entropy, in bits per byte, of the low-bit plane
	// read as bytes. 8.0 means "indistinguishable from random".
	Entropy float64 `json:"entropy"`
	// Verdict is a SCREENING sentence, never a conclusion.
	Verdict string `json:"verdict"`
}

// AnalysePNG scores a PNG's low-bit plane.
//
// WHY THIS LIVES HERE, NEXT TO THE EMBEDDER. A byte-pattern rule cannot find
// this codec: the framing is spread one bit per channel across the whole image,
// so there is no contiguous magic in the file and nothing for YARA to match.
// Pretending otherwise with a rule that cannot fire would be worse than having
// none. The real detector is statistical, so the statistic ships — usable by a
// defender against any LSB tool, and by the operator to see how loud a carrier
// is before it leaves.
//
// HONEST LIMITS, WITH THE MEASUREMENTS. This screens, it does not conclude, and
// its separation is small enough to matter:
//
//   - PNG, a noisy 160x120 cover filled to capacity: 7.842 -> 7.974 bits.
//     0.13 bits of separation.
//   - WAV, a noise-filled 32 000-sample cover filled to capacity:
//     7.952 -> 7.955 bits. THREE THOUSANDTHS of a bit — on that cover this
//     measure does not separate at all.
//
// The reason is the cover, not the code: a plane that was already close to
// random cannot get much closer. On a real photograph, whose low bits correlate
// with their neighbours, the gap is larger — but "larger on material I did not
// test" is a guess, so the numbers above are the ones that were measured.
//
// Consequently: a high score is a reason to look, never a finding, and a low
// score is not an absence — a carrier filled to 5 % of capacity moves neither
// number. Chi-square and RS analysis do better on both counts and are what a
// serious steganalysis tool implements; this is a screen that ships with the
// embedder so the operator can see how loud their own carrier is.
func AnalysePNG(carrier []byte) (*Analysis, error) {
	img, err := png.Decode(bytes.NewReader(carrier))
	if err != nil {
		return nil, fmt.Errorf("stego: not a decodable PNG: %w", err)
	}
	b := img.Bounds()
	w := &bitReader{out: make([]byte, b.Dx()*b.Dy()*3/8)}
	ones := 0
	total := 0
	for y := 0; y < b.Dy(); y++ {
		for x := 0; x < b.Dx(); x++ {
			r, g, bl, _ := img.At(b.Min.X+x, b.Min.Y+y).RGBA()
			for _, v := range []uint32{r, g, bl} {
				bit := uint8(v>>8) & 1
				if bit == 1 {
					ones++
				}
				total++
				w.put(bit)
			}
		}
	}
	plane := w.out
	return score(plane, ones, total), nil
}

// AnalyseWAV scores a recording's low-bit plane.
func AnalyseWAV(carrier []byte) (*Analysis, error) {
	info, err := parseWAV(carrier)
	if err != nil {
		return nil, err
	}
	samples := info.dataLen / 2
	w := &bitReader{out: make([]byte, samples/8)}
	ones, total := 0, 0
	for i := 0; i < samples; i++ {
		bit := carrier[info.dataOff+i*2] & 1
		if bit == 1 {
			ones++
		}
		total++
		w.put(bit)
	}
	return score(w.out, ones, total), nil
}

func score(plane []byte, ones, total int) *Analysis {
	a := &Analysis{}
	if total > 0 {
		a.OneRatio = float64(ones) / float64(total)
	}
	var freq [256]int
	for _, c := range plane {
		freq[c]++
	}
	n := float64(len(plane))
	if n > 0 {
		for _, f := range freq {
			if f == 0 {
				continue
			}
			p := float64(f) / n
			a.Entropy -= p * log2(p)
		}
	}
	// The thresholds are deliberately loose and the wording deliberately
	// hedged: this is a screen, and a confident number here would be a lie.
	bias := a.OneRatio - 0.5
	if bias < 0 {
		bias = -bias
	}
	switch {
	case a.Entropy > 7.9 && bias < 0.01:
		a.Verdict = "the low-bit plane is indistinguishable from random — consistent with an " +
			"encrypted payload filling most of it, and also consistent with a noisy or dithered " +
			"image. A screen, not a finding."
	case a.Entropy > 7.5:
		a.Verdict = "the low-bit plane is high-entropy but not uniform — either a partially filled " +
			"carrier or an ordinary noisy image. Chi-square or RS analysis would separate those; " +
			"this measure cannot."
	default:
		a.Verdict = "the low-bit plane still carries the structure of the source, which is what an " +
			"untouched image looks like. A lightly filled carrier would also look like this."
	}
	return a
}

func log2(x float64) float64 { return math.Log2(x) }
