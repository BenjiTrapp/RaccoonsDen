package protocol

// Conformance vectors for the length-padding layer that sits between the wire
// codec and the PSK envelope.
//
// WHY THEY EXIST, and why this file was written late. The padding layer is
// invisible in the Go source unless you follow the publish path all the way
// down: `Send` marshals a message, and THEN `publishMessage` pads it whenever a
// shaper is active — which is whenever a PSK is set, i.e. always on a real mesh.
// The receiver reverses it after opening the envelope. A second implementation
// that ports the envelope and the codec and nothing in between opens every frame
// perfectly and then fails to parse all of them. MEASURED 2026-11-19: the Rust
// core did exactly that against the live lab, and the only symptom was a silent
// peer logging "not a message" for traffic it had already decrypted correctly.
// The layer has no file of its own anywhere else, so it got one.
//
// WHAT A PORT GETS WRONG HERE, which is what these vectors are chosen to catch:
//
//   - THE CLAMP. The padded length is the next 128-byte block above len+4, but
//     capped at 2048 — and when the cap is below len+4 the cap LOSES: the frame
//     becomes exactly len+4 with no padding at all. So every message over about
//     2 KB is unpadded, which is most command OUTPUT. A port that clamped the
//     buffer to 2048 instead would truncate every long response, and every test
//     with a short payload would still pass.
//   - The prefix is FOUR bytes, big-endian, and it is the length of the real
//     data, not of the frame.
//   - The tail is random. Only the prefix and the data are normative; a port
//     that compared whole frames byte-for-byte would be comparing entropy.
//   - THE COVER FLAG IS CHECKED BEFORE UNPADDING, on the opened plaintext. A
//     port that unpadded first reads a cover frame's random bytes as a length
//     and either errors or hands up garbage.
//   - A cover frame is NOT a padded frame. It is random bytes with 0xFF in
//     byte 0 and four zero bytes behind it — it has no data section and must be
//     dropped, not parsed.
//
// Regenerate with: go test ./pkg/protocol/ -run TestShaperVectorsFileIsCurrent -update

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"internal/sync-mesh/pkg/vectorcount"
	"os"
	"path/filepath"
	"testing"
)

const shaperVectorsPath = "testdata/shaper-vectors.json"

type shaperVectorFile struct {
	Note       string            `json:"note"`
	Constants  map[string]any    `json:"constants"`
	PadLengths []padLenVec       `json:"pad_lengths"`
	Unpad      []unpadVec        `json:"unpad_vectors"`
	UnpadFails []unpadFailVec    `json:"unpad_failures"`
	Cover      []coverVec        `json:"cover_vectors"`
	Stack      []stackedFrameVec `json:"stacked"`
}

// padLenVec pins the one deterministic thing about padding: how long the frame
// gets. The tail is random, so the bytes cannot be pinned and the length can.
type padLenVec struct {
	InputLen  int    `json:"input_len"`
	PaddedLen int    `json:"padded_len"`
	Why       string `json:"why"`
}

type unpadVec struct {
	Name      string `json:"name"`
	PaddedHex string `json:"padded_hex"`
	DataHex   string `json:"data_hex"`
	Why       string `json:"why"`
}

type unpadFailVec struct {
	Name      string `json:"name"`
	PaddedHex string `json:"padded_hex"`
	Error     string `json:"error"`
	Why       string `json:"why"`
}

type coverVec struct {
	Name     string `json:"name"`
	FrameHex string `json:"frame_hex"`
	IsCover  bool   `json:"is_cover"`
	Why      string `json:"why"`
}

// stackedFrameVec is the whole receive order in one object: what a peer takes
// off GossipSub, and what each layer leaves behind.
type stackedFrameVec struct {
	Name        string `json:"name"`
	Plaintext   string `json:"opened_plaintext_hex"`
	IsCover     bool   `json:"is_cover"`
	UnpaddedHex string `json:"unpadded_hex"`
	Why         string `json:"why"`
}

// padFrame builds a padded frame with a DETERMINISTIC tail, so its hex is
// stable in this file. The real padToBlock fills the tail with random bytes;
// only the prefix and the data are part of the contract.
func padFrame(data []byte, padTo int, filler byte) []byte {
	buf := make([]byte, padTo)
	for i := range buf {
		buf[i] = filler
	}
	binary.BigEndian.PutUint32(buf[:4], uint32(len(data)))
	copy(buf[4:], data)
	return buf
}

func buildShaperVectors(t *testing.T) shaperVectorFile {
	t.Helper()

	// The lengths, taken straight off the reference implementation so the file
	// cannot drift from it: every row is what padToBlock actually produced.
	lens := []struct {
		n   int
		why string
	}{
		{0, "an empty body still costs a whole block: the 4-byte prefix alone rounds up to 128"},
		{1, "one byte, same block"},
		{124, "124+4 is exactly one block — the boundary from below"},
		{125, "one byte more crosses into the second block; a port using floor instead of ceil " +
			"produces 128 here and overwrites its own data"},
		{2043, "2043+4 is 2047, which rounds to 2048: the last length the cap does not touch"},
		{2044, "2044+4 is exactly the cap"},
		{2045, "THE CLAMP EDGE. The block would be 2176, the cap says 2048, and 2048 cannot hold " +
			"2045+4 — so the cap loses and the frame is exactly 2049 bytes, unpadded"},
		{5000, "a long command's output: far past the cap, so there is NO padding at all and the " +
			"frame is len+4. A port that clamped the buffer to 2048 truncates this response"},
	}
	var padLens []padLenVec
	for _, l := range lens {
		got := padToBlock(make([]byte, l.n), padBlockSize, maxPadSize)
		padLens = append(padLens, padLenVec{InputLen: l.n, PaddedLen: len(got), Why: l.why})
	}

	msg := []byte("info")
	coverLookalike := []byte{0xFF, 0x00, 0x00, 0x00, 0x00}
	fullBlock := bytes.Repeat([]byte{0x41}, 124)
	unpads := []unpadVec{
		{
			Name:      "ordinary-short-body",
			PaddedHex: hex.EncodeToString(padFrame(msg, 128, 0xAA)),
			DataHex:   hex.EncodeToString(msg),
			Why: "the tail is 0xAA here and random on the wire: a reader takes exactly the " +
				"prefix's worth of bytes and never looks at what follows",
		},
		{
			Name:      "empty-body",
			PaddedHex: hex.EncodeToString(padFrame(nil, 128, 0xAA)),
			DataHex:   "",
			Why:       "a zero length is legal and is not the cover flag: the first byte is 0x00, not 0xFF",
		},
		{
			Name:      "body-fills-the-frame-exactly",
			PaddedHex: hex.EncodeToString(padFrame(fullBlock, 128, 0xAA)),
			DataHex:   hex.EncodeToString(fullBlock),
			Why:       "no tail at all — the reader must not require one",
		},
		{
			Name:      "first-data-byte-is-0xff",
			PaddedHex: hex.EncodeToString(padFrame(coverLookalike, 128, 0xAA)),
			DataHex:   hex.EncodeToString(coverLookalike),
			Why: "a body that LOOKS like cover traffic one byte in. The cover check reads byte " +
				"0, which is the prefix's top byte and can never be 0xFF for a legal frame " +
				"(it would mean a 4 GB body), so this is correctly read as data",
		},
	}

	short := padFrame(msg, 128, 0xAA)
	lying := append([]byte(nil), short...)
	binary.BigEndian.PutUint32(lying[:4], uint32(len(short))) // claims the whole frame is data

	fails := []unpadFailVec{
		{"empty", "", "short-read", "nothing at all: fewer than the 4 prefix bytes"},
		{"three-bytes", "000000", "short-read", "one byte short of a prefix"},
		{"length-past-the-end", hex.EncodeToString(lying), "short-read",
			"the prefix claims 128 bytes of body in a 128-byte frame, which leaves the prefix " +
				"itself inside the body. A port that trusted the length and sliced would read " +
				"past its buffer or panic"},
		{"length-one-past-the-end", hex.EncodeToString(padFrame(make([]byte, 125), 132, 0x00)[:128]),
			"short-read",
			"a 125-byte body in a frame truncated to 128: off by exactly one, which is the " +
				"version a boundary check with <= instead of < lets through"},
	}

	covers := []coverVec{
		{
			Name:     "canonical-cover",
			FrameHex: hex.EncodeToString(append([]byte{0xFF, 0, 0, 0, 0}, bytes.Repeat([]byte{0x5A}, 251)...)),
			IsCover:  true,
			Why:      "0xFF then four zero bytes: dropped before any attempt to unpad it",
		},
		{
			Name:     "cover-flag-but-nonzero-length",
			FrameHex: hex.EncodeToString(append([]byte{0xFF, 0, 0, 0, 1}, bytes.Repeat([]byte{0x5A}, 123)...)),
			IsCover:  false,
			Why:      "both halves of the marker are required; this one is not cover and goes on to unpad",
		},
		{
			Name:     "four-bytes-only",
			FrameHex: "ff000000",
			IsCover:  false,
			Why:      "shorter than the 5-byte marker: not cover, and the unpad step then refuses it",
		},
		{
			Name:     "ordinary-padded-frame",
			FrameHex: hex.EncodeToString(padFrame(msg, 128, 0xAA)),
			IsCover:  false,
			Why:      "the frame every real message produces, confirmed NOT to trip the cover check",
		},
	}

	// The receive order, end to end, on the two kinds of frame a peer sees.
	stacked := []stackedFrameVec{
		{
			Name:        "real-message",
			Plaintext:   hex.EncodeToString(padFrame(msg, 128, 0xAA)),
			IsCover:     false,
			UnpaddedHex: hex.EncodeToString(msg),
			Why: "opened plaintext -> not cover -> unpad -> these bytes are what the wire codec " +
				"parses. Skipping the middle two steps is the failure this file exists for",
		},
		{
			Name:        "cover-frame",
			Plaintext:   hex.EncodeToString(append([]byte{0xFF, 0, 0, 0, 0}, bytes.Repeat([]byte{0x5A}, 251)...)),
			IsCover:     true,
			UnpaddedHex: "",
			Why:         "opened plaintext -> IS cover -> dropped. Nothing is parsed and nothing is answered",
		},
	}

	return shaperVectorFile{
		Note: "Conformance vectors for the length-padding layer (pkg/protocol/shaper.go), which sits " +
			"BETWEEN the wire codec and the PSK envelope and is applied to every GossipSub frame " +
			"whenever a mesh key is set -- i.e. always on a real mesh. " +
			"NORMATIVE SEND ORDER: marshal the message, pad it, seal it, publish. " +
			"NORMATIVE RECEIVE ORDER: open the envelope, DROP the frame if it is cover traffic, " +
			"unpad it, then parse the wire bytes. The cover check runs BEFORE unpadding, on the " +
			"opened plaintext. " +
			"PADDING: a 4-byte big-endian prefix holding the length of the real data, then the " +
			"data, then random bytes to the frame's length. The frame's length is the smallest " +
			"multiple of pad_block_size that holds prefix+data, CAPPED at max_pad_size -- and when " +
			"the cap is smaller than prefix+data the CAP LOSES and the frame is exactly " +
			"prefix+data with no padding. `pad_lengths` is the full table; input_len 2045 and " +
			"5000 are the rows that catch a port which clamps instead. " +
			"THE TAIL IS RANDOM, so only the prefix and the data are normative: `unpad_vectors` " +
			"use a 0xAA filler purely so this file's hex is stable, and an implementation must " +
			"not compare whole frames. " +
			"COVER TRAFFIC is not a padded frame at all: it is random bytes with 0xFF in byte 0 " +
			"and a zero 4-byte big-endian field behind it, carrying no data section. It is " +
			"dropped. A legal padded frame can never collide with the marker, because byte 0 is " +
			"the prefix's top byte and 0xFF there would mean a 4 GB body; " +
			"`first-data-byte-is-0xff` is the vector that pins this. " +
			"WHAT THIS FILE DOES NOT DEFINE: the envelope around these frames " +
			"(testdata/envelope-vectors.json), the message inside them " +
			"(testdata/wire-vectors.json), the shaper's TIMING -- its heartbeat, send interval and " +
			"queue are a sender's traffic-analysis defence and no part of the format a receiver " +
			"must implement -- and the GENERATION of cover traffic, which only a sender needs. " +
			"A receiver must recognise cover traffic; it need not produce it. " +
			"Regenerate with: go test ./pkg/protocol/ -run TestShaperVectorsFileIsCurrent -update",
		Constants: map[string]any{
			"pad_block_size":        padBlockSize,
			"max_pad_size":          maxPadSize,
			"length_prefix_bytes":   4,
			"length_prefix_endian":  "big",
			"cover_flag_byte":       int(coverFlag),
			"cover_marker_bytes":    5,
			"unpad_failure_classes": []string{"short-read"},
		},
		PadLengths: padLens,
		Unpad:      unpads,
		UnpadFails: fails,
		Cover:      covers,
		Stack:      stacked,
	}
}

func TestShaperVectorsFileIsCurrent(t *testing.T) {
	enc, err := json.MarshalIndent(buildShaperVectors(t), "", "  ")
	if err != nil {
		t.Fatalf("encoding the shaper vectors: %v", err)
	}
	enc = append(enc, '\n')

	if *updateSignedVectors {
		if err := os.MkdirAll(filepath.Dir(shaperVectorsPath), 0o755); err != nil {
			t.Fatalf("mkdir testdata: %v", err)
		}
		if err := os.WriteFile(shaperVectorsPath, enc, 0o644); err != nil {
			t.Fatalf("writing the shaper vectors: %v", err)
		}
		t.Logf("wrote %s (%d bytes)", shaperVectorsPath, len(enc))
		return
	}

	have, err := os.ReadFile(shaperVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v — regenerate with -update", shaperVectorsPath, err)
	}
	if !bytes.Equal(have, enc) {
		t.Errorf("%s is stale: the Rust core would be built against a padding layer this one no "+
			"longer writes. Regenerate with: go test ./pkg/protocol/ -run TestShaperVectorsFileIsCurrent -update",
			shaperVectorsPath)
	}
}

// TestShaperVectorsAreSatisfiedByThisImplementation replays the committed file
// against the Go functions, so an emitter bug cannot quietly become the contract.
func TestShaperVectorsAreSatisfiedByThisImplementation(t *testing.T) {
	raw, err := os.ReadFile(shaperVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v", shaperVectorsPath, err)
	}
	var vf shaperVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("parsing %s: %v", shaperVectorsPath, err)
	}
	// THE EXPECTATION EXISTS ONCE PER ROW, and the message is generated from
	// the rows that drifted (review A-M7): this guard used to write every
	// count twice, in the condition and in the prose, so the two could
	// disagree -- and in six of twenty-three sites they did.
	if msg := vectorcount.Mismatch(shaperVectorsPath, []vectorcount.Row{
		{What: "pad_lengths", Got: len(vf.PadLengths), Want: 8},
		{What: "unpad_vectors", Got: len(vf.Unpad), Want: 4},
		{What: "unpad_failures", Got: len(vf.UnpadFails), Want: 4},
		{What: "cover_vectors", Got: len(vf.Cover), Want: 4},
	}); msg != "" {
		t.Fatal(msg)
	}

	if got := vf.Constants["pad_block_size"]; got != float64(padBlockSize) {
		t.Errorf("pad_block_size in the file is %v, the implementation uses %d", got, padBlockSize)
	}
	if got := vf.Constants["max_pad_size"]; got != float64(maxPadSize) {
		t.Errorf("max_pad_size in the file is %v, the implementation uses %d", got, maxPadSize)
	}

	for _, v := range vf.PadLengths {
		body := bytes.Repeat([]byte{0x41}, v.InputLen)
		got := PadMessage(body)
		if len(got) != v.PaddedLen {
			t.Errorf("pad_lengths[%d]: the file says %d bytes, PadMessage produced %d",
				v.InputLen, v.PaddedLen, len(got))
			continue
		}
		if n := binary.BigEndian.Uint32(got[:4]); int(n) != v.InputLen {
			t.Errorf("pad_lengths[%d]: the prefix says %d", v.InputLen, n)
		}
		back, err := UnpadMessage(got)
		if err != nil {
			t.Errorf("pad_lengths[%d]: its own frame does not unpad: %v", v.InputLen, err)
			continue
		}
		if !bytes.Equal(back, body) {
			t.Errorf("pad_lengths[%d]: round trip changed the body", v.InputLen)
		}
	}

	for _, v := range vf.Unpad {
		frame, err := hex.DecodeString(v.PaddedHex)
		if err != nil {
			t.Fatalf("%s: bad padded_hex: %v", v.Name, err)
		}
		want, err := hex.DecodeString(v.DataHex)
		if err != nil {
			t.Fatalf("%s: bad data_hex: %v", v.Name, err)
		}
		got, err := UnpadMessage(frame)
		if err != nil {
			t.Errorf("%s: UnpadMessage refused a vector it must accept: %v", v.Name, err)
			continue
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s: unpadded to %x, the file says %x", v.Name, got, want)
		}
	}

	for _, v := range vf.UnpadFails {
		frame, err := hex.DecodeString(v.PaddedHex)
		if err != nil {
			t.Fatalf("%s: bad padded_hex: %v", v.Name, err)
		}
		if _, err := UnpadMessage(frame); err == nil {
			t.Errorf("%s: UnpadMessage accepted a frame the file says is a %s", v.Name, v.Error)
		}
	}

	for _, v := range vf.Cover {
		frame, err := hex.DecodeString(v.FrameHex)
		if err != nil {
			t.Fatalf("%s: bad frame_hex: %v", v.Name, err)
		}
		if got := IsCoverTraffic(frame); got != v.IsCover {
			t.Errorf("%s: IsCoverTraffic said %v, the file says %v", v.Name, got, v.IsCover)
		}
	}

	for _, v := range vf.Stack {
		plain, err := hex.DecodeString(v.Plaintext)
		if err != nil {
			t.Fatalf("%s: bad opened_plaintext_hex: %v", v.Name, err)
		}
		if got := IsCoverTraffic(plain); got != v.IsCover {
			t.Errorf("stacked/%s: IsCoverTraffic said %v, the file says %v", v.Name, got, v.IsCover)
		}
		if v.IsCover {
			continue
		}
		want, err := hex.DecodeString(v.UnpaddedHex)
		if err != nil {
			t.Fatalf("%s: bad unpadded_hex: %v", v.Name, err)
		}
		got, err := UnpadMessage(plain)
		if err != nil {
			t.Errorf("stacked/%s: unpad failed: %v", v.Name, err)
			continue
		}
		if !bytes.Equal(got, want) {
			t.Errorf("stacked/%s: unpadded to %x, the file says %x", v.Name, got, want)
		}
	}
}

// TestCoverTrafficThisImplementationGeneratesIsRecognised closes the loop the
// vectors cannot: generateCoverTraffic is random, so no committed frame pins it.
// What can be pinned is that every frame it produces satisfies the marker this
// file documents — otherwise a Rust peer would try to parse the Go mesh's cover
// traffic, which is most of the traffic on an idle mesh.
func TestCoverTrafficThisImplementationGeneratesIsRecognised(t *testing.T) {
	for i := 0; i < 64; i++ {
		frame := generateCoverTraffic()
		if !IsCoverTraffic(frame) {
			t.Fatalf("generateCoverTraffic produced a %d-byte frame its own check rejects: %x",
				len(frame), frame[:min(16, len(frame))])
		}
		if len(frame) < 5 {
			t.Fatalf("a %d-byte cover frame is shorter than the marker", len(frame))
		}
	}
}

// The byte-identity guard for this file's Rust copy lives in ONE table now,
// docs/vectorcopies_test.go, together with the twenty-nine others and a check
// that the table names every vectors file the crate carries. Twenty-nine
// hand-written copies of this guard could not notice the thirtieth file, which
// is how persist-facts-vectors.json went unguarded.
