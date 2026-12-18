package protocol

// Conformance vectors for the DIRECT STREAM a message travels on when a peer is
// reachable, which is the path Go tries FIRST and GossipSub is the fallback for.
//
// WHY THIS MATTERS AND NOT ONLY FOR SPEED. GossipSub is best-effort: a published
// message that no peer happens to forward is simply gone, and the sender's
// `Publish` returns nil either way. MEASURED 2026-11-19 against the live lab: a
// Rust core whose only send path was GossipSub had its commands arrive reliably
// and its REPLIES arrive sometimes — 2 of 5 in one session, 0 of 4 in separate
// ones. `SendResponseWithCmdID` and `Send` both try a direct stream before
// publishing, and that is not an optimisation; it is what makes an answer
// arrive. An implementation with no direct path is an implant that answers when
// the mesh feels like it.
//
// WHAT A PORT GETS WRONG HERE, which is what these vectors are chosen to catch:
//
//   - THE LAYER ORDER, which is the whole file. Marshal, pad, seal, THEN
//     length-prefix. The length counts the SEALED bytes, so it is neither the
//     message's length nor the padded frame's. A port that prefixed before
//     sealing writes a header the reader uses to size a buffer it then
//     overruns or truncates.
//   - ONE MESSAGE PER STREAM, and the reply is NOT written back on it. Go
//     reads one frame, closes, and opens a NEW stream in the other direction.
//     A port that waited for a response on the same stream waits forever
//     against a peer that is behaving correctly.
//   - The length is 4 bytes big-endian and is checked against a 2 MiB cap
//     BEFORE the buffer is allocated. A port that allocated first turns a
//     4-byte header from any peer on the swarm into a 4 GiB allocation.
//   - A zero-length frame is legal framing and an illegal message: the header
//     parses, the envelope does not.
//
// Regenerate with: go test ./pkg/protocol/ -run TestDirectVectorsFileIsCurrent -update

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"internal/sync-mesh/pkg/node"
	"internal/sync-mesh/pkg/vectorcount"
)

const directVectorsPath = "testdata/direct-vectors.json"
const directVectorsRustCopy = "../../core-rs/testdata/direct-vectors.json"

type directVectorFile struct {
	Note      string           `json:"note"`
	Constants map[string]any   `json:"constants"`
	Protocols []directProtoVec `json:"protocol_ids"`
	Frames    []directFrameVec `json:"frames"`
	Failures  []directFailVec  `json:"read_failures"`
	Order     []directLayerVec `json:"layer_order"`
}

type directProtoVec struct {
	PSK   string `json:"psk"`
	Label string `json:"label"`
	ID    string `json:"id"`
	Why   string `json:"why"`
}

// directFrameVec pins the framing only: the body is opaque bytes here, because
// what goes inside it is the envelope's contract and not this one's.
type directFrameVec struct {
	Name      string `json:"name"`
	BodyHex   string `json:"body_hex"`
	HeaderHex string `json:"header_hex"`
	FrameLen  int    `json:"frame_len"`
	Why       string `json:"why"`
}

type directFailVec struct {
	Name     string `json:"name"`
	FrameHex string `json:"frame_hex,omitempty"`
	// DeclaredLen is set instead of FrameHex for the over-cap case, which must be
	// refused from the header alone and never has a body.
	DeclaredLen uint32 `json:"declared_len,omitempty"`
	Error       string `json:"error"`
	Why         string `json:"why"`
}

// directLayerVec is the send path as a list, so a port cannot get the order from
// prose that can be read two ways.
type directLayerVec struct {
	Step string `json:"step"`
	What string `json:"what"`
}

func buildDirectVectors(t *testing.T) directVectorFile {
	t.Helper()

	frame := func(body []byte) ([]byte, []byte) {
		hdr := make([]byte, 4)
		binary.BigEndian.PutUint32(hdr, uint32(len(body)))
		return hdr, append(append([]byte(nil), hdr...), body...)
	}

	bodies := []struct {
		name string
		body []byte
		why  string
	}{
		{"empty", nil,
			"legal FRAMING and an illegal message: the header parses and the envelope then " +
				"refuses it. A reader that treated a zero length as a protocol error would " +
				"disagree with the reference about which layer says no"},
		{"one-byte", []byte{0x2A},
			"the smallest non-empty body"},
		{"typical-sealed-reply", bytes.Repeat([]byte{0xC3}, 297),
			"the size a real sealed reply has: a 256-byte padded frame plus the envelope's " +
				"41 bytes of version, nonce and tag"},
		{"spans-a-length-byte", bytes.Repeat([]byte{0x7E}, 256),
			"256 puts a 0x01 in the header's third byte and a 0x00 in the last: a port that " +
				"wrote the length little-endian produces a frame that is read as 65536 bytes"},
		{"just-under-the-cap", bytes.Repeat([]byte{0x11}, maxStreamMessage-1),
			"accepted; the cap is a limit, not a boundary that is also refused. The body is " +
				"omitted from this file and its length pins it"},
	}

	var frames []directFrameVec
	for _, b := range bodies {
		hdr, full := frame(b.body)
		v := directFrameVec{
			Name:      b.name,
			HeaderHex: hex.EncodeToString(hdr),
			FrameLen:  len(full),
			Why:       b.why,
		}
		// A 2 MiB body is not readable in a diff and the header pins it anyway.
		if len(b.body) <= 2048 {
			v.BodyHex = hex.EncodeToString(b.body)
		}
		frames = append(frames, v)
	}

	_, goodFrame := frame([]byte{0xAA, 0xBB, 0xCC, 0xDD})
	overCap := make([]byte, 4)
	binary.BigEndian.PutUint32(overCap, uint32(maxStreamMessage)+1)

	fails := []directFailVec{
		{Name: "no-header-at-all", FrameHex: "", Error: "short-read",
			Why: "a stream that closed before writing anything"},
		{Name: "three-header-bytes", FrameHex: "000000", Error: "short-read",
			Why: "one byte short of the 4-byte header: a partial header is never a length"},
		{Name: "body-shorter-than-the-header-claims",
			FrameHex: hex.EncodeToString(goodFrame[:len(goodFrame)-1]), Error: "short-read",
			Why: "the header promises 4 bytes and 3 arrive. The reader must not hand up a short " +
				"body, because the envelope would then refuse it and the fault would be " +
				"recorded against the wrong layer"},
		{Name: "length-one-past-the-cap", DeclaredLen: uint32(maxStreamMessage) + 1,
			Error: "too-large",
			Why: "REFUSED FROM THE HEADER ALONE, before a buffer exists. Any peer on the swarm " +
				"can send four bytes, and a port that allocated first turns them into a 2 MiB+ " +
				"allocation on demand — or, with a larger value, a 4 GiB one"},
		{Name: "length-at-the-cap-is-accepted", DeclaredLen: uint32(maxStreamMessage),
			Error: "none",
			Why: "the boundary itself is legal, so a port using >= instead of > refuses a frame " +
				"the reference accepts. Recorded as a FAILURE vector with error \"none\" " +
				"because it belongs next to the one above",
		},
	}

	order := []directLayerVec{
		{"1-marshal", "the message's fields become wire bytes (testdata/wire-vectors.json)"},
		{"2-pad", "the wire bytes become a padded frame (testdata/shaper-vectors.json)"},
		{"3-seal", "the padded frame goes inside the mesh envelope (testdata/envelope-vectors.json)"},
		{"4-length-prefix", "the SEALED bytes get a 4-byte big-endian length; this file"},
		{"5-close", "one message per stream. The answer travels on a NEW stream in the other direction"},
	}

	const demoPSK = "92R3grEUg4VTqtuJUYnW6rHRZzZwSa5E"
	protos := []directProtoVec{
		{PSK: demoPSK, Label: "sync", ID: node.DeriveProtocolID(demoPSK, "sync", ProtocolID),
			Why: "the protocol id a direct message stream is opened on, derived from the mesh key"},
		{PSK: "", Label: "sync", ID: node.DeriveProtocolID("", "sync", ProtocolID),
			Why: "with no mesh key the static id is used, which is also the one a port would " +
				"hard-code by accident — and then it talks to nobody on a real mesh"},
	}

	return directVectorFile{
		Note: "Conformance vectors for the DIRECT STREAM path (pkg/protocol's sendDirect and " +
			"HandleStream), which Go tries BEFORE GossipSub for both commands and responses. " +
			"THIS IS NOT AN OPTIMISATION: GossipSub is best-effort and its publish reports " +
			"success either way, so an implementation with no direct path answers only when the " +
			"mesh happens to forward. Measured 2026-11-19 on a live lab: replies over GossipSub " +
			"alone arrived 2 of 5 times in one session and 0 of 4 in separate ones. " +
			"NORMATIVE SEND ORDER is `layer_order`: marshal, pad, seal, then length-prefix the " +
			"SEALED bytes with 4 big-endian bytes -- so the length is neither the message's nor " +
			"the padded frame's. " +
			"ONE MESSAGE PER STREAM. The reader reads one frame and the stream closes; the " +
			"answer is NOT written back on it but travels on a new stream in the other " +
			"direction. An implementation that waits for a response on the same stream waits " +
			"forever against a correct peer. " +
			"THE LENGTH IS CHECKED AGAINST max_stream_message BEFORE A BUFFER IS ALLOCATED: any " +
			"peer on the swarm can send four bytes, and allocating first makes them a denial of " +
			"service. The cap itself is ACCEPTED (`length-at-the-cap-is-accepted`). " +
			"THE CAP IS A READER'S RULE and the reference does not apply it when WRITING: " +
			"writeFramed happily emits a 3 MiB frame that readFramed then refuses, so the fault " +
			"surfaces on the far side as a closed stream. An implementation may refuse to write " +
			"one instead, which is a divergence and a safe one -- it turns a silent far-side drop " +
			"into a local error -- and core-rs does exactly that. " +
			"THE PROTOCOL ID is derived from the mesh key (`protocol_ids`); the static " +
			"/app/sync/1.0.0 applies only without one, and a port that hard-coded it talks to " +
			"nobody on a real mesh while every local test passes. " +
			"FORWARD SECRECY, where it is enabled, inserts an ephemeral X25519 handshake between " +
			"seal and the payload frame, using THIS framing for the handshake frames too " +
			"(testdata/fs-vectors.json). A responder with FS enabled falls through to the plain " +
			"path when the first frame is not a handshake -- the wire version byte 0x01 can never " +
			"match the FS magic -- so a sender that does not implement FS is still understood. " +
			"WHAT THIS FILE DOES NOT DEFINE: the bytes inside the frame (three files above), the " +
			"read/write DEADLINE (10 s in the reference; a timeout policy, not a format), and " +
			"when a sender chooses direct over GossipSub -- Go tries direct whenever its peer " +
			"manager already knows the target and falls back on any error. " +
			"Regenerate with: go test ./pkg/protocol/ -run TestDirectVectorsFileIsCurrent -update",
		Constants: map[string]any{
			"length_prefix_bytes":  4,
			"length_prefix_endian": "big",
			"length_counts":        "the sealed bytes",
			"max_stream_message":   maxStreamMessage,
			"messages_per_stream":  1,
			"reply_on_same_stream": false,
			"static_protocol_id":   ProtocolID,
			"read_failure_classes": []string{"short-read", "too-large"},
			"rw_deadline_seconds":  10,
		},
		Protocols: protos,
		Frames:    frames,
		Failures:  fails,
		Order:     order,
	}
}

func TestDirectVectorsFileIsCurrent(t *testing.T) {
	enc, err := json.MarshalIndent(buildDirectVectors(t), "", "  ")
	if err != nil {
		t.Fatalf("encoding the direct vectors: %v", err)
	}
	enc = append(enc, '\n')

	if *updateSignedVectors {
		if err := os.MkdirAll(filepath.Dir(directVectorsPath), 0o755); err != nil {
			t.Fatalf("mkdir testdata: %v", err)
		}
		if err := os.WriteFile(directVectorsPath, enc, 0o644); err != nil {
			t.Fatalf("writing the direct vectors: %v", err)
		}
		t.Logf("wrote %s (%d bytes); now: cp %s %s",
			directVectorsPath, len(enc), directVectorsPath, directVectorsRustCopy)
		return
	}

	have, err := os.ReadFile(directVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v — regenerate with -update", directVectorsPath, err)
	}
	if !bytes.Equal(have, enc) {
		t.Errorf("%s is stale. Regenerate with: go test ./pkg/protocol/ -run TestDirectVectorsFileIsCurrent -update",
			directVectorsPath)
	}
}

// TestDirectVectorsAreSatisfiedByThisImplementation replays the committed file
// against writeFramed and readFramed, so an emitter bug cannot become the
// contract.
func TestDirectVectorsAreSatisfiedByThisImplementation(t *testing.T) {
	raw, err := os.ReadFile(directVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v", directVectorsPath, err)
	}
	var vf directVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("parsing %s: %v", directVectorsPath, err)
	}
	// THE EXPECTATION EXISTS ONCE PER ROW, and the message is generated from
	// the rows that drifted (review A-M7): this guard used to write every
	// count twice, in the condition and in the prose, so the two could
	// disagree -- and in six of twenty-three sites they did.
	if msg := vectorcount.Mismatch(directVectorsPath, []vectorcount.Row{
		{What: "frames", Got: len(vf.Frames), Want: 5},
		{What: "read_failures", Got: len(vf.Failures), Want: 5},
		{What: "layer_order", Got: len(vf.Order), Want: 5},
		{What: "protocol_ids", Got: len(vf.Protocols), Want: 2},
	}); msg != "" {
		t.Fatal(msg)
	}
	if got := vf.Constants["max_stream_message"]; got != float64(maxStreamMessage) {
		t.Errorf("max_stream_message in the file is %v, the implementation uses %d", got, maxStreamMessage)
	}

	for _, p := range vf.Protocols {
		if got := node.DeriveProtocolID(p.PSK, p.Label, ProtocolID); got != p.ID {
			t.Errorf("protocol id for psk %q label %q is %q, the file says %q",
				p.PSK, p.Label, got, p.ID)
		}
	}

	for _, v := range vf.Frames {
		// Bodies over 2 KiB are not in the file; frame_len pins them.
		bodyLen := v.FrameLen - 4
		var body []byte
		if v.BodyHex != "" || bodyLen == 0 {
			b, err := hex.DecodeString(v.BodyHex)
			if err != nil {
				t.Fatalf("%s: bad body_hex: %v", v.Name, err)
			}
			body = b
		} else {
			body = make([]byte, bodyLen)
		}
		if len(body) != bodyLen {
			t.Errorf("%s: frame_len implies a %d-byte body, body_hex carries %d",
				v.Name, bodyLen, len(body))
			continue
		}

		var buf bytes.Buffer
		if err := writeFramed(&buf, body); err != nil {
			t.Errorf("%s: writeFramed refused a legal body: %v", v.Name, err)
			continue
		}
		if buf.Len() != v.FrameLen {
			t.Errorf("%s: the frame is %d bytes, the file says %d", v.Name, buf.Len(), v.FrameLen)
		}
		wantHdr, err := hex.DecodeString(v.HeaderHex)
		if err != nil {
			t.Fatalf("%s: bad header_hex: %v", v.Name, err)
		}
		if !bytes.Equal(buf.Bytes()[:4], wantHdr) {
			t.Errorf("%s: the header is %x, the file says %x", v.Name, buf.Bytes()[:4], wantHdr)
		}

		back, err := readFramed(bytes.NewReader(buf.Bytes()))
		if err != nil {
			t.Errorf("%s: readFramed refused what writeFramed produced: %v", v.Name, err)
			continue
		}
		if !bytes.Equal(back, body) {
			t.Errorf("%s: the body did not survive the round trip", v.Name)
		}
	}

	for _, v := range vf.Failures {
		switch {
		case v.DeclaredLen != 0:
			hdr := make([]byte, 4)
			binary.BigEndian.PutUint32(hdr, v.DeclaredLen)
			// Only the header is supplied: a reader that refuses on the length
			// never reaches for a body, and a reader that accepts the length
			// must then fail on the MISSING body rather than on its size.
			_, err := readFramed(bytes.NewReader(hdr))
			if err == nil {
				t.Errorf("%s: readFramed accepted a bodyless frame", v.Name)
				continue
			}
			tooLarge := bytes.Contains([]byte(err.Error()), []byte("too large"))
			if v.Error == "too-large" && !tooLarge {
				t.Errorf("%s: the file says too-large, readFramed said %q", v.Name, err)
			}
			if v.Error == "none" && tooLarge {
				t.Errorf("%s: the cap itself was refused as too large, which makes the limit "+
					"one byte smaller than the file says", v.Name)
			}
		default:
			frame, err := hex.DecodeString(v.FrameHex)
			if err != nil {
				t.Fatalf("%s: bad frame_hex: %v", v.Name, err)
			}
			if _, err := readFramed(bytes.NewReader(frame)); err == nil {
				t.Errorf("%s: readFramed accepted a frame the file says is a %s", v.Name, v.Error)
			}
		}
	}
}

// The byte-identity guard for this file's Rust copy lives in ONE table now,
// docs/vectorcopies_test.go, together with the twenty-nine others and a check
// that the table names every vectors file the crate carries. Twenty-nine
// hand-written copies of this guard could not notice the thirtieth file, which
// is how persist-facts-vectors.json went unguarded.
