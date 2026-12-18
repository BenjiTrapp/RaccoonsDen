package protocol

// Conformance vectors for the binary wire encoding.
//
// WHY THEY EXIST. This is the shape of every mesh message INSIDE the envelope.
// A second implementation that opens the envelope correctly and then reads
// these bytes differently has a peer that talks to nobody, and the symptom is
// the quiet kind again: a message that decodes to the wrong fields is a command
// for the wrong target, or a response nobody correlates, rather than an error.
//
// WHAT A PORT GETS WRONG HERE, which is what these vectors are chosen to catch:
//
//   - The two field widths. Source, target, id, cmd_id, signature and each
//     visited entry carry a 2-byte length; the PAYLOAD carries a 4-byte one. A
//     port that used 2 bytes everywhere works perfectly until a payload passes
//     64 KiB — which is a file transfer, not an edge case.
//   - The flag bits. cmd_id and signature are present only when their bit is
//     set, so their absence shifts every following field. A port that always
//     read them would mis-parse every unsigned message.
//   - The type byte is a NUMBER, not the type's letter. 0 is a command and 1 is
//     a response; the letters "c" and "r" never appear on the wire.
//   - An unknown type byte decodes AS A COMMAND in the Go reference. That is
//     not obviously right, and it is recorded rather than smoothed over: a
//     second implementation has to make the same choice or the two disagree
//     about a message neither understands.
//
// Regenerate with: go test ./pkg/protocol/ -run TestWireVectorsFileIsCurrent -update

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"internal/sync-mesh/pkg/vectorcount"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const wireVectorsPath = "testdata/wire-vectors.json"

type wireVectorFile struct {
	Note      string         `json:"note"`
	Constants map[string]any `json:"constants"`
	Types     []wireTypeVec  `json:"type_bytes"`
	Vectors   []wireVec      `json:"vectors"`
	Failures  []wireFailVec  `json:"decode_failures"`
}

type wireTypeVec struct {
	Type string `json:"type"`
	Byte int    `json:"byte"`
}

type wireVec struct {
	Name string `json:"name"`
	// The message as fields, so a port can build it without parsing the hex.
	Type      string   `json:"type"`
	ID        string   `json:"id"`
	CmdID     string   `json:"cmd_id"`
	Source    string   `json:"source"`
	Target    string   `json:"target"`
	Payload   string   `json:"payload"`
	Timestamp int64    `json:"timestamp"`
	TTL       int      `json:"ttl"`
	Visited   []string `json:"visited"`
	Signature string   `json:"signature"`
	// WireHex is the exact bytes. For the large-payload vector it is omitted and
	// WireSHA256 pins it instead, so the file does not carry 128 KB of hex.
	WireHex    string `json:"wire_hex,omitempty"`
	WireLen    int    `json:"wire_len"`
	WireSHA256 string `json:"wire_sha256"`
	Why        string `json:"why"`
}

type wireFailVec struct {
	Name    string `json:"name"`
	WireHex string `json:"wire_hex"`
	Error   string `json:"error"`
	Why     string `json:"why"`
}

func buildWireVectors(t *testing.T) wireVectorFile {
	t.Helper()

	mk := func(v wireVec) wireVec {
		m := &Message{
			Type:      MessageType(v.Type),
			ID:        v.ID,
			CmdID:     v.CmdID,
			Source:    v.Source,
			Target:    v.Target,
			Payload:   v.Payload,
			Timestamp: v.Timestamp,
			TTL:       v.TTL,
			Visited:   v.Visited,
			Signature: v.Signature,
		}
		b, err := marshalBinary(m)
		if err != nil {
			t.Fatalf("marshalling %q: %v", v.Name, err)
		}
		v.WireLen = len(b)
		v.WireSHA256 = sha256Hex(b)
		// 4 KiB of hex is readable in a diff; 128 KB is not, and the digest
		// pins it just as tightly.
		if len(b) <= 2048 {
			v.WireHex = hex.EncodeToString(b)
		}
		return v
	}

	vs := []wireVec{
		mk(wireVec{
			Name: "command-signed", Type: string(MsgTypeCommand),
			ID: "a1b2c3d4", Source: "12D3KooWSource", Target: "12D3KooWTarget",
			Payload: "info", Timestamp: 1763000000, TTL: 10,
			Visited: []string{"12D3KooWSource"}, Signature: "c2lnbmF0dXJl",
			Why: "the ordinary command: both flag bits' neighbours, a signature present and no cmd_id",
		}),
		mk(wireVec{
			Name: "response-with-cmd-id", Type: string(MsgTypeResponse),
			ID: "e5f6a7b8", CmdID: "a1b2c3d4", Source: "12D3KooWTarget", Target: "12D3KooWSource",
			Payload: "OS/Arch:   linux/arm64\n", Timestamp: 1763000001, TTL: 10,
			Visited: []string{"12D3KooWTarget"},
			Why:     "a response carries cmd_id and NO signature: only commands are signed, so both flag bits differ from the command above",
		}),
		mk(wireVec{
			Name: "unsigned-no-cmd-id", Type: string(MsgTypePing),
			ID: "00000001", Source: "12D3KooWA", Target: "*",
			Payload: "", Timestamp: 1763000002, TTL: 1, Visited: nil,
			Why: "flags zero, an empty payload and an empty visited list — the smallest legal message",
		}),
		mk(wireVec{
			Name: "payload-just-over-64k", Type: string(MsgTypeResponse),
			ID: "bigpayload", CmdID: "a1b2c3d4", Source: "12D3KooWA", Target: "12D3KooWB",
			Payload: strings.Repeat("A", 65536+7), Timestamp: 1763000003, TTL: 10,
			Visited: []string{"12D3KooWA"},
			Why:     "THE ONE THAT CATCHES A 2-BYTE PAYLOAD LENGTH. A port that used appendField16 for the payload truncates this to 7 bytes and every test with a short payload still passes",
		}),
		mk(wireVec{
			Name: "many-visited", Type: string(MsgTypeCommand),
			ID: "visited", Source: "12D3KooWA", Target: "12D3KooWZ",
			Payload: "ps", Timestamp: 1763000004, TTL: 3,
			Visited:   []string{"12D3KooWA", "12D3KooWB", "12D3KooWC", "12D3KooWD"},
			Signature: "c2ln",
			Why:       "the visited list is a 1-byte count followed by 2-byte fields, and it comes AFTER the signature",
		}),
		mk(wireVec{
			Name: "utf8-and-control-bytes-in-the-payload", Type: string(MsgTypeResponse),
			ID: "utf8", CmdID: "c1", Source: "12D3KooWA", Target: "12D3KooWB",
			Payload: "ümläut\ttab\nnewline\x00nul", Timestamp: 1763000005, TTL: 10,
			Visited: []string{"12D3KooWA"},
			Why:     "the payload is BYTES, not a line of text: a port that trimmed or re-encoded it would corrupt a command's output",
		}),
	}

	// Decode failures, each one byte different from something legal.
	good, err := marshalBinary(&Message{
		Type: MsgTypeCommand, ID: "a1b2c3d4", Source: "s", Target: "t",
		Payload: "info", Timestamp: 1763000000, TTL: 10, Visited: []string{"s"},
	})
	if err != nil {
		t.Fatalf("marshalling the base message: %v", err)
	}
	badVersion := append([]byte(nil), good...)
	badVersion[0] = wireVersion + 1

	fails := []wireFailVec{
		{"empty", "", "short-read", "nothing at all"},
		{"eleven-bytes", hex.EncodeToString(good[:11]), "short-read",
			"one byte short of the fixed header, which is 12 bytes: version, type, flags, 8-byte timestamp, ttl"},
		{"unsupported-version", hex.EncodeToString(badVersion), "unsupported-version",
			"the version byte is checked first, so a future format is refused rather than mis-parsed"},
		{"truncated-mid-field", hex.EncodeToString(good[:len(good)-3]), "short-read",
			"a length that reaches past the end of the buffer is a short read, never a partial field"},
		{"visited-count-with-no-entries", hex.EncodeToString(appendVisitedCountOnly(t, good)), "short-read",
			"a count of 3 with no fields behind it: the count is trusted only as far as the bytes that follow"},
	}

	types := []wireTypeVec{
		{string(MsgTypeCommand), int(msgTypeToWire(MsgTypeCommand))},
		{string(MsgTypeResponse), int(msgTypeToWire(MsgTypeResponse))},
		{string(MsgTypePing), int(msgTypeToWire(MsgTypePing))},
		{string(MsgTypePong), int(msgTypeToWire(MsgTypePong))},
		{string(MsgTypeTopoReq), int(msgTypeToWire(MsgTypeTopoReq))},
		{string(MsgTypeTopoRes), int(msgTypeToWire(MsgTypeTopoRes))},
		{string(MsgTypeRotate), int(msgTypeToWire(MsgTypeRotate))},
	}

	return wireVectorFile{
		Note: "Conformance vectors for the binary wire encoding (pkg/protocol/wire.go), the shape of " +
			"every mesh message INSIDE the PSK envelope. NORMATIVE: an implementation is correct when " +
			"it reproduces every vector's bytes from the fields given, decodes them back to the same " +
			"fields, and fails every decode_failures case with the stated class. " +
			"LAYOUT: version byte (1), type byte, flags byte, 8-byte big-endian timestamp, ttl byte, " +
			"then source, target and id as 2-byte-length fields, then cmd_id as a 2-byte-length field " +
			"IF flags&0x02, then the payload as a 4-BYTE-length field, then the signature as a " +
			"2-byte-length field IF flags&0x01, then a 1-byte count of visited entries followed by " +
			"that many 2-byte-length fields. " +
			"THE PAYLOAD'S LENGTH IS FOUR BYTES AND EVERY OTHER FIELD'S IS TWO: a port that used two " +
			"everywhere works until a payload passes 64 KiB, which is a file transfer rather than an " +
			"edge case, and `payload-just-over-64k` is the vector that catches it. " +
			"flags&0x01 is a signature, flags&0x02 is a cmd_id, and their absence SHIFTS every " +
			"following field. " +
			"The type byte is a NUMBER (`type_bytes`), not the type's letter; \"c\" and \"r\" never " +
			"appear on the wire. AN UNKNOWN TYPE BYTE DECODES AS A COMMAND in the Go reference " +
			"(wireToMsgType's default) -- recorded rather than smoothed over, because a second " +
			"implementation has to make the same choice or the two disagree about a message neither " +
			"understands. " +
			"For vectors whose encoding is over 2048 bytes `wire_hex` is omitted and `wire_sha256` " +
			"pins the bytes instead, so the file stays readable in a diff. " +
			"WHAT THIS FILE DOES NOT DEFINE: the envelope around these bytes " +
			"(testdata/envelope-vectors.json), the signature over the message's fields " +
			"(testdata/signed-vectors.json, and note that the signature is computed over the FIELDS, " +
			"not over these wire bytes), TTL and visited SEMANTICS (this is the codec, not the " +
			"routing), and which types a given peer answers. " +
			"Regenerate with: go test ./pkg/protocol/ -run TestWireVectorsFileIsCurrent -update",
		Constants: map[string]any{
			"version_byte":            int(wireVersion),
			"fixed_header_bytes":      12,
			"field_length_bytes":      2,
			"payload_length_bytes":    4,
			"flag_signature":          0x01,
			"flag_cmd_id":             0x02,
			"max_visited":             255,
			"unknown_type_decodes_as": string(MsgTypeCommand),
			"inline_hex_limit_bytes":  2048,
			"decode_failure_classes":  []string{"short-read", "unsupported-version"},
		},
		Types:    types,
		Vectors:  vs,
		Failures: fails,
	}
}

// appendVisitedCountOnly rewrites the trailing visited section as a count of 3
// with nothing behind it.
func appendVisitedCountOnly(t *testing.T, good []byte) []byte {
	t.Helper()
	// The base message has one visited entry: a 1-byte count then a 2-byte
	// length and one byte of name. Cut all of it and write a bare count.
	if len(good) < 4 {
		t.Fatal("the base message is too short to rewrite")
	}
	out := append([]byte(nil), good[:len(good)-4]...)
	return append(out, 3)
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestWireVectorsFileIsCurrent(t *testing.T) {
	enc, err := json.MarshalIndent(buildWireVectors(t), "", "  ")
	if err != nil {
		t.Fatalf("encoding the wire vectors: %v", err)
	}
	enc = append(enc, '\n')

	if *updateSignedVectors {
		if err := os.MkdirAll(filepath.Dir(wireVectorsPath), 0o755); err != nil {
			t.Fatalf("mkdir testdata: %v", err)
		}
		if err := os.WriteFile(wireVectorsPath, enc, 0o644); err != nil {
			t.Fatalf("writing the wire vectors: %v", err)
		}
		t.Logf("wrote %s (%d bytes)", wireVectorsPath, len(enc))
		return
	}

	have, err := os.ReadFile(wireVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v — regenerate with -update", wireVectorsPath, err)
	}
	if !bytes.Equal(have, enc) {
		t.Errorf("%s is stale: the Rust core would be built against a wire format this one no "+
			"longer writes. Regenerate with: go test ./pkg/protocol/ -run TestWireVectorsFileIsCurrent -update",
			wireVectorsPath)
	}
}

// TestWireVectorsAreSatisfiedByThisImplementation replays the committed file, so
// an emitter bug cannot become the contract.
func TestWireVectorsAreSatisfiedByThisImplementation(t *testing.T) {
	raw, err := os.ReadFile(wireVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v", wireVectorsPath, err)
	}
	var vf wireVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("parsing %s: %v", wireVectorsPath, err)
	}
	// THE EXPECTATION EXISTS ONCE PER ROW, and the message is generated from
	// the rows that drifted (review A-M7): this guard used to write every
	// count twice, in the condition and in the prose, so the two could
	// disagree -- and in six of twenty-three sites they did.
	if msg := vectorcount.Mismatch(wireVectorsPath, []vectorcount.Row{
		{What: "vectors", Got: len(vf.Vectors), Want: 6},
		{What: "decode_failures", Got: len(vf.Failures), Want: 5},
	}); msg != "" {
		t.Fatal(msg)
	}

	for _, ty := range vf.Types {
		if got := int(msgTypeToWire(MessageType(ty.Type))); got != ty.Byte {
			t.Errorf("type %q is byte %d here, the file says %d", ty.Type, got, ty.Byte)
		}
	}

	for _, v := range vf.Vectors {
		m := &Message{
			Type: MessageType(v.Type), ID: v.ID, CmdID: v.CmdID, Source: v.Source,
			Target: v.Target, Payload: v.Payload, Timestamp: v.Timestamp, TTL: v.TTL,
			Visited: v.Visited, Signature: v.Signature,
		}
		b, err := marshalBinary(m)
		if err != nil {
			t.Errorf("vector %q: marshalling: %v", v.Name, err)
			continue
		}
		if len(b) != v.WireLen || sha256Hex(b) != v.WireSHA256 {
			t.Errorf("vector %q: this implementation emits %d bytes (%s), the file says %d (%s)",
				v.Name, len(b), sha256Hex(b), v.WireLen, v.WireSHA256)
		}
		if v.WireHex != "" && hex.EncodeToString(b) != v.WireHex {
			t.Errorf("vector %q: bytes differ from the file's", v.Name)
		}
		back, err := unmarshalBinary(b)
		if err != nil {
			t.Errorf("vector %q: its own bytes do not decode: %v", v.Name, err)
			continue
		}
		if back.Payload != v.Payload || back.ID != v.ID || back.CmdID != v.CmdID ||
			back.Source != v.Source || back.Target != v.Target ||
			back.Timestamp != v.Timestamp || back.TTL != v.TTL ||
			back.Signature != v.Signature || string(back.Type) != v.Type {
			t.Errorf("vector %q: a round trip changed the message", v.Name)
		}
	}

	for _, f := range vf.Failures {
		b, err := hex.DecodeString(f.WireHex)
		if err != nil {
			t.Fatalf("failure %q: bad hex: %v", f.Name, err)
		}
		_, err = unmarshalBinary(b)
		if err == nil {
			t.Errorf("failure %q: the file says this fails with %q and it decoded", f.Name, f.Error)
			continue
		}
		if got := wireErrClass(err); got != f.Error {
			t.Errorf("failure %q: this implementation reports %q, the file says %q", f.Name, got, f.Error)
		}
	}
}

func wireErrClass(err error) string {
	m := err.Error()
	switch {
	case strings.Contains(m, "short read"):
		return "short-read"
	case strings.Contains(m, "unsupported version"):
		return "unsupported-version"
	default:
		return "unknown:" + m
	}
}

// The byte-identity guard for this file's Rust copy lives in ONE table now,
// docs/vectorcopies_test.go, together with the twenty-nine others and a check
// that the table names every vectors file the crate carries. Twenty-nine
// hand-written copies of this guard could not notice the thirtieth file, which
// is how persist-facts-vectors.json went unguarded.
