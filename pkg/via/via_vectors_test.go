package via

// Conformance vectors for the via forward protocol's header and status bytes.
//
// WHY THEY EXIST. A second implementation (the Rust core, `core-rs/`) is the
// FORWARDER for a Go peer's `--via` command: the Go peer opens a via stream to
// it and expects the header to be read exactly as this package writes it, and
// the status byte to mean exactly what this package means by it.
//
// The failure modes are both quiet. A header read with the fields in the wrong
// order, or with a length prefix of the wrong kind, makes the forwarder dial a
// target nobody asked for — a connection to whatever the bytes happened to
// spell. And a status byte that is written but means something else makes the
// initiator either hang waiting for payload that will never come, or treat a
// failed dial as a successful one and send its request into a closed stream.
//
// WHAT A PORT GETS WRONG HERE:
//
//   - The length prefixes are UVARINTs, not fixed-width integers. A target of
//     200 bytes is one prefix byte; 300 bytes is two. A port using a u16 works
//     for every short target and breaks on a long one.
//   - The hop COUNT is a uvarint too, and it sits between the target and the
//     hops. A port that wrote the hops as a length-prefixed blob would be
//     parsed as a count of enormous size.
//   - A dial failure writes status 0x01 FOLLOWED BY A REASON. The reason is
//     not length-prefixed and not optional-by-flag: it is simply the rest of
//     the stream, which is safe only because a failed dial carries no payload.
//     A port that read a fixed-size status and then waited for framed data
//     would hang.
//
// Regenerate with: go test ./pkg/via/ -run TestViaVectorsFileIsCurrent -update

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"flag"
	"internal/sync-mesh/pkg/vectorcount"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var updateViaVectors = flag.Bool("update", false, "rewrite testdata/via-vectors.json from this implementation")

const viaVectorsPath = "testdata/via-vectors.json"

type viaVectorFile struct {
	Note      string          `json:"note"`
	Constants map[string]any  `json:"constants"`
	Headers   []viaHeaderVec  `json:"headers"`
	Failures  []viaHeaderFail `json:"header_failures"`
	Statuses  []viaStatusVec  `json:"statuses"`
}

type viaHeaderVec struct {
	Name    string   `json:"name"`
	Target  string   `json:"target"`
	Hops    []string `json:"hops"`
	WireHex string   `json:"wire_hex"`
	Why     string   `json:"why"`
}

type viaHeaderFail struct {
	Name    string `json:"name"`
	WireHex string `json:"wire_hex"`
	Why     string `json:"why"`
}

type viaStatusVec struct {
	Name   string `json:"name"`
	Byte   int    `json:"byte"`
	Means  string `json:"means"`
	Reason string `json:"reason_follows"`
}

func buildViaVectors(t *testing.T) viaVectorFile {
	t.Helper()

	mk := func(name, target string, hops []string, why string) viaHeaderVec {
		var buf bytes.Buffer
		if err := writeHeader(&buf, target, hops); err != nil {
			t.Fatalf("writing the header for %q: %v", name, err)
		}
		return viaHeaderVec{
			Name: name, Target: target, Hops: hops,
			WireHex: hex.EncodeToString(buf.Bytes()), Why: why,
		}
	}

	longTarget := strings.Repeat("a", 300) + ":443"
	eight := []string{"h1", "h2", "h3", "h4", "h5", "h6", "h7", "h8"}

	headers := []viaHeaderVec{
		mk("exit-hop-no-hops", "10.0.0.9:445", nil,
			"the common case: an empty hop list means THIS peer is the exit and dials the target"),
		mk("one-hop", "10.0.0.9:445", []string{"12D3KooWRelayOne"},
			"one hop left: this peer forwards to it and replays the header with the hops that remain"),
		mk("chain-keeps-its-order", "10.0.0.9:22",
			[]string{"12D3KooWRelayOne", "12D3KooWRelayTwo", "12D3KooWRelayThree"},
			"hops are ORDERED and the order is the route; hops[0] is contacted next"),
		mk("hops-at-the-cap", "10.0.0.9:22", eight,
			"exactly maxHops, which must be accepted"),
		mk("target-over-255-bytes", longTarget, nil,
			"THE ONE THAT CATCHES A FIXED-WIDTH LENGTH: a 304-byte target needs a two-byte uvarint, and a port using one byte reads a target of 48 bytes and dials something else"),
		mk("empty-target", "", nil,
			"a zero-length target is encodable; the exit hop's dial is what refuses it, so a port must not reject it at the header"),
	}

	// Header failures, built by hand so each is one defect.
	var tooMany bytes.Buffer
	if err := writeHeader(&tooMany, "10.0.0.9:445", append(append([]string{}, eight...), "h9")); err != nil {
		t.Fatalf("writing the over-cap header: %v", err)
	}
	var tooLong bytes.Buffer
	// writeHeader refuses a target over the cap, so the bytes are built directly.
	over := strings.Repeat("b", maxTargetLen+1)
	tooLong.Write(appendStr(nil, over))
	tooLong.Write([]byte{0})

	fails := []viaHeaderFail{
		{"hops-one-over-the-cap", hex.EncodeToString(tooMany.Bytes()),
			"a count above maxHops is refused before any hop string is read, so a malformed or looping header cannot make a forwarder walk a long chain"},
		{"target-over-the-cap", hex.EncodeToString(tooLong.Bytes()),
			"a target longer than maxTargetLen is refused; the bound exists so a peer cannot make a forwarder allocate on its say-so"},
		{"empty", "", "an empty stream is not a header"},
		{"count-but-no-hops", hex.EncodeToString(append(appendStr(nil, "x:1"), 3)),
			"a count of 3 with no hop strings behind it: the count is trusted only as far as the bytes that follow"},
		{"truncated-target", hex.EncodeToString([]byte{10, 'a', 'b'}),
			"a target claiming ten bytes with two present"},
	}

	statuses := []viaStatusVec{
		{"ok", int(statusOK), "the exit dialled the target; everything after this byte is bridged payload", ""},
		{"dial-failed", int(statusDialFail),
			"the exit could not reach the target; the stream carries no payload, so a short reason follows and the stream closes",
			"the rest of the stream, unframed"},
	}

	return viaVectorFile{
		Note: "Conformance vectors for the via forward protocol (pkg/via). NORMATIVE: a forwarder is " +
			"correct when it reads every `headers` vector back to the same target and hops, refuses " +
			"every `header_failures` case, and uses the `statuses` bytes with the stated meaning. " +
			"HEADER LAYOUT: a uvarint-length-prefixed target string, then a UVARINT hop count, then " +
			"that many uvarint-length-prefixed hop ids. The prefixes are UVARINTS, not fixed-width " +
			"integers -- `target-over-255-bytes` is the vector that catches a port using one byte, " +
			"which would read a 304-byte target as 48 bytes and dial something nobody asked for. " +
			"AN EMPTY HOP LIST MEANS THIS PEER IS THE EXIT: it makes the real TCP connection. A " +
			"non-empty list means it forwards to hops[0] and replays the header with hops[1:]. " +
			"The hops are ORDERED and the order is the route. " +
			"STATUS: the exit writes one byte back toward the initiator before any payload -- 0 for " +
			"a successful dial, 1 for a failure, and after a 1 a short unframed reason may follow " +
			"because a failed dial carries no payload and nothing can misread it as data. An older " +
			"initiator that returns on any non-zero status simply ignores the trailer. " +
			"WHAT THIS FILE DOES NOT DEFINE: the stream protocol ID (PSK-derived, label `via`, " +
			"pinned by core-rs/testdata/keyderiv-vectors.json), the bridging itself (raw bytes, no " +
			"framing), the handshake timeout, and any per-peer authorisation -- there is none, and " +
			"that is a documented rest-gap of this package: the stream rides the PSK-protected, " +
			"libp2p-authenticated transport and mesh membership is the whole gate. " +
			"Regenerate with: go test ./pkg/via/ -run TestViaVectorsFileIsCurrent -update",
		Constants: map[string]any{
			"max_hops":               maxHops,
			"max_target_len":         maxTargetLen,
			"max_hop_len":            256,
			"status_ok":              int(statusOK),
			"status_dial_fail":       int(statusDialFail),
			"default_protocol_id":    DefaultProtocolID,
			"protocol_label":         "via",
			"handshake_timeout_secs": int(handshakeTimeout.Seconds()),
		},
		Headers:  headers,
		Failures: fails,
		Statuses: statuses,
	}
}

func TestViaVectorsFileIsCurrent(t *testing.T) {
	enc, err := json.MarshalIndent(buildViaVectors(t), "", "  ")
	if err != nil {
		t.Fatalf("encoding the via vectors: %v", err)
	}
	enc = append(enc, '\n')

	if *updateViaVectors {
		if err := os.MkdirAll(filepath.Dir(viaVectorsPath), 0o755); err != nil {
			t.Fatalf("mkdir testdata: %v", err)
		}
		if err := os.WriteFile(viaVectorsPath, enc, 0o644); err != nil {
			t.Fatalf("writing the via vectors: %v", err)
		}
		t.Logf("wrote %s (%d bytes)", viaVectorsPath, len(enc))
		return
	}

	have, err := os.ReadFile(viaVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v — regenerate with -update", viaVectorsPath, err)
	}
	if !bytes.Equal(have, enc) {
		t.Errorf("%s is stale: a forwarder would be built against a header this package no longer "+
			"writes. Regenerate with: go test ./pkg/via/ -run TestViaVectorsFileIsCurrent -update",
			viaVectorsPath)
	}
}

// TestViaVectorsAreSatisfiedByThisImplementation replays the committed file, so
// an emitter bug cannot become the contract.
func TestViaVectorsAreSatisfiedByThisImplementation(t *testing.T) {
	raw, err := os.ReadFile(viaVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v", viaVectorsPath, err)
	}
	var vf viaVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("parsing %s: %v", viaVectorsPath, err)
	}
	// THE EXPECTATION EXISTS ONCE PER ROW, and the message is generated from
	// the rows that drifted (review A-M7): this guard used to write every
	// count twice, in the condition and in the prose, so the two could
	// disagree -- and in six of twenty-three sites they did.
	if msg := vectorcount.Mismatch(viaVectorsPath, []vectorcount.Row{
		{What: "headers", Got: len(vf.Headers), Want: 6},
		{What: "header_failures", Got: len(vf.Failures), Want: 5},
	}); msg != "" {
		t.Fatal(msg)
	}

	for _, h := range vf.Headers {
		b, err := hex.DecodeString(h.WireHex)
		if err != nil {
			t.Fatalf("header %q: bad hex: %v", h.Name, err)
		}
		// Written the same way.
		var buf bytes.Buffer
		if err := writeHeader(&buf, h.Target, h.Hops); err != nil {
			t.Errorf("header %q: writing: %v", h.Name, err)
			continue
		}
		if !bytes.Equal(buf.Bytes(), b) {
			t.Errorf("header %q: this implementation writes %s, the file says %s",
				h.Name, hex.EncodeToString(buf.Bytes()), h.WireHex)
		}
		// And read back to the same fields.
		target, hops, err := readHeader(bufio.NewReader(bytes.NewReader(b)))
		if err != nil {
			t.Errorf("header %q: its own bytes do not read: %v", h.Name, err)
			continue
		}
		if target != h.Target {
			t.Errorf("header %q: target reads as %q, the file says %q", h.Name, target, h.Target)
		}
		if len(hops) != len(h.Hops) {
			t.Errorf("header %q: %d hops read, the file says %d", h.Name, len(hops), len(h.Hops))
			continue
		}
		for i := range hops {
			if hops[i] != h.Hops[i] {
				t.Errorf("header %q: hop %d is %q, the file says %q — the ORDER is the route",
					h.Name, i, hops[i], h.Hops[i])
			}
		}
	}

	for _, f := range vf.Failures {
		b, err := hex.DecodeString(f.WireHex)
		if err != nil {
			t.Fatalf("failure %q: bad hex: %v", f.Name, err)
		}
		if _, _, err := readHeader(bufio.NewReader(bytes.NewReader(b))); err == nil {
			t.Errorf("failure %q: the file says this is refused and it read", f.Name)
		}
	}

	for _, s := range vf.Statuses {
		switch s.Name {
		case "ok":
			if byte(s.Byte) != statusOK {
				t.Errorf("status ok is %d here, the file says %d", statusOK, s.Byte)
			}
		case "dial-failed":
			if byte(s.Byte) != statusDialFail {
				t.Errorf("status dial-failed is %d here, the file says %d", statusDialFail, s.Byte)
			}
		default:
			t.Errorf("the file carries a status %q this test does not know", s.Name)
		}
	}
}

// The byte-identity guard for this file's Rust copy lives in ONE table now,
// docs/vectorcopies_test.go, together with the twenty-nine others and a check
// that the table names every vectors file the crate carries. Twenty-nine
// hand-written copies of this guard could not notice the thirtieth file, which
// is how persist-facts-vectors.json went unguarded.
