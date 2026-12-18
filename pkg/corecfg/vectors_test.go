package corecfg

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The conformance vectors for the core-configuration blob.
//
// WHY THEY EXIST BEFORE THE SECOND IMPLEMENTATION DOES. A Rust core will read
// this format, and it will be written by someone who has this file and not this
// conversation. pkg/capmod/testdata/vectors.json already plays that role for
// the capability-module protocol, and the thing that made it work is that the
// Go side emits the vectors and both sides are checked against the FILE rather
// than against each other.
//
// Regenerate with: go test ./pkg/corecfg/ -run TestVectorsFileAreCurrent -update

var updateVectors = flag.Bool("update", false, "rewrite testdata/vectors.json from this implementation")

// The Rust core reads a COPY of this file as core-rs/testdata/corecfg-vectors.json,
// because a crate cannot reach outside its own directory when it is packaged.
// The byte-identity guard for that copy lives in ONE table,
// docs/vectorcopies_test.go, together with the twenty-nine others and a check
// that the table names every vectors file the crate carries — twenty-nine
// hand-written copies of that guard could not notice the thirtieth file, which
// is how persist-facts-vectors.json went unguarded.
const vectorsPath = "testdata/vectors.json"

type vectorFile struct {
	Note       string            `json:"note"`
	Constants  map[string]any    `json:"constants"`
	Layout     []layoutField     `json:"layout"`
	RoundTrips []roundTripVector `json:"round_trips"`
	// Survivals are images a correct reader must still READ. They exist because
	// the rejections alone let a wrong implementation pass: a reader that
	// treated any digest mismatch as fatal, or that read a fixed offset from
	// EOF, would reject every vector it is supposed to reject AND these, and
	// the file would have said nothing.
	Survivals  []survivalVector `json:"survivals"`
	Rejections []rejectVector   `json:"rejections"`
}

type survivalVector struct {
	Name        string `json:"name"`
	Hex         string `json:"hex"`
	WantProfile string `json:"want_profile"`
	Why         string `json:"why"`
}

type layoutField struct {
	Field string `json:"field"`
	Bytes string `json:"bytes"`
	Notes string `json:"notes"`
}

type roundTripVector struct {
	Name        string `json:"name"`
	ImageHex    string `json:"image_hex"`
	BlobJSON    string `json:"blob_json"`
	DigestHex   string `json:"digest_hex"`
	AppendedHex string `json:"appended_hex"`
}

type rejectVector struct {
	Name  string `json:"name"`
	Hex   string `json:"hex"`
	Error string `json:"error"`
	Why   string `json:"why"`
}

func buildVectors(t *testing.T) vectorFile {
	t.Helper()

	img := []byte{0x4d, 0x5a, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00, 0xde, 0xad, 0xbe, 0xef}

	minimal := Config{PublicKeyB64: "QZjjJ6jUWDYurYUu3w1zfYgSDqFrAAnVZcMNXDa2gxo="}
	full := validConfig()

	rt := func(name string, c Config) roundTripVector {
		blob, err := json.Marshal(c)
		if err != nil {
			t.Fatalf("marshal %s: %v", name, err)
		}
		sum := sha256.Sum256(blob)
		out, err := Append(img, c)
		if err != nil {
			t.Fatalf("Append %s: %v", name, err)
		}
		return roundTripVector{
			Name:        name,
			ImageHex:    hex.EncodeToString(img),
			BlobJSON:    string(blob),
			DigestHex:   hex.EncodeToString(sum[:digestLen]),
			AppendedHex: hex.EncodeToString(out),
		}
	}

	// Rejections, each built by hand so the bytes are the vector.
	trailer := func(blob []byte, n uint32, digest []byte) []byte {
		out := append(append([]byte{}, img...), blob...)
		out = append(out, digest...)
		out = append(out, []byte(Magic)...)
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], n)
		return append(out, l[:]...)
	}
	good, _ := json.Marshal(minimal)
	goodSum := sha256.Sum256(good)

	tampered := append([]byte{}, good...)
	tampered[2] ^= 0x01

	noKey, _ := json.Marshal(Config{Profile: "minimal"})
	noKeySum := sha256.Sum256(noKey)

	badJSON := []byte(`{"profile": not json`)
	badJSONSum := sha256.Sum256(badJSON)

	// A real blob with a BOGUS trailer appended after it: the shape a
	// coincidental magic in appended bytes has, and the one case that
	// distinguishes "skip a failed digest" from "fail on it".
	withJunkAfter, err := Append(img, full)
	if err != nil {
		t.Fatalf("Append for the survival vector: %v", err)
	}
	junk := []byte("not a configuration at all")
	withJunkAfter = append(withJunkAfter, junk...)
	withJunkAfter = append(withJunkAfter, make([]byte, digestLen)...) // deliberately not sha256(junk)
	withJunkAfter = append(withJunkAfter, []byte(Magic)...)
	var jl [4]byte
	binary.BigEndian.PutUint32(jl[:], uint32(len(junk)))
	withJunkAfter = append(withJunkAfter, jl[:]...)

	// A length larger than the whole file but UNDER max_config: the range no
	// other vector covers, and the one a reader that checks only one of the two
	// bounds would slice out of range on.
	midLen, _ := Append(img, minimal)
	binary.BigEndian.PutUint32(midLen[len(midLen)-4:], uint32(len(midLen)+4096))

	// An oversized blob that is otherwise PERFECT: correct digest, valid JSON, a
	// real operator key, exactly max_config+1 bytes. Only the max_config bound
	// can refuse it. The earlier form of this vector declared a large length in
	// a small image, which the "length reaches before the start of the file"
	// bound refused first, so a reader with no max_config check passed it.
	//
	// The image has to be larger than max_config: any declared length that the
	// file-size bound lets through is at most the bytes actually present, so
	// isolating a bound of 65536 needs at least that many bytes of file. There
	// is no smaller construction, and the cost is ~131 KB of hex in this file.
	// The padding is a real field, so the blob is valid JSON, not JSON plus
	// filler.
	overMaxCfg := minimal
	overMaxCfg.ModuleTableB64 = "A"
	overMaxBlob, _ := json.Marshal(overMaxCfg)
	overMaxCfg.ModuleTableB64 = strings.Repeat("A", 1+MaxConfig+1-len(overMaxBlob))
	overMaxBlob, _ = json.Marshal(overMaxCfg)
	if len(overMaxBlob) != MaxConfig+1 {
		t.Fatalf("the over-max blob is %d bytes, want exactly %d", len(overMaxBlob), MaxConfig+1)
	}
	overMaxSum := sha256.Sum256(overMaxBlob)

	badKeyLen, _ := json.Marshal(Config{Profile: "minimal", PublicKeyB64: "AAAA"})
	badKeyLenSum := sha256.Sum256(badKeyLen)
	badKeyB64, _ := json.Marshal(Config{Profile: "minimal", PublicKeyB64: "not base64 at all!!"})
	badKeyB64Sum := sha256.Sum256(badKeyB64)

	return vectorFile{
		Note: "Conformance vectors for the core-configuration blob (pkg/corecfg). NORMATIVE: an " +
			"implementation is correct when it reproduces every vector here, not when it resembles " +
			"the Go source. All *_hex fields are lowercase hex. blob_json is the exact text the Go " +
			"reference emits; a consumer must accept any equivalent JSON (key order, whitespace, " +
			"\\u escapes), and a producer need only emit JSON that decodes to the same value. " +
			"The ERROR NAMES in rejections are local to Go: a second implementation must reproduce " +
			"the CLASSIFICATION (no-config / malformed / incomplete), not these strings. The key in " +
			"these vectors is a published test key: no real build may trust it. " +
			"Regenerate (Go only) with: go test ./pkg/corecfg/ -run TestVectorsFileAreCurrent -update",
		Constants: map[string]any{
			"magic":           Magic,
			"magic_hex":       hex.EncodeToString([]byte(Magic)),
			"max_config":      MaxConfig,
			"digest_bytes":    digestLen,
			"digest_alg":      "sha256, truncated to the first digest_bytes",
			"trailer_bytes":   trailerLen,
			"scan_window":     scanWindow,
			"length_encoding": "uint32 big-endian, the blob length in bytes, excluding the trailer",
			"required_fields": []string{"public_key_b64"},
		},
		Layout: []layoutField{
			{"image", "n", "the core executable, kept as an exact prefix"},
			{"blob", "len", "UTF-8 JSON, at most max_config bytes"},
			{"digest", "16", "sha256(blob) truncated to 16 bytes. Detects corruption and truncation. NOT a signature: the operator key that would verify one is a field INSIDE the blob, so anyone who can rewrite the blob can re-sign it. Image authenticity is the image's business (pkg/morph signs whole images)."},
			{"magic", "9", "the ASCII bytes of magic"},
			{"length", "4", "uint32 big-endian len(blob)"},
		},
		RoundTrips: []roundTripVector{
			rt("minimal_only_the_required_field", minimal),
			rt("every_field_populated", full),
		},
		Survivals: []survivalVector{
			{"bogus_trailer_after_the_real_blob", hex.EncodeToString(withJunkAfter), full.Profile,
				"a 9-byte magic and a plausible length occurring in bytes appended AFTER the real " +
					"blob. The reader scans backwards, reaches this one first, finds its digest does " +
					"not match its blob, and must SKIP it and keep scanning. A reader that treats a " +
					"digest mismatch as fatal refuses a correctly configured image; a reader that " +
					"reads a fixed offset from EOF reads this garbage. Both pass every rejection " +
					"vector, which is why this one exists."},
		},
		Rejections: []rejectVector{
			{"no_trailer_at_all", hex.EncodeToString(img), "ErrNoConfig",
				"an unconfigured image. Distinct from malformed because the operator action differs: configure it, rather than fetch it again."},
			{"tampered_blob", hex.EncodeToString(trailer(tampered, uint32(len(tampered)), goodSum[:digestLen])), "ErrMalformedConfig",
				"one flipped bit inside the blob; the digest no longer matches."},
			{"length_past_the_start_of_the_file", hex.EncodeToString(trailer(good, 1<<20, goodSum[:digestLen])), "ErrMalformedConfig",
				"a declared length larger than the file. The length is untrusted input and must be checked before anything is read."},
			{"length_over_max_config", hex.EncodeToString(trailer(overMaxBlob, uint32(len(overMaxBlob)), overMaxSum[:digestLen])), "ErrMalformedConfig",
				"a blob of exactly max_config+1 bytes that is otherwise perfect: the whole blob is " +
					"present in the file, its digest matches, its JSON is valid and its operator key " +
					"is real. ONLY the max_config bound refuses it; a reader without that bound " +
					"accepts it. Refused before it can become an unbounded unmarshal."},
			{"empty_operator_key", hex.EncodeToString(trailer(noKey, uint32(len(noKey)), noKeySum[:digestLen])), "ErrIncompleteConfig",
				"the blob parses but carries no operator public key. Fatal: signing verifies NOTHING without one, so the core would accept any command from anyone."},
			{"length_between_the_file_size_and_max_config", hex.EncodeToString(midLen), "ErrMalformedConfig",
				"a declared length larger than the whole file but under max_config. A reader that " +
					"bounds the length ONLY against max_config reads out of range here, and a reader " +
					"that bounds it only against the file passes the other length vector. Both bounds " +
					"are required."},
			{"operator_key_wrong_length", hex.EncodeToString(trailer(badKeyLen, uint32(len(badKeyLen)), badKeyLenSum[:digestLen])), "ErrIncompleteConfig",
				"the key decodes as base64 but to 3 bytes, not the 32 an Ed25519 public key has. " +
					"Non-empty is not the bar: a short or truncated key verifies exactly as much as " +
					"an empty one, which is nothing."},
			{"operator_key_not_base64", hex.EncodeToString(trailer(badKeyB64, uint32(len(badKeyB64)), badKeyB64Sum[:digestLen])), "ErrIncompleteConfig",
				"the key is present and not base64 at all."},
			{"digest_valid_but_json_broken", hex.EncodeToString(trailer(badJSON, uint32(len(badJSON)), badJSONSum[:digestLen])), "ErrMalformedConfig",
				"at this point it IS the real blob and something is wrong with it, so it is malformed rather than skipped."},
		},
	}
}

func TestVectorsFileAreCurrent(t *testing.T) {
	want := buildVectors(t)
	enc, err := json.MarshalIndent(want, "", "  ")
	if err != nil {
		t.Fatalf("encoding the vectors: %v", err)
	}
	enc = append(enc, '\n')

	if *updateVectors {
		if err := os.MkdirAll(filepath.Dir(vectorsPath), 0o755); err != nil {
			t.Fatalf("mkdir testdata: %v", err)
		}
		if err := os.WriteFile(vectorsPath, enc, 0o644); err != nil {
			t.Fatalf("writing the vectors: %v", err)
		}
		t.Logf("wrote %s (%d bytes)", vectorsPath, len(enc))
		return
	}

	have, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v — regenerate with -update", vectorsPath, err)
	}
	if !bytes.Equal(have, enc) {
		t.Errorf("%s is stale: it no longer matches what this implementation emits, so a second-"+
			"language implementation would be built against a format this one no longer speaks. "+
			"Regenerate with: go test ./pkg/corecfg/ -run TestVectorsFileAreCurrent -update",
			vectorsPath)
	}
}

// TestVectorsAreSatisfiedByThisImplementation reads the file back and replays
// it, so the vectors are checked against Parse rather than only against the
// emitter that wrote them. Without this, a bug in the emitter would be pinned
// as the contract.
func TestVectorsAreSatisfiedByThisImplementation(t *testing.T) {
	raw, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v", vectorsPath, err)
	}
	var vf vectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("parsing %s: %v", vectorsPath, err)
	}
	if len(vf.RoundTrips) == 0 || len(vf.Rejections) == 0 || len(vf.Survivals) == 0 {
		t.Fatal("the vectors file is missing round trips, rejections or survivals; the replay below " +
			"would be vacuous, and the survivals are what stop a too-strict reader from passing")
	}

	for _, v := range vf.RoundTrips {
		img, err := hex.DecodeString(v.AppendedHex)
		if err != nil {
			t.Fatalf("%s: bad appended_hex: %v", v.Name, err)
		}
		got, err := Parse(img)
		if err != nil {
			t.Errorf("%s: Parse on the vector's own bytes failed: %v", v.Name, err)
			continue
		}
		var want Config
		if err := json.Unmarshal([]byte(v.BlobJSON), &want); err != nil {
			t.Fatalf("%s: bad blob_json: %v", v.Name, err)
		}
		if got != want {
			t.Errorf("%s: Parse gave %+v, the vector's blob_json decodes to %+v", v.Name, got, want)
		}
	}

	for _, v := range vf.Survivals {
		img, err := hex.DecodeString(v.Hex)
		if err != nil {
			t.Fatalf("%s: bad hex: %v", v.Name, err)
		}
		got, err := Parse(img)
		if err != nil {
			t.Errorf("%s: Parse REJECTED an image the vectors say must be read: %v\n  %s",
				v.Name, err, v.Why)
			continue
		}
		if got.Profile != v.WantProfile {
			t.Errorf("%s: Profile = %q, want %q", v.Name, got.Profile, v.WantProfile)
		}
	}

	for _, v := range vf.Rejections {
		img, err := hex.DecodeString(v.Hex)
		if err != nil {
			t.Fatalf("%s: bad hex: %v", v.Name, err)
		}
		_, err = Parse(img)
		if err == nil {
			t.Errorf("%s: Parse accepted bytes the vectors mark as %s", v.Name, v.Error)
			continue
		}
		if got := errName(err); got != v.Error {
			t.Errorf("%s: Parse returned %s, the vectors say %s", v.Name, got, v.Error)
		}
	}
}

func errName(err error) string {
	switch {
	case errors.Is(err, ErrNoConfig):
		return "ErrNoConfig"
	case errors.Is(err, ErrMalformedConfig):
		return "ErrMalformedConfig"
	case errors.Is(err, ErrIncompleteConfig):
		return "ErrIncompleteConfig"
	}
	return "unclassified: " + err.Error()
}

// TestOverMaxVectorIsolatesTheMaxConfigBound pins what the vector is FOR. The
// replay above only shows the vector is refused; this shows that nothing but the
// max_config bound can be the reason, so regenerating the file with a smaller
// image (which would look identical in the replay) cannot quietly un-isolate it.
func TestOverMaxVectorIsolatesTheMaxConfigBound(t *testing.T) {
	raw, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v", vectorsPath, err)
	}
	var vf vectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("parsing %s: %v", vectorsPath, err)
	}
	for _, v := range vf.Rejections {
		if v.Name != "length_over_max_config" {
			continue
		}
		img, err := hex.DecodeString(v.Hex)
		if err != nil {
			t.Fatalf("bad hex: %v", err)
		}
		n := int(binary.BigEndian.Uint32(img[len(img)-4:]))
		if n != MaxConfig+1 {
			t.Fatalf("declared length is %d, want %d", n, MaxConfig+1)
		}
		end := len(img) - trailerLen
		if end-n < 0 {
			t.Fatalf("the file holds %d bytes before the trailer, fewer than the declared %d: the "+
				"file-size bound refuses this vector first, so a reader with no max_config check "+
				"passes it", end, n)
		}
		blob := img[end-n : end]
		sum := sha256.Sum256(blob)
		if !bytes.Equal(sum[:digestLen], img[end:end+digestLen]) {
			t.Error("the digest does not match the declared blob: a reader with no max_config " +
				"check would skip it for that reason instead")
		}
		var c Config
		if err := json.Unmarshal(blob, &c); err != nil {
			t.Fatalf("the blob is not valid JSON (%v): a reader with no max_config check would call it malformed anyway", err)
		}
		if err := c.validate(); err != nil {
			t.Fatalf("the blob fails validation (%v): a reader with no max_config check would refuse it anyway", err)
		}
		return
	}
	t.Fatal("no length_over_max_config rejection in the vectors file")
}
