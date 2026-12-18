package morph

// Conformance vectors for runtime binary morphing (Module I): the signature and
// shape checks a running implant applies to a replacement image, and the one
// operator-facing line it produces.
//
// WHY THIS ONE IS DANGEROUS TO GET WRONG, which is why it has vectors at all.
// Every other command answers a question; this one REPLACES THE RUNNING BINARY
// and re-executes. A port whose signature check is subtly weaker does not return
// a wrong string — it executes bytes an operator did not send. So the ordering
// matters as much as the rules:
//
//   - THE SIGNATURE IS CHECKED FIRST and the executable shape second. Unsigned
//     bytes are never inspected, and an operator whose signature is wrong is
//     told THAT rather than something about the file's contents.
//   - An EMPTY payload is refused before either, so a zero-byte file cannot
//     reach the signature check and produce a verdict about nothing.
//   - The signature covers the RAW BINARY BYTES, with no prefix, no domain
//     separator and no hashing by the caller — Ed25519 over the file. A port
//     that signed a digest instead would verify nothing and refuse everything,
//     which looks like a key problem.
//   - The signature is base64 with the STANDARD alphabet and padding.
//
// WHAT THE SHAPE CHECK IS FOR: it refuses to exec a shell script or a tarball
// that happens to be signed. Five magic families are accepted and `script`,
// `tiny` and `garbage` are the rows that keep a port from accepting anything
// non-empty.
//
// Regenerate with: go test ./pkg/morph/ -run TestMorphVectorsFileIsCurrent -update-morph

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"testing"

	"internal/sync-mesh/pkg/signing"
	"internal/sync-mesh/pkg/vectorcount"
)

var updateMorphVectors = flag.Bool("update-morph", false,
	"rewrite pkg/morph/testdata/morph-vectors.json from this implementation")

const morphVectorsPath = "testdata/morph-vectors.json"
const morphVectorsRustCopy = "../../core-rs/testdata/morph-vectors.json"

// morphSeed fixes the operator keypair so the signatures in the file are stable.
// A PRIVATE key in a test file is fine and a private key in a build is not:
// this one signs nothing but these vectors.
var morphSeed = bytes.Repeat([]byte{0x4d}, ed25519.SeedSize)

type morphVectorFile struct {
	Note      string           `json:"note"`
	Constants map[string]any   `json:"constants"`
	Magic     []magicVec       `json:"magic"`
	Digests   []digestVec      `json:"digests"`
	Prepare   []prepareVec     `json:"prepare"`
	Lines     []lineVec        `json:"lines"`
	Install   []installStepVec `json:"install_steps"`
}

type magicVec struct {
	Name  string `json:"name"`
	Hex   string `json:"hex"`
	IsExe bool   `json:"is_executable"`
	Why   string `json:"why"`
}

type digestVec struct {
	Name   string `json:"name"`
	Hex    string `json:"hex"`
	Digest string `json:"sha256"`
	Why    string `json:"why"`
}

type prepareVec struct {
	Name string `json:"name"`
	// PayloadHex is the candidate binary. SignatureB64 is over those exact bytes.
	PayloadHex   string `json:"payload_hex"`
	SignatureB64 string `json:"signature_b64"`
	// Error is "" when Prepare accepts the payload.
	Error string `json:"error"`
	Why   string `json:"why"`
}

type lineVec struct {
	Name   string `json:"name"`
	Path   string `json:"path"`
	Size   int    `json:"size"`
	Digest string `json:"digest"`
	Text   string `json:"text"`
	Why    string `json:"why"`
}

// installStepVec records the rename dance as an ordered list, because the ORDER
// is what makes it work on a file that is currently executing.
type installStepVec struct {
	Step string `json:"step"`
	What string `json:"what"`
}

func buildMorphVectors(t *testing.T) morphVectorFile {
	t.Helper()

	priv := ed25519.NewKeyFromSeed(morphSeed)
	pub := priv.Public().(ed25519.PublicKey)
	pubB64 := base64.StdEncoding.EncodeToString(pub)
	// Process-global and not undoable, which is why these vectors live in
	// pkg/morph's own test binary rather than pkg/command's: adding a trust
	// anchor there would change what every other test in that package sees.
	if err := signing.AddOperatorKey(pubB64); err != nil {
		t.Fatalf("registering the vectors' operator key: %v", err)
	}

	elf := append([]byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0}, bytes.Repeat([]byte{0x90}, 56)...)
	script := []byte("#!/bin/sh\necho hello\n")
	sign := func(b []byte) string {
		return base64.StdEncoding.EncodeToString(ed25519.Sign(priv, b))
	}

	magics := []magicVec{
		{"elf", hex.EncodeToString([]byte{0x7f, 'E', 'L', 'F', 2, 1}), true,
			"Linux, and the one this core actually ships as"},
		{"pe", hex.EncodeToString([]byte{'M', 'Z', 0x90, 0x00}), true,
			"Windows; only the two-byte MZ is checked, so a DOS stub counts"},
		{"macho-be-ce", hex.EncodeToString([]byte{0xFE, 0xED, 0xFA, 0xCE}), true,
			"Mach-O, big-endian, 32-bit"},
		{"macho-be-cf", hex.EncodeToString([]byte{0xFE, 0xED, 0xFA, 0xCF}), true,
			"Mach-O, big-endian, 64-bit — the last byte differs and BOTH are accepted"},
		{"macho-le-ce", hex.EncodeToString([]byte{0xCE, 0xFA, 0xED, 0xFE}), true,
			"Mach-O, little-endian, 32-bit"},
		{"macho-le-cf", hex.EncodeToString([]byte{0xCF, 0xFA, 0xED, 0xFE}), true,
			"Mach-O, little-endian, 64-bit — what a mac build is"},
		{"macho-fat", hex.EncodeToString([]byte{0xCA, 0xFE, 0xBA, 0xBE}), true,
			"a universal binary"},
		{"script", hex.EncodeToString(script), false,
			"A SIGNED SHELL SCRIPT IS STILL REFUSED. The shape check is what keeps a valid " +
				"signature from being permission to exec arbitrary bytes"},
		{"tiny", hex.EncodeToString([]byte{0x7f}), false,
			"shorter than four bytes: no magic can be read, so nothing is accepted"},
		{"three-bytes-of-elf", hex.EncodeToString([]byte{0x7f, 'E', 'L'}), false,
			"one byte short of ELF. A port that compared only what it had would accept this"},
		{"garbage", hex.EncodeToString([]byte{0x00, 0x01, 0x02, 0x03}), false,
			"four bytes that are no magic"},
		{"empty", "", false,
			"and nothing at all"},
	}
	for _, m := range magics {
		b, err := hex.DecodeString(m.Hex)
		if err != nil {
			t.Fatalf("%s: bad hex: %v", m.Name, err)
		}
		if got := looksExecutable(b); got != m.IsExe {
			t.Fatalf("magic/%s: looksExecutable = %v, the vector says %v", m.Name, got, m.IsExe)
		}
	}

	digests := []digestVec{
		{"empty", "", Digest(nil),
			"the SHA-256 of nothing, which is a well-known constant and catches a port that " +
				"special-cased an empty input"},
		{"one-byte", "00", Digest([]byte{0}), "a single zero byte"},
		{"elf-stub", hex.EncodeToString(elf), Digest(elf),
			"the payload the prepare vectors use, so its digest can be cross-checked"},
	}

	prepares := []prepareVec{
		{
			Name:       "signed-elf-is-accepted",
			PayloadHex: hex.EncodeToString(elf), SignatureB64: sign(elf),
			Why: "the only accepting case: a valid signature over a plausible executable",
		},
		{
			Name:       "empty-payload",
			PayloadHex: "", SignatureB64: sign(nil),
			Error: ErrEmpty.Error(),
			Why: "REFUSED BEFORE THE SIGNATURE, even though this signature is valid over the " +
				"empty message. A zero-byte file must not reach the signature check and " +
				"produce a verdict about nothing",
		},
		{
			Name:       "wrong-signature",
			PayloadHex: hex.EncodeToString(elf), SignatureB64: sign(script),
			Error: ErrBadSignature.Error(),
			Why:   "a valid signature over DIFFERENT bytes: the payload is what is signed",
		},
		{
			Name:       "signature-not-base64",
			PayloadHex: hex.EncodeToString(elf), SignatureB64: "not!base64",
			Error: ErrBadSignature.Error(),
			Why: "an undecodable signature is the SAME error as a wrong one. A port that " +
				"distinguished them would tell a prober which half failed",
		},
		{
			Name:       "signature-empty",
			PayloadHex: hex.EncodeToString(elf), SignatureB64: "",
			Error: ErrBadSignature.Error(),
			Why:   "and so is no signature at all",
		},
		{
			Name:       "unsigned-script",
			PayloadHex: hex.EncodeToString(script), SignatureB64: "",
			Error: ErrBadSignature.Error(),
			Why: "THE ORDERING VECTOR. This payload fails BOTH checks, and the answer is the " +
				"signature's — so a port that looked at the file's shape first would " +
				"report on bytes nobody authenticated",
		},
		{
			Name:       "signed-script",
			PayloadHex: hex.EncodeToString(script), SignatureB64: sign(script),
			Error: ErrNotExecutable.Error(),
			Why: "and with the signature valid, the shape check speaks: a signature is not " +
				"permission to exec anything",
		},
		{
			Name:       "signed-three-bytes",
			PayloadHex: "7f454c", SignatureB64: sign([]byte{0x7f, 0x45, 0x4c}),
			Error: ErrNotExecutable.Error(),
			Why:   "signed, non-empty, and too short to carry a magic",
		},
	}
	for i, p := range prepares {
		payload, err := hex.DecodeString(p.PayloadHex)
		if err != nil {
			t.Fatalf("%s: bad payload hex: %v", p.Name, err)
		}
		got := Prepare(payload, p.SignatureB64)
		if p.Error == "" {
			if got != nil {
				t.Fatalf("prepare/%s: the vector accepts and Prepare said %v", p.Name, got)
			}
			continue
		}
		if got == nil {
			t.Fatalf("prepare/%s: the vector expects %q and Prepare accepted it", p.Name, p.Error)
		}
		if got.Error() != p.Error {
			t.Fatalf("prepare/%s: Prepare said %q, the vector says %q", p.Name, got, p.Error)
		}
		_ = i
	}

	lines := []lineVec{
		{
			Name: "verify-dry-run", Path: "/tmp/variant", Size: len(elf), Digest: Digest(elf),
			Text: VerifiedLine("/tmp/variant", len(elf), Digest(elf)),
			Why: "the ONE line `morph verify` produces. It carries an em dash and two commas " +
				"and an operator greps it, so it is compared whole",
		},
		{
			Name: "swap-notice", Path: "", Size: len(elf), Digest: Digest(elf),
			Text: SwapNotice(len(elf), Digest(elf)),
			Why: "emitted out of band immediately before the re-exec, because the process " +
				"image is replaced and the ordinary reply never fires. With no progress sink " +
				"it goes nowhere and the operator sees the implant reconnect — the " +
				"reference's behaviour, not a gap in it",
		},
	}

	steps := []installStepVec{
		{"1-stage", "write the new bytes to a sibling temp file `.<base>.new` in the executable's own directory, mode 0755 — the same directory means the same filesystem, so the rename below cannot fail across devices"},
		{"2-move-aside", "rename the live executable to `<exe>.old`, which unlinks the directory entry while the running text stays mapped by inode — this is what makes the swap possible on a file that is executing"},
		{"3-install", "rename the staged file into the executable's path"},
		{"4-cleanup", "best-effort remove `<exe>.old`, and chmod the new image 0755"},
		{"5-exec", "re-exec the executable path with the ORIGINAL argv and environment, so an argv disguise and the operator's flags survive the morph"},
		{"rollback", "if step 3 fails, rename `<exe>.old` back into place and remove the staged file, so the implant keeps running the old image rather than none"},
	}

	return morphVectorFile{
		Note: "Conformance vectors for runtime binary morphing (pkg/morph): the checks a running " +
			"implant applies to a replacement image, and the lines it produces. " +
			"NORMATIVE: an implementation is correct when it reproduces every `magic` verdict, " +
			"every `sha256`, every `prepare` outcome and error string, and both `lines` texts " +
			"byte for byte. " +
			"THIS IS THE COMMAND THAT EXECUTES BYTES, so the ORDER is part of the contract: an " +
			"EMPTY payload is refused first, then the SIGNATURE, and the executable SHAPE last. " +
			"`unsigned-script` fails both the signature and the shape check and the answer is " +
			"the signature's — a port that inspected the file first would report on bytes " +
			"nobody authenticated. `empty-payload` carries a VALID signature over the empty " +
			"message and is still refused, so a zero-byte file cannot produce a verdict about " +
			"nothing. " +
			"THE SIGNATURE COVERS THE RAW FILE BYTES: Ed25519 directly over the payload, no " +
			"prefix, no domain separator, no hashing by the caller, base64 with the standard " +
			"alphabet and padding. A port that signed a digest instead verifies nothing and " +
			"refuses everything, which looks like a key problem rather than a port bug. " +
			"AN UNDECODABLE SIGNATURE IS THE SAME ERROR AS A WRONG ONE, deliberately: " +
			"distinguishing them tells a prober which half failed. " +
			"THE SHAPE CHECK IS NOT A FORMALITY — it is what keeps a valid signature from being " +
			"permission to exec arbitrary bytes. Five magic families are accepted; `script`, " +
			"`tiny`, `three-bytes-of-elf` and `garbage` are the rows that keep a port from " +
			"accepting anything non-empty. Only the first four bytes are read, so the check is " +
			"a plausibility filter and not a validator: a truncated ELF passes it and fails at " +
			"exec. " +
			"`install_steps` records the rename dance in order, because the order is what makes " +
			"it work on a file that is currently executing, and the rollback is what keeps a " +
			"failed install from leaving the host with no implant. " +
			"WHAT THIS FILE DOES NOT DEFINE: the operator-side signing tool; the number of " +
			"trusted keys (Go tries every baked key and accepts any match, so a variant signed " +
			"by a second operator is accepted there and an implementation with one key is " +
			"stricter); the exec mechanism, which has no portable form — the reference uses " +
			"unix syscall.Exec and refuses outright on Windows (ErrUnsupported); and what the " +
			"implant's identity does across a morph. " +
			"Regenerate with: go test ./pkg/morph/ -run TestMorphVectorsFileIsCurrent -update-morph",
		Constants: map[string]any{
			"operator_public_key_b64": pubB64,
			"signature_encoding":      "base64 standard, padded",
			"signed_bytes":            "the raw payload, with no prefix or hashing by the caller",
			"magic_bytes_read":        4,
			"err_empty":               ErrEmpty.Error(),
			"err_bad_signature":       ErrBadSignature.Error(),
			"err_not_executable":      ErrNotExecutable.Error(),
			"err_unsupported":         ErrUnsupported.Error(),
			"check_order":             []string{"empty", "signature", "executable-shape"},
			"usage":                   "usage: morph [verify] <path> <signature-b64>",
			"read_error_prefix":       "read variant: ",
			"rejected_error_prefix":   "morph rejected: ",
			"staged_file_template":    ".<base>.new",
			"aside_file_template":     "<exe>.old",
			"installed_mode":          "0755",
		},
		Magic:   magics,
		Digests: digests,
		Prepare: prepares,
		Lines:   lines,
		Install: steps,
	}
}

func TestMorphVectorsFileIsCurrent(t *testing.T) {
	enc, err := json.MarshalIndent(buildMorphVectors(t), "", "  ")
	if err != nil {
		t.Fatalf("encoding the morph vectors: %v", err)
	}
	enc = append(enc, '\n')

	if *updateMorphVectors {
		if err := os.MkdirAll(filepath.Dir(morphVectorsPath), 0o755); err != nil {
			t.Fatalf("mkdir testdata: %v", err)
		}
		if err := os.WriteFile(morphVectorsPath, enc, 0o644); err != nil {
			t.Fatalf("writing the morph vectors: %v", err)
		}
		t.Logf("wrote %s (%d bytes); now: cp %s %s",
			morphVectorsPath, len(enc), morphVectorsPath, morphVectorsRustCopy)
		return
	}

	have, err := os.ReadFile(morphVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v — regenerate with -update-morph", morphVectorsPath, err)
	}
	if !bytes.Equal(have, enc) {
		t.Errorf("%s is stale. Regenerate with: go test ./pkg/morph/ -run TestMorphVectorsFileIsCurrent -update-morph",
			morphVectorsPath)
	}
}

// TestMorphVectorsAreSatisfiedByThisImplementation replays the committed file,
// so an emitter bug cannot become the contract.
func TestMorphVectorsAreSatisfiedByThisImplementation(t *testing.T) {
	raw, err := os.ReadFile(morphVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v", morphVectorsPath, err)
	}
	var vf morphVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("parsing %s: %v", morphVectorsPath, err)
	}
	// THE EXPECTATION EXISTS ONCE PER ROW, and the message is generated from
	// the rows that drifted (review A-M7): this guard used to write every
	// count twice, in the condition and in the prose, so the two could
	// disagree -- and in six of twenty-three sites they did.
	if msg := vectorcount.Mismatch(morphVectorsPath, []vectorcount.Row{
		{What: "magic", Got: len(vf.Magic), Want: 12},
		{What: "prepare", Got: len(vf.Prepare), Want: 8},
		{What: "lines", Got: len(vf.Lines), Want: 2},
		{What: "install_steps", Got: len(vf.Install), Want: 6},
	}); msg != "" {
		t.Fatal(msg)
	}

	// The key the file was made with has to be trusted here too, or every
	// accepting vector would fail for a reason that is not the implementation's.
	if err := signing.AddOperatorKey(vf.Constants["operator_public_key_b64"].(string)); err != nil {
		t.Fatalf("registering the file's operator key: %v", err)
	}

	for _, m := range vf.Magic {
		b, err := hex.DecodeString(m.Hex)
		if err != nil {
			t.Fatalf("magic/%s: bad hex: %v", m.Name, err)
		}
		if got := looksExecutable(b); got != m.IsExe {
			t.Errorf("magic/%s: looksExecutable = %v, the file says %v. %s",
				m.Name, got, m.IsExe, m.Why)
		}
	}

	for _, d := range vf.Digests {
		b, err := hex.DecodeString(d.Hex)
		if err != nil {
			t.Fatalf("digest/%s: bad hex: %v", d.Name, err)
		}
		if got := Digest(b); got != d.Digest {
			t.Errorf("digest/%s: %s, the file says %s", d.Name, got, d.Digest)
		}
	}

	for _, p := range vf.Prepare {
		payload, err := hex.DecodeString(p.PayloadHex)
		if err != nil {
			t.Fatalf("prepare/%s: bad hex: %v", p.Name, err)
		}
		got := Prepare(payload, p.SignatureB64)
		switch {
		case p.Error == "" && got != nil:
			t.Errorf("prepare/%s: refused with %v, the file accepts it. %s", p.Name, got, p.Why)
		case p.Error != "" && got == nil:
			t.Errorf("prepare/%s: ACCEPTED a payload the file refuses with %q — the dangerous "+
				"direction, since this command execs what it accepts. %s", p.Name, p.Error, p.Why)
		case p.Error != "" && got.Error() != p.Error:
			t.Errorf("prepare/%s: %q, the file says %q. %s", p.Name, got, p.Error, p.Why)
		}
	}

	for _, l := range vf.Lines {
		var got string
		switch l.Name {
		case "verify-dry-run":
			got = VerifiedLine(l.Path, l.Size, l.Digest)
		case "swap-notice":
			got = SwapNotice(l.Size, l.Digest)
		default:
			t.Errorf("the file carries a line vector %q this test does not know", l.Name)
			continue
		}
		if got != l.Text {
			t.Errorf("lines/%s:\n  got  %q\n  file %q", l.Name, got, l.Text)
		}
	}
}

// TestPrepareChecksTheSignatureBeforeTheShape states the ordering on its own,
// because it is the property that matters and the table could lose the row that
// carries it.
func TestPrepareChecksTheSignatureBeforeTheShape(t *testing.T) {
	script := []byte("#!/bin/sh\n")
	err := Prepare(script, "")
	if !errors.Is(err, ErrBadSignature) {
		t.Errorf("an unsigned script was refused with %v; it fails both checks and the "+
			"signature's must speak first, or a port reports on bytes nobody authenticated", err)
	}
}

// The byte-identity guard for this file's Rust copy lives in ONE table now,
// docs/vectorcopies_test.go, together with the twenty-nine others and a check
// that the table names every vectors file the crate carries. Twenty-nine
// hand-written copies of this guard could not notice the thirtieth file, which
// is how persist-facts-vectors.json went unguarded.
