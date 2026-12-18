package protocol

// Conformance vectors for the PSK mesh envelope and the live PSK rotation.
//
// WHY THEY EXIST. The envelope is what every mesh message travels inside, and a
// rotation notice is one of those messages carrying the next key. A second
// implementation of this agent (the Rust core, `core-rs/`) has to seal and open
// byte-for-byte the same way, or it is simply not on the mesh — and the failure
// has no good symptom: a peer that cannot open a rotation notice goes on talking
// under the old key until the grace window closes and then goes silent, which
// looks like a dead host rather than a key mismatch.
//
// The eighth cross-language contract settled the same way as the others: this
// side emits the file and BOTH implementations are checked against the FILE.
//
// THE NONCE IS FIXED IN THE VECTORS. Seal draws a random nonce, so a sealed blob
// is not reproducible and a vector could only check that opening a committed
// blob works. That would leave the LAYOUT — the version byte, where the nonce
// sits, where the tag goes — pinned in one direction only, and a second
// implementation that put the tag first would still open everything this side
// sealed while producing blobs this side cannot read. sealEnvelopeWithNonce is
// therefore used for the vectors only, and the comment on it says so.
//
// Regenerate with: go test ./pkg/protocol/ -run TestEnvelopeVectorsFileIsCurrent -update

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/nacl/secretbox"

	"internal/sync-mesh/pkg/keyderiv"
	"internal/sync-mesh/pkg/vectorcount"
)

const envelopeVectorsPath = "testdata/envelope-vectors.json"

// sealEnvelopeWithNonce is Seal with the nonce supplied by the caller.
//
// FOR VECTORS ONLY, and it lives in a test file so it cannot be called from
// production: a nonce reused under one key is a secretbox break, and the only
// legitimate reason to choose one is to emit byte-comparable vectors.
func sealEnvelopeWithNonce(e *Envelope, plaintext []byte, nonce [nonceSize]byte) []byte {
	out := make([]byte, 1+nonceSize, 1+nonceSize+len(plaintext)+secretbox.Overhead)
	out[0] = envelopeVersion
	copy(out[1:], nonce[:])
	return secretbox.Seal(out, plaintext, &nonce, &e.key)
}

type envelopeVectorFile struct {
	Note      string             `json:"note"`
	Constants map[string]any     `json:"constants"`
	Keys      []envelopeKeyVec   `json:"keys"`
	Seals     []envelopeSealVec  `json:"seals"`
	Opens     []envelopeOpenVec  `json:"open_failures"`
	Notices   []rotationVec      `json:"rotation_notices"`
	Grace     []rotationGraceVec `json:"rotation_grace"`
}

// envelopeKeyVec pins the key derivation on its own. When an open fails there is
// no way to tell a wrong key from a wrong layout, and the label is the part a
// port gets wrong by a typo.
type envelopeKeyVec struct {
	PSK    string `json:"psk"`
	Label  string `json:"label"`
	KeyHex string `json:"key_hex"`
}

type envelopeSealVec struct {
	Name         string `json:"name"`
	PSK          string `json:"psk"`
	NonceHex     string `json:"nonce_hex"`
	PlaintextHex string `json:"plaintext_hex"`
	BlobHex      string `json:"blob_hex"`
	Why          string `json:"why"`
}

type envelopeOpenVec struct {
	Name    string `json:"name"`
	PSK     string `json:"psk"`
	BlobHex string `json:"blob_hex"`
	Error   string `json:"error"`
	Why     string `json:"why"`
}

type rotationVec struct {
	Name         string `json:"name"`
	OldPSK       string `json:"old_psk"`
	NewPSK       string `json:"new_psk"`
	IssuedAtUnix int64  `json:"issued_at_unix"`
	GraceSeconds int    `json:"grace_seconds"`
	NonceHex     string `json:"nonce_hex"`
	NoticeJSON   string `json:"notice_json"`
	BlobHex      string `json:"blob_hex"`
	// OpenAtUnix is when the receiver opens it, and Valid says whether it may.
	OpenAtUnix int64  `json:"open_at_unix"`
	Valid      bool   `json:"valid"`
	Error      string `json:"error"`
	Why        string `json:"why"`
}

// rotationGraceVec pins what a receiver accepts after it has rotated: the new
// key always, the outgoing key until the grace deadline, and nothing after it.
type rotationGraceVec struct {
	Name         string `json:"name"`
	OldPSK       string `json:"old_psk"`
	NewPSK       string `json:"new_psk"`
	IssuedAtUnix int64  `json:"issued_at_unix"`
	GraceSeconds int    `json:"grace_seconds"`
	AtUnix       int64  `json:"at_unix"`
	SealedUnder  string `json:"sealed_under"`
	Opens        bool   `json:"opens"`
	InGrace      bool   `json:"in_grace"`
	Why          string `json:"why"`
}

func buildEnvelopeVectors(t *testing.T) envelopeVectorFile {
	t.Helper()

	const (
		psk    = "correct horse battery staple"
		newPSK = "the next key"
	)
	var nonce [nonceSize]byte
	for i := range nonce {
		nonce[i] = byte(i)
	}

	env := NewEnvelope(psk)
	if env == nil {
		t.Fatal("NewEnvelope returned nil for a non-empty psk")
	}

	seal := func(name string, plaintext []byte, why string) envelopeSealVec {
		return envelopeSealVec{
			Name:         name,
			PSK:          psk,
			NonceHex:     hex.EncodeToString(nonce[:]),
			PlaintextHex: hex.EncodeToString(plaintext),
			BlobHex:      hex.EncodeToString(sealEnvelopeWithNonce(env, plaintext, nonce)),
			Why:          why,
		}
	}

	seals := []envelopeSealVec{
		seal("ascii", []byte("hello mesh"), "the ordinary case: version byte, nonce, ciphertext, tag"),
		seal("empty-plaintext", nil,
			"an empty message is a legal one; the blob is still 1+24+16 bytes, which is what makes the overhead visible"),
		seal("binary", []byte{0x00, 0x01, 0xff, 0x7f, 0x80},
			"bytes that are not text, so a port that treats the plaintext as a string is caught"),
		seal("one-byte", []byte{0x41}, "the smallest non-empty message"),
	}

	// A valid blob to mutate, so each failure vector differs from a working one
	// in exactly one way.
	good := sealEnvelopeWithNonce(env, []byte("hello mesh"), nonce)

	tooShort := good[:1+nonceSize+secretbox.Overhead-1]
	wrongVersion := append([]byte(nil), good...)
	wrongVersion[0] = envelopeVersion + 1
	flippedTag := append([]byte(nil), good...)
	flippedTag[len(flippedTag)-1] ^= 0x01
	flippedNonce := append([]byte(nil), good...)
	flippedNonce[1] ^= 0x01
	flippedCipher := append([]byte(nil), good...)
	flippedCipher[1+nonceSize] ^= 0x80

	opens := []envelopeOpenVec{
		{"too-short", psk, hex.EncodeToString(tooShort), "too-short",
			"one byte under the minimum. Decided from the LENGTH, before any key is used"},
		{"unsupported-version", psk, hex.EncodeToString(wrongVersion), "unsupported-version",
			"the version byte is checked before the authentication, so a future format is refused rather than reported as tampering"},
		{"flipped-tag-byte", psk, hex.EncodeToString(flippedTag), "authentication-failed",
			"tampering in the tag"},
		{"flipped-nonce-byte", psk, hex.EncodeToString(flippedNonce), "authentication-failed",
			"the nonce is authenticated too: changing it is not a different message, it is a broken one"},
		{"flipped-ciphertext-byte", psk, hex.EncodeToString(flippedCipher), "authentication-failed",
			"tampering in the ciphertext"},
		{"wrong-psk", "not the psk", hex.EncodeToString(good), "authentication-failed",
			"a wrong key is reported exactly as tampering is: the two must not be told apart, or a prober learns which half they got right"},
		{"empty-blob", psk, "", "too-short", "nothing at all is a length failure, not an authentication one"},
	}

	// The rotation notices.
	issued := time.Unix(1_763_000_000, 0).UTC()
	const grace = 600

	noticeBlob := func(old, next string, at time.Time, g int) []byte {
		e := NewEnvelope(old)
		if e == nil {
			t.Fatalf("NewEnvelope(%q) is nil", old)
		}
		raw, err := json.Marshal(RotationNotice{
			NewPSK: next, IssuedAtUnix: at.Unix(), GraceSeconds: g,
		})
		if err != nil {
			t.Fatalf("marshalling the notice: %v", err)
		}
		return sealEnvelopeWithNonce(e, raw, nonce)
	}
	noticeText := func(next string, at time.Time, g int) string {
		raw, err := json.Marshal(RotationNotice{
			NewPSK: next, IssuedAtUnix: at.Unix(), GraceSeconds: g,
		})
		if err != nil {
			t.Fatalf("marshalling the notice: %v", err)
		}
		return string(raw)
	}

	notices := []rotationVec{
		{
			Name: "accepted-inside-the-grace-window", OldPSK: psk, NewPSK: newPSK,
			IssuedAtUnix: issued.Unix(), GraceSeconds: grace,
			NonceHex:   hex.EncodeToString(nonce[:]),
			NoticeJSON: noticeText(newPSK, issued, grace),
			BlobHex:    hex.EncodeToString(noticeBlob(psk, newPSK, issued, grace)),
			OpenAtUnix: issued.Add(60 * time.Second).Unix(), Valid: true,
			Why: "sealed under the OLD key, because that is the only key every receiver still has",
		},
		{
			Name: "accepted-at-the-grace-deadline-plus-skew", OldPSK: psk, NewPSK: newPSK,
			IssuedAtUnix: issued.Unix(), GraceSeconds: grace,
			NonceHex:   hex.EncodeToString(nonce[:]),
			NoticeJSON: noticeText(newPSK, issued, grace),
			BlobHex:    hex.EncodeToString(noticeBlob(psk, newPSK, issued, grace)),
			OpenAtUnix: issued.Add(time.Duration(grace)*time.Second + rotationClockSkew).Unix(),
			Valid:      true,
			Why:        "the boundary is inclusive, and the 30s skew is deliberate: a receiver's clock is not the operator's",
		},
		{
			Name: "refused-one-second-past-the-window", OldPSK: psk, NewPSK: newPSK,
			IssuedAtUnix: issued.Unix(), GraceSeconds: grace,
			NonceHex:   hex.EncodeToString(nonce[:]),
			NoticeJSON: noticeText(newPSK, issued, grace),
			BlobHex:    hex.EncodeToString(noticeBlob(psk, newPSK, issued, grace)),
			OpenAtUnix: issued.Add(time.Duration(grace)*time.Second + rotationClockSkew + time.Second).Unix(),
			Valid:      false, Error: "expired",
			Why: "a notice replayed long after its window must not move a peer onto a key the fleet has left behind",
		},
	}

	grs := []rotationGraceVec{
		{
			Name: "the-new-key-opens", OldPSK: psk, NewPSK: newPSK,
			IssuedAtUnix: issued.Unix(), GraceSeconds: grace,
			AtUnix: issued.Add(60 * time.Second).Unix(), SealedUnder: "new",
			Opens: true, InGrace: true,
			Why: "after rotating, the new key is the current one",
		},
		{
			Name: "the-outgoing-key-still-opens-inside-the-window", OldPSK: psk, NewPSK: newPSK,
			IssuedAtUnix: issued.Unix(), GraceSeconds: grace,
			AtUnix: issued.Add(60 * time.Second).Unix(), SealedUnder: "old",
			Opens: true, InGrace: true,
			Why: "a peer that has not rotated yet is still talking, and dropping it would split the fleet at the moment of rotation",
		},
		{
			Name: "the-outgoing-key-stops-after-the-window", OldPSK: psk, NewPSK: newPSK,
			IssuedAtUnix: issued.Unix(), GraceSeconds: grace,
			AtUnix:      issued.Add(time.Duration(grace)*time.Second + time.Second).Unix(),
			SealedUnder: "old", Opens: false, InGrace: false,
			Why: "the window is what makes the rotation finite: after it, the old key is as good as any stranger's",
		},
		{
			Name: "the-new-key-still-opens-after-the-window", OldPSK: psk, NewPSK: newPSK,
			IssuedAtUnix: issued.Unix(), GraceSeconds: grace,
			AtUnix:      issued.Add(time.Duration(grace)*time.Second + time.Second).Unix(),
			SealedUnder: "new", Opens: true, InGrace: false,
			Why: "the grace deadline retires the OUTGOING key only; nothing happens to the current one",
		},
	}

	return envelopeVectorFile{
		Note: "Conformance vectors for the PSK mesh envelope (pkg/protocol/envelope.go) and the live " +
			"PSK rotation (pkg/protocol/rotation.go). NORMATIVE: an implementation is correct when it " +
			"reproduces every seal byte for byte from psk, nonce and plaintext, fails every open " +
			"failure with the stated class, and accepts or refuses every rotation notice as stated. " +
			"THE NONCE IS SUPPLIED HERE and is NOT how a seal gets its nonce in production, where it " +
			"is random: a nonce reused under one key is a secretbox break. It is fixed so that the " +
			"LAYOUT is pinned in both directions — version byte, then 24-byte nonce, then ciphertext " +
			"with the 16-byte tag appended. An implementation checked only on opening this side's " +
			"blobs could still produce blobs this side cannot read. " +
			"`too-short` is decided from the length before any key is used, and " +
			"`unsupported-version` from the version byte before the authentication, so a future " +
			"format is refused rather than reported as tampering. A WRONG KEY AND TAMPERING ARE THE " +
			"SAME ANSWER (`authentication-failed`) and must not be told apart: the difference is a " +
			"PSK-correctness oracle, the same rule pkg/capmod's envelope follows. " +
			"A rotation notice is sealed under the OLD key, because that is the only key every " +
			"receiver still has, and it is refused once issued_at + grace + 30s clock skew has " +
			"passed. `rotation_grace` pins what a receiver accepts AFTER it has rotated: the new key " +
			"always, the outgoing key until the deadline, nothing after it. " +
			"WHAT THIS FILE DOES NOT DEFINE: the transport-layer rekey (these vectors are the " +
			"application-layer envelope only, which is the half verifiable in isolation); the " +
			"operator signature on the MsgTypeRotate message that carries the blob (that is " +
			"testdata/signed-vectors.json's subject, and a receiver checks it BEFORE opening this " +
			"envelope); and the broadcast itself. " +
			"Regenerate with: go test ./pkg/protocol/ -run TestEnvelopeVectorsFileIsCurrent -update",
		Constants: map[string]any{
			"version_byte":             int(envelopeVersion),
			"nonce_bytes":              nonceSize,
			"key_bytes":                keySize,
			"tag_bytes":                secretbox.Overhead,
			"key_label":                "envelope",
			"aead":                     "nacl/secretbox (XSalsa20-Poly1305)",
			"rotation_clock_skew_secs": int(rotationClockSkew / time.Second),
			"open_failure_classes":     []string{"too-short", "unsupported-version", "authentication-failed"},
		},
		Keys: []envelopeKeyVec{
			{PSK: psk, Label: "envelope", KeyHex: envKeyHex(keyderiv.Key32(psk, "envelope"))},
			{PSK: newPSK, Label: "envelope", KeyHex: envKeyHex(keyderiv.Key32(newPSK, "envelope"))},
		},
		Seals:   seals,
		Opens:   opens,
		Notices: notices,
		Grace:   grs,
	}
}

// envHex and envKeyHex are named apart from fs_vectors_test.go's own helpers:
// one package, one test binary, and a shared name would be a redeclaration.
func envHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

func envKeyHex(k [32]byte) string { return hex.EncodeToString(k[:]) }

func TestEnvelopeVectorsFileIsCurrent(t *testing.T) {
	vf := buildEnvelopeVectors(t)
	enc, err := json.MarshalIndent(vf, "", "  ")
	if err != nil {
		t.Fatalf("encoding the envelope vectors: %v", err)
	}
	enc = append(enc, '\n')

	if *updateSignedVectors {
		if err := os.MkdirAll(filepath.Dir(envelopeVectorsPath), 0o755); err != nil {
			t.Fatalf("mkdir testdata: %v", err)
		}
		if err := os.WriteFile(envelopeVectorsPath, enc, 0o644); err != nil {
			t.Fatalf("writing the envelope vectors: %v", err)
		}
		t.Logf("wrote %s (%d bytes)", envelopeVectorsPath, len(enc))
		return
	}

	have, err := os.ReadFile(envelopeVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v — regenerate with: go test ./pkg/protocol/ -run TestEnvelopeVectorsFileIsCurrent -update", envelopeVectorsPath, err)
	}
	if !bytes.Equal(have, enc) {
		t.Errorf("%s is stale: it no longer matches what this implementation emits, so the Rust core "+
			"would be built against an envelope this one no longer speaks. Regenerate with: "+
			"go test ./pkg/protocol/ -run TestEnvelopeVectorsFileIsCurrent -update", envelopeVectorsPath)
	}
}

// TestEnvelopeVectorsAreSatisfiedByThisImplementation replays the committed file
// through this package, so a bug in the emitter cannot become the contract.
func TestEnvelopeVectorsAreSatisfiedByThisImplementation(t *testing.T) {
	raw, err := os.ReadFile(envelopeVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v", envelopeVectorsPath, err)
	}
	var vf envelopeVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("parsing %s: %v", envelopeVectorsPath, err)
	}
	// THE EXPECTATION EXISTS ONCE PER ROW, and the message is generated from
	// the rows that drifted (review A-M7): this guard used to write every
	// count twice, in the condition and in the prose, so the two could
	// disagree -- and in six of twenty-three sites they did.
	if msg := vectorcount.Mismatch(envelopeVectorsPath, []vectorcount.Row{
		{What: "seals", Got: len(vf.Seals), Want: 4},
		{What: "open_failures", Got: len(vf.Opens), Want: 7},
		{What: "rotation_notices", Got: len(vf.Notices), Want: 3},
		{What: "rotation_grace", Got: len(vf.Grace), Want: 4},
	}); msg != "" {
		t.Fatal(msg)
	}

	for _, k := range vf.Keys {
		if got := envKeyHex(keyderiv.Key32(k.PSK, k.Label)); got != k.KeyHex {
			t.Errorf("key for psk %q label %q is %s, the file says %s", k.PSK, k.Label, got, k.KeyHex)
		}
	}

	for _, s := range vf.Seals {
		env := NewEnvelope(s.PSK)
		var nonce [nonceSize]byte
		copy(nonce[:], envHex(t, s.NonceHex))
		got := hex.EncodeToString(sealEnvelopeWithNonce(env, envHex(t, s.PlaintextHex), nonce))
		if got != s.BlobHex {
			t.Errorf("seal %q: this implementation emits %s, the file says %s", s.Name, got, s.BlobHex)
		}
		// And it opens back to the plaintext, so the file cannot pin a blob
		// nobody can read.
		pt, err := env.Open(envHex(t, s.BlobHex))
		if err != nil {
			t.Errorf("seal %q: the committed blob does not open: %v", s.Name, err)
		} else if hex.EncodeToString(pt) != s.PlaintextHex {
			t.Errorf("seal %q: the blob opens to %s, not %s", s.Name, hex.EncodeToString(pt), s.PlaintextHex)
		}
	}

	for _, o := range vf.Opens {
		env := NewEnvelope(o.PSK)
		_, err := env.Open(envHex(t, o.BlobHex))
		if err == nil {
			t.Errorf("open failure %q: the file says this fails with %q and it opened", o.Name, o.Error)
			continue
		}
		if got := envelopeErrClass(err); got != o.Error {
			t.Errorf("open failure %q: this implementation reports %q, the file says %q", o.Name, got, o.Error)
		}
	}

	for _, n := range vf.Notices {
		got, err := OpenRotationNotice(n.OldPSK, envHex(t, n.BlobHex), time.Unix(n.OpenAtUnix, 0))
		if n.Valid {
			if err != nil {
				t.Errorf("notice %q: the file says it opens at %d and it did not: %v", n.Name, n.OpenAtUnix, err)
				continue
			}
			if got.NewPSK != n.NewPSK || got.IssuedAtUnix != n.IssuedAtUnix || got.GraceSeconds != n.GraceSeconds {
				t.Errorf("notice %q: opened to %+v, the file says new=%q iat=%d grace=%d",
					n.Name, got, n.NewPSK, n.IssuedAtUnix, n.GraceSeconds)
			}
			continue
		}
		if err == nil {
			t.Errorf("notice %q: the file says it is refused at %d and it opened", n.Name, n.OpenAtUnix)
		} else if n.Error == "expired" && !errors.Is(err, ErrRotationExpired) {
			t.Errorf("notice %q: refused as %v, the file says expired", n.Name, err)
		}
	}

	for _, g := range vf.Grace {
		r := NewRotatingEnvelope(g.OldPSK)
		r.Rotate(g.NewPSK, time.Unix(g.IssuedAtUnix, 0), time.Duration(g.GraceSeconds)*time.Second)
		under := g.NewPSK
		if g.SealedUnder == "old" {
			under = g.OldPSK
		}
		blob, err := NewEnvelope(under).Seal([]byte("a mesh message"))
		if err != nil {
			t.Fatalf("grace %q: sealing: %v", g.Name, err)
		}
		at := time.Unix(g.AtUnix, 0)
		_, err = r.Open(blob, at)
		if (err == nil) != g.Opens {
			t.Errorf("grace %q: opens=%v, the file says %v (err %v)", g.Name, err == nil, g.Opens, err)
		}
		if r.InGrace(at) != g.InGrace {
			t.Errorf("grace %q: InGrace=%v, the file says %v", g.Name, r.InGrace(at), g.InGrace)
		}
	}
}

// envelopeErrClass names an Open failure by the contract's class. The classes
// are coarse on purpose: a wrong key and tampering are one answer.
func envelopeErrClass(err error) string {
	switch m := err.Error(); {
	case m == "envelope: too short":
		return "too-short"
	case m == "envelope: unsupported version":
		return "unsupported-version"
	case m == "envelope: authentication failed":
		return "authentication-failed"
	default:
		return "unknown:" + m
	}
}

// The byte-identity guard for this file's Rust copy lives in ONE table now,
// docs/vectorcopies_test.go, together with the twenty-nine others and a check
// that the table names every vectors file the crate carries. Twenty-nine
// hand-written copies of this guard could not notice the thirtieth file, which
// is how persist-facts-vectors.json went unguarded.
