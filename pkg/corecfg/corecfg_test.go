package corecfg

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// A plausible core image: a PE header's first bytes followed by filler, so the
// tests exercise a reader that has to find the blob at the END of something
// rather than at a known offset.
func fakeCore(n int) []byte {
	img := make([]byte, n)
	copy(img, []byte("MZ\x90\x00\x03\x00\x00\x00"))
	for i := 8; i < n; i++ {
		img[i] = byte(i * 7 % 251)
	}
	return img
}

// handBuilt appends a blob and its trailer without going through Append, for
// fixtures Append now correctly refuses to produce.
func handBuilt(img []byte, blob []byte) []byte {
	sum := sha256.Sum256(blob)
	out := append(append([]byte{}, img...), blob...)
	out = append(out, sum[:digestLen]...)
	out = append(out, []byte(Magic)...)
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(blob)))
	return append(out, l[:]...)
}

func validConfig() Config {
	return Config{
		Profile:         "minimal",
		Caps:            "core,bof",
		BuildID:         "a1b2c3d4e5f60718",
		CanaryTokensB64: "dG9rZW4=",
		ModuleTableB64:  "eyJncm91cHMiOltdfQ==",
		ModuleSource:    "12D3KooWJqSZ25d4QZY2uvq6MSqs6vRZGCKyxPN649FY3F8D5s1Q",
		DeploymentSalt:  "engagement-salt-7",
		PublicKeyB64:    "QZjjJ6jUWDYurYUu3w1zfYgSDqFrAAnVZcMNXDa2gxo=",
		Argv0:           "worker",
		IdentifyAgent:   "internal/sync-mesh@v0.5.2",
		VariantIndex:    7,
		VariantChecksum: "9f2c4e7b1d8a6530",
	}
}

func TestAppendThenParseRoundTrips(t *testing.T) {
	img := fakeCore(4096)
	want := validConfig()

	out, err := Append(img, want)
	if err != nil {
		t.Fatalf("Append: %v", err)
	}
	if !bytes.HasPrefix(out, img) {
		t.Error("Append did not keep the core image as an exact prefix: a configured core " +
			"must still be the same executable")
	}

	got, err := Parse(out)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if got != want {
		t.Errorf("round-trip changed the configuration:\n got %+v\nwant %+v", got, want)
	}
}

func TestParseRejectsAnImageWithNoConfig(t *testing.T) {
	_, err := Parse(fakeCore(4096))
	if !errors.Is(err, ErrNoConfig) {
		t.Errorf("Parse on an unconfigured image = %v, want ErrNoConfig: a core that started "+
			"with no configuration would be an implant with no operator key", err)
	}
}

func TestParseRejectsATamperedBlob(t *testing.T) {
	out, err := Append(fakeCore(4096), validConfig())
	if err != nil {
		t.Fatalf("Append: %v", err)
	}
	// Flip one bit inside the blob, which sits just before the 16-byte digest,
	// the 9-byte magic and the 4-byte length.
	i := len(out) - (16 + len(Magic) + 4) - 5
	out[i] ^= 0x01

	if _, err := Parse(out); !errors.Is(err, ErrMalformedConfig) {
		t.Errorf("Parse on a blob with one flipped bit = %v, want ErrMalformedConfig: the "+
			"digest is the only thing standing between a corrupted download and a core "+
			"running on half-read configuration", err)
	}
}

// Review Focus 2: the length is untrusted input, exactly as in
// pkg/capmod/frame.go, and must be checked before anything is allocated.
func TestParseRejectsALengthLargerThanTheFile(t *testing.T) {
	out, err := Append(fakeCore(4096), validConfig())
	if err != nil {
		t.Fatalf("Append: %v", err)
	}
	binary.BigEndian.PutUint32(out[len(out)-4:], 1<<20) // claims 1 MiB in a 4 KiB file

	if _, err := Parse(out); !errors.Is(err, ErrMalformedConfig) {
		t.Errorf("Parse with a length past the start of the file = %v, want ErrMalformedConfig", err)
	}
}

func TestParseRejectsALengthOverMaxConfig(t *testing.T) {
	big := fakeCore(MaxConfig * 3)
	out, err := Append(big, validConfig())
	if err != nil {
		t.Fatalf("Append: %v", err)
	}
	binary.BigEndian.PutUint32(out[len(out)-4:], uint32(MaxConfig+1))

	if _, err := Parse(out); !errors.Is(err, ErrMalformedConfig) {
		t.Errorf("Parse with a length over MaxConfig = %v, want ErrMalformedConfig: a length "+
			"from an untrusted image must be refused before it becomes an allocation", err)
	}
}

func TestAppendRefusesAConfigOverMaxConfig(t *testing.T) {
	c := validConfig()
	c.ModuleTableB64 = strings.Repeat("A", MaxConfig+1)
	if _, err := Append(fakeCore(4096), c); err == nil {
		t.Error("Append accepted a configuration over MaxConfig: the writer must refuse what " +
			"the reader is required to reject, or a build produces a core that cannot start")
	}
}

// Review Focus 4: signing verifies nothing without a key, so a blob that parses
// with an empty key is a fail-open implant. It has to be refused as hard as a
// missing blob.
func TestParseRejectsAnEmptyPublicKey(t *testing.T) {
	c := validConfig()
	c.PublicKeyB64 = ""
	blob, err := json.Marshal(c)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	// Built by hand: Append refuses this too, which is
	// TestAppendRefusesAnUnusableOperatorKey's business.
	if _, err := Parse(handBuilt(fakeCore(4096), blob)); !errors.Is(err, ErrIncompleteConfig) {
		t.Errorf("Parse on a config with an empty operator key = %v, want ErrIncompleteConfig: "+
			"a core with no trust root verifies nothing and would run anything", err)
	}
}

// Review Focus 1, and the answer changed during the fix pass. The question was
// "which of two configurations wins"; the answer is that two cannot happen.
//
// Allowing two made a corrupted newest blob byte-identical to a coincidental
// magic in appended bytes: Parse must skip the second and refuse the first, and
// nothing in the bytes distinguishes them. Append therefore refuses to stack,
// and Strip makes re-configuration explicit.
func TestAppendRefusesAnAlreadyConfiguredImage(t *testing.T) {
	once, err := Append(fakeCore(4096), validConfig())
	if err != nil {
		t.Fatalf("Append: %v", err)
	}
	if _, err := Append(once, validConfig()); err == nil {
		t.Error("Append stacked a second configuration onto a configured image: two blocks make " +
			"a corrupted one indistinguishable from a coincidence, and Parse cannot then be " +
			"both safe and correct")
	}
}

func TestStripThenAppendReconfigures(t *testing.T) {
	first := validConfig()
	first.BuildID = "1111111111111111"
	second := validConfig()
	second.BuildID = "2222222222222222"

	img := fakeCore(4096)
	once, err := Append(img, first)
	if err != nil {
		t.Fatalf("Append first: %v", err)
	}
	bare, err := Strip(once)
	if err != nil {
		t.Fatalf("Strip: %v", err)
	}
	if !bytes.Equal(bare, img) {
		t.Errorf("Strip gave %d bytes, want the original %d: it must return the image exactly as "+
			"it was, or a re-configured core is not the same executable", len(bare), len(img))
	}
	twice, err := Append(bare, second)
	if err != nil {
		t.Fatalf("Append second: %v", err)
	}
	got, err := Parse(twice)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if got.BuildID != second.BuildID {
		t.Errorf("BuildID = %q, want %q", got.BuildID, second.BuildID)
	}
}

func TestStripOnAnUnconfiguredImageSaysSo(t *testing.T) {
	if _, err := Strip(fakeCore(4096)); !errors.Is(err, ErrNoConfig) {
		t.Errorf("Strip on an unconfigured image = %v, want ErrNoConfig", err)
	}
}

// Review Focus 3, rewritten after a reviewer showed the first version could not
// fail. The decoy used to sit BEFORE the real blob, so the backward scan reached
// the real one first and never consulted the decoy at all: deleting the digest
// check left the test green. It only ever caught a forward scan.
//
// The case that actually exercises the digest is a bogus trailer AFTER the real
// blob — which is also the exact scenario the backward scan exists for, since
// anything appended later (a signature block, say) displaces a fixed trailer.
// The scan reaches the bogus one first, its digest fails, and it must be
// skipped rather than read.
func TestACoincidentalMagicAfterTheRealBlobIsSkipped(t *testing.T) {
	out, err := Append(fakeCore(4096), validConfig())
	if err != nil {
		t.Fatalf("Append: %v", err)
	}

	// A structurally plausible trailer whose digest is wrong: the shape a
	// coincidence in appended bytes would have.
	junk := []byte("not a configuration at all")
	out = append(out, junk...)
	out = append(out, bytes.Repeat([]byte{0xAB}, digestLen)...) // deliberately not sha256(junk)
	out = append(out, []byte(Magic)...)
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(junk)))
	out = append(out, l[:]...)

	got, err := Parse(out)
	if err != nil {
		t.Fatalf("Parse: a bogus trailer after the real blob made the whole image unreadable, "+
			"which is the case the backward scan exists to survive: %v", err)
	}
	if got.Profile != "minimal" {
		t.Errorf("Profile = %q, want the real config: the scan read a trailer whose digest does "+
			"not match its blob", got.Profile)
	}
}

// And the same shape with a VALID digest before the real blob, which pins that
// "last wins" survives a decoy rather than being an accident of ordering.
func TestADecoyBeforeTheRealBlobDoesNotWin(t *testing.T) {
	img := fakeCore(4096)
	decoy := []byte(`{"profile":"DECOY","public_key_b64":"AAAA"}`)
	sum := sha256.Sum256(decoy)
	img = append(img, decoy...)
	img = append(img, sum[:digestLen]...)
	img = append(img, []byte(Magic)...)
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(decoy)))
	img = append(img, l[:]...)
	img = append(img, fakeCore(512)...)

	out, err := Append(img, validConfig())
	if err != nil {
		t.Fatalf("Append: %v", err)
	}
	got, err := Parse(out)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if got.Profile != "minimal" {
		t.Errorf("Profile = %q, want the real config", got.Profile)
	}
}

func TestParseRejectsATruncatedTrailer(t *testing.T) {
	out, err := Append(fakeCore(4096), validConfig())
	if err != nil {
		t.Fatalf("Append: %v", err)
	}
	for _, cut := range []int{1, 4, 13, 29} {
		if _, err := Parse(out[:len(out)-cut]); err == nil {
			t.Errorf("Parse on an image truncated by %d bytes succeeded: a half-written "+
				"configured core must not start", cut)
		}
	}
}

func TestParseRejectsMalformedJSON(t *testing.T) {
	img := fakeCore(4096)
	blob := []byte(`{"profile": not json`)
	sum := sha256.Sum256(blob)
	out := append(img, blob...)
	out = append(out, sum[:16]...)
	out = append(out, []byte(Magic)...)
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(blob)))
	out = append(out, l[:]...)

	if _, err := Parse(out); !errors.Is(err, ErrMalformedConfig) {
		t.Errorf("Parse on a digest-valid but unparseable blob = %v, want ErrMalformedConfig", err)
	}
}

// TestParseRejectsAnOversizedButWellFormedConfig is the test the MaxConfig
// bound actually needs, and it exists because a mutation found that the two
// length tests above do not reach it.
//
// Removing `n > MaxConfig` from Parse left the whole suite green: those two
// tests use a length that either points before the start of the file or
// addresses image bytes whose digest cannot match, so both are rejected by a
// different guard and neither isolates the bound. A check whose removal changes
// no test is a guard that cannot fail, which this project keeps finding and
// keeps regretting.
//
// The case that does isolate it is an oversized blob that is otherwise PERFECT:
// correct digest, valid JSON, a real operator key. Without the bound it is
// accepted; with it, refused. It is built by hand rather than through Append,
// because Append refuses it too (TestAppendRefusesAConfigOverMaxConfig) and
// that is the writer's half of the same rule.
func TestParseRejectsAnOversizedButWellFormedConfig(t *testing.T) {
	c := validConfig()
	// Pad a real field until the encoded blob is just over the limit, so the
	// result is valid JSON rather than JSON plus filler.
	for {
		blob, err := json.Marshal(c)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		if len(blob) > MaxConfig {
			break
		}
		c.ModuleTableB64 += strings.Repeat("A", 4096)
	}
	blob, _ := json.Marshal(c)

	sum := sha256.Sum256(blob)
	out := append(fakeCore(4096), blob...)
	out = append(out, sum[:16]...)
	out = append(out, []byte(Magic)...)
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(blob)))
	out = append(out, l[:]...)

	if _, err := Parse(out); err == nil {
		t.Errorf("Parse accepted a %d-byte configuration, over the %d-byte limit, because its "+
			"digest and JSON were valid: the limit is what keeps an untrusted length from "+
			"becoming an unbounded unmarshal", len(blob), MaxConfig)
	}
}

// Important 8: PublicKeyB64 is described as the core's trust root and the one
// required field, so "non-empty" is too weak a bar. pkg/signing decodes it as
// standard base64 and expects an Ed25519 public key; whitespace, a truncated
// value or four characters of padding would all pass a non-empty check and then
// verify nothing.
func TestParseRejectsAnUnusableOperatorKey(t *testing.T) {
	for _, bad := range []string{
		" ",
		"not base64 at all!!",
		"AAAA",                 // decodes, but to 3 bytes
		"QZjjJ6jUWDYurYUu3w1z", // truncated real key
	} {
		c := validConfig()
		c.PublicKeyB64 = bad
		out, err := Append(fakeCore(4096), c)
		if err != nil {
			// Append validating too is the point of Important 8's second half.
			continue
		}
		if _, err := Parse(out); !errors.Is(err, ErrIncompleteConfig) {
			t.Errorf("key %q: Parse = %v, want ErrIncompleteConfig — a value that is not an "+
				"Ed25519 public key verifies nothing, exactly like an empty one", bad, err)
		}
	}
}

// The writer must refuse what the reader rejects, which Append did for size and
// not for the key. The gap was load-bearing for the old tests, which is why it
// survived.
func TestAppendRefusesAnUnusableOperatorKey(t *testing.T) {
	c := validConfig()
	c.PublicKeyB64 = "AAAA"
	if _, err := Append(fakeCore(4096), c); err == nil {
		t.Error("Append accepted a key that is not an Ed25519 public key: a build would produce " +
			"a core guaranteed not to start, which is the failure Append's size check already " +
			"exists to prevent")
	}
}

// Important 2: the length range no test or vector covered — larger than the
// file but under MaxConfig. This is the case that would slice out of range in a
// reader that checked only one of the two bounds.
func TestParseRejectsALengthBetweenTheFileSizeAndMaxConfig(t *testing.T) {
	img := fakeCore(1024)
	out, err := Append(img, validConfig())
	if err != nil {
		t.Fatalf("Append: %v", err)
	}
	n := uint32(8192) // > the whole file, < MaxConfig
	binary.BigEndian.PutUint32(out[len(out)-4:], n)

	if _, err := Parse(out); err == nil {
		t.Errorf("Parse accepted a declared length of %d in a %d-byte file: a reader that bounds "+
			"only against MaxConfig and not against the file would read out of range here",
			n, len(out))
	}
}
