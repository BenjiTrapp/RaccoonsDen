package capmod_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"internal/sync-mesh/pkg/capmod"
	"internal/sync-mesh/pkg/signing"
)

// stubSource serves canned blobs and counts how often it was asked. It is the
// only way a test can tell "served from the cache" from "fetched again".
type stubSource struct {
	mu    sync.Mutex
	blobs map[capmod.ModuleID][]byte
	errs  map[capmod.ModuleID]error
	calls int
}

func (s *stubSource) Fetch(_ context.Context, id capmod.ModuleID) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	if err := s.errs[id]; err != nil {
		return nil, err
	}
	b, ok := s.blobs[id]
	if !ok {
		return nil, errors.New("stub: no such module")
	}
	return b, nil
}

func (s *stubSource) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

var (
	secondOnce sync.Once
	secondPriv ed25519.PrivateKey
	secondKID  string
)

// secondOperator installs a SECOND trusted operator, so a test can build the
// situation signer pinning exists for: a host that trusts both A and B and a
// module signed by B. Trust is process-global and append-only (see
// trustedOperator), so this is installed once and shared.
func secondOperator(t *testing.T) (ed25519.PrivateKey, string) {
	t.Helper()
	trustedOperator(t)
	secondOnce.Do(func() {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("keygen: %v", err)
		}
		b64 := base64.StdEncoding.EncodeToString(pub)
		if err := signing.AddOperatorKey(b64); err != nil {
			t.Fatalf("AddOperatorKey: %v", err)
		}
		secondPriv, secondKID = priv, signing.OperatorID(b64)
	})
	if secondPriv == nil {
		t.Fatal("second trusted operator was not installed")
	}
	return secondPriv, secondKID
}

func kidOf(t *testing.T, priv ed25519.PrivateKey) string {
	t.Helper()
	kid := signing.OperatorID(base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey)))
	if kid == "" {
		t.Fatal("could not derive a KID")
	}
	return kid
}

func sealed(t *testing.T, payload []byte, priv ed25519.PrivateKey, psk string) []byte {
	t.Helper()
	b, err := capmod.SealModule(payload, priv, psk)
	if err != nil {
		t.Fatalf("SealModule: %v", err)
	}
	return b
}

// The defect this test exists to prevent is a cache that verifies on the way in
// and trusts thereafter. What the cache holds is what an attacker with write
// access to the agent's memory can reach; a blob that verified once proves
// nothing about the bytes that are there now.
func TestCacheReVerifiesOnEveryGet(t *testing.T) {
	priv := trustedOperator(t)
	const psk = "psk-cache"
	want := []byte("\x7fELF the module")
	src := &stubSource{blobs: map[capmod.ModuleID][]byte{"m": sealed(t, want, priv, psk)}}
	c := capmod.NewCache(src, psk)

	got, err := c.Get(context.Background(), "m")
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("first Get: payload=%q err=%v, want the module", got, err)
	}

	blob := capmod.CachedBlob(c, "m")
	if blob == nil {
		t.Fatal("nothing is cached after a successful Get; the second Get would refetch and this test would prove nothing")
	}
	blob[len(blob)/2] ^= 0x01 // in place, behind the cache's back

	got, err = c.Get(context.Background(), "m")
	if err == nil {
		t.Fatalf("a cached blob corrupted after the first Get was served anyway (payload=%q): "+
			"the cache trusts a blob because it arrived once, so tampering with the cache becomes code execution", got)
	}
	if got != nil {
		t.Fatalf("Get returned a payload %q alongside error %v", got, err)
	}
	if !errors.Is(err, capmod.ErrSealOpen) {
		t.Errorf("err = %v, want the seal failure so the caller can tell corruption from a fetch problem", err)
	}
	if n := src.count(); n != 1 {
		t.Errorf("source fetched %d times, want 1: the second Get must have been answered from the cache, and failed there", n)
	}
}

// Same property when there is no PSK and so no seal to catch the corruption:
// only the signature stands between the cache and the runner.
func TestCacheReVerifiesWithoutPSK(t *testing.T) {
	priv := trustedOperator(t)
	src := &stubSource{blobs: map[capmod.ModuleID][]byte{"m": sealed(t, []byte("payload"), priv, "")}}
	c := capmod.NewCache(src, "")
	if _, err := c.Get(context.Background(), "m"); err != nil {
		t.Fatal(err)
	}
	blob := capmod.CachedBlob(c, "m")
	blob[len("RDCAPMOD1\n")] ^= 0x01
	got, err := c.Get(context.Background(), "m")
	if !errors.Is(err, capmod.ErrBadSignature) || got != nil {
		t.Fatalf("payload corrupted in a PSK-less cache was served: payload=%q err=%v", got, err)
	}
}

// After a corrupt hit the entry is dropped, so the next Get refetches a good
// copy instead of failing forever on a poisoned slot.
func TestCorruptEntryIsEvictedAndRefetched(t *testing.T) {
	priv := trustedOperator(t)
	want := []byte("payload")
	src := &stubSource{blobs: map[capmod.ModuleID][]byte{"m": sealed(t, want, priv, "p")}}
	c := capmod.NewCache(src, "p")
	c.Get(context.Background(), "m")
	capmod.CachedBlob(c, "m")[0] ^= 1
	if _, err := c.Get(context.Background(), "m"); err == nil {
		t.Fatal("corrupt entry served")
	}
	got, err := c.Get(context.Background(), "m")
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("after the corrupt entry was reported, the next Get did not recover: payload=%q err=%v", got, err)
	}
	if n := src.count(); n != 2 {
		t.Errorf("source fetched %d times, want 2 (the original, and the refetch after eviction)", n)
	}
}

// The cache must own its copy. If it kept the slice the Source returned, the
// Source (or whoever else holds that slice) could change a "verified" blob
// without ever touching the cache.
func TestCacheOwnsItsCopyOfTheFetchedBlob(t *testing.T) {
	priv := trustedOperator(t)
	blob := sealed(t, []byte("payload"), priv, "p")
	src := &stubSource{blobs: map[capmod.ModuleID][]byte{"m": blob}}
	c := capmod.NewCache(src, "p")
	if _, err := c.Get(context.Background(), "m"); err != nil {
		t.Fatal(err)
	}
	if &capmod.CachedBlob(c, "m")[0] == &blob[0] {
		t.Fatal("the cache stored the Source's own slice; a later write through the Source's reference bypasses the cache")
	}
}

// A returned payload must be the caller's, not a window into the cache.
func TestCacheReturnsAPrivateCopyOfThePayload(t *testing.T) {
	priv := trustedOperator(t)
	want := []byte("payload")
	src := &stubSource{blobs: map[capmod.ModuleID][]byte{"m": sealed(t, want, priv, "")}}
	c := capmod.NewCache(src, "")
	a, err := c.Get(context.Background(), "m")
	if err != nil {
		t.Fatal(err)
	}
	a[0] ^= 0xff
	b, err := c.Get(context.Background(), "m")
	if err != nil || !bytes.Equal(b, want) {
		t.Fatalf("a caller scribbling on a returned payload changed what the next Get returns: %q, %v", b, err)
	}
}

func TestFetchErrorIsNotCached(t *testing.T) {
	priv := trustedOperator(t)
	want := []byte("payload")
	src := &stubSource{
		blobs: map[capmod.ModuleID][]byte{"m": sealed(t, want, priv, "p")},
		errs:  map[capmod.ModuleID]error{"m": errors.New("network down")},
	}
	c := capmod.NewCache(src, "p")

	got, err := c.Get(context.Background(), "m")
	if err == nil || got != nil {
		t.Fatalf("a failing source produced payload=%q err=%v", got, err)
	}
	if !errors.Is(err, src.errs["m"]) {
		t.Errorf("err = %v, want the source's error wrapped so the operator sees why", err)
	}
	if capmod.CachedBlob(c, "m") != nil {
		t.Error("a failed fetch left an entry behind")
	}

	src.mu.Lock()
	delete(src.errs, "m")
	src.mu.Unlock()
	got, err = c.Get(context.Background(), "m")
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("after the source recovered, Get still failed (payload=%q err=%v): the first failure was remembered, "+
			"so a transient network error would disable the capability until restart", got, err)
	}
	if n := src.count(); n != 2 {
		t.Errorf("source fetched %d times, want 2: the failure was not retried", n)
	}
}

// A blob that fetches fine but does not verify must not be cached either:
// remembering it would turn one bad serve into a standing refusal, and storing
// unverified bytes at all is what the re-verify rule is there to distrust.
func TestUnverifiedBlobIsNotCached(t *testing.T) {
	trustedOperator(t)
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	src := &stubSource{blobs: map[capmod.ModuleID][]byte{"m": sealed(t, []byte("evil"), stranger, "p")}}
	c := capmod.NewCache(src, "p")
	got, err := c.Get(context.Background(), "m")
	if !errors.Is(err, capmod.ErrBadSignature) || got != nil {
		t.Fatalf("a module signed by an untrusted key was served: payload=%q err=%v", got, err)
	}
	if capmod.CachedBlob(c, "m") != nil {
		t.Error("an unverified blob was cached")
	}
}

// OpenModule treats a signed empty payload as valid (it IS validly signed).
// The cache is where that stops: a zero-byte "plugin" reaching the runner would
// fail there as an exec error that says nothing about why.
func TestZeroBytePayloadIsRefused(t *testing.T) {
	priv := trustedOperator(t)
	for _, psk := range []string{"", "p"} {
		blob := sealed(t, nil, priv, psk)
		if p, err := capmod.OpenModule(blob, psk); err != nil || len(p) != 0 {
			t.Fatalf("precondition: OpenModule should accept a signed empty payload (psk=%q): %q, %v", psk, p, err)
		}
		src := &stubSource{blobs: map[capmod.ModuleID][]byte{"m": blob}}
		c := capmod.NewCache(src, psk)
		got, err := c.Get(context.Background(), "m")
		if !errors.Is(err, capmod.ErrEmptyModule) || got != nil {
			t.Fatalf("psk=%q: a zero-byte module reached the caller: payload=%v err=%v; "+
				"the runner would fail on it with a confusing exec error", psk, got, err)
		}
		if capmod.CachedBlob(c, "m") != nil {
			t.Errorf("psk=%q: a zero-byte module was cached", psk)
		}
	}
}

// Fetched blobs that are not envelopes at all must be refused with the envelope
// layer's own classification, and never with a payload.
func TestCacheRefusesEmptyAndForeignFetches(t *testing.T) {
	trustedOperator(t)
	for name, blob := range map[string][]byte{
		"nil":     nil,
		"empty":   {},
		"foreign": []byte("\x7fELF not an envelope at all"),
	} {
		src := &stubSource{blobs: map[capmod.ModuleID][]byte{"m": blob}}
		c := capmod.NewCache(src, "p")
		if got, err := c.Get(context.Background(), "m"); err == nil || got != nil {
			t.Errorf("%s: payload=%q err=%v, want an error and no payload", name, got, err)
		}
	}
}

func TestCacheRefusesEmptyModuleID(t *testing.T) {
	trustedOperator(t)
	src := &stubSource{}
	c := capmod.NewCache(src, "p")
	if got, err := c.Get(context.Background(), ""); err == nil || got != nil {
		t.Fatalf("empty module id: payload=%q err=%v", got, err)
	}
	if src.count() != 0 {
		t.Error("the source was asked for a module with no name")
	}
}

func TestCacheStopsOnCancelledContext(t *testing.T) {
	priv := trustedOperator(t)
	src := &stubSource{blobs: map[capmod.ModuleID][]byte{"m": sealed(t, []byte("x"), priv, "")}}
	c := capmod.NewCache(src, "")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got, err := c.Get(ctx, "m"); !errors.Is(err, context.Canceled) || got != nil {
		t.Fatalf("cancelled context: payload=%q err=%v, want context.Canceled", got, err)
	}
}

// Signer pinning. signing.VerifyRaw accepts ANY trusted key, so on a host that
// trusts operators A and B a module signed by B passes OpenModule even where the
// build said it must be A's. GetSignedBy is the cache-level gate that closes it.
func TestGetSignedByRefusesAnotherTrustedOperator(t *testing.T) {
	a := trustedOperator(t)
	b, _ := secondOperator(t)
	kidA, kidB := kidOf(t, a), kidOf(t, b)
	if kidA == kidB {
		t.Fatal("the two operators have the same KID; the test cannot distinguish them")
	}
	src := &stubSource{blobs: map[capmod.ModuleID][]byte{"m": sealed(t, []byte("signed by B"), b, "p")}}
	c := capmod.NewCache(src, "p")

	// Unpinned, B's module is accepted: this is the gap, stated as a fact.
	if _, err := c.Get(context.Background(), "m"); err != nil {
		t.Fatalf("precondition: an unpinned Get should accept a module from any trusted key: %v", err)
	}
	// Pinned to A, the same cached entry is refused...
	got, err := c.GetSignedBy(context.Background(), "m", kidA)
	if !errors.Is(err, capmod.ErrBadSignature) || got != nil {
		t.Fatalf("a module signed by operator B was served to a Get pinned to operator A: payload=%q err=%v; "+
			"holding any one trusted key would suffice to author any module", got, err)
	}
	// ...and accepted when pinned to B.
	got, err = c.GetSignedBy(context.Background(), "m", kidB)
	if err != nil || string(got) != "signed by B" {
		t.Fatalf("pinned to the actual signer: payload=%q err=%v", got, err)
	}
	if n := src.count(); n != 1 {
		t.Errorf("source fetched %d times, want 1: the pinned Gets must all be answered from the one cached entry", n)
	}
}

// R17: a pin mismatch is not corruption. The blob is fine; the pin is wrong. It
// must be reported as such, and it must not evict the entry, or one mis-pinned
// caller would thrash a slot every other caller is using.
func TestPinMismatchIsNotCorruptionAndDoesNotEvict(t *testing.T) {
	a := trustedOperator(t)
	b, kidB := secondOperator(t)
	for _, psk := range []string{"p", ""} {
		src := &stubSource{blobs: map[capmod.ModuleID][]byte{"m": sealed(t, []byte("B's"), b, psk)}}
		c := capmod.NewCache(src, psk)
		if _, err := c.GetSignedBy(context.Background(), "m", kidB); err != nil {
			t.Fatal(err)
		}
		entry := capmod.CachedBlob(c, "m")

		for i := 0; i < 3; i++ {
			got, err := c.GetSignedBy(context.Background(), "m", kidOf(t, a))
			if !errors.Is(err, capmod.ErrWrongSigner) || !errors.Is(err, capmod.ErrBadSignature) || got != nil {
				t.Fatalf("psk=%q: mis-pinned Get: payload=%q err=%v, want ErrWrongSigner (also matching ErrBadSignature)", psk, got, err)
			}
			if strings.Contains(err.Error(), "corrupt") || strings.Contains(err.Error(), "tamper") {
				t.Errorf("psk=%q: a wrong pin was reported as corruption: %q; the operator is sent after the wrong problem", psk, err)
			}
		}
		if cur := capmod.CachedBlob(c, "m"); cur == nil || &cur[0] != &entry[0] {
			t.Fatalf("psk=%q: a mis-pinned Get evicted the entry; one bad caller now forces a refetch for everyone", psk)
		}
		if got, err := c.GetSignedBy(context.Background(), "m", kidB); err != nil || string(got) != "B's" {
			t.Fatalf("psk=%q: the correctly pinned caller was affected by the mis-pinned one: %q, %v", psk, got, err)
		}
		if n := src.count(); n != 1 {
			t.Errorf("psk=%q: source fetched %d times, want 1", psk, n)
		}
	}
}

// The distinction must not turn corruption into a wrong-signer report: a damaged
// blob under a pinned Get is still corruption, still evicted.
func TestCorruptionUnderPinnedGetIsStillCorruption(t *testing.T) {
	b, kidB := secondOperator(t)
	src := &stubSource{blobs: map[capmod.ModuleID][]byte{"m": sealed(t, []byte("B's"), b, "p")}}
	c := capmod.NewCache(src, "p")
	if _, err := c.GetSignedBy(context.Background(), "m", kidB); err != nil {
		t.Fatal(err)
	}
	capmod.CachedBlob(c, "m")[20] ^= 1
	_, err := c.GetSignedBy(context.Background(), "m", kidB)
	if err == nil || errors.Is(err, capmod.ErrWrongSigner) {
		t.Fatalf("damaged blob: err=%v, want a corruption error and not ErrWrongSigner", err)
	}
	if capmod.CachedBlob(c, "m") != nil {
		t.Error("a corrupt entry was not evicted")
	}
}

// R17: the evict after a failed re-verify must not delete a newer valid entry
// that a concurrent Get stored in between. The race is staged by hand.
func TestEvictDoesNotRemoveAReplacementEntry(t *testing.T) {
	priv := trustedOperator(t)
	src := &stubSource{blobs: map[capmod.ModuleID][]byte{"m": sealed(t, []byte("p1"), priv, "p")}}
	c := capmod.NewCache(src, "p")
	if _, err := c.Get(context.Background(), "m"); err != nil {
		t.Fatal(err)
	}
	stale := capmod.CachedBlob(c, "m") // what the first Get read and found bad

	fresh := sealed(t, []byte("p2"), priv, "p") // a concurrent Get stores this
	capmod.PutCached(c, "m", fresh)

	if capmod.EvictIfUnchanged(c, "m", stale) {
		t.Fatal("evict removed an entry that is no longer the one that failed verification")
	}
	if cur := capmod.CachedBlob(c, "m"); cur == nil || &cur[0] != &fresh[0] {
		t.Fatal("the newer valid entry was discarded by a stale eviction")
	}
	if !capmod.EvictIfUnchanged(c, "m", fresh) {
		t.Fatal("evict did not remove an entry that is unchanged since it was read")
	}
	if capmod.CachedBlob(c, "m") != nil {
		t.Fatal("entry still present after a matching evict")
	}
}

// The pin is checked on a fresh fetch too, and a refused fetch is not cached.
func TestGetSignedByChecksFreshFetchAndDoesNotCacheRefusal(t *testing.T) {
	a := trustedOperator(t)
	b, kidB := secondOperator(t)
	src := &stubSource{blobs: map[capmod.ModuleID][]byte{"m": sealed(t, []byte("B's"), b, "")}}
	c := capmod.NewCache(src, "")
	if got, err := c.GetSignedBy(context.Background(), "m", kidOf(t, a)); !errors.Is(err, capmod.ErrBadSignature) || got != nil {
		t.Fatalf("fresh fetch signed by B served to a pin on A: payload=%q err=%v", got, err)
	}
	if capmod.CachedBlob(c, "m") != nil {
		t.Error("a blob that failed its pin was cached")
	}
	if _, err := c.GetSignedBy(context.Background(), "m", kidB); err != nil {
		t.Fatalf("pin on the true signer after a refusal: %v", err)
	}
}

// An empty KID must never mean "no pin". A caller whose manifest lookup came
// back empty has to get a refusal, not a silent downgrade to any-trusted-key.
func TestGetSignedByEmptyKIDFailsClosed(t *testing.T) {
	a := trustedOperator(t)
	src := &stubSource{blobs: map[capmod.ModuleID][]byte{"m": sealed(t, []byte("x"), a, "")}}
	c := capmod.NewCache(src, "")
	got, err := c.GetSignedBy(context.Background(), "m", "")
	if err == nil || got != nil {
		t.Fatalf("an empty signer KID was treated as no pin: payload=%q err=%v", got, err)
	}
	if !errors.Is(err, capmod.ErrNoSigner) {
		t.Errorf("err = %v, want ErrNoSigner so the caller can see it passed no pin", err)
	}
	if n := src.count(); n != 0 {
		t.Errorf("source fetched %d times for a call with no signer KID, want 0: the refusal must come before any fetch, "+
			"or an unpinned request reaches the Source", n)
	}
}

// P4: the agent leaves no disk artefacts. Every location the standard library
// would resolve a scratch or cache path from is pointed at an empty directory
// first, so a cache that persisted anywhere it could find would write there.
func TestCacheDoesNotTouchDisk(t *testing.T) {
	priv := trustedOperator(t)
	root := t.TempDir()
	tmp, home, work := filepath.Join(root, "tmp"), filepath.Join(root, "home"), filepath.Join(root, "cwd")
	for _, d := range []string{tmp, home, work} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("TMPDIR", tmp)
	t.Setenv("TMP", tmp)
	t.Setenv("TEMP", tmp)
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_CACHE_HOME", filepath.Join(home, ".cache"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, ".local"))
	t.Chdir(work)

	src := &stubSource{blobs: map[capmod.ModuleID][]byte{"m": sealed(t, []byte("payload"), priv, "p")}}
	c := capmod.NewCache(src, "p")
	for i := 0; i < 3; i++ {
		if _, err := c.Get(context.Background(), "m"); err != nil {
			t.Fatal(err)
		}
	}
	c.GetSignedBy(context.Background(), "m", kidOf(t, priv))
	c.Get(context.Background(), "absent")

	for _, d := range []string{tmp, home, work} {
		var found []string
		filepath.WalkDir(d, func(p string, _ fs.DirEntry, err error) error {
			if err == nil && p != d {
				found = append(found, p)
			}
			return nil
		})
		if len(found) > 0 {
			t.Errorf("the cache wrote to disk under %s: %v; the agent must leave no disk artefact", d, found)
		}
	}
}

// The dynamic test above only sees paths a test happens to exercise. This one
// asks the source: source.go must not import os (or anything that stages files)
// at all, so a persisting code path cannot be added without tripping it.
func TestSourceFileImportsNothingThatCanWriteFiles(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "source.go", nil, parser.ImportsOnly)
	if err != nil {
		t.Fatal(err)
	}
	banned := map[string]bool{"os": true, "io/ioutil": true, "io/fs": true, "path/filepath": true, "os/exec": true}
	for _, imp := range f.Imports {
		p, _ := strconv.Unquote(imp.Path.Value)
		if banned[p] {
			t.Errorf("source.go imports %q; the module cache is memory-only (P4) and must not be able to reach the filesystem", p)
		}
	}
}

// OpenModuleBy is the envelope-level primitive under GetSignedBy: it must keep
// the unseal-then-verify order and the nil-payload-on-error rule of OpenModule.
func TestOpenModuleByPinsTheSigner(t *testing.T) {
	a := trustedOperator(t)
	b, kidB := secondOperator(t)
	blob := sealed(t, []byte("m"), b, "p")

	if got, err := capmod.OpenModuleBy(blob, "p", kidB); err != nil || string(got) != "m" {
		t.Fatalf("pinned to the true signer: %q, %v", got, err)
	}
	for name, kid := range map[string]string{"other trusted operator": kidOf(t, a), "empty": "", "unknown": "0000000000000000"} {
		if got, err := capmod.OpenModuleBy(blob, "p", kid); !errors.Is(err, capmod.ErrBadSignature) || got != nil {
			t.Errorf("pin %s: payload=%q err=%v, want ErrBadSignature and no payload", name, got, err)
		}
	}
	if _, err := capmod.OpenModuleBy(blob, "wrong-psk", kidB); !errors.Is(err, capmod.ErrSealOpen) {
		t.Errorf("wrong PSK with a valid pin: err=%v, want ErrSealOpen (the pin must not change the seal taxonomy)", err)
	}
}

// A cache with no Source is a fact about the build, and a caller needs to be able
// to say so by name rather than by matching message text.
func TestCacheWithNoSourceReportsErrNoSource(t *testing.T) {
	_, err := capmod.NewCache(nil, "psk").Get(context.Background(), "m")
	if !errors.Is(err, capmod.ErrNoSource) {
		t.Fatalf("err = %v, want ErrNoSource; a caller cannot tell a build with nowhere to fetch from from a failed fetch", err)
	}
}
