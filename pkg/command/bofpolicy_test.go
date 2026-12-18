//go:build !nocap_bof

package command

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/bof"
)

// resetSignedPolicy restores the global enforcement toggle after a test.
func resetSignedPolicy(t *testing.T) {
	t.Helper()
	prev := RequireSignedBOFs()
	t.Cleanup(func() { SetRequireSignedBOFs(prev) })
}

func TestOpenBOF_UnsignedAcceptedWhenOff(t *testing.T) {
	resetSignedPolicy(t)
	SetRequireSignedBOFs(false)

	raw := []byte("bare-coff-bytes")
	payload, signed, err := openBOF(raw)
	if err != nil {
		t.Fatalf("unsigned BOF rejected with enforcement off: %v", err)
	}
	if signed {
		t.Fatal("bare blob should not be reported as signed")
	}
	if !bytes.Equal(payload, raw) {
		t.Fatal("payload should be returned unchanged")
	}
}

func TestOpenBOF_UnsignedRejectedWhenStrict(t *testing.T) {
	resetSignedPolicy(t)
	SetRequireSignedBOFs(true)

	if _, _, err := openBOF([]byte("bare-coff-bytes")); err == nil {
		t.Fatal("unsigned BOF must be rejected under --require-signed-bofs")
	} else if !strings.Contains(err.Error(), "unsigned BOF rejected") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestOpenBOF_ForgedEnvelopeAlwaysRejected(t *testing.T) {
	resetSignedPolicy(t)
	// An envelope signed by a key the rascal does NOT trust must be rejected
	// regardless of the enforcement toggle (it is framed, so it can't be treated
	// as unsigned passthrough).
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	forged, err := bof.SealSigned([]byte("evil"), priv)
	if err != nil {
		t.Fatal(err)
	}
	for _, strict := range []bool{false, true} {
		SetRequireSignedBOFs(strict)
		if _, _, err := openBOF(forged); err == nil {
			t.Fatalf("forged envelope accepted (strict=%v)", strict)
		}
	}
}

// TestBofRun_StrictRejectsUnsignedCacheEntry drives the preload→run path: an
// unsigned preload is cached (enforcement off), then run must fail once strict
// enforcement is on because the entry is not verified.
func TestBofRun_StrictRejectsUnsignedCacheEntry(t *testing.T) {
	resetSignedPolicy(t)
	SetRequireSignedBOFs(false)

	// Preload an unsigned blob; capture the returned cache id.
	blob := []byte("unsigned-coff-payload")
	out, err := NewBofPreloadCommand().Execute(context.Background(), base64.StdEncoding.EncodeToString(blob))
	if err != nil {
		t.Fatalf("preload: %v", err)
	}
	if !strings.Contains(out, "unsigned") {
		t.Fatalf("preload should report unsigned, got %q", out)
	}
	fields := strings.Fields(out) // "cached N bytes as <id> (unsigned)"
	var id string
	for i, f := range fields {
		if f == "as" && i+1 < len(fields) {
			id = fields[i+1]
		}
	}
	if id == "" {
		t.Fatalf("could not parse cache id from %q", out)
	}

	// Now flip to strict: running the unsigned cache entry must be refused
	// before the loader is invoked.
	SetRequireSignedBOFs(true)
	if _, err := NewBofRunCommand().Execute(context.Background(), id); err == nil {
		t.Fatal("bof-run executed an unsigned cache entry under strict enforcement")
	} else if !strings.Contains(err.Error(), "unsigned") {
		t.Fatalf("unexpected error: %v", err)
	}

	// Clean the shared cache so other tests start empty.
	_, _ = NewBofFlushCommand().Execute(context.Background(), "")
}
