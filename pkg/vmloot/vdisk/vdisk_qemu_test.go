package vdisk

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestQemuImageRoundTrip is a local end-to-end check: it asks qemu-img to encode
// a known raw payload into each real container format, then verifies our readers
// reconstruct the original bytes exactly. This validates the parsers against a
// real-world encoder, not just our own hand-built fixtures. It SKIPS when qemu-img
// is unavailable (keeps CI green on hosts without it).
func TestQemuImageRoundTrip(t *testing.T) {
	qemu, err := exec.LookPath("qemu-img")
	if err != nil {
		t.Skip("qemu-img not found; skipping container round-trip E2E")
	}

	dir := t.TempDir()
	rawPath := filepath.Join(dir, "src.raw")

	// 8 MiB of a deterministic, all-nonzero pattern so every container block is
	// allocated (exercises the allocated-block path, not just sparse zeros).
	const rawSize = 8 << 20
	raw := make([]byte, rawSize)
	for i := range raw {
		raw[i] = byte(i*131+7) | 1 // never zero
	}
	if err := os.WriteFile(rawPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name       string
		out        string
		convertArg []string
		wantFormat string
	}{
		{"vhd-dynamic", "out.vhd", []string{"-O", "vpc", "-o", "subformat=dynamic"}, "vhd-dynamic"},
		{"vhdx", "out.vhdx", []string{"-O", "vhdx"}, "vhdx"},
		{"vmdk-sparse", "out.vmdk", []string{"-O", "vmdk", "-o", "subformat=monolithicSparse"}, "vmdk-sparse"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			outPath := filepath.Join(dir, tc.out)
			args := append([]string{"convert", "-f", "raw"}, tc.convertArg...)
			args = append(args, rawPath, outPath)
			if out, err := exec.Command(qemu, args...).CombinedOutput(); err != nil {
				t.Skipf("qemu-img convert (%s) failed: %v\n%s", tc.name, err, out)
			}

			fh, err := os.Open(outPath)
			if err != nil {
				t.Fatal(err)
			}
			defer fh.Close()
			fi, _ := fh.Stat()

			d, err := Open(fh, fi.Size(), tc.out)
			if err != nil {
				t.Fatalf("Open %s: %v", tc.name, err)
			}
			if d.Format() != tc.wantFormat {
				t.Fatalf("Format = %q, want %q", d.Format(), tc.wantFormat)
			}
			if d.Size() < rawSize {
				t.Fatalf("Size = %d, want >= %d", d.Size(), rawSize)
			}

			got := make([]byte, rawSize)
			if _, err := d.ReadAt(got, 0); err != nil && err != io.EOF {
				t.Fatalf("ReadAt: %v", err)
			}
			if !bytes.Equal(got, raw) {
				// Report the first divergence for a useful failure.
				for i := range got {
					if got[i] != raw[i] {
						t.Fatalf("%s: byte %d = %#x, want %#x", tc.name, i, got[i], raw[i])
					}
				}
			}
		})
	}
}
