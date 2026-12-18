package mutate

import (
	"bytes"
	"debug/elf"
	"debug/pe"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// buildTiny cross-compiles a trivial stdlib-only Go program for goos/goarch with
// CGO disabled and returns the resulting binary bytes. Skips (not fails) if the
// toolchain cannot produce that target on this host.
func buildTiny(t *testing.T, goos, goarch string) []byte {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join(dir, "main.go")
	// fmt import ensures a realistic set of sections + a Go build ID.
	prog := "package main\nimport \"fmt\"\nfunc main(){ fmt.Println(\"hi\") }\n"
	if err := os.WriteFile(src, []byte(prog), 0644); err != nil {
		t.Fatalf("write src: %v", err)
	}
	out := filepath.Join(dir, "bin")
	cmd := exec.Command("go", "build", "-o", out, src)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=0")
	if o, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("cannot cross-compile %s/%s on this host: %v\n%s", goos, goarch, err, o)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read built binary: %v", err)
	}
	return b
}

func TestMutatePE(t *testing.T) {
	orig := buildTiny(t, "windows", "amd64")
	if sniff(orig) != FormatPE {
		t.Fatalf("built binary is not a PE (sniff=%q)", sniff(orig))
	}
	raw := append([]byte(nil), orig...)

	out, rep, err := Bytes(raw, FormatPE)
	if err != nil {
		t.Fatalf("Bytes: %v", err)
	}
	if len(out) != len(orig) {
		t.Fatalf("mutation changed file length: %d -> %d", len(orig), len(out))
	}

	f, err := pe.NewFile(bytes.NewReader(out))
	if err != nil {
		t.Fatalf("mutated PE no longer parses: %v", err)
	}
	defer f.Close()

	if f.FileHeader.TimeDateStamp != 0 {
		t.Errorf("TimeDateStamp not cleared: %#x", f.FileHeader.TimeDateStamp)
	}
	var checksum uint32
	switch oh := f.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		checksum = oh.CheckSum
	case *pe.OptionalHeader64:
		checksum = oh.CheckSum
	}
	if checksum != 0 {
		t.Errorf("CheckSum not cleared: %#x", checksum)
	}
	for _, s := range f.Sections {
		if s.Name != "" {
			t.Errorf("section name not wiped: %q", s.Name)
		}
	}
	if bytes.Contains(out, goBuildIDPrefix) {
		t.Error("Go build ID string still present after mutation")
	}
	// The original must have actually contained the tells we claim to remove,
	// otherwise the test proves nothing.
	if !bytes.Contains(orig, goBuildIDPrefix) {
		t.Skip("toolchain did not embed a Go build ID string; nothing to prove")
	}
	t.Logf("PE report: %s", rep)
}

func TestMutateELF(t *testing.T) {
	orig := buildTiny(t, "linux", "amd64")
	if sniff(orig) != FormatELF {
		t.Fatalf("built binary is not an ELF (sniff=%q)", sniff(orig))
	}

	// Capture pre-mutation invariants + the build-id note location.
	ef0, err := elf.NewFile(bytes.NewReader(orig))
	if err != nil {
		t.Fatalf("parse original ELF: %v", err)
	}
	entry0 := ef0.Entry
	progs0 := len(ef0.Progs)
	var noteOff, noteSize uint64
	for _, s := range ef0.Sections {
		if s.Name == ".note.go.buildid" && s.Type == elf.SHT_NOTE {
			noteOff, noteSize = s.Offset, s.FileSize
		}
	}
	ef0.Close()

	raw := append([]byte(nil), orig...)
	out, rep, err := Bytes(raw, FormatELF)
	if err != nil {
		t.Fatalf("Bytes: %v", err)
	}
	if len(out) != len(orig) {
		t.Fatalf("mutation changed file length: %d -> %d", len(orig), len(out))
	}

	f, err := elf.NewFile(bytes.NewReader(out))
	if err != nil {
		t.Fatalf("mutated ELF no longer parses: %v", err)
	}
	defer f.Close()

	// Section header table stripped, but the loadable image is untouched.
	if len(f.Sections) != 0 {
		t.Errorf("section headers not stripped: %d remain", len(f.Sections))
	}
	if f.Entry != entry0 {
		t.Errorf("entry point changed: %#x -> %#x", entry0, f.Entry)
	}
	if len(f.Progs) != progs0 {
		t.Errorf("program header count changed: %d -> %d", progs0, len(f.Progs))
	}
	// e_shoff must be zeroed in the raw header (ELF64 offset 0x28).
	if shoff := binary.LittleEndian.Uint64(out[0x28:]); shoff != 0 {
		t.Errorf("e_shoff not zeroed: %#x", shoff)
	}
	// The build-id note bytes must be zeroed.
	if noteSize > 0 {
		region := out[noteOff : noteOff+noteSize]
		if !isAllZero(region) {
			t.Error("build-id note not zeroed")
		}
	} else {
		t.Log("no .note.go.buildid section in original; skipping note-zero assertion")
	}
	t.Logf("ELF report: %s", rep)
}

// Mach-O used to be sniffed as unsupported and silently skipped. It is now
// RECOGNISED, and the default goal REFUSES it with a reason — which is the
// honest version of the same outcome: nothing is written, but the operator is
// told why rather than being left to think the pass ran.
func TestMachOIsRecognisedAndRefusedWithoutResigning(t *testing.T) {
	mach := buildTiny(t, "darwin", "arm64")
	if got := sniff(mach); got != FormatMachO {
		t.Fatalf("darwin build sniffed as %q, want macho", got)
	}
	raw := append([]byte(nil), mach...)
	_, _, err := Bytes(raw, FormatForOS("darwin"))
	if err == nil {
		t.Fatal("the default goal edited a Mach-O without re-signing; the image would " +
			"not start, which is worse than leaving it alone")
	}
	if !strings.Contains(err.Error(), "code signature") {
		t.Errorf("the refusal does not name the reason: %v", err)
	}
	if !bytes.Equal(raw, mach) {
		t.Error("a refused Mach-O was modified anyway")
	}
}

// A truly unsupported container is still a silent no-op.
func TestUnsupportedIsNoOp(t *testing.T) {
	raw := []byte("#!/bin/sh\necho not a binary container\n")
	orig := append([]byte(nil), raw...)
	out, rep, err := Bytes(raw, sniff(raw))
	if err != nil {
		t.Fatalf("Bytes: %v", err)
	}
	if !bytes.Equal(out, orig) {
		t.Error("unsupported format was modified")
	}
	if len(rep.Applied) != 0 {
		t.Errorf("unsupported format reported mutations: %v", rep.Applied)
	}
}

func TestFileRoundTripPE(t *testing.T) {
	orig := buildTiny(t, "windows", "amd64")
	dir := t.TempDir()
	path := filepath.Join(dir, "rascal.exe")
	if err := os.WriteFile(path, orig, 0o755); err != nil {
		t.Fatalf("write: %v", err)
	}

	rep, err := File(path)
	if err != nil {
		t.Fatalf("File: %v", err)
	}
	if rep.Format != FormatPE {
		t.Fatalf("expected PE, got %q", rep.Format)
	}

	mutated, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("re-read: %v", err)
	}
	if bytes.Equal(mutated, orig) {
		t.Error("File() did not change the binary on disk")
	}
	if _, err := pe.NewFile(bytes.NewReader(mutated)); err != nil {
		t.Errorf("mutated file on disk no longer parses: %v", err)
	}
	// Mode preserved through the atomic replace.
	if fi, err := os.Stat(path); err == nil && fi.Mode().Perm() != 0o755 {
		t.Errorf("file mode not preserved: %v", fi.Mode().Perm())
	}
}

func TestFormatForOS(t *testing.T) {
	cases := map[string]Format{
		"windows": FormatPE,
		"linux":   FormatELF,
		"freebsd": FormatELF,
		"darwin":  FormatMachO,
		"ios":     FormatMachO,
		"js":      FormatUnsupported,
	}
	for goos, want := range cases {
		if got := FormatForOS(goos); got != want {
			t.Errorf("FormatForOS(%q) = %q, want %q", goos, got, want)
		}
	}
}
