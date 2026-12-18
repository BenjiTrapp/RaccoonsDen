package armory

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPrivateRepoInitLayout(t *testing.T) {
	dir := t.TempDir()
	repo, err := OpenPrivateRepo(dir)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := repo.Init(); err != nil {
		t.Fatalf("init: %v", err)
	}

	for _, sub := range []string{"bofs", "signatures", "sdk", filepath.Join("sdk", "example")} {
		if fi, err := os.Stat(filepath.Join(dir, sub)); err != nil || !fi.IsDir() {
			t.Errorf("expected directory %s: %v", sub, err)
		}
	}
	// SDK files must be dropped.
	for _, f := range []string{
		filepath.Join("sdk", "beacon_compatibility.h"),
		filepath.Join("sdk", "beacon_compatibility.c"),
		filepath.Join("sdk", "Makefile.bof"),
		filepath.Join("sdk", "example", "hello.c"),
	} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Errorf("expected SDK file %s: %v", f, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "index.json")); err != nil {
		t.Errorf("expected index.json: %v", err)
	}
}

func TestPrivateRepoAddPersistsAndReopens(t *testing.T) {
	dir := t.TempDir()
	repo, _ := OpenPrivateRepo(dir)
	if err := repo.Init(); err != nil {
		t.Fatalf("init: %v", err)
	}

	data := []byte("\x7fELF fake linux bof")
	entry, err := repo.Add(AddOptions{
		Name:        "whoami",
		Description: "recon",
		Author:      "op",
		OS:          OSLinux,
		Arch:        ArchX64,
		Data:        data,
	})
	if err != nil {
		t.Fatalf("add: %v", err)
	}
	if entry.Source != SourcePrivate {
		t.Errorf("source = %q, want %q", entry.Source, SourcePrivate)
	}
	if entry.Format != FormatELF {
		t.Errorf("format = %q, want elf", entry.Format)
	}
	if entry.EntryPoint != "go" {
		t.Errorf("entrypoint = %q, want go", entry.EntryPoint)
	}
	if entry.SHA256 != ComputeSHA256(data) {
		t.Errorf("sha256 mismatch")
	}

	// Reopen and confirm persistence.
	repo2, err := OpenPrivateRepo(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if repo2.Count() != 1 {
		t.Fatalf("count after reopen = %d, want 1", repo2.Count())
	}
	got, err := repo2.ReadArtifact("whoami", OSLinux, ArchX64)
	if err != nil {
		t.Fatalf("read artifact: %v", err)
	}
	if string(got) != string(data) {
		t.Error("artifact bytes differ after reopen")
	}
}

func TestPrivateRepoAddReplacesVariant(t *testing.T) {
	dir := t.TempDir()
	repo, _ := OpenPrivateRepo(dir)
	repo.Init()

	repo.Add(AddOptions{Name: "x", OS: OSLinux, Arch: ArchX64, Data: []byte("v1")})
	repo.Add(AddOptions{Name: "x", OS: OSLinux, Arch: ArchX64, Data: []byte("v2-longer")})

	if repo.Count() != 1 {
		t.Fatalf("count = %d, want 1 (same name/os/arch should replace)", repo.Count())
	}
	got, _ := repo.ReadArtifact("x", OSLinux, ArchX64)
	if string(got) != "v2-longer" {
		t.Errorf("artifact = %q, want v2-longer", got)
	}

	// A different arch is a separate variant.
	repo.Add(AddOptions{Name: "x", OS: OSLinux, Arch: ArchARM64, Data: []byte("arm")})
	if repo.Count() != 2 {
		t.Fatalf("count = %d, want 2 after adding arm64 variant", repo.Count())
	}
}

func TestPrivateRepoSignAndVerify(t *testing.T) {
	dir := t.TempDir()
	repo, _ := OpenPrivateRepo(dir)
	repo.Init()

	pub, priv := mustKeypair(t)
	data := []byte("signed bof")
	if _, err := repo.Add(AddOptions{
		Name: "signed", OS: OSLinux, Arch: ArchX64, Data: data, PrivKey: priv,
	}); err != nil {
		t.Fatalf("add signed: %v", err)
	}

	sig, ok := repo.ReadSignature("signed", OSLinux, ArchX64)
	if !ok {
		t.Fatal("expected a signature")
	}
	if !VerifyData(pub, data, sig) {
		t.Fatal("stored signature does not verify against original data")
	}

	// Unsigned BOF has no signature.
	repo.Add(AddOptions{Name: "plain", OS: OSLinux, Arch: ArchX64, Data: []byte("plain")})
	if _, ok := repo.ReadSignature("plain", OSLinux, ArchX64); ok {
		t.Fatal("unsigned BOF should have no signature")
	}
}

func TestPrivateRepoGetFallback(t *testing.T) {
	dir := t.TempDir()
	repo, _ := OpenPrivateRepo(dir)
	repo.Init()

	repo.Add(AddOptions{Name: "any", OS: OSAny, Arch: ArchAny, Data: []byte("universal")})

	// Exact platform request should still find the OSAny/ArchAny variant.
	e, ok := repo.Get("any", OSWindows, ArchX64)
	if !ok {
		t.Fatal("expected fallback match for OSAny/ArchAny entry")
	}
	if e.Name != "any" {
		t.Errorf("name = %q", e.Name)
	}

	if _, ok := repo.Get("missing", OSLinux, ArchX64); ok {
		t.Fatal("expected no match for missing BOF")
	}
}

func TestPrivateRepoProviderInterface(t *testing.T) {
	dir := t.TempDir()
	repo, _ := OpenPrivateRepo(dir)
	repo.Init()

	// OSAny/ArchAny so Fetch matches whatever runtime the test runs on.
	data := []byte("portable bof")
	repo.Add(AddOptions{Name: "port", OS: OSAny, Arch: ArchAny, Data: data})

	var _ Provider = repo
	if repo.Name() != SourcePrivate {
		t.Errorf("provider name = %q, want %q", repo.Name(), SourcePrivate)
	}

	entries, err := repo.List()
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("list len = %d, want 1", len(entries))
	}

	got, err := repo.Fetch("port")
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if string(got) != string(data) {
		t.Error("fetch returned wrong bytes")
	}
}

func TestPrivateRepoRemove(t *testing.T) {
	dir := t.TempDir()
	repo, _ := OpenPrivateRepo(dir)
	repo.Init()

	pub, priv := mustKeypair(t)
	_ = pub
	repo.Add(AddOptions{Name: "gone", OS: OSLinux, Arch: ArchX64, Data: []byte("bytes"), PrivKey: priv})

	if err := repo.Remove("gone", OSLinux, ArchX64); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if repo.Count() != 0 {
		t.Fatalf("count after remove = %d, want 0", repo.Count())
	}
	// Artifact and signature files should be gone.
	if _, err := os.Stat(filepath.Join(dir, "bofs", "gone_linux_x64.o")); !os.IsNotExist(err) {
		t.Error("artifact file still present after remove")
	}
	if _, err := os.Stat(filepath.Join(dir, "signatures", "gone_linux_x64.o.sig")); !os.IsNotExist(err) {
		t.Error("signature file still present after remove")
	}

	// Removing a missing entry is a no-op.
	if err := repo.Remove("nope", OSLinux, ArchX64); err != nil {
		t.Errorf("remove missing returned error: %v", err)
	}
}

func TestDefaultPrivateDir(t *testing.T) {
	dir := DefaultPrivateDir()
	// Empty only if the home dir can't be resolved; in CI it should be set.
	if dir == "" {
		t.Skip("home dir not resolvable in this environment")
	}
	if filepath.Base(dir) != "armory" || filepath.Base(filepath.Dir(dir)) != ".raccoons" {
		t.Errorf("DefaultPrivateDir = %q, want .../.raccoons/armory", dir)
	}
}

func TestOpenPrivateRepoErrors(t *testing.T) {
	if _, err := OpenPrivateRepo(""); err == nil {
		t.Fatal("expected error for empty dir")
	}

	// Missing index → empty repo, no error.
	empty, err := OpenPrivateRepo(t.TempDir())
	if err != nil {
		t.Fatalf("missing index should not error: %v", err)
	}
	if empty.Count() != 0 {
		t.Errorf("fresh repo count = %d, want 0", empty.Count())
	}

	// Corrupt index → error.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenPrivateRepo(dir); err == nil {
		t.Fatal("expected error for corrupt index")
	}
}

func TestPrivateRepoDirAndInitIdempotent(t *testing.T) {
	dir := t.TempDir()
	repo, _ := OpenPrivateRepo(dir)
	if repo.Dir() != dir {
		t.Errorf("Dir() = %q, want %q", repo.Dir(), dir)
	}
	if err := repo.Init(); err != nil {
		t.Fatalf("init: %v", err)
	}

	// Mark an SDK file, then re-init: writeSDK must not clobber operator edits,
	// and Init must not error or reset the index.
	marker := filepath.Join(dir, "sdk", "README.md")
	if err := os.WriteFile(marker, []byte("OPERATOR EDIT"), 0o600); err != nil {
		t.Fatal(err)
	}
	repo.Add(AddOptions{Name: "keep", OS: OSAny, Arch: ArchAny, Data: []byte("x")})
	if err := repo.Init(); err != nil {
		t.Fatalf("second init: %v", err)
	}
	got, _ := os.ReadFile(marker)
	if string(got) != "OPERATOR EDIT" {
		t.Error("re-init clobbered an existing SDK file")
	}
	if repo.Count() != 1 {
		t.Errorf("re-init changed record count = %d, want 1", repo.Count())
	}
}

func TestPrivateRepoAddValidation(t *testing.T) {
	dir := t.TempDir()
	repo, _ := OpenPrivateRepo(dir)
	repo.Init()

	if _, err := repo.Add(AddOptions{Name: "", Data: []byte("x")}); err == nil {
		t.Error("expected error for empty name")
	}
	if _, err := repo.Add(AddOptions{Name: "n", Data: nil}); err == nil {
		t.Error("expected error for empty data")
	}
	// Signing key of the wrong length must be rejected.
	if _, err := repo.Add(AddOptions{Name: "n", Data: []byte("x"), PrivKey: []byte("short")}); err == nil {
		t.Error("expected error for wrong-length signing key")
	}

	// A non-PE Windows object defaults to COFF/.obj and entrypoint "go". Use a
	// real COFF machine word (AMD64) as filler so it is not mistaken for a PE —
	// "MZ" itself is the PE magic and now classifies as a BOF-PE (see below).
	e, err := repo.Add(AddOptions{Name: "w", OS: OSWindows, Arch: ArchX64, Data: []byte{0x64, 0x86, 0x00, 0x00}})
	if err != nil {
		t.Fatalf("add windows: %v", err)
	}
	if e.Format != FormatCOFF {
		t.Errorf("windows format = %q, want coff", e.Format)
	}
	if e.EntryPoint != "go" {
		t.Errorf("windows entrypoint = %q, want go", e.EntryPoint)
	}
	if _, err := os.Stat(filepath.Join(dir, "bofs", "w_windows_x64.obj")); err != nil {
		t.Errorf("expected .obj artifact for COFF: %v", err)
	}

	// A full PE image ("MZ...") is detected as a BOF-PE regardless of OS: it is
	// stored as .pe with no "go" entry point (it runs reflectively via RunPE).
	pe, err := repo.Add(AddOptions{Name: "p", OS: OSWindows, Arch: ArchX64, Data: []byte("MZ\x90\x00")})
	if err != nil {
		t.Fatalf("add bof-pe: %v", err)
	}
	if pe.Format != FormatPE {
		t.Errorf("bof-pe format = %q, want pe", pe.Format)
	}
	if pe.EntryPoint != "" {
		t.Errorf("bof-pe entrypoint = %q, want empty", pe.EntryPoint)
	}
	if _, err := os.Stat(filepath.Join(dir, "bofs", "p_windows_x64.pe")); err != nil {
		t.Errorf("expected .pe artifact for BOF-PE: %v", err)
	}
}

func TestPrivateRepoAddSharedLib(t *testing.T) {
	dir := t.TempDir()
	repo, _ := OpenPrivateRepo(dir)
	repo.Init()

	// A preload .so is itself an ELF, so the kind must be set explicitly — with it,
	// the entry is stored as .so with NO "go" entry point (it is not object-loaded).
	pub, priv := mustKeypair(t)
	data := []byte("\x7fELF preload shared object bytes")
	e, err := repo.Add(AddOptions{
		Name: "tlscap", OS: OSLinux, Arch: ArchX64, Format: FormatSharedLib,
		Data: data, PrivKey: priv,
	})
	if err != nil {
		t.Fatalf("add shared lib: %v", err)
	}
	if e.Format != FormatSharedLib {
		t.Errorf("format = %q, want so", e.Format)
	}
	if !e.Format.IsPreload() {
		t.Error("FormatSharedLib should report IsPreload()")
	}
	if e.EntryPoint != "" {
		t.Errorf("preload lib entrypoint = %q, want empty (no BOF go())", e.EntryPoint)
	}
	if _, err := os.Stat(filepath.Join(dir, "bofs", "tlscap_linux_x64.so")); err != nil {
		t.Errorf("expected .so artifact: %v", err)
	}
	// Signing still works on the format-agnostic envelope.
	sig, ok := repo.ReadSignature("tlscap", OSLinux, ArchX64)
	if !ok || !VerifyData(pub, data, sig) {
		t.Error("shared-lib signature missing or does not verify")
	}

	// The macOS counterpart stores as .dylib and is likewise a preload kind.
	dy, err := repo.Add(AddOptions{
		Name: "tlscap", OS: OSAny, Arch: ArchARM64, Format: FormatDylib,
		Data: []byte("\xcf\xfa\xed\xfe mach-o dylib"),
	})
	if err != nil {
		t.Fatalf("add dylib: %v", err)
	}
	if !dy.Format.IsPreload() || dy.EntryPoint != "" {
		t.Errorf("dylib: preload=%v entry=%q", dy.Format.IsPreload(), dy.EntryPoint)
	}
	if _, err := os.Stat(filepath.Join(dir, "bofs", "tlscap_any_arm64.dylib")); err != nil {
		t.Errorf("expected .dylib artifact: %v", err)
	}
}

func TestPrivateRepoListOrdering(t *testing.T) {
	dir := t.TempDir()
	repo, _ := OpenPrivateRepo(dir)
	repo.Init()

	// Insert out of order across all three sort keys (name, os, arch).
	repo.Add(AddOptions{Name: "bravo", OS: OSWindows, Arch: ArchX64, Data: []byte("1")})
	repo.Add(AddOptions{Name: "alpha", OS: OSLinux, Arch: ArchARM64, Data: []byte("2")})
	repo.Add(AddOptions{Name: "alpha", OS: OSLinux, Arch: ArchX64, Data: []byte("3")})
	repo.Add(AddOptions{Name: "alpha", OS: OSWindows, Arch: ArchX64, Data: []byte("4")})

	entries, err := repo.List()
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	type key struct {
		n string
		o OS
		a Arch
	}
	got := make([]key, len(entries))
	for i, e := range entries {
		got[i] = key{e.Name, e.OS, e.Arch}
	}
	want := []key{
		{"alpha", OSLinux, ArchARM64},
		{"alpha", OSLinux, ArchX64},
		{"alpha", OSWindows, ArchX64},
		{"bravo", OSWindows, ArchX64},
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("entry[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestPrivateRepoInitError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: directory permissions are not enforced")
	}
	base := t.TempDir()
	// Make base read-only so MkdirAll of the repo subdirs fails.
	if err := os.Chmod(base, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(base, 0o700) })

	repo, err := OpenPrivateRepo(filepath.Join(base, "armory"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := repo.Init(); err == nil {
		t.Fatal("expected Init to fail on unwritable parent")
	}
}

func TestPrivateRepoFetchMissing(t *testing.T) {
	dir := t.TempDir()
	repo, _ := OpenPrivateRepo(dir)
	repo.Init()
	if _, err := repo.Fetch("nope"); err == nil {
		t.Fatal("expected error fetching missing BOF")
	}
}

func TestPrivateRepoReadArtifactMissingVariant(t *testing.T) {
	dir := t.TempDir()
	repo, _ := OpenPrivateRepo(dir)
	repo.Init()
	repo.Add(AddOptions{Name: "x", OS: OSLinux, Arch: ArchX64, Data: []byte("x")})
	if _, err := repo.ReadArtifact("x", OSWindows, ArchARM64); err == nil {
		t.Fatal("expected error for missing variant")
	}
}

func TestPrivateRepoReadArtifactDetectsCorruption(t *testing.T) {
	dir := t.TempDir()
	repo, _ := OpenPrivateRepo(dir)
	repo.Init()
	repo.Add(AddOptions{Name: "c", OS: OSLinux, Arch: ArchX64, Data: []byte("good")})

	// Corrupt the artifact on disk.
	if err := os.WriteFile(filepath.Join(dir, "bofs", "c_linux_x64.o"), []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.ReadArtifact("c", OSLinux, ArchX64); err == nil {
		t.Fatal("expected SHA256 mismatch error for corrupted artifact")
	}
}
