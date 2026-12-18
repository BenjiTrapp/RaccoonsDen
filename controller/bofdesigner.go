package main

// BOF Designer engine — the controller-local "write → compile → deploy" loop for
// Beacon Object Files (see bofdesignerapi.go for the HTTP surface, static/graph.gohtml
// for the UI). It shells out on the OPERATOR host (loopback trust model, same as the
// evasion live-build engine in buildengine.go) to turn edited source into a compiled
// object, runs an automatic OPSEC lint, and hands the object to the Private Armory.
//
// Two compilers:
//   - C          → `zig cc` (the bof-src/*/build.sh convention: freestanding, no PIC/
//                  GOT, no stack protector / unwind / CET). Falls back to gcc/mingw.
//   - Entropia   → `entc compile <f>.etpy --type=bof --opsec=<flags>` — an optional
//                  Rust compiler (entropykit/entropia) that emits COFF BOFs with
//                  per-build polymorphism. Detect-and-use-if-present; Windows-x64 only.
//
// Source lives in an operator designer dir (~/.raccoons/bof-designer/<name>/), OUTSIDE
// the git repo, so compiling never dirties the working tree. Compiled objects are
// added to the Private Armory (~/.raccoons/armory) via armory.PrivateRepo.Add, so they
// are immediately usable by `armory list/exec/push` — no wire/cache/store change.

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"internal/sync-mesh/pkg/bof/armory"
)

// bofLang / bofType enums as plain strings (matched against the JSON body).
const (
	bofLangC        = "c"
	bofLangEntropia = "entropia"

	bofTypeBOF       = "bof"
	bofTypeShellcode = "shellcode"
)

// entropiaOpsecFlags is the closed set the UI offers; unknown flags are dropped
// (never forwarded verbatim to the child) so the argv stays predictable.
var entropiaOpsecFlags = map[string]bool{
	"poly": true, "nop_sled": true, "strings_xor": true, "stack_strings": true,
	"indirect_syscalls": true, "direct_syscalls": true, "hashed_imports": true, "all": true,
}

// bofSpec is a compile request (decoded from the API body).
type bofSpec struct {
	Name        string   `json:"name"`
	Lang        string   `json:"lang"` // c | entropia
	OS          string   `json:"os"`   // windows | linux
	Arch        string   `json:"arch"` // x64 | arm64
	Type        string   `json:"type"` // bof | shellcode (entropia only)
	Opsec       []string `json:"opsec,omitempty"`
	Source      string   `json:"source,omitempty"`
	Description string   `json:"description,omitempty"`
	Author      string   `json:"author,omitempty"`
}

// designerMeta is persisted next to the source as meta.json.
type designerMeta struct {
	Name        string   `json:"name"`
	Lang        string   `json:"lang"`
	OS          string   `json:"os"`
	Arch        string   `json:"arch"`
	Type        string   `json:"type,omitempty"`
	Opsec       []string `json:"opsec,omitempty"`
	Description string   `json:"description,omitempty"`
	Author      string   `json:"author,omitempty"`
}

// bofToolchain reports which compilers are available on the operator host.
type bofToolchain struct {
	Zig      bool     `json:"zig"`
	Mingw    bool     `json:"mingw"`
	Gcc      bool     `json:"gcc"`
	Entc     bool     `json:"entc"`
	EntcPath string   `json:"entcPath,omitempty"`
	EntcHint string   `json:"entcHint,omitempty"`
	Targets  []string `json:"targets"` // human-readable os/arch the C path can emit
	Note     string   `json:"note,omitempty"`
}

// bofLintReport is the automatic post-compile OPSEC lint.
type bofLintReport struct {
	AttributionClean bool     `json:"attributionClean"`
	AttributionHits  []string `json:"attributionHits,omitempty"` // forbidden tokens found in the object
	Externals        []string `json:"externals,omitempty"`       // undefined externals (best-effort)
	SymbolTool       string   `json:"symbolTool,omitempty"`      // nm/llvm-nm, or "" if none
	Note             string   `json:"note,omitempty"`
}

// --- designer store ----------------------------------------------------------

func bofDesignerDir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		home = os.TempDir()
	}
	return filepath.Join(home, ".raccoons", "bof-designer")
}

// sanitizeBofName rejects path traversal / separators; the name becomes a dir and
// an armory entry name, so keep it to a safe charset.
func sanitizeBofName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", fmt.Errorf("name is required")
	}
	if len(name) > 64 {
		return "", fmt.Errorf("name too long (max 64)")
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
		default:
			return "", fmt.Errorf("name may only contain letters, digits, - and _")
		}
	}
	return name, nil
}

func sourceExt(lang string) string {
	if lang == bofLangEntropia {
		return ".etpy"
	}
	return ".c"
}

// saveDesignerSource writes source.<ext> + meta.json under the designer dir.
func saveDesignerSource(spec bofSpec) error {
	name, err := sanitizeBofName(spec.Name)
	if err != nil {
		return err
	}
	dir := filepath.Join(bofDesignerDir(), name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("mkdir designer: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "source"+sourceExt(spec.Lang)), []byte(spec.Source), 0o600); err != nil {
		return err
	}
	meta := designerMeta{
		Name: name, Lang: spec.Lang, OS: spec.OS, Arch: spec.Arch, Type: spec.Type,
		Opsec: spec.Opsec, Description: spec.Description, Author: spec.Author,
	}
	mb, _ := json.MarshalIndent(meta, "", "  ")
	return os.WriteFile(filepath.Join(dir, "meta.json"), mb, 0o600)
}

// listDesignerBofs returns the saved designer BOFs (metadata only).
func listDesignerBofs() []designerMeta {
	root := bofDesignerDir()
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	var out []designerMeta
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		mb, err := os.ReadFile(filepath.Join(root, e.Name(), "meta.json"))
		if err != nil {
			// A dir without meta.json: synthesize a minimal record from the source ext.
			out = append(out, designerMeta{Name: e.Name(), Lang: guessLang(filepath.Join(root, e.Name()))})
			continue
		}
		var m designerMeta
		if json.Unmarshal(mb, &m) == nil {
			if m.Name == "" {
				m.Name = e.Name()
			}
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func guessLang(dir string) string {
	if _, err := os.Stat(filepath.Join(dir, "source.etpy")); err == nil {
		return bofLangEntropia
	}
	return bofLangC
}

// readDesignerSource returns the saved source for a designer BOF.
func readDesignerSource(name string) (string, designerMeta, error) {
	name, err := sanitizeBofName(name)
	if err != nil {
		return "", designerMeta{}, err
	}
	dir := filepath.Join(bofDesignerDir(), name)
	var m designerMeta
	if mb, err := os.ReadFile(filepath.Join(dir, "meta.json")); err == nil {
		_ = json.Unmarshal(mb, &m)
	}
	if m.Lang == "" {
		m.Lang = guessLang(dir)
	}
	src, err := os.ReadFile(filepath.Join(dir, "source"+sourceExt(m.Lang)))
	if err != nil {
		return "", m, fmt.Errorf("no saved source for %q", name)
	}
	if m.Name == "" {
		m.Name = name
	}
	return string(src), m, nil
}

// bofSrcTemplate is a read-only source pulled from the repo's bof-src/ tree.
type bofSrcTemplate struct {
	ID   string `json:"id"`   // e.g. "bof-src:poolexec"
	Name string `json:"name"` // "poolexec"
	File string `json:"file"` // the .c filename shown
}

// listBofSrcTemplates enumerates the in-tree bof-src/*/ C sources so the operator can
// open a shipped BOF as a starting point. Best-effort: silently empty off-repo.
func listBofSrcTemplates() []bofSrcTemplate {
	root, err := findRepoRoot()
	if err != nil {
		return nil
	}
	base := filepath.Join(root, "bof-src")
	entries, err := os.ReadDir(base)
	if err != nil {
		return nil
	}
	var out []bofSrcTemplate
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		files, _ := os.ReadDir(filepath.Join(base, e.Name()))
		for _, f := range files {
			if strings.HasSuffix(f.Name(), ".c") {
				out = append(out, bofSrcTemplate{ID: "bof-src:" + e.Name(), Name: e.Name(), File: f.Name()})
				break
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// readBofSrcTemplate returns the first .c source under bof-src/<name>/ (read-only).
func readBofSrcTemplate(name string) (string, error) {
	name, err := sanitizeBofName(name)
	if err != nil {
		return "", err
	}
	root, err := findRepoRoot()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(root, "bof-src", name)
	files, err := os.ReadDir(dir)
	if err != nil {
		return "", fmt.Errorf("no bof-src template %q", name)
	}
	for _, f := range files {
		if strings.HasSuffix(f.Name(), ".c") {
			b, err := os.ReadFile(filepath.Join(dir, f.Name()))
			if err != nil {
				return "", err
			}
			return string(b), nil
		}
	}
	return "", fmt.Errorf("bof-src/%s has no .c source", name)
}

// --- toolchain detection -----------------------------------------------------

func detectBofToolchain() bofToolchain {
	tc := bofToolchain{
		Targets: []string{"windows/x64", "windows/arm64", "linux/x64", "linux/arm64"},
	}
	if _, err := exec.LookPath("zig"); err == nil {
		tc.Zig = true
	}
	if _, err := exec.LookPath("x86_64-w64-mingw32-gcc"); err == nil {
		tc.Mingw = true
	}
	if _, err := exec.LookPath("gcc"); err == nil {
		tc.Gcc = true
	}
	if p := resolveEntc(); p != "" {
		tc.Entc = true
		tc.EntcPath = p
	} else {
		tc.EntcHint = "Entropia (entc) not found. Install: git clone https://github.com/entropykit/entropia && cargo build --release (Rust 1.75+), then put entc on PATH or set RD_ENTC."
	}
	if !tc.Zig && !tc.Mingw && !tc.Gcc {
		tc.Note = "No C compiler found. Install zig (recommended: covers Windows+Linux+arm64) or mingw/gcc."
	}
	return tc
}

// resolveEntc locates the Entropia compiler: $RD_ENTC first, then PATH.
func resolveEntc() string {
	if p := strings.TrimSpace(os.Getenv("RD_ENTC")); p != "" {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	if p, err := exec.LookPath("entc"); err == nil {
		return p
	}
	return ""
}

// --- compile -----------------------------------------------------------------

// zigTarget maps (os,arch) to a zig -target triple.
func zigTarget(goos, arch string) (string, error) {
	switch goos + "/" + arch {
	case "windows/x64":
		return "x86_64-windows-gnu", nil
	case "windows/arm64":
		return "aarch64-windows-gnu", nil
	case "linux/x64":
		return "x86_64-linux-musl", nil
	case "linux/arm64":
		return "aarch64-linux-musl", nil
	default:
		return "", fmt.Errorf("unsupported target %s/%s", goos, arch)
	}
}

// fallbackCC mirrors kitgen/armory.go compilerFor for the gcc/mingw fallback path.
func fallbackCC(goos, arch string) (string, error) {
	switch goos + "/" + arch {
	case "windows/x64":
		return "x86_64-w64-mingw32-gcc", nil
	case "linux/x64":
		return "gcc", nil
	case "linux/arm64":
		return "aarch64-linux-gnu-gcc", nil
	default:
		return "", fmt.Errorf("no gcc/mingw fallback for %s/%s (install zig)", goos, arch)
	}
}

// cFlags are the exact bof-src/*/build.sh freestanding flags (match the loader's
// model). NOTE: no -fno-pic/-fno-pie — zig rejects those for the Windows target
// ("selected target requires position independent code"), and the in-tree BOFs
// build fine without them.
var cFlags = []string{
	"-c", "-Os", "-fno-builtin", "-ffreestanding", "-fno-stack-protector",
	"-fno-asynchronous-unwind-tables", "-fcf-protection=none",
}

// compileBOF compiles spec.Source in workDir, streaming compiler output through
// onLine, and returns the absolute path of the produced object/artifact.
func compileBOF(ctx context.Context, spec bofSpec, workDir string, onLine func(string)) (string, error) {
	switch spec.Lang {
	case bofLangEntropia:
		return compileEntropia(ctx, spec, workDir, onLine)
	default:
		return compileC(ctx, spec, workDir, onLine)
	}
}

func compileC(ctx context.Context, spec bofSpec, workDir string, onLine func(string)) (string, error) {
	// Drop the shared beacon.h so `#include "beacon.h"` resolves for templates.
	if err := dropBeaconHeader(workDir); err != nil {
		return "", fmt.Errorf("stage beacon.h: %w", err)
	}
	src := filepath.Join(workDir, "source.c")
	if err := os.WriteFile(src, []byte(spec.Source), 0o600); err != nil {
		return "", err
	}
	out := filepath.Join(workDir, fmt.Sprintf("%s.%s.%s.o", spec.Name, cObjLabel(spec.OS), spec.Arch))

	var cmd *exec.Cmd
	if _, err := exec.LookPath("zig"); err == nil {
		target, terr := zigTarget(spec.OS, spec.Arch)
		if terr != nil {
			return "", terr
		}
		args := append([]string{"cc", "-target", target}, cFlags...)
		args = append(args, "-I", workDir, "-o", out, src)
		onLine("[*] zig cc -target " + target)
		cmd = exec.CommandContext(ctx, "zig", args...)
	} else {
		cc, cerr := fallbackCC(spec.OS, spec.Arch)
		if cerr != nil {
			return "", cerr
		}
		if _, err := exec.LookPath(cc); err != nil {
			return "", fmt.Errorf("neither zig nor %s available: %w", cc, err)
		}
		args := append([]string{}, cFlags...)
		args = append(args, "-I", workDir, "-o", out, src)
		onLine("[*] " + cc + " (zig not found — fallback)")
		cmd = exec.CommandContext(ctx, cc, args...)
	}
	cmd.Dir = workDir
	if err := pumpProcess(cmd, onLine); err != nil {
		return "", err
	}
	if _, err := os.Stat(out); err != nil {
		return "", fmt.Errorf("compiler produced no object")
	}
	return out, nil
}

func cObjLabel(goos string) string {
	if goos == "windows" {
		return "coff"
	}
	return "elf"
}

func compileEntropia(ctx context.Context, spec bofSpec, workDir string, onLine func(string)) (string, error) {
	entc := resolveEntc()
	if entc == "" {
		return "", fmt.Errorf("Entropia compiler (entc) not found — install entropykit/entropia (cargo build --release) or set RD_ENTC")
	}
	// Entropia targets Windows x64 COFF only.
	if spec.OS != "windows" || spec.Arch != "x64" {
		return "", fmt.Errorf("Entropia emits Windows-x64 COFF only (got %s/%s)", spec.OS, spec.Arch)
	}
	typ := spec.Type
	if typ == "" {
		typ = bofTypeBOF
	}
	src := filepath.Join(workDir, "source.etpy")
	if err := os.WriteFile(src, []byte(spec.Source), 0o600); err != nil {
		return "", err
	}
	args := []string{"compile", src, "--type=" + typ}
	if flags := sanitizeOpsec(spec.Opsec); flags != "" {
		args = append(args, "--opsec="+flags)
	}
	args = append(args, "--seed=random")
	onLine("[*] " + filepath.Base(entc) + " " + strings.Join(args, " "))
	cmd := exec.CommandContext(ctx, entc, args...)
	cmd.Dir = workDir
	if err := pumpProcess(cmd, onLine); err != nil {
		return "", err
	}
	// entc writes the artifact into the workdir; locate the newest matching file.
	art := findCompiledArtifact(workDir, typ)
	if art == "" {
		return "", fmt.Errorf("entc produced no %s artifact in the workspace", typ)
	}
	return art, nil
}

// sanitizeOpsec filters the requested flags against the known set and joins them.
func sanitizeOpsec(flags []string) string {
	var ok []string
	for _, f := range flags {
		f = strings.TrimSpace(f)
		if entropiaOpsecFlags[f] {
			ok = append(ok, f)
		}
	}
	return strings.Join(ok, ",")
}

// findCompiledArtifact returns the newest object (bof) or .bin (shellcode) in dir.
func findCompiledArtifact(dir, typ string) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	var want func(string) bool
	if typ == bofTypeShellcode {
		want = func(n string) bool { return strings.HasSuffix(n, ".bin") }
	} else {
		want = func(n string) bool {
			return strings.HasSuffix(n, ".o") || strings.HasSuffix(n, ".obj")
		}
	}
	var best string
	var bestMod int64 = -1
	for _, e := range entries {
		if e.IsDir() || !want(e.Name()) || e.Name() == "source.c" {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		if info.ModTime().UnixNano() > bestMod {
			bestMod = info.ModTime().UnixNano()
			best = filepath.Join(dir, e.Name())
		}
	}
	return best
}

// --- OPSEC lint --------------------------------------------------------------

// forbiddenTokens is the CLAUDE.md "OPSEC-critical strings" set that must not end up
// in a compiled artifact. Matched case-insensitively against printable byte runs.
var forbiddenTokens = []string{"raccoon", "benjitrapp", "benji", "internal/sync-mesh"}

// lintObject scans a compiled object for attribution leaks and (best-effort) lists
// its undefined externals. Never fails the build — it reports, the operator decides.
func lintObject(path string) bofLintReport {
	rep := bofLintReport{AttributionClean: true}
	data, err := os.ReadFile(path)
	if err != nil {
		rep.Note = "could not read object for lint: " + err.Error()
		return rep
	}
	for _, tok := range attributionStrings(data) {
		rep.AttributionClean = false
		rep.AttributionHits = append(rep.AttributionHits, tok)
	}
	rep.Externals, rep.SymbolTool = objectExternals(path)
	if rep.SymbolTool == "" {
		rep.Note = "install llvm-nm or nm to list undefined externals (symbol hygiene)"
	}
	return rep
}

// attributionStrings extracts printable runs and returns any forbidden token hits
// (deduped). Mirrors `strings <obj> | grep -i` but pure-Go so it always runs.
func attributionStrings(data []byte) []string {
	var runs []string
	var cur []byte
	for _, b := range data {
		if b >= 0x20 && b < 0x7f {
			cur = append(cur, b)
			continue
		}
		if len(cur) >= 4 {
			runs = append(runs, string(cur))
		}
		cur = cur[:0]
	}
	if len(cur) >= 4 {
		runs = append(runs, string(cur))
	}
	seen := map[string]bool{}
	var hits []string
	for _, s := range runs {
		low := strings.ToLower(s)
		for _, tok := range forbiddenTokens {
			if strings.Contains(low, tok) && !seen[s] {
				seen[s] = true
				hits = append(hits, s)
			}
		}
		// The "RD_" prefix is checked case-sensitively to avoid matching common words.
		if strings.Contains(s, "RD_") && !seen[s] {
			seen[s] = true
			hits = append(hits, s)
		}
	}
	return hits
}

// objectExternals shells to nm/llvm-nm (if present) and returns the undefined
// externals (' U ' lines). Best-effort — empty tool name means neither is on PATH.
func objectExternals(path string) ([]string, string) {
	tool := ""
	if p, err := exec.LookPath("llvm-nm"); err == nil {
		tool = p
	} else if p, err := exec.LookPath("nm"); err == nil {
		tool = p
	}
	if tool == "" {
		return nil, ""
	}
	out, err := exec.Command(tool, path).Output()
	if err != nil {
		return nil, filepath.Base(tool)
	}
	var ext []string
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		// nm undefined lines look like "         U __imp_BeaconPrintf".
		if strings.HasPrefix(line, "U ") || strings.Contains(line, " U ") {
			fields := strings.Fields(line)
			if len(fields) > 0 {
				ext = append(ext, fields[len(fields)-1])
			}
		}
	}
	sort.Strings(ext)
	return ext, filepath.Base(tool)
}

// --- armory deploy -----------------------------------------------------------

// deployBOFToArmory adds a compiled object to the Private Armory and refreshes the
// index so `armory list/exec/push` see it immediately. When sign is set and the
// operator signing key is configured, a detached .sig is written too.
func deployBOFToArmory(objPath string, meta designerMeta, sign bool) (armory.Entry, error) {
	if privateArmory == nil {
		return armory.Entry{}, fmt.Errorf("private armory not initialised")
	}
	data, err := os.ReadFile(objPath)
	if err != nil {
		return armory.Entry{}, err
	}
	name, err := sanitizeBofName(meta.Name)
	if err != nil {
		return armory.Entry{}, err
	}
	opts := armory.AddOptions{
		Name:        name,
		Description: meta.Description,
		Author:      meta.Author,
		OS:          armory.OS(meta.OS),
		Arch:        armory.Arch(meta.Arch),
		Data:        data,
		Tags:        []string{"designer", meta.Lang},
	}
	if sign {
		if priv := loadOperatorPriv(); priv != nil {
			opts.PrivKey = priv
		} else {
			// warnings-not-refusals: proceed unsigned, the caller surfaces this.
		}
	}
	entry, err := privateArmory.Add(opts)
	if err != nil {
		return armory.Entry{}, err
	}
	if armoryIndex != nil {
		_ = armoryIndex.Refresh()
	}
	return entry, nil
}

// loadOperatorPriv decodes the configured operator signing key, or nil if none/bad.
func loadOperatorPriv() ed25519.PrivateKey {
	if operatorSignKeyB64 == "" {
		return nil
	}
	raw, err := base64.StdEncoding.DecodeString(operatorSignKeyB64)
	if err != nil || len(raw) != ed25519.PrivateKeySize {
		return nil
	}
	return ed25519.PrivateKey(raw)
}
