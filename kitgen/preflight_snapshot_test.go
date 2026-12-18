package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The stale-snapshot guard is the fix for kitgen's quietest failure mode: it
// compiles its embedded source archive, and Go accepts unknown `-tags` while the
// linker drops `-X` for absent symbols — both without a word. These tests pin the
// guard's two halves and, importantly, that it stays SILENT for builds that ask
// for nothing special (so it can never block a legitimate older snapshot).

// fakeSnapshot lays out the minimum of an extracted source tree.
func fakeSnapshot(t *testing.T, groups []string, buildtagVars string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "pkg", "command"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "pkg", "buildtag"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, g := range groups {
		f := filepath.Join(dir, "pkg", "command", "caps_"+g+"_off.go")
		if err := os.WriteFile(f, []byte("package command\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "pkg", "buildtag", "tag.go"),
		[]byte("package buildtag\n\n"+buildtagVars), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestPreflightSnapshot_AcceptsACompleteTree(t *testing.T) {
	dir := fakeSnapshot(t, []string{"recon", "media"}, "var Profile string\nvar Caps string\n")
	cfg := &BuildConfig{
		BuildTags: []string{"nocap_recon", "nocap_media"},
		Caps:      "core,bof",
	}
	if err := preflightSnapshot(cfg, dir); err != nil {
		t.Fatalf("complete snapshot rejected: %v", err)
	}
}

func TestPreflightSnapshot_RejectsMissingCapabilityFile(t *testing.T) {
	// The snapshot knows `recon` but not `media` — exactly what a half-updated
	// archive looks like.
	dir := fakeSnapshot(t, []string{"recon"}, "var Profile string\nvar Caps string\n")
	cfg := &BuildConfig{BuildTags: []string{"nocap_recon", "nocap_media"}, Caps: "core"}
	err := preflightSnapshot(cfg, dir)
	if err == nil {
		t.Fatal("stale snapshot accepted; the build would have silently compiled FULL")
	}
	msg := err.Error()
	for _, must := range []string{"STALE", "caps_media_off.go", "make kitgen", "strings"} {
		if !strings.Contains(msg, must) {
			t.Errorf("error %q is missing %q — it must name the cause AND the fix", msg, must)
		}
	}
}

func TestPreflightSnapshot_RejectsMissingBuildtagVars(t *testing.T) {
	// Capability files present, but pkg/buildtag predates the Profile/Caps stamps →
	// the -X values would be dropped and the implant would report nothing.
	dir := fakeSnapshot(t, []string{"recon"}, "var Stamp string\n")
	cfg := &BuildConfig{BuildTags: []string{"nocap_recon"}, Caps: "core"}
	err := preflightSnapshot(cfg, dir)
	if err == nil {
		t.Fatal("snapshot without buildtag.Profile/Caps accepted")
	}
	if !strings.Contains(err.Error(), "buildtag.Profile") {
		t.Errorf("error %q should name the missing stamp target", err.Error())
	}
}

func TestPreflightSnapshot_SilentForUnscopedBuilds(t *testing.T) {
	// A plain full build asks for no capability feature, so an older snapshot must
	// NOT be rejected — the guard checks requirements, not version.
	dir := fakeSnapshot(t, nil, "var Stamp string\n")
	if err := preflightSnapshot(&BuildConfig{}, dir); err != nil {
		t.Fatalf("unscoped build rejected: %v", err)
	}
}

func TestPreflightSnapshot_IgnoresNonCapabilityTags(t *testing.T) {
	dir := fakeSnapshot(t, nil, "var Stamp string\n")
	cfg := &BuildConfig{BuildTags: []string{"netgo", "osusergo"}}
	if err := preflightSnapshot(cfg, dir); err != nil {
		t.Fatalf("non-capability tags must not trigger the capability assertions: %v", err)
	}
}

// overlaySnapshot adds the overlay transport's files and the rascal's baked
// transport vars to a fakeSnapshot tree; drop names a file to leave out.
func overlaySnapshot(t *testing.T, mainSrc string, drop string) string {
	t.Helper()
	dir := fakeSnapshot(t, nil, "var Stamp string\n")
	files := map[string]string{
		filepath.Join("pkg", "transport", "ygg.go"): "//go:build meshalt\n\npackage transport\n",
		filepath.Join("pkg", "yggmesh", "mesh.go"):  "//go:build meshalt\n\npackage yggmesh\n",
		filepath.Join("rascal", "main.go"):          mainSrc,
	}
	for rel, body := range files {
		if rel == drop {
			continue
		}
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

const allBakedTransportVars = "package main\n\nvar (\n\ttransportDefault string\n\tyggPeersDefault string\n\tyggListenDefault string\n\tyggAllowDefault string\n)\n"

func TestPreflightSnapshot_AcceptsACompleteOverlayTree(t *testing.T) {
	dir := overlaySnapshot(t, allBakedTransportVars, "")
	cfg := &BuildConfig{BuildTags: []string{meshAltTag}, Transport: "ovl", YggListen: "quic://0.0.0.0:0"}
	if err := preflightSnapshot(cfg, dir); err != nil {
		t.Fatalf("complete overlay snapshot rejected: %v", err)
	}
}

func TestPreflightSnapshot_RejectsAMissingYggTransportFile(t *testing.T) {
	for _, drop := range []string{
		filepath.Join("pkg", "transport", "ygg.go"),
		filepath.Join("pkg", "yggmesh", "mesh.go"),
	} {
		dir := overlaySnapshot(t, allBakedTransportVars, drop)
		cfg := &BuildConfig{BuildTags: []string{meshAltTag}, Transport: "ovl"}
		err := preflightSnapshot(cfg, dir)
		if err == nil {
			t.Fatalf("snapshot without %s accepted; -tags %s would have compiled the overlay out silently", drop, meshAltTag)
		}
		for _, must := range []string{"STALE", filepath.ToSlash(drop), "make kitgen"} {
			if !strings.Contains(err.Error(), must) {
				t.Errorf("error %q is missing %q", err.Error(), must)
			}
		}
	}
}

func TestPreflightSnapshot_RejectsAMissingBakedTransportVar(t *testing.T) {
	// rascal/main.go predates the allow-list var: its -X would be dropped.
	src := strings.Replace(allBakedTransportVars, "\tyggAllowDefault string\n", "", 1)
	dir := overlaySnapshot(t, src, "")
	cfg := &BuildConfig{BuildTags: []string{meshAltTag}, Transport: "ovl", YggAllow: "ab12"}
	err := preflightSnapshot(cfg, dir)
	if err == nil {
		t.Fatal("snapshot without main.yggAllowDefault accepted; the -X stamp would have been dropped silently")
	}
	if !strings.Contains(err.Error(), "yggAllowDefault") {
		t.Errorf("error %q should name the missing stamp target", err.Error())
	}
}

func TestPreflightSnapshot_ABakedClassicTransportNeedsItsVar(t *testing.T) {
	// --transport tcp needs no overlay files, but its -X still needs a target.
	dir := overlaySnapshot(t, "package main\n", "")
	err := preflightSnapshot(&BuildConfig{Transport: "tcp"}, dir)
	if err == nil || !strings.Contains(err.Error(), "transportDefault") {
		t.Fatalf("snapshot without main.transportDefault accepted for a baked transport: %v", err)
	}
}

func TestPreflightSnapshot_ACommentDoesNotSatisfyTheTransportVars(t *testing.T) {
	// rascal/main.go's doc comment names all four vars. A snapshot that kept
	// the comment and lost the var block must fail: the linker would drop
	// every -X silently.
	src := "package main\n\n" +
		"// transportDefault, yggPeersDefault, yggListenDefault and yggAllowDefault are\n" +
		"// baked by kitgen (-X main.<name>=<value>).\n" +
		"var tf = defineTransportFlags(transportDefault, yggPeersDefault, yggListenDefault, yggAllowDefault)\n"
	dir := overlaySnapshot(t, src, "")
	err := preflightSnapshot(&BuildConfig{BuildTags: []string{meshAltTag}, Transport: "ovl"}, dir)
	if err == nil {
		t.Fatal("snapshot whose transport vars survive only in a comment and as uses was accepted")
	}
	for _, sym := range bakedTransportSymbols {
		if !strings.Contains(err.Error(), "main."+sym) {
			t.Errorf("error %q should name main.%s", err.Error(), sym)
		}
	}
}

func TestPreflightSnapshot_ACommentDoesNotSatisfyTheBuildtagVars(t *testing.T) {
	// The same weakness for the capability stamps: pkg/buildtag mentions
	// Profile and Caps in comments and in ProfileName.
	dir := fakeSnapshot(t, []string{"recon"},
		"// Profile names the capability profile; Caps lists the groups.\n"+
			"func ProfileName() string { return \"Caps\" }\n")
	err := preflightSnapshot(&BuildConfig{BuildTags: []string{"nocap_recon"}, Caps: "core"}, dir)
	if err == nil || !strings.Contains(err.Error(), "buildtag.Profile") {
		t.Fatalf("buildtag without the Profile/Caps vars accepted: %v", err)
	}
}

func TestRequireSymbol_NeedsAPackageLevelStringVar(t *testing.T) {
	write := func(src string) string {
		p := filepath.Join(t.TempDir(), "x.go")
		if err := os.WriteFile(p, []byte("package x\n\n"+src), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for src, want := range map[string]bool{
		"var V string\n":                     true,
		"var (\n\tA int\n\tV string\n)\n":    true,
		"var V = \"default\"\n":              true,
		"var V, W string\n":                  true,
		"// V is baked.\n":                   false,
		"var V int\n":                        false, // -X cannot set a non-string
		"const V = \"x\"\n":                  false, // nor a constant
		"func f() { var V string; _ = V }\n": false, // nor a local
		"var VV string\n":                    false,
		"var V = fmt.Sprint(1)\n":            false, // -X refuses an initialiser it cannot replace
	} {
		err := requireSymbol(write(src), "V")
		if got := err == nil; got != want {
			t.Errorf("%q: accepted=%v, want %v (err %v)", src, got, want, err)
		}
	}
}
