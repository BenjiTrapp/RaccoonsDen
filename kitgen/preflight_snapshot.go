package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Snapshot preflight — the guard against kitgen's single most dangerous failure
// mode: it compiles its EMBEDDED source snapshot (assets/source.tar.gz), not the
// repository it was invoked from. When that archive is stale, Go gives no warning
// whatsoever:
//
//   - an unknown `-tags` value is silently accepted (build tags are an open set),
//     so a capability-scoped build quietly compiles FULL, an overlay build
//     quietly compiles without the overlay, and a relay build quietly compiles
//     without the relay;
//   - `-ldflags -X pkg.Var=…` for a Var the snapshot does not declare is silently
//     dropped by the linker, so the implant reports the wrong profile — or none.
//
// The result is an artifact that looks right, logs right, and is wrong. The
// Makefile now makes the archive depend on every rascal source file, which fixes
// the normal path; this preflight covers the other one (`go build ./kitgen` with a
// leftover archive, or a hand-copied kitgen binary).
//
// It asserts only what a requested FEATURE needs, so it cannot reject a legitimate
// older snapshot for an unrelated reason.

// preflightSnapshot verifies the extracted source tree in dir actually supports
// everything cfg asks for. It returns a single actionable error, never a warning:
// a scoped build that silently ships full is worse than a failed build.
func preflightSnapshot(cfg *BuildConfig, dir string) error {
	var missing []string

	// Only a CAPABILITY tag (or the Caps stamp) implies the capability feature.
	// Unrelated tags like netgo/osusergo must not drag the assertions in.
	var capTags []string
	for _, tag := range cfg.BuildTags {
		if strings.HasPrefix(tag, "nocap_") {
			capTags = append(capTags, tag)
		}
	}

	// Capability profiles need (a) the per-group off-files the tags switch on and
	// (b) the buildtag vars the -X stamps target.
	if len(capTags) > 0 || cfg.Caps != "" {
		for _, tag := range capTags {
			group := strings.TrimPrefix(tag, "nocap_")
			f := filepath.Join(dir, "pkg", "command", "caps_"+group+"_off.go")
			if _, err := os.Stat(f); err != nil {
				missing = append(missing, fmt.Sprintf("pkg/command/caps_%s_off.go (for -tags %s)", group, tag))
			}
		}
		if err := requireSymbol(filepath.Join(dir, "pkg", "buildtag", "tag.go"), "Profile", "Caps"); err != nil {
			missing = append(missing, "pkg/buildtag.Profile/Caps (the -X stamp targets)")
		}
	}

	// The overlay transport needs (a) the files -tags meshalt switches on and
	// (b) the rascal vars its -X stamps target. A baked classic transport
	// needs (b) alone.
	overlay := slices.Contains(cfg.BuildTags, meshAltTag)
	if overlay {
		for _, rel := range []string{"pkg/transport/ygg.go", "pkg/yggmesh/mesh.go"} {
			if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(rel))); err != nil {
				missing = append(missing, fmt.Sprintf("%s (for -tags %s)", rel, meshAltTag))
			}
		}
	}
	if overlay || cfg.Transport != "" || cfg.YggPeers != "" || cfg.YggListen != "" || cfg.YggAllow != "" {
		for _, sym := range bakedTransportSymbols {
			if err := requireSymbol(filepath.Join(dir, "rascal", "main.go"), sym); err != nil {
				missing = append(missing, "main."+sym+" in rascal/main.go (an -X stamp target)")
			}
		}
	}

	// The relay transport, the same two halves, and they are NOT worth the
	// same. relayAltFiles says what its half buys (a named diagnosis before a
	// three-minute cross-compile, not a rescue from silence — the compiler
	// catches a missing mesh.go today, just unhelpfully).
	//
	// THE SYMBOL HALF IS THE ONE THAT CATCHES A SILENT WRONG KIT, and it was
	// reproduced rather than reasoned about: an archive whose rascal/ renamed
	// rlySignalDefault compiles clean, the linker drops that -X without a
	// word, and `--rly-signal site` ships a kit whose -rly-signal default is
	// `mesh` — the rendezvous published over a channel the operator did not
	// choose. With this check the same archive refuses the build and names the
	// symbol.
	//
	// It is NOT gated on the tag, matching the baked-classic-transport case
	// above: a relay setting can be baked on a build whose tag arrived from
	// the profile, and the -X still needs a target.
	relay := slices.Contains(cfg.BuildTags, relayAltTag)
	if relay {
		for _, rel := range relayAltFiles {
			if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(rel))); err != nil {
				missing = append(missing, fmt.Sprintf("%s (for -tags %s)", rel, relayAltTag))
			}
		}
	}
	if relay || cfg.RlyHost != "" || cfg.RlyLifetime != "" || cfg.RlyIdle != "" || cfg.RlySignal != "" || cfg.RlyAnytime {
		for _, sym := range bakedRlySymbols {
			if err := requireSymbol(filepath.Join(dir, "rascal", "main.go"), sym); err != nil {
				missing = append(missing, "main."+sym+" in rascal/main.go (an -X stamp target)")
			}
		}
	}

	if len(missing) == 0 {
		return nil
	}
	return fmt.Errorf("embedded source snapshot is STALE — it predates features this build needs:\n"+
		"      missing: %s\n"+
		"    kitgen compiles assets/source.tar.gz, NOT the repo you ran it from, and Go would\n"+
		"    have accepted the unknown -tags and dropped the -X stamps SILENTLY, shipping an\n"+
		"    implant that is not what was asked for (full while claiming to be scoped, or\n"+
		"    a kit without the transport it was built for).\n"+
		"    Fix: regenerate the archive and rebuild kitgen:\n"+
		"      make kitgen/assets/source.tar.gz && make kitgen\n"+
		"    Then verify the ARTIFACT, not the log line, e.g.: strings <rascal> | grep -c gokrb5",
		strings.Join(missing, ", "))
}

// requireSymbol reports an error unless every name is declared in the given
// file as a package-level string var that -ldflags -X can set: typed string
// with no initialiser, or a string literal initialiser. It parses the one file
// (go/parser, no type-checking, no build), so it still works on an extracted
// snapshot. A substring match would not do: the stamp targets are named in
// their own doc comments, and a comment that outlived its var would pass.
func requireSymbol(path string, names ...string) error {
	f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
	if err != nil {
		return err
	}
	declared := map[string]bool{}
	for _, d := range f.Decls {
		g, ok := d.(*ast.GenDecl)
		if !ok || g.Tok != token.VAR {
			continue
		}
		for _, spec := range g.Specs {
			vs := spec.(*ast.ValueSpec)
			for i, n := range vs.Names {
				if xSettable(vs, i) {
					declared[n.Name] = true
				}
			}
		}
	}
	for _, n := range names {
		if !declared[n] {
			return fmt.Errorf("%s: missing %s", path, n)
		}
	}
	return nil
}

// xSettable reports whether the i'th name of vs is a string var -X can set.
func xSettable(vs *ast.ValueSpec, i int) bool {
	if vs.Type != nil {
		id, ok := vs.Type.(*ast.Ident)
		if !ok || id.Name != "string" {
			return false
		}
	}
	if len(vs.Values) == 0 {
		return vs.Type != nil
	}
	if i >= len(vs.Values) {
		return false
	}
	lit, ok := vs.Values[i].(*ast.BasicLit)
	return ok && lit.Kind == token.STRING
}
