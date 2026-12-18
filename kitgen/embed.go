package main

import (
	"embed"
	"fmt"
)

// These archives are created by the Makefile before building kitgen.
// toolchain.*:        Go compiler for the host platform (from go.dev)
// toolchain.platform: which platform that compiler is FOR (e.g. "linux-arm64")
// source.tar.gz:      Agent source code + vendored dependencies
//
// The platform stamp exists because the toolchain archive's name says nothing
// about what is inside it. `make kitgen HOST_OS=linux HOST_ARCH=arm64` on a Mac
// found an existing assets/toolchain.tar.gz, skipped the download, and embedded a
// DARWIN toolchain into a Linux binary — which only shows up much later as a
// baffling exec-format error from the extracted compiler. The stamp lets kitgen
// say what actually went wrong, at once. See checkToolchainPlatform.
//
// WHY ONE GLOB RATHER THAN A PATTERN PER ARCHIVE. Every archive above is
// gitignored (.gitignore:91-92 for the archives, :96 for the stamp) and only
// assets/README.md is tracked, so a fresh checkout has none of them. go:embed
// resolves patterns at BUILD time and fails the compile when one matches nothing,
// so `//go:embed assets/source.tar.gz` made the package itself unbuildable in a
// fresh checkout — it was this file, at its former line 20, that said:
//
//	pattern assets/source.tar.gz: no matching files found
//
// That took this repo's only schema checks over the shipped detection rules
// (kitgen/sigma_corpus_test.go globs ../detection/sigma/*.yml, and detect_test.go
// tests the validator) out of every fresh worktree and out of CI's `test` job,
// which runs `go test ./kitgen/` without generating assets. A Sigma rule with an
// empty logsource shipped through a gate for exactly that reason. One glob that
// the tracked README.md always satisfies builds everywhere; whether an archive is
// actually present is now a RUNTIME question — see sourceSnapshot and
// ensureToolchain, whose callers already handle a missing one.
//
// `*.*` AND NOT `assets`, WHICH IS MEASURED. A bare `//go:embed assets` embeds
// the directory recursively, which pulls in assets/toolchain-cache/ — the
// Makefile's per-platform download cache (Makefile:100), 123 MB of Go tarballs in
// this tree. Built both ways here, the binary went from 119.7 MB to 182.0 MB: the
// linker folds the cached tarball that is a byte-identical copy of the embedded
// toolchain, so what is left is the cached Go for every OTHER platform, and a tree
// that has cross-built more than once pays more. `*.*` matches the files beside
// the cache and not the cache, whose name has no dot in it; a dotless
// subdirectory is the whole mechanism, so it is pinned by
// TestTheEmbedDoesNotPullInTheToolchainCache rather than left to be rediscovered.
//
// THE BUILD-TIME GUARANTEE THIS GIVES UP, AND WHERE IT NOW LIVES. The compiler
// used to make an assetless kitgen impossible to produce. It no longer does. The
// release path does instead: `make kitgen` depends on kitgen-toolchain and on
// $(KITGEN_ASSETS)/source.tar.gz (Makefile:80), so it builds both archives before
// it builds the binary and cannot emit one without them — and CI's build-kitgen
// job runs exactly that, then `kitgen version` and `kitgen list`. What is newly
// possible is a hand-built `go build ./kitgen` binary with no assets; that one
// now fails at the first build with a message naming `make kitgen`, instead of
// not existing at all.
//
//go:embed assets/*.*
var assetsFS embed.FS

// sourceSnapshot returns the embedded rascal source archive, which kitgen
// compiles instead of the repo it was run from (see preflightSnapshot).
//
// This was a `var sourceArchive []byte` whose absence was a compile error. A
// directory-style embed cannot fill a []byte, and the point of the change is that
// the package builds without the archive, so the absence became this error. It
// names how to produce the archive because the three callers surface it verbatim
// and "file does not exist" would send the reader looking for a bug.
func sourceSnapshot() ([]byte, error) {
	b, err := assetsFS.ReadFile("assets/source.tar.gz")
	if err != nil {
		return nil, fmt.Errorf("this kitgen has no embedded source snapshot: " +
			"kitgen/assets/source.tar.gz did not exist when it was built, so there is nothing to compile.\n" +
			"  The archive is gitignored, so a fresh checkout has none, and a plain `go build ./kitgen`\n" +
			"  does not create it — only the Makefile does:\n" +
			"      make kitgen/assets/source.tar.gz   # the archive on its own\n" +
			"      make kitgen                        # archive + toolchain + binary, the release path\n" +
			"  A binary from `make kitgen` always carries it; this one was not built that way.")
	}
	return b, nil
}
