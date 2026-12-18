package main

import (
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
)

// kitgen embeds a Go toolchain under a name that says nothing about which
// platform it is for: assets/toolchain.tar.gz. That made cross-building kitgen
// quietly wrong — `make kitgen HOST_OS=linux HOST_ARCH=arm64` on a Mac found the
// existing archive, skipped the download, and embedded a DARWIN toolchain into a
// Linux binary. Nothing complained until the extracted compiler failed with an
// exec-format error, deep inside somebody's build.
//
// The Makefile now writes a platform stamp alongside the archive and this binary
// checks it. The test pins both ends: the stamp must agree with this build, and
// the Makefile must still be the thing that writes it.
func TestAMismatchedToolchainIsRefusedWithAnActionableMessage(t *testing.T) {
	for _, tc := range []struct {
		stamp, want string
		refuse      bool
		why         string
	}{
		{"linux-arm64", "darwin-arm64", true,
			"a darwin kitgen carrying a linux compiler — the exact result of reusing " +
				"an existing assets/toolchain.tar.gz for a different HOST_OS"},
		{"linux-amd64", "linux-arm64", true, "right OS, wrong architecture"},
		{"linux-arm64", "linux-arm64", false, "a matching pair must be accepted"},
		{"  linux-arm64\n", "linux-arm64", false, "the stamp is a file, so it may carry whitespace"},
		{"", "linux-arm64", false,
			"an empty stamp predates the check; refusing it would break trees that worked"},
	} {
		err := toolchainPlatformMismatch(tc.stamp, tc.want)
		if tc.refuse && err == nil {
			t.Errorf("stamp %q + target %q was accepted; %s", tc.stamp, tc.want, tc.why)
			continue
		}
		if !tc.refuse && err != nil {
			t.Errorf("stamp %q + target %q was refused (%v); %s", tc.stamp, tc.want, err, tc.why)
			continue
		}
		if !tc.refuse {
			continue
		}
		// The message has to tell the operator what to DO. The symptom it replaces
		// was an exec-format error from a compiler, deep inside a build.
		msg := err.Error()
		for _, want := range []string{tc.stamp, tc.want, "make kitgen HOST_OS="} {
			if !strings.Contains(msg, want) {
				t.Errorf("the refusal does not mention %q, so it cannot be acted on: %s", want, msg)
			}
		}
	}
}

// The state of THIS tree, reported rather than enforced: a cross-built tree
// legitimately carries a toolchain for another platform, and failing the suite
// for that would punish an intentional `make kitgen HOST_OS=linux`.
func TestReportTheEmbeddedToolchainPlatform(t *testing.T) {
	stamp, err := assetsFS.ReadFile("assets/toolchain.platform")
	if err != nil {
		t.Skip("no assets/toolchain.platform in this tree — `make kitgen-toolchain` writes it")
	}
	got := strings.TrimSpace(string(stamp))
	want := runtime.GOOS + "-" + runtime.GOARCH
	if got == want {
		t.Logf("embedded Go toolchain is %s, matching this host", got)
		if err := checkToolchainPlatform(); err != nil {
			t.Errorf("the stamp matches but checkToolchainPlatform refuses: %v", err)
		}
		return
	}
	t.Logf("this tree carries a %s toolchain while the host is %s — fine for a "+
		"cross-build, and a kitgen built here for %s would now REFUSE to run rather "+
		"than fail later with an exec-format error", got, want, want)
	if checkToolchainPlatform() == nil {
		t.Error("the platforms differ but checkToolchainPlatform accepted it — the trap is back")
	}
}

// At most one toolchain archive may be embedded, and none is allowed.
// `//go:embed assets/*.*` is a glob, so a leftover .zip next to a .tar.gz would
// embed both — and ensureToolchain picks the .zip first, which is then the wrong
// one AND makes the stamp ambiguous. The Makefile deletes both before installing
// one.
//
// Zero is a skip rather than a failure, in the same spirit as
// TestReportTheEmbeddedToolchainPlatform above. The archives are gitignored, so a
// fresh checkout has none; the package no longer fails to BUILD for that
// (kitgen/embed.go), which is the whole reason the detection-rule tests in this
// package can run there. Failing here instead would just relocate the breakage
// from the compiler to the suite and buy nothing — and with no archive the
// ambiguity this test exists to catch cannot arise. Two or more still fails.
func TestAtMostOneToolchainArchiveIsEmbedded(t *testing.T) {
	entries, err := assetsFS.ReadDir("assets")
	if err != nil {
		t.Fatalf("reading the embedded assets dir: %v", err)
	}
	var archives []string
	for _, e := range entries {
		n := e.Name()
		if n == "toolchain.tar.gz" || n == "toolchain.zip" {
			archives = append(archives, n)
		}
	}
	if len(archives) == 0 {
		t.Skip("no toolchain archive embedded in this tree — `make kitgen-toolchain` " +
			"downloads it, and with none there is no ambiguous choice to catch")
	}
	if len(archives) > 1 {
		t.Errorf("embedded toolchain archives = %v, want at most one; ensureToolchain "+
			"prefers the .zip, so two means the choice is silent and possibly wrong", archives)
	}
}

// The embed must stay FLAT. assets/ also holds toolchain-cache/, the Makefile's
// per-platform Go download cache (Makefile:100) — 123 MB in a tree that has
// cross-built once. A recursive `//go:embed assets`, which is the obvious
// simplification of the `assets/*.*` glob, takes that cache into the binary:
// built both ways, 182.0 MB against 119.7 MB. `*.*` excludes it only because
// "toolchain-cache" has no dot in its name, which is too quiet a thing to rely on
// unpinned — hence this test rather than a comment.
func TestTheEmbedDoesNotPullInTheToolchainCache(t *testing.T) {
	entries, err := assetsFS.ReadDir("assets")
	if err != nil {
		t.Fatalf("reading the embedded assets dir: %v", err)
	}
	for _, e := range entries {
		if e.IsDir() {
			t.Errorf("the embed reaches into assets/%s/, so a directory of build "+
				"artefacts is being shipped inside kitgen; keep the embed pattern to the "+
				"files beside the cache, not the tree under assets/", e.Name())
		}
	}
}

// And nothing ELSE may ride along either. `assets/*.*` is as narrow as go:embed
// can be here — a pattern has to match the tracked README.md or the package
// stops building in a fresh checkout, and go:embed has no optional pattern — but
// it is far wider than the two it replaced (`assets/toolchain.*` and
// `assets/source.tar.gz`), and it matches ANY name containing a dot.
//
// MEASURED, in a throwaway worktree at this commit: `touch kitgen/assets/
// .DS_Store` makes `go list -f '{{.EmbedFiles}}' ./kitgen` report
// [assets/.DS_Store assets/README.md], and a `stray.txt` lands there too. So a
// Finder visit, a scratch note, or a half-downloaded toolchain.tar.gz.part in
// that directory is shipped inside every kit built from this tree, and the
// operator has no way to know. The leading-dot exclusion go:embed applies to
// DIRECTORY patterns does not apply to a glob.
//
// This test is the only thing standing between that directory and the binary.
// Add a name here only when the kit is genuinely meant to carry it.
func TestOnlyTheIntendedAssetsAreEmbedded(t *testing.T) {
	intended := map[string]string{
		"README.md":          "tracked, and what keeps the `assets/*.*` pattern matching in a fresh checkout",
		"source.tar.gz":      "the agent source the builder extracts (Makefile:130)",
		"toolchain.tar.gz":   "the embedded Go toolchain, unix form",
		"toolchain.zip":      "the embedded Go toolchain, windows form",
		"toolchain.platform": "the stamp that says which platform that toolchain is FOR",

		// The Rust core's own toolchain, the same two shapes as Go's. The embed
		// gate (scripts/gate-rust-toolchain-embed.sh) is what measures whether
		// a build from these alone is self-contained; this list is only about
		// whether the kit is MEANT to carry them, and it is: `kitgen
		// rust-probe-build` extracts exactly these.
		"rust-toolchain.tar.gz":   "the embedded Rust toolchain (rustc, cargo, std, mingw-w64, nasm, CMake, libclang) — one archive for all five, see kitgen/toolchain.go's Rust section",
		"rust-toolchain.platform": "the stamp that says which host AND target that toolchain is for, which is the difference from the Go case's host-only stamp",
	}
	entries, err := assetsFS.ReadDir("assets")
	if err != nil {
		t.Fatalf("reading the embedded assets dir: %v", err)
	}
	if len(entries) == 0 {
		t.Fatal("nothing at all is embedded under assets/, so this guard is blind rather " +
			"than the directory clean — assets/README.md is tracked and must always be there")
	}
	for _, e := range entries {
		if e.IsDir() {
			continue // TestTheEmbedDoesNotPullInTheToolchainCache owns that case
		}
		if _, ok := intended[e.Name()]; !ok {
			t.Errorf("assets/%s is embedded into kitgen but is not one of the files this kit "+
				"is meant to carry %v — the `assets/*.*` pattern takes any name with a dot "+
				"in it, so a stray file in kitgen/assets/ ships inside every kit built from "+
				"this tree. Delete it, or add it here with the reason it belongs",
				e.Name(), keysOf(intended))
		}
	}
}

// keysOf is sorted so the failure above names the intended set in a stable
// order rather than Go's randomised map order.
func keysOf(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// And the Makefile must keep writing the stamp, or the check above degrades to a
// skip and the trap comes back unnoticed.
func TestMakefileWritesTheToolchainPlatformStamp(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "Makefile"))
	if err != nil {
		t.Fatalf("reading the Makefile: %v", err)
	}
	mk := string(b)
	if !strings.Contains(mk, "toolchain.platform") {
		t.Error("the Makefile no longer writes assets/toolchain.platform, so a mismatched " +
			"toolchain is silent again")
	}
	if !strings.Contains(mk, `rm -f "$(KITGEN_ASSETS)/toolchain.tar.gz" "$(KITGEN_ASSETS)/toolchain.zip"`) {
		t.Error("the Makefile no longer clears the old archive before installing one; " +
			"a .zip and a .tar.gz can then coexist and the embed glob takes both")
	}
}

// ─────────────────────────────────────────────────────────────────────────
// The Rust toolchain's own stamp (Task 2, rust-core-milestone-4). Doubles the
// Go case's trap above: HOST **and** TARGET, because a Rust core cross-links
// a specific C toolchain into the mix, and a host-only stamp could still
// carry a toolchain built for the wrong cross target without saying so.
// rustToolchainPlatformMismatch / checkRustToolchainPlatform had zero tests
// before this one — the brief names checkRustToolchainPlatform() as a
// deliverable interface, and "the trap is back" is exactly as true here as
// it is for the Go stamp above.
func TestARustToolchainHostTargetMismatchIsRefusedWithAnActionableMessage(t *testing.T) {
	for _, tc := range []struct {
		stamp, want string
		refuse      bool
		why         string
	}{
		{"host=linux-arm64 target=x86_64-pc-windows-gnu", "host=darwin-arm64 target=x86_64-pc-windows-gnu", true,
			"wrong HOST, same target — the Rust-case equivalent of the darwin/linux Go defect"},
		{"host=darwin-amd64 target=x86_64-pc-windows-gnu", "host=darwin-arm64 target=x86_64-pc-windows-gnu", true,
			"right OS, wrong architecture"},
		{"host=darwin-arm64 target=aarch64-pc-windows-gnullvm", "host=darwin-arm64 target=x86_64-pc-windows-gnu", true,
			"same HOST, wrong TARGET — the failure mode the Go stamp cannot even express: a " +
				"cross toolchain built for the wrong cross target, with the host matching"},
		{"host=darwin-arm64 target=x86_64-pc-windows-gnu", "host=darwin-arm64 target=x86_64-pc-windows-gnu", false,
			"a matching host+target pair must be accepted"},
		{"  host=darwin-arm64 target=x86_64-pc-windows-gnu\n", "host=darwin-arm64 target=x86_64-pc-windows-gnu", false,
			"the stamp is a file, so it may carry whitespace"},
		{"", "host=darwin-arm64 target=x86_64-pc-windows-gnu", false,
			"an empty stamp predates the check; refusing it would break trees that worked"},
	} {
		err := rustToolchainPlatformMismatch(tc.stamp, tc.want)
		if tc.refuse && err == nil {
			t.Errorf("stamp %q + target %q was accepted; %s", tc.stamp, tc.want, tc.why)
			continue
		}
		if !tc.refuse && err != nil {
			t.Errorf("stamp %q + target %q was refused (%v); %s", tc.stamp, tc.want, err, tc.why)
			continue
		}
		if !tc.refuse {
			continue
		}
		msg := err.Error()
		for _, want := range []string{tc.stamp, tc.want, "make kitgen-rust-toolchain HOST_OS="} {
			if !strings.Contains(msg, want) {
				t.Errorf("the refusal does not mention %q, so it cannot be acted on: %s", want, msg)
			}
		}
	}
}

// rustToolchainStampWant must itself produce the "host=... target=..." shape
// rustToolchainPlatformMismatch and the Makefile both expect — a drift here
// would make every real stamp "mismatch" against a want string nobody wrote.
func TestRustToolchainStampWantShape(t *testing.T) {
	want := rustToolchainStampWant()
	wantPrefix := "host=" + runtime.GOOS + "-" + runtime.GOARCH + " target="
	if !strings.HasPrefix(want, wantPrefix) {
		t.Errorf("rustToolchainStampWant() = %q, want prefix %q", want, wantPrefix)
	}
	if !strings.Contains(want, rustProbeTarget) {
		t.Errorf("rustToolchainStampWant() = %q, does not name rustProbeTarget %q", want, rustProbeTarget)
	}
}

// The state of THIS tree for the Rust side. By default (no `-tags
// rustembed`) rustToolchainFS is the always-empty stub in
// kitgen/embed_rust_stub.go — see kitgen/embed_rust.go for why the real
// archive is opt-in rather than unconditional — so this mirrors
// TestReportTheEmbeddedToolchainPlatform's skip-when-absent shape exactly,
// and additionally pins that checkRustToolchainPlatform tolerates that
// absence rather than erroring.
func TestReportTheEmbeddedRustToolchainPlatform(t *testing.T) {
	stamp, err := rustToolchainFS.ReadFile("assets/rust-toolchain.platform")
	if err != nil {
		if err := checkRustToolchainPlatform(); err != nil {
			t.Errorf("no rust-toolchain.platform stamp (build without -tags rustembed, or "+
				"`make kitgen-rust-toolchain` not yet run) but checkRustToolchainPlatform "+
				"still refuses: %v", err)
		}
		t.Skip("no assets/rust-toolchain.platform in this build — built without -tags " +
			"rustembed, or `make kitgen-rust-toolchain` has not run")
	}
	got := strings.TrimSpace(string(stamp))
	want := rustToolchainStampWant()
	if got == want {
		t.Logf("embedded Rust toolchain is %s, matching this host+target", got)
		if err := checkRustToolchainPlatform(); err != nil {
			t.Errorf("the stamp matches but checkRustToolchainPlatform refuses: %v", err)
		}
		return
	}
	t.Logf("this tree carries a Rust toolchain stamped %q while this build wants %q — "+
		"fine for a deliberate cross-host/cross-target assembly, and this kitgen would now "+
		"REFUSE to extract it rather than fail later inside a cargo build", got, want)
	if checkRustToolchainPlatform() == nil {
		t.Error("the stamp and this build disagree but checkRustToolchainPlatform accepted it — the trap is back")
	}
}

// And the Makefile must keep writing the Rust stamp, or the check above
// degrades to a skip and the trap comes back unnoticed — same reasoning as
// TestMakefileWritesTheToolchainPlatformStamp, for the second archive.
func TestMakefileWritesTheRustToolchainPlatformStamp(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "Makefile"))
	if err != nil {
		t.Fatalf("reading the Makefile: %v", err)
	}
	mk := string(b)
	if !strings.Contains(mk, "rust-toolchain.platform") {
		t.Error("the Makefile no longer writes assets/rust-toolchain.platform, so a " +
			"mismatched Rust toolchain is silent again")
	}
	if !strings.Contains(mk, "RUST_PLATFORM") || !strings.Contains(mk, "host=$(HOST_OS)-$(HOST_ARCH) target=$(RUST_TARGET)") {
		t.Error("the Makefile's RUST_PLATFORM no longer carries both host and target — " +
			"the whole point of this stamp over the Go toolchain's")
	}
}

// rustCrossEnv's CARGO_HOME isolation stops ANCESTOR cargo config from
// leaking in via $HOME, but cargo also discovers .cargo/config.toml by
// walking UP from the current working directory — a path CARGO_HOME, HOME
// and an `env -i` invocation do nothing about (see the qualified comment in
// rustCrossEnv and scripts/gate-rust-toolchain-embed.sh for why that is
// stated as a real gap, not closed by CARGO_HOME). What actually forecloses
// it in practice: an explicit CARGO_TARGET_<TRIPLE>_LINKER/_AR env var wins
// over a `[target.*]` table set by an ancestor config file for the same key
// — verified by hand before this test was written. This pins that both
// variables are set, and that both point inside the extracted toolchain
// root rather than at a host mingw-w64 install.
func TestRustCrossEnvPinsLinkerAndArAgainstAncestorCargoConfig(t *testing.T) {
	tcDir, err := rustToolchainDir()
	if err != nil {
		t.Fatalf("rustToolchainDir: %v", err)
	}
	if err := os.MkdirAll(tcDir, 0o755); err != nil {
		t.Fatalf("MkdirAll(%s): %v", tcDir, err)
	}

	env, err := rustCrossEnv()
	if err != nil {
		t.Fatalf("rustCrossEnv: %v", err)
	}

	want := map[string]string{
		"CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER": "",
		"CARGO_TARGET_X86_64_PC_WINDOWS_GNU_AR":     "",
	}
	for _, e := range env {
		for key := range want {
			if v, ok := strings.CutPrefix(e, key+"="); ok {
				want[key] = v
			}
		}
	}
	for key, val := range want {
		if val == "" {
			t.Errorf("rustCrossEnv() does not set %s; an ancestor .cargo/config.toml "+
				"linker override would then reach this build unchallenged", key)
			continue
		}
		if !strings.HasPrefix(val, tcDir) {
			t.Errorf("%s = %q, want a path inside the extracted toolchain root %q", key, val, tcDir)
		}
	}
}
