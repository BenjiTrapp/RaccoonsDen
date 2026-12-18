package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A RUST REQUEST NEVER FALLS THROUGH TO THE GO PATH.
//
// THE DOWNGRADE THIS PINS, and it is the reason `validateLanguage` existed at
// all: a `language: "rust"` request that reaches the strategy switch comes back
// as a GO binary under a Rust name. The guard's own comment said so —
// "preflight would promise a Rust plan and the build would hand back a GO
// artefact" — and the guard could only refuse, because there was nothing to
// route to.
//
// SO THE ROUTING DECISION IS ITS OWN FUNCTION, keyed on the language ALONE.
// Every strategy is tested, including the empty one and a name the engine does
// not know, because the failure mode is a `default:` that quietly builds Go.
func TestARustRequestNeverFallsThroughToTheGoPath(t *testing.T) {
	for _, strategy := range []string{"host-kitgen", "raw-host", "docker", "release-download", "", "something-new"} {
		req := &buildRequest{Language: "rust", Strategy: strategy, GOOS: "linux", GOARCH: "arm64"}
		if got := buildPathFor(req); got != "rust" {
			t.Errorf("strategy %q routes a rust request to %q, so a Rust build would hand "+
				"back a Go artefact", strategy, got)
		}
	}

	// AND THE GO PATH IS UNCHANGED, which is the half a router can break
	// silently: every Go request must still reach the strategy it named.
	for _, lang := range []string{"", "go"} {
		for _, strategy := range []string{"host-kitgen", "raw-host", "docker"} {
			req := &buildRequest{Language: lang, Strategy: strategy}
			if got := buildPathFor(req); got != strategy {
				t.Errorf("language %q strategy %q routes to %q", lang, strategy, got)
			}
		}
	}

	// Shellcode is decided by the mode and outranks the strategy, as runBuild
	// already did before this function existed.
	if got := buildPathFor(&buildRequest{Mode: modeShellcodeName, Strategy: "docker"}); got != "shellcode" {
		t.Errorf("a shellcode request routes to %q", got)
	}
}

// THE RUST BRANCH RUNS CARGO, THEN STAMPS WITH KITGEN — in that order.
//
// The sequence is not invented here: `scripts/full-live-demo.sh`'s `rust_stage`
// has run it live since 2026-11-23 and passes 15/15 against a real mesh. This
// test pins the ORDER and the flags, because a stamp that runs before the build
// stamps the PREVIOUS artefact — which is a working binary with the wrong
// operator key in it, the hardest kind of mistake to see.
func TestTheRustBranchRunsCargoThenStampsWithKitgen(t *testing.T) {
	// KEYED ON THIS TEST'S OWN REQUEST, because `rustExec` is a package
	// variable and the build handler starts builds in a GOROUTINE. MEASURED
	// 2026-11-27: counting every call made this test see FOUR and fail in the
	// package run while passing alone — a neighbour's background build landing
	// in this recorder. A test that can be broken by a neighbour's side effect
	// tells you about the neighbour, not about the code.
	var mine *buildRequest
	var calls []string
	restore := swapRustExec(func(_ context.Context, r *buildRequest, _ func(buildEvent), name string, args ...string) error {
		if r == mine {
			calls = append(calls, name+" "+strings.Join(args, " "))
		}
		// AND IT WRITES WHAT --out NAMES, because the real kitgen does and
		// because `runRustCore` now ends in `finishArtifact`, which stats and
		// hashes it. MEASURED 2026-11-30: with the stub recording argv and
		// writing nothing, this test passed for the whole life of F-C1 — it
		// drove `runRustCore` and could not see that the function returned
		// without emitting a terminal event, because it discarded the events
		// and the function never reached the file.
		for i, a := range args {
			if a == "--out" && i+1 < len(args) {
				if err := os.WriteFile(args[i+1], []byte("stamped-core"), 0o755); err != nil {
					return err
				}
			}
		}
		return nil
	})
	defer restore()

	// THE SCREEN'S DEFAULT, not a value convenient for a test. `CapSet:
	// "minimal"` stood here and is REFUSED now — `minimal` is {bof} and this
	// core has no BOF loader — which is the right answer and was not the one
	// this test meant to exercise.
	dir := t.TempDir()
	req := &buildRequest{Language: "rust", RustTarget: "aarch64-unknown-linux-musl", CapSet: "full"}
	mine = req
	if err := runRustCore(context.Background(), req, "PUBKEY", filepath.Join(dir, "out"), func(buildEvent) {}); err != nil {
		t.Fatalf("runRustCore: %v", err)
	}

	if len(calls) != 2 {
		t.Fatalf("%d external calls, want cargo then kitgen: %v", len(calls), calls)
	}
	if !strings.HasPrefix(calls[0], "cargo build --release --target aarch64-unknown-linux-musl") {
		t.Errorf("the first call is %q, which is not the cargo build", calls[0])
	}
	if !strings.Contains(calls[1], "corecfg append") {
		t.Errorf("the second call is %q, which is not the kitgen stamp", calls[1])
	}
	// `--force`, AND THE MEASUREMENT THAT PUT IT HERE: `kitgen corecfg append`
	// refuses when --out exists ("pass --force to replace it", corecfg.go:253),
	// which protects a person running it by hand from configuring the wrong file.
	// The engine owns the output directory, so a second build into it is normal.
	// MEASURED 2026-11-27 by running the append twice by hand: without --force
	// the second returns "the --out path already exists; pass --force to replace
	// it". With it, two real builds through the engine produced distinct ids
	// (cca56c1fb5fd6945, e22de00ece06cc90) — and that second measurement needed
	// `-count=1`, because without it Go served the first run from its test cache
	// and the two artefacts were the same file.
	if !strings.Contains(calls[1], "--force") {
		t.Errorf("the stamp is %q: without --force a second build into the same directory "+
			"fails and leaves the previous artefact, which then reports the previous build id",
			calls[1])
	}
	if !strings.Contains(calls[1], "--caps core") {
		t.Errorf("the stamp is %q: a Rust core is stamped caps=core and nothing wider, or a "+
			"peer advertises Tier B and C it refuses", calls[1])
	}
}

// WHAT A RUST ARTEFACT IS, refused where it is not that — and each refusal
// provoked with a value the SCREEN can actually send.
//
// THE DEFECT THIS PINS: the previous version of this test demonstrated the caps
// guard with `Caps: "all"`, a value `resolveCapSelection` cannot produce, and
// inspected the identify string the function had just assigned from a const two
// lines above. So it missed that the guard refuses two legitimate screen
// selections (`standard` and `minimal` both name capability groups), and it
// could not fail on the identify rule at all.
func TestARustArtefactIsRefusedWhereItIsNotOne(t *testing.T) {
	ok := &buildRequest{RustTarget: "aarch64-unknown-linux-musl"}
	art, err := rustArtefactFor(ok)
	if err != nil {
		t.Fatalf("the default rust request was refused: %v", err)
	}
	if art.Caps != "core" {
		t.Errorf("caps %q; a rust core carries Tier A only", art.Caps)
	}
	if art.Profile != "sleeper" {
		t.Errorf("profile %q: `sleeper` is the only capset that means nothing beyond core "+
			"(pkg/capset:50), and the profile is interpolated into every refusal the core "+
			"sends — `profile=full` tells an operator to deploy something wider than full",
			art.Profile)
	}
	if art.Name != "core-rs-aarch64-unknown-linux-musl" {
		t.Errorf("name %q: the name must come from the triple, because that is what the bytes "+
			"are — GOOS/GOARCH gave `rascal-linux-amd64` for an aarch64 ELF", art.Name)
	}
	if art.BuildID == "" {
		t.Error("no build id, so the capability stub reads `build=` with nothing after it")
	}

	for _, c := range []struct {
		req *buildRequest
		why string
	}{
		{&buildRequest{}, "no target at all"},
		{&buildRequest{RustTarget: "aarch64-unknown-plan9"}, "a triple with no requirements row"},
		{&buildRequest{RustTarget: "aarch64-unknown-linux-musl", Mode: modeShellcodeName},
			"a delivery mode the preflight blocks — and which silently discarded the " +
				"operator's shellcode bytes"},
		{&buildRequest{RustTarget: "aarch64-unknown-linux-musl", Mode: modeStagedName}, "staged"},
		{&buildRequest{RustTarget: "aarch64-unknown-linux-musl", Caps: "all"}, "caps wider than core"},
		{&buildRequest{RustTarget: "aarch64-unknown-linux-musl", CapSet: "standard"},
			"a capset the SCREEN can send, naming groups this core has not got"},
		{&buildRequest{RustTarget: "aarch64-unknown-linux-musl", CapSet: "minimal"},
			"and the other one — `minimal` is {bof}, and this core has no BOF loader"},
	} {
		if _, err := rustArtefactFor(c.req); err == nil {
			t.Errorf("accepted: %s", c.why)
		}
	}

	// AND `full` IS MAPPED, NOT REFUSED: an operator who left the Go default
	// alone has not asked for anything, and refusing the default would make the
	// artefact unreachable from the screen.
	if a, err := rustArtefactFor(&buildRequest{RustTarget: "aarch64-unknown-linux-musl", CapSet: "full"}); err != nil {
		t.Errorf("the screen's default capset was refused: %v", err)
	} else if a.Profile != "sleeper" {
		t.Errorf("capset full mapped to profile %q", a.Profile)
	}
}

// THE IDENTIFY RULE CAN FAIL, which is the whole reason it is a function.
//
// It used to be an `if` inside the stamp comparing a `const` assigned two lines
// above — a tautology in the one place a measurement is the point: a probe
// configured with "internal/sync-mesh@v0.5.2-rust" joined a mesh and announced
// the word to every peer, 2026-11-19.
func TestTheIdentifyRuleRefusesAStringThatNamesTheLanguage(t *testing.T) {
	if err := checkIdentify(rustIdentify); err != nil {
		t.Errorf("the shipped identify string is refused: %v", err)
	}
	for _, bad := range []string{
		"internal/sync-mesh@v0.5.2-rust",
		"internal/sync-mesh@v0.5.2-RUST",
		"rustc-core/1.0",
	} {
		if err := checkIdentify(bad); err == nil {
			t.Errorf("%q is accepted, and it announces the language to every peer on the mesh",
				bad)
		}
	}
}

// CARGO IS FOUND WHERE RUSTUP PUTS IT, not only on $PATH.
//
// MEASURED 2026-11-27: the first real build through this engine failed with
// `exec: "cargo": executable file not found in $PATH` on a host where cargo
// works perfectly — rustup installs to ~/.cargo/bin, which a login shell adds
// and a service does not. `scripts/full-live-demo.sh`'s rust_stage already
// carries exactly this fallback (`command -v cargo || cargo="$HOME/.cargo/bin/cargo"`),
// so the engine failing where the shell succeeds would be a difference with no
// reason behind it.
func TestCargoIsFoundWhereRustupPutsIt(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("PATH", "/nonexistent")

	// With nothing anywhere, the error names both places it looked.
	if _, err := rustCargoBin(); err == nil {
		t.Error("cargo resolved with an empty PATH and no ~/.cargo/bin")
	} else if !strings.Contains(err.Error(), ".cargo/bin") {
		t.Errorf("the error is %q and does not name rustup's own directory", err)
	}

	// With rustup's copy present, it is used even though PATH has nothing.
	bin := filepath.Join(home, ".cargo", "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	fake := filepath.Join(bin, "cargo")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	got, err := rustCargoBin()
	if err != nil {
		t.Fatalf("cargo not resolved from ~/.cargo/bin: %v", err)
	}
	if got != fake {
		t.Errorf("resolved %q, want %q", got, fake)
	}
}

// THE CRATE DIRECTORY IS ABSOLUTE, so the build does not depend on where the
// controller was started.
//
// MEASURED 2026-11-27: with `cmd.Dir = "core-rs"` the second real build failed
// with `chdir core-rs: no such file or directory` — correct behaviour for a
// relative path, run from a directory that is not the repository root. The
// demo starts the controller from the root and would never have shown this; a
// controller started from anywhere else builds nothing, and says so in a way
// that reads like a missing crate rather than a missing assumption.
//
// `findRepoRoot` IS THE PROJECT'S OWN MECHANISM (buildengine.go:1412) — the
// same walk the kitgen and raw-host paths use — so this is not a second way to
// find the tree.
func TestTheCrateDirectoryIsAbsolute(t *testing.T) {
	dir, err := rustCrateDir()
	if err != nil {
		t.Fatalf("rustCrateDir: %v", err)
	}
	if !filepath.IsAbs(dir) {
		t.Errorf("the crate directory is %q, which is relative: the build would depend on the "+
			"controller's working directory", dir)
	}
	if filepath.Base(dir) != "core-rs" {
		t.Errorf("the crate directory is %q, which does not end in core-rs", dir)
	}
	if _, serr := os.Stat(filepath.Join(dir, "Cargo.toml")); serr != nil {
		t.Errorf("%s holds no Cargo.toml, so it is not the crate: %v", dir, serr)
	}
}

// THE WHOLE REQUEST, THROUGH runBuild, WITH THE ARGV CHECKED AND NOT RECORDED.
//
// THE DEFECT THIS PINS, and it is the one a recorder could not see:
// `runRustCore` passed the base64 operator key to `kitgen corecfg append
// --key`, which READS A FILE. kitgen's two `--key` flags have opposite
// meanings — `generate --key <base64>` and `corecfg append --key <file>` — and
// the Rust path used the generate convention against the corecfg flag. Every
// build from the selector therefore failed AFTER a full cargo release build,
// with "the operator public key file does not exist (path not quoted, in case
// it is a secret)": a message about a key file for a key the operator never
// supplied.
//
// IT SURVIVED A TEST AND A COMMIT because the test that "proved the sequence"
// recorded the calls instead of judging them, and the one real build I ran
// passed a FILE PATH in the `pub` position by accident — so it exercised the
// correct convention while the shipped path used the wrong one.
//
// AND THE COMMENT SAID THE SEQUENCE WAS PROVEN. `scripts/full-live-demo.sh`'s
// rust_stage runs THREE steps, not two: it writes the key to a file first
// (`printf '%s' "$OPA_PUB" > "${work}/op.pub"`) and the engine dropped the
// middle one. The citation was real and the code did not reproduce it, which is
// this branch's named defect class with a measurement attached.
func TestTheRustBranchHandsKitgenAnArgvItCanActuallyUse(t *testing.T) {
	var mine *buildRequest
	var seen [][]string
	restore := swapRustExec(func(_ context.Context, r *buildRequest, _ func(buildEvent), name string, args ...string) error {
		if r != mine {
			// Another test's background build; judging its argv here would
			// report a neighbour's request as this test's finding.
			return nil
		}
		seen = append(seen, append([]string{name}, args...))
		if name != "kitgen" {
			return nil
		}
		// JUDGE the argv, which is what a recorder cannot do.
		for i, a := range args {
			switch a {
			case "--key":
				if i+1 >= len(args) {
					return fmt.Errorf("--key with no value")
				}
				st, err := os.Stat(args[i+1])
				if err != nil {
					return fmt.Errorf("corecfg append --key reads a FILE and was handed %q: %w",
						args[i+1], err)
				}
				if st.IsDir() {
					return fmt.Errorf("--key names a directory")
				}
				b, rerr := os.ReadFile(args[i+1])
				if rerr != nil {
					return rerr
				}
				if len(strings.TrimSpace(string(b))) == 0 {
					return fmt.Errorf("--key names an empty file, so the stamp carries no operator")
				}
			case "--canary-tokens":
				// A FILE, LIKE --key, and judged the same way. Handing `--key`
				// base64 instead of a path was the Critical that made every
				// Rust build fail AFTER a full cargo run; `--canary-tokens`
				// takes a path too (kitgen/corecfg.go), so the same mistake is
				// available here and this is what refuses it.
				if i+1 >= len(args) {
					return fmt.Errorf("--canary-tokens with no value")
				}
				b, rerr := os.ReadFile(args[i+1])
				if rerr != nil {
					return fmt.Errorf("corecfg append --canary-tokens reads a FILE and was "+
						"handed %q: %w", args[i+1], rerr)
				}
				if len(strings.TrimSpace(string(b))) == 0 {
					return fmt.Errorf("--canary-tokens names an empty file, so the artefact " +
						"carries no tripwires")
				}
			case "--caps":
				if args[i+1] != "core" {
					return fmt.Errorf("--caps %q: a rust core carries Tier A only", args[i+1])
				}
			case "--profile":
				if args[i+1] == "full" {
					return fmt.Errorf("--profile full on a core that carries Tier A only: every " +
						"refusal would then tell the operator to deploy something wider than full")
				}
			}
		}
		// AND IT WRITES THE --out FILE, because the real one does and because
		// `finishArtifact` stats and hashes it. Without this the stub was a
		// recorder of argv that let the whole terminal half of the path go
		// unexercised — which is how F-C1 survived: `runRustCore` returned nil
		// and this test asserted only that two commands ran.
		for i, a := range args {
			if a == "--out" && i+1 < len(args) {
				if err := os.WriteFile(args[i+1], []byte("stamped-core"), 0o755); err != nil {
					return err
				}
			}
		}
		return nil
	})
	defer restore()

	dir := t.TempDir()
	req := &buildRequest{
		Language:   "rust",
		RustTarget: "aarch64-unknown-linux-musl",
		// What the SCREEN sends by default, not what a test finds convenient:
		// #b-capset is "full" and the page posts no pubkey at all.
		CapSet:   "full",
		Mode:     modeStagelessName,
		Strategy: "host-kitgen",
		GOOS:     "linux",
		GOARCH:   "arm64",
	}
	// THE BURN TRIPWIRES, which the Rust branch dropped by omission.
	//
	// `buildapi.go` assembles this from the posted canary spec, the Go path
	// bakes it through ldflags, `kitgen corecfg append` has `--canary-tokens`
	// and `core-rs`'s own `corecfg::Config` carries `canary_tokens_b64`. The
	// Rust branch passed neither, so an operator configured three tripwires and
	// got an artefact with none — not for want of a route, but because nobody
	// connected the one that already existed on both sides. Review 2026-11-30.
	req.CanaryB64 = "eyJkbnMiOlsiY2FuYXJ5LmV4YW1wbGUiXX0="

	mine = req
	var events []buildEvent
	if _, err := runBuild(context.Background(), req, dir, func(e buildEvent) {
		events = append(events, e)
	}); err != nil {
		t.Fatalf("a default rust request from the selector failed: %v", err)
	}
	if len(seen) != 2 {
		t.Fatalf("%d external calls, want cargo then kitgen: %v", len(seen), seen)
	}

	// AND THE TERMINAL EVENT, WITHOUT WHICH THE OPERATOR GETS NOTHING.
	//
	// THE DEFECT THIS PINS, found by review 2026-11-30 and measured with an
	// -overlay probe: `runRustCore` returned nil. It was the only one of the
	// five build paths that did not end in `finishArtifact`, and only a `done`
	// event sets a job's `terminal` and `artifact`. So a SUCCESSFUL Rust build
	// left /artifact and /scan answering 409 forever, /stream polling for as
	// long as the tab was open, and the page's own `case 'done'` — the download
	// link, the Detection Challenge, re-enabling Execute — never running. Then
	// the registry's sweeper deleted the job directory after thirty minutes,
	// with the stamped core inside it.
	//
	// This test drove `runBuild` end to end the whole time and asserted only
	// that two commands ran, so it could not see any of that.
	var done *buildEvent
	for i := range events {
		if events[i].Type == "done" {
			done = &events[i]
		}
	}
	if done == nil {
		kinds := make([]string, 0, len(events))
		for _, e := range events {
			kinds = append(kinds, e.Type+"/"+e.Stage+"/"+e.State)
		}
		t.Fatalf("a successful rust build emitted no `done` event; it emitted %v.\n"+
			"Only `done` sets the job's terminal flag and artifact name, so the operator "+
			"gets 409 on /artifact, a stream that never ends, a page stuck on "+
			"\"building…\", and a file the sweeper deletes in thirty minutes.", kinds)
	}
	if done.Artifact == "" {
		t.Error("the `done` event names no artifact, so handleBuildArtifact still refuses it")
	}
	// AND THE TRIPWIRES REACHED THE STAMP. The argv judge above proves the
	// VALUE is a readable file; this proves the flag was passed at all, which is
	// the half that was missing.
	var sawCanary bool
	for _, call := range seen {
		if call[0] == "kitgen" {
			for _, a := range call {
				if a == "--canary-tokens" {
					sawCanary = true
				}
			}
		}
	}
	if !sawCanary {
		t.Error("the stamp was given no --canary-tokens although the request carries a canary " +
			"spec. The flag exists on both sides; an operator who configured burn tripwires " +
			"would get an artefact with none and no indication of it")
	}

	// AND WHAT IS *NOT* BAKED IS SAID OUT LOUD. The evasion profile has no field
	// in the blob — unlike the tokens, there is no route for it — and the page's
	// diagram used to give a FALSE reason for that, claiming the Rust core reads
	// it from the appended blob. A skipped stage is the honest shape: the
	// operator sees that it was dropped, and why.
	var skipped *buildEvent
	for i := range events {
		if events[i].State == "skipped" {
			skipped = &events[i]
		}
	}
	if skipped == nil {
		t.Error("no stage reported itself SKIPPED. The engine writes profile.yaml for every " +
			"build and the Rust branch passes it to nothing, so an operator who configured " +
			"jitter, cadence, keying, obfs and an SNI to mimic gets none of it — silently")
	} else if !strings.Contains(skipped.Detail, "NOT baked") {
		t.Errorf("the skipped stage does not say what was dropped: %q", skipped.Detail)
	}

	if done.SHA256 == "" || done.Size == 0 {
		t.Errorf("the `done` event carries sha256=%q size=%d; the operator has nothing to "+
			"verify the download against", done.SHA256, done.Size)
	}
}

// THE ARTEFACT'S NAME COMES FROM THE TRIPLE, through artifactName.
//
// THE DEFECT THIS PINS: `artifactName` builds `rascal-<GOOS>-<GOARCH>`, the UI
// hardcodes `goarch: 'amd64'` and defaults goos to linux, and the bytes come
// from `rust_target`. So the default build wrote a statically linked AARCH64
// ELF as `rascal-linux-amd64`, and a Windows triple with goos left on linux got
// no `.exe` at all. "The bytes look like what they asked for" is this gate's own
// failure mode; here the NAME lied about the bytes, which an operator acts on
// before running `file`.
func TestARustArtefactIsNamedForItsTriple(t *testing.T) {
	for _, c := range []struct{ triple, want string }{
		{"aarch64-unknown-linux-musl", "core-rs-aarch64-unknown-linux-musl"},
		{"x86_64-pc-windows-gnu", "core-rs-x86_64-pc-windows-gnu.exe"},
		{"aarch64-apple-darwin", "core-rs-aarch64-apple-darwin"},
	} {
		// GOOS and GOARCH deliberately WRONG for the triple, which is the
		// default the screen sends.
		req := &buildRequest{Language: "rust", RustTarget: c.triple, GOOS: "linux", GOARCH: "amd64"}
		if got := artifactName(req); got != c.want {
			t.Errorf("artifactName for %s is %q, want %q", c.triple, got, c.want)
		}
	}
	// And the Go path is untouched.
	if got := artifactName(&buildRequest{GOOS: "windows", GOARCH: "amd64"}); got != "rascal-windows-amd64.exe" {
		t.Errorf("the Go artefact is named %q", got)
	}
}

// THE PIPELINE VIEW NEVER SHOWS A FINISHED STEP RESTARTING.
//
// MEASURED 2026-12-04 off the raw SSE stream of a live Rust build, where the
// operator saw `kitgen` go done -> running -> done -> SKIPPED after compile had
// already finished. Three causes, told apart by the events' detail field:
//
//  1. the stamp step borrowed kitgen's stage name, so it could not be told
//     apart from resolving the kitgen binary;
//  2. `rustExec` resolved kitgen a SECOND time with the real emit, after
//     `runRustCore` had already resolved and reported it before cargo;
//  3. the honest note about the evasion profile was ATTRIBUTED to kitgen, a
//     step that had already reported done twice on this path.
//
// CAUSE 3 IS ABOUT ATTRIBUTION, NOT ABOUT THE `skipped` STATE, and an earlier
// draft of this comment said the state was the problem. It is not: the body
// below REQUIRES `skipped`, because TestTheRustBranchHandsKitgenAnArgvItCanActuallyUse
// records why — "a skipped stage is the honest shape: the operator sees that it
// was dropped, and why". Moving the sentence off that state was my first attempt
// and it was wrong.
//
// CAUSE 2 IS COVERED, by TestTheRustStampReportsItsOwnStageAndNotKitgens below.
// This comment said it "cannot be covered" because `rustExec` is swapped here;
// an adversarial review showed the cheap way — leave `rustExec` alone and put an
// `exit 0` stub named kitgen on PATH.
//
// AND THE DUPLICATE-`done` SHAPE IS ENGINE-WIDE, not Rust-only: `runDocker` and
// the Go host-kitgen path close `kitgen` through `streamOnly` and then emit
// their own `done` as well. An earlier draft claimed "0 on the go path against
// this path's 3" and that half was false.
func TestTheRustStageStreamNeverSendsAFinishedStageBackwards(t *testing.T) {
	restore := swapRustExec(func(_ context.Context, _ *buildRequest, _ func(buildEvent), _ string, args ...string) error {
		for i, a := range args {
			if a == "--out" && i+1 < len(args) {
				if err := os.WriteFile(args[i+1], []byte("stamped-core"), 0o755); err != nil {
					return err
				}
			}
		}
		return nil
	})
	defer restore()

	// A STUB KITGEN ON PATH, so this drives the branch where the defect lived.
	//
	// WITHOUT THIS THE TEST WAS ACCIDENTALLY HOST-DEPENDENT, and an adversarial
	// review proved it: on a host with no kitgen, `resolveOrBuildKitgen` builds
	// it through `streamOnly(…, stageKitgen)` and a `kitgen/done` arrives for
	// free. On a host WITH kitgen it returns after a log line, and the stage was
	// left at `running` on a successful build. The review ran this test with a
	// stub on PATH and it passed green against the broken stream — 0.00s versus
	// 0.49s being the proof of which branch it took.
	stub := t.TempDir()
	if err := os.WriteFile(filepath.Join(stub, "kitgen"), []byte("#!/bin/sh\nexit 0\n"),
		0o755); err != nil {
		t.Fatalf("stub kitgen: %v", err)
	}
	t.Setenv("PATH", stub+string(os.PathListSeparator)+os.Getenv("PATH"))

	dir := t.TempDir()
	req := &buildRequest{Language: "rust", RustTarget: "aarch64-unknown-linux-musl", CapSet: "full"}
	var events []buildEvent
	if err := runRustCore(context.Background(), req, "PUBKEY", filepath.Join(dir, "out"),
		func(e buildEvent) { events = append(events, e) }); err != nil {
		t.Fatalf("runRustCore: %v", err)
	}

	// NO STAGE GOES BACKWARDS: once a stage has reported done, it must not
	// report running again.
	finished := map[string]bool{}
	for _, e := range events {
		if e.Type != "stage" {
			continue
		}
		if e.State == "running" && finished[e.Stage] {
			t.Errorf("stage %q reports running after it already reported done — an "+
				"operator reads that as a finished step restarting", e.Stage)
		}
		if e.State == "done" {
			finished[e.Stage] = true
		}
	}

	// AND EVERY STAGE THAT STARTED REACHED A TERMINAL STATE. The check above
	// only caught a stage moving backwards, which let a worse shape through: a
	// stage left at `running` on a SUCCESSFUL build, which reads as hung rather
	// than as odd. That is what the first version of this fix did to `kitgen`.
	open := map[string]bool{}
	for _, e := range events {
		if e.Type != "stage" {
			continue
		}
		switch e.State {
		case "running":
			open[e.Stage] = true
		case "done", "failed", "skipped":
			delete(open, e.Stage)
		}
	}
	for st := range open {
		t.Errorf("stage %q reported running and never reached done, failed or skipped on a "+
			"build that SUCCEEDED — step one of the pipeline spins forever", st)
	}

	// THE STAMP IS ITS OWN STAGE, so it can be told apart from resolving kitgen.
	var stampStages []string
	for _, e := range events {
		if e.Type == "stage" && e.Detail == "corecfg append" {
			stampStages = append(stampStages, e.Stage)
		}
	}
	if len(stampStages) == 0 {
		t.Error("the stamp step emits no stage of its own")
	}
	for _, st := range stampStages {
		if st != stageCoreCfg {
			t.Errorf("the stamp reports under stage %q; it must have its own (%q), or it "+
				"cannot be told apart from resolving the kitgen binary", st, stageCoreCfg)
		}
	}

	// AND THE DROPPED PROFILE IS SKIPPED ON ITS OWN STAGE, not on a step that
	// ran. This is the half I got wrong first: I moved the sentence to a log
	// line, and TestTheRustBranchHandsKitgenAnArgvItCanActuallyUse caught it —
	// "a skipped stage is the honest shape: the operator sees that it was
	// dropped, and why". Visibility was already decided and recorded; only the
	// ATTRIBUTION was wrong.
	var dropped *buildEvent
	for i := range events {
		if events[i].Type == "stage" && strings.Contains(events[i].Detail, "NOT baked") {
			dropped = &events[i]
		}
	}
	if dropped == nil {
		t.Fatal("nothing reports the evasion profile as dropped; it is the one line that " +
			"stops a reader assuming the Go path's disguise settings reach the core")
	}
	if dropped.State != "skipped" {
		t.Errorf("the dropped profile reports state %q; an operator needs to SEE it skipped",
			dropped.State)
	}
	if dropped.Stage == stageKitgen || dropped.Stage == stageCoreCfg {
		t.Errorf("the drop is attributed to %q, a step that RAN and reported done on this "+
			"path — which is how an operator came to watch a finished step be marked "+
			"skipped", dropped.Stage)
	}
	if dropped.Stage != stageProfile {
		t.Errorf("the drop reports under %q; it belongs on %q, the stage that was actually "+
			"skipped", dropped.Stage, stageProfile)
	}
}

// THE STAMP DOES NOT RE-REPORT THE KITGEN RESOLVE, tested directly.
//
// The sibling test above says it "cannot cover" this because `rustExec` is
// swapped there. THAT WAS WRONG, and an adversarial review said how: leave
// `rustExec` alone, put an `exit 0` stub named kitgen on PATH, and call it. No
// toolchain, no cargo, no real kitgen needed.
//
// The defect: `rustExec`'s kitgen arm passed the real `emit` into
// `resolveOrBuildKitgen`, which opens with `kitgen/running`. Since
// `runRustCore` has already resolved and reported kitgen before cargo runs,
// that second report landed AFTER `compile/done` and an operator watched a
// finished step restart. Measured 2026-12-04 off a live build's raw SSE stream.
func TestTheRustStampReportsItsOwnStageAndNotKitgens(t *testing.T) {
	stub := t.TempDir()
	if err := os.WriteFile(filepath.Join(stub, "kitgen"), []byte("#!/bin/sh\nexit 0\n"),
		0o755); err != nil {
		t.Fatalf("stub kitgen: %v", err)
	}
	t.Setenv("PATH", stub+string(os.PathListSeparator)+os.Getenv("PATH"))

	var events []buildEvent
	req := &buildRequest{Language: "rust", RustTarget: "aarch64-unknown-linux-musl"}
	if err := rustExecDefault(context.Background(), req,
		func(e buildEvent) { events = append(events, e) },
		"kitgen", "corecfg", "append"); err != nil {
		t.Fatalf("rustExecDefault with a stub kitgen on PATH: %v", err)
	}

	for _, e := range events {
		if e.Type == "stage" && e.Stage == stageKitgen {
			t.Errorf("the stamp emitted %q/%q; kitgen was already resolved and reported "+
				"before cargo ran, so this is the event that made a finished step appear "+
				"to restart", e.Stage, e.State)
		}
	}
	var sawCoreCfg bool
	for _, e := range events {
		if e.Type == "stage" && e.Stage == stageCoreCfg && e.State == "done" {
			sawCoreCfg = true
		}
	}
	if !sawCoreCfg {
		t.Errorf("the stamp closed no %q stage of its own; the events were %+v",
			stageCoreCfg, events)
	}
}

// THE BUILD ID IS MINTED ONCE PER REQUEST, not once per call.
//
// Review F-M4: rustArtefactFor is reached from runRustCore (which builds) and
// from artifactName (which only wants the name), so every build minted two ids
// and discarded one. The discarded one is harmless while the NAME does not
// carry the id, and that is exactly why it would not stay harmless: the day a
// name or a log line embeds it, the two callers disagree about what the build
// is called and the stamped core carries a third answer.
func TestTheRustBuildIDIsMintedOncePerRequest(t *testing.T) {
	req := &buildRequest{Language: "rust", RustTarget: "aarch64-unknown-linux-musl"}

	first, err := rustArtefactFor(req)
	if err != nil {
		t.Fatalf("rustArtefactFor: %v", err)
	}
	if first.BuildID == "" {
		t.Fatal("no build id was minted at all")
	}
	second, err := rustArtefactFor(req)
	if err != nil {
		t.Fatalf("rustArtefactFor (second call): %v", err)
	}
	if second.BuildID != first.BuildID {
		t.Errorf("two calls over one request minted %q and %q. The stamped core carries one of "+
			"them and anything named from the other disagrees about which build this is",
			first.BuildID, second.BuildID)
	}
	// artifactName IS ONE OF THE TWO CALLERS — the one that discarded an id —
	// so it is driven here rather than assumed, and the request must still
	// carry the single id afterwards.
	_ = artifactName(req)
	if req.RustBuildID != first.BuildID {
		t.Errorf("the request carries %q and the artefact says %q", req.RustBuildID, first.BuildID)
	}

	// A SEPARATE REQUEST GETS A SEPARATE ID, or the cache would have turned
	// into a process-wide constant and every build would share one.
	other := &buildRequest{Language: "rust", RustTarget: "aarch64-unknown-linux-musl"}
	third, err := rustArtefactFor(other)
	if err != nil {
		t.Fatalf("rustArtefactFor (other request): %v", err)
	}
	if third.BuildID == first.BuildID {
		t.Errorf("two different requests were given the same build id %q; the id is what tells "+
			"one artefact from another in a canary trip", third.BuildID)
	}
}

// THE RUNNER IS THE REQUEST'S, so two builds in flight share nothing.
//
// Review F-I6's deeper fix, delivered as its own change on 2026-12-09. The
// runner was a package variable and `swapRustExec` wrote it while a live
// goroutine read it: handleBuildStart hands the work to safego.GoOnce and
// RETURNS, so a test's `defer restore()` could fire mid-build and the restored
// default then ran REAL cargo out of a test. The 2026-12-08 fix made that one
// test wait for the job; this removes the sharp edge instead of asking every
// future test to remember it.
//
// WHAT THIS DRIVES is the property that matters: a request's own runner is the
// one used, the default is untouched by it, and two requests with different
// runners do not see each other's.
func TestTheRustRunnerComesFromTheRequestAndNotFromAPackageVariable(t *testing.T) {
	defaultCalls := 0
	restore := swapRustExec(func(context.Context, *buildRequest, func(buildEvent), string, ...string) error {
		defaultCalls++
		return nil
	})
	defer restore()

	var mineCalls, othersCalls int
	mine := &buildRequest{
		Language:   "rust",
		RustTarget: "aarch64-unknown-linux-musl",
		RustExec: func(context.Context, *buildRequest, func(buildEvent), string, ...string) error {
			mineCalls++
			return nil
		},
	}
	others := &buildRequest{
		Language:   "rust",
		RustTarget: "aarch64-unknown-linux-musl",
		RustExec: func(context.Context, *buildRequest, func(buildEvent), string, ...string) error {
			othersCalls++
			return nil
		},
	}

	if err := runnerFor(mine)(context.Background(), mine, func(buildEvent) {}, "cargo"); err != nil {
		t.Fatalf("the request's own runner: %v", err)
	}
	if err := runnerFor(others)(context.Background(), others, func(buildEvent) {}, "cargo"); err != nil {
		t.Fatalf("the other request's runner: %v", err)
	}
	if mineCalls != 1 || othersCalls != 1 {
		t.Errorf("each request's runner should have run once; got %d and %d. Two builds in "+
			"flight would then be running each other's commands", mineCalls, othersCalls)
	}
	if defaultCalls != 0 {
		t.Errorf("the default runner ran %d time(s) for requests that carry their own. That is "+
			"the shape that let a test's restore hand a live build the REAL cargo", defaultCalls)
	}

	// AND A REQUEST WITH NO RUNNER STILL GETS THE DEFAULT, or the field would
	// have become mandatory and every production path would need to set it.
	plain := &buildRequest{Language: "rust", RustTarget: "aarch64-unknown-linux-musl"}
	if err := runnerFor(plain)(context.Background(), plain, func(buildEvent) {}, "cargo"); err != nil {
		t.Fatalf("the default runner: %v", err)
	}
	if defaultCalls != 1 {
		t.Errorf("a request with no runner of its own did not reach the default (%d calls)",
			defaultCalls)
	}
}
