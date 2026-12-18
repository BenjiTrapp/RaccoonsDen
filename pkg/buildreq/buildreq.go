// Package buildreq answers one question before a build is started instead of
// after it fails: WOULD THIS COMBINATION WORK ON THIS HOST?
//
// THE PROBLEM. The Evasion Builder offers four strategies and four delivery
// modes, and each combination needs a different set of external toolchains —
// `go`, `garble`, `nim`, `x86_64-w64-mingw32-gcc`, `docker`, `kitgen`. None of
// that was visible: the operator configured a profile, pressed Execute, and
// learned from a failed stage several seconds in that `nim` was not installed.
// Two combinations cannot work AT ALL regardless of what is installed, and that
// was also only discoverable by trying.
//
// THE RULES HERE ARE READ OUT OF THE BUILD ENGINE, NOT GUESSED. Every one is
// cited to the code that enforces it, because a requirements table that merely
// looks plausible is worse than none: it would send an operator to install a
// compiler they do not need, and hide the one they do. Three of these would have
// been wrong if guessed:
//
//   - `shellcode` mode SHORT-CIRCUITS BEFORE THE STRATEGY SWITCH
//     (buildengine.go: `if req.Mode == modeShellcodeName { return
//     runShellcodeLoader(...) }` sits above `switch req.Strategy`), so the
//     strategy buttons are irrelevant for it — it always runs the in-tree Nim
//     generator and always needs nim + mingw.
//   - the docker builder image CARRIES garble (build/Dockerfile.kitgen:
//     `go install mvdan.cc/garble@v0.18.0`), so obfuscation under that strategy
//     needs nothing on the host — the opposite of every other strategy.
//   - `host-kitgen` does NOT need `go` when `kitgen` is already on PATH
//     (resolveOrBuildKitgen returns early); `go` is only needed to build kitgen
//     from the repo.
//
// WHAT THIS PACKAGE DELIBERATELY DOES NOT DO. It does not look at the host. Tool
// detection is impure and belongs to the caller; the rules are pure so they can
// be tested against a stated set of present tools rather than against whatever
// happens to be installed on the machine running the tests. A rule that can only
// be demonstrated on one laptop is not a rule.
package buildreq

import (
	"fmt"
	"sort"
	"strings"
)

// Tool keys. These are what a caller reports as present or absent. They are NOT
// always the binary name: mingw's binary is overridable with $MINGW_GCC and
// docker's with $DOCKER, so the caller resolves the name and reports against
// the stable key.
const (
	KeyGo     = "go"
	KeyGarble = "garble"
	KeyNim    = "nim"
	KeyMingw  = "mingw"
	KeyDocker = "docker"
	KeyKitgen = "kitgen"
)

// Tool describes one requirement: what is missing, why this combination needs
// it, and how to get it.
//
// Install IS PART OF THE ANSWER. "nim is missing" leaves the operator to search;
// "brew install nim" does not. The commands are the ones the build engine's own
// error messages already print, so the two cannot disagree.
type Tool struct {
	Key     string `json:"key"`
	Binary  string `json:"binary"`
	Why     string `json:"why"`
	Install string `json:"install"`
	// AnyOf makes the requirement an ALTERNATIVE: it is satisfied when any one
	// of these keys is present.
	//
	// IT EXISTS BECAUSE ITS ABSENCE WAS A MEASURED LIE. host-kitgen needs
	// "kitgen on PATH OR `go` to build it from the repo", and that was written
	// in Why and then evaluated as a plain `present[KeyKitgen]`. On a host with
	// go 1.27.1, nim and mingw but no kitgen — the Evasion build station's own
	// host — the grid reported host-kitgen as unavailable and nim-loader with
	// it, which is the most capable thing that host can build. Correctly
	// documented, wrongly evaluated: exactly the failure this package was
	// written to prevent, in this package.
	AnyOf []string `json:"any_of,omitempty"`
}

// toolKitgenOrGo is the stamp step's requirement, shared by the Go and the Rust
// branches.
//
// AN EITHER, NOT AN AND: a table that demanded `go` here would tell an operator
// with kitgen installed to install a compiler they do not need.
//
// EXTRACTED 2026-11-30 so there is one definition. It was inline in the Go
// arm, and `pkg/buildreq/rust.go` listed only cargo — so a Rust build on a
// host without kitgen was called WORKABLE, ran a full cargo release build, and
// then failed in `resolveOrBuildKitgen`. The stamp is not optional on either
// branch: an unstamped core carries no operator key and refuses to start.
func toolKitgenOrGo() Tool {
	return Tool{
		Key: KeyKitgen, Binary: "kitgen", AnyOf: []string{KeyKitgen, KeyGo},
		Why: "the pipeline is driven by kitgen. Either kitgen is on PATH, or " +
			"`go` is present to build it from ./kitgen once.",
		Install: "put kitgen on PATH, or install Go so it can be built from the repo",
	}
}

func toolGo(why string) Tool {
	return Tool{Key: KeyGo, Binary: "go", Why: why,
		Install: "install Go (https://go.dev/dl) and put it on the controller's PATH"}
}

func toolGarble() Tool {
	return Tool{Key: KeyGarble, Binary: "garble",
		Why:     "compile-time symbol and literal obfuscation runs garble instead of go build",
		Install: "go install mvdan.cc/garble@latest"}
}

func toolNim(why string) Tool {
	return Tool{Key: KeyNim, Binary: "nim", Why: why,
		Install: "brew install nim  (or choosenim)"}
}

func toolMingw(why string) Tool {
	return Tool{Key: KeyMingw, Binary: "x86_64-w64-mingw32-gcc", Why: why,
		Install: "brew install mingw-w64  (override the binary with $MINGW_GCC)"}
}

func toolDocker() Tool {
	return Tool{Key: KeyDocker, Binary: "docker",
		Why: "the build runs inside the kitgen builder image",
		Install: "install Docker (or Colima/Podman) and start the daemon; override the " +
			"binary with $DOCKER"}
}

// Strategies and modes, in the order the UI offers them.
var (
	Strategies = []string{"host-kitgen", "raw-host", "docker", "release-download"}
	Modes      = []string{"stageless", "staged", "nim-loader", "shellcode"}
)

// Options are the switches that add requirements of their own.
type Options struct {
	// Garble asks for compile-time obfuscation.
	Garble bool `json:"garble"`
	// GOOS is the target OS. nim-loader is windows/amd64 only.
	GOOS string `json:"goos"`
	// HasShellcode records whether the operator actually supplied shellcode.
	// Offering `shellcode` mode without it is offering a build that cannot run.
	HasShellcode bool `json:"has_shellcode"`

	// Language selects the core. "" and "go" are the Go core and behave
	// identically — asserted by TestGoVerdictsAreUnchangedByTheLanguageField,
	// because this field must not alter the answer for any build the framework
	// already makes. "rust" routes to rustNeeds (rust.go).
	Language string `json:"language,omitempty"`

	// HostOS is the OS of the machine that would run the build, as runtime.GOOS
	// spells it. It is separate from GOOS, which is the TARGET for the Go path.
	//
	// It exists because one requirement cannot be expressed as a present tool:
	// an Apple target needs an Apple host, since the SDK is not
	// redistributable. Empty means "do not check", so every existing caller is
	// unaffected.
	HostOS string `json:"host_os,omitempty"`

	// RustTarget is a rustup triple, required when Language is "rust". The Rust
	// path's requirements are per-target in a way the Go path's never are: one
	// cross compiler and one bindgen incantation per target, against a single
	// `go` for every GOOS.
	RustTarget string `json:"rust_target,omitempty"`

	// Gatekeeper and Obfs are what a malleable-C2 network profile turns on
	// (rascal/main.go). They are requirements on the CORE, not on the host: a
	// core that cannot send the knock frame or wrap its stream cannot complete a
	// connection to a peer that demands either, and says nothing when it fails.
	Gatekeeper bool `json:"gatekeeper,omitempty"`
	Obfs       bool `json:"obfs,omitempty"`

	// TLSMimic asks the core to present a borrowed TLS ClientHello, so its JA4
	// matches a named browser or client instead of a Go or Rust library's. Like
	// Gatekeeper and Obfs it is a requirement on the CORE: a peer that cannot
	// produce the fingerprint a profile promises is not merely less convincing,
	// it ends the connection as a handshake that does not complete, with
	// nothing on either side naming the cause.
	TLSMimic bool `json:"tls_mimic,omitempty"`
}

// Verdict is the answer for one strategy/mode pair.
type Verdict struct {
	Strategy string `json:"strategy"`
	Mode     string `json:"mode"`
	// Workable is the single answer, and it is false when anything at all is
	// in the way — a missing tool, an impossible pairing, a missing input.
	Workable bool `json:"workable"`
	// Blocked is set when the pair can NEVER work on any host. It is separate
	// from Missing because installing something will not help, and telling an
	// operator to install nim for `raw-host + nim-loader` would be a lie.
	Blocked string `json:"blocked,omitempty"`
	// Unchecked is set when this preflight CANNOT TELL. It is a third outcome,
	// and it exists because the second version of this package did not have it:
	// release-download needs network reach to the release host and no local
	// tool, so with an empty requirement list it came out as the cheapest
	// "workable" plan on a host with nothing installed at all. Absence of a
	// requirement is not evidence that it is satisfied.
	//
	// Workable is false while this is set, because "we do not know" must not be
	// presented as "yes".
	Unchecked string `json:"unchecked,omitempty"`
	// Missing lists what to install, in the order that unlocks the most.
	Missing []Tool `json:"missing,omitempty"`
	// Notes carry what is true but not blocking.
	Notes []string `json:"notes,omitempty"`
}

// needs returns the requirements for one pair, plus a blocking reason when the
// pair is impossible regardless of what is installed.
//
// EVERY BRANCH CITES THE CODE THAT ENFORCES IT.
func needs(strategy, mode string, opt Options) (req []Tool, blocked string, notes []string, unchecked string) {
	// ── the Rust core has its own, per-target requirements ───────────────
	//
	// Routed before everything below because none of the Go-path reasoning
	// applies: no garble, no nim, no embedded toolchain, and a different cross
	// compiler for each of six targets. See rust.go.
	switch opt.Language {
	case "rust":
		// THE PROFILE GAP IS CHECKED FIRST, and the order was the other way
		// round until 2026-11-30.
		//
		// The old comment's rule was right — "an earlier reason is the more
		// fundamental one, and two reasons for one refusal would bury both" —
		// and the order it produced became wrong the moment `rustNeeds` learnt
		// to block a STRATEGY. A profile the core cannot serve at all
		// (`--gatekeeper` without knock support, `--obfs` without obfs) is
		// impossible on EVERY strategy; a missing docker path is impossible on
		// two. So an operator told "pick raw-host instead" would switch, and
		// then meet the gap that was always the real refusal.
		//
		// Which is fundamental is decided by what fixing it leaves: fixing the
		// strategy leaves the profile impossible, and fixing the profile leaves
		// the strategy choice open.
		if gap := rustWireGap(opt, shippedRustWire); gap != "" {
			return nil, gap, nil, ""
		}
		req, blocked, notes, unchecked = rustNeeds(strategy, mode, opt.RustTarget, opt.HostOS)
		if blocked == "" {
			notes = append(notes, rustWireNotes(opt, shippedRustWire)...)
		}
		return req, blocked, notes, unchecked
	case "", "go":
		// The Go path, unchanged. Asserted by
		// TestGoVerdictsAreUnchangedByTheLanguageField.
		if opt.RustTarget != "" {
			// A target with no language is a half-set request, and answering it
			// as a Go build would silently ignore what was asked for.
			return nil, "a RustTarget was given without Language=\"rust\". The two are set " +
				"together or not at all; answering this as a Go build would silently ignore " +
				"the target.", nil, ""
		}
	default:
		// Not a quiet fallback to Go: an operator who typed "Rust" or "rs" is
		// asking for something this package does not know, and showing them a
		// Go plan would be answering a different question.
		return nil, "unknown language. This framework builds \"go\" or \"rust\"; anything " +
			"else is refused rather than treated as Go, because a plan for a language nobody " +
			"asked for is worse than no plan.", nil, ""
	}

	// ── impossible pairings, enforced by the engine itself ───────────────
	switch {
	case mode == "nim-loader" && strategy == "raw-host":
		// buildengine.go runRawHost: "raw-host cannot build nim-loader; use
		// host-kitgen"
		return nil, "raw-host does not implement the nim-loader wrap. The engine " +
			"refuses this pair outright — installing nim will not change it. Use " +
			"host-kitgen, which drives the full kitgen pipeline.", nil, ""
	case mode == "nim-loader" && strategy == "docker":
		// buildengine.go runDocker: "docker builder image carries go+garble+zig
		// but not nim"
		return nil, "the docker builder image carries go, garble and zig but NOT " +
			"nim, and the engine refuses this pair before it starts. Installing nim " +
			"on this host would not help: the build happens inside the container.", nil, ""
	}

	// ── shellcode mode ignores the strategy entirely ─────────────────────
	//
	// buildengine.go: the `if req.Mode == modeShellcodeName` return sits ABOVE
	// the `switch req.Strategy`, so whichever strategy is selected, this mode
	// runs the in-tree Nim generator in loader/sc.
	if mode == "shellcode" {
		req = append(req,
			toolNim("the in-tree shellcode loader (loader/sc) is compiled with Nim"),
			toolMingw("the loader is cross-compiled to a windows/amd64 PE with mingw-w64"))
		notes = append(notes, "This mode IGNORES the build strategy: it short-circuits "+
			"before the strategy switch and always runs the in-tree Nim generator. "+
			"Selecting docker or release-download changes nothing here.")
		if !opt.HasShellcode {
			blocked = "no shellcode has been supplied. This mode wraps " +
				"operator-provided shellcode — there is nothing to wrap until a file " +
				"is attached, so the build would fail on its own input rather than on " +
				"a toolchain."
		}
		// Garble does not apply: nothing Go is compiled on this path.
		if opt.Garble {
			notes = append(notes, "garble does not apply to this mode — no Go binary "+
				"is compiled, so the obfuscator has nothing to act on.")
		}
		return req, blocked, notes, ""
	}

	// ── the strategy's own toolchain ─────────────────────────────────────
	switch strategy {
	case "raw-host":
		// buildengine.go runRawHost: LookPath("go")
		req = append(req, toolGo("raw-host builds in-tree with the host Go toolchain"))
	case "host-kitgen", "":
		// resolveOrBuildKitgen: kitgen on PATH wins; otherwise the repo is built
		// with `go`. So this is an EITHER, not an AND — a table that demanded
		// `go` here would tell an operator with kitgen installed to install a
		// compiler they do not need.
		req = append(req, toolKitgenOrGo())
	case "docker":
		req = append(req, toolDocker())
		notes = append(notes, "The build happens inside the container, so nothing "+
			"else needs to be installed on this host — and nothing installed here "+
			"is used.")
	case "release-download":
		unchecked = "this strategy downloads a prebuilt kitgen, so its requirement " +
			"is network reach to the release host — which a tool probe cannot test. " +
			"It is not reported as workable, because an unverified requirement is " +
			"not a satisfied one. Try it and the build will say."
	}

	// ── nim-loader on a kitgen-driven strategy ───────────────────────────
	if mode == "nim-loader" {
		// kitgen/builder.go: LookPath("nim"), then $MINGW_GCC or
		// x86_64-w64-mingw32-gcc. Both are BUILD-HOST only.
		req = append(req,
			toolNim("--mode nim-loader compiles a native Nim PE on the build host"),
			toolMingw("the Nim PE is linked for windows/amd64 with mingw-w64"))
		if opt.GOOS != "" && opt.GOOS != "windows" {
			blocked = "nim-loader produces a windows/amd64 PE. The target OS is " +
				opt.GOOS + ", so there is nothing for it to produce."
		}
	}

	// ── garble ───────────────────────────────────────────────────────────
	if opt.Garble {
		if strategy == "docker" {
			// build/Dockerfile.kitgen installs garble v0.18.0 in the image.
			notes = append(notes, "garble comes from the builder image (v0.18.0), "+
				"so it is NOT needed on this host for this strategy.")
		} else {
			req = append(req, toolGarble())
		}
	}
	return req, blocked, notes, unchecked
}

// Evaluate answers every strategy/mode pair against a stated set of present
// tools.
//
// present is keyed by the Key* constants. A key that is absent from the map is
// treated as absent on the host — not as unknown — because a preflight that
// reported "unknown" for everything it had not been told about would be a
// preflight nobody could act on.
func Evaluate(present map[string]bool, opt Options) []Verdict {
	var out []Verdict
	for _, s := range Strategies {
		for _, m := range Modes {
			req, blocked, notes, unchecked := needs(s, m, opt)
			v := Verdict{Strategy: s, Mode: m, Blocked: blocked, Notes: notes,
				Unchecked: unchecked}
			for _, t := range req {
				if !satisfied(present, t) {
					v.Missing = append(v.Missing, t)
				}
			}
			v.Workable = blocked == "" && unchecked == "" && len(v.Missing) == 0
			out = append(out, v)
		}
	}
	return out
}

// satisfied reports whether one requirement is met.
//
// A requirement with AnyOf is an alternative, not a conjunction: one of the
// listed tools is enough. Treating it as a single key is what made host-kitgen
// look unavailable on a host that could drive it perfectly well.
func satisfied(present map[string]bool, t Tool) bool {
	if len(t.AnyOf) == 0 {
		return present[t.Key]
	}
	for _, k := range t.AnyOf {
		if present[k] {
			return true
		}
	}
	return false
}

// Plan is a configuration the operator can apply with one press.
type Plan struct {
	Strategy string `json:"strategy"`
	Mode     string `json:"mode"`
	Garble   bool   `json:"garble"`
	// Label is what the button says; Why is the reasoning behind the choice,
	// because a plan an operator cannot argue with is a plan they have to trust
	// blindly.
	Label string `json:"label"`
	Why   string `json:"why"`
}

// capability ranks the delivery modes by how much the artefact does for you.
//
// THIS IS A JUDGEMENT AND IS WRITTEN DOWN AS ONE, so it can be disagreed with:
//
//	nim-loader  a native Nim PE wrapping an RC4-masked rascal — the smallest
//	            and least Go-shaped artefact, and the only one that is not a
//	            Go binary on disk.
//	stageless   the full rascal with the profile baked in. Nothing is fetched
//	            at run time, so nothing can fail at run time.
//	staged      a small stub that fetches the rascal. Smaller on disk, but it
//	            needs the channel to work when it runs.
//
// `shellcode` is NOT in this ranking: it wraps operator-supplied shellcode
// rather than the rascal, so it is a different job, not a better or worse one.
// It is only ever proposed when shellcode has actually been supplied.
var capability = map[string]int{"nim-loader": 3, "stageless": 2, "staged": 1}

// directness ranks the strategies by how few steps stand between pressing
// Execute and having an artefact. Lower is more direct, and it is used ONLY to
// break a tie on requirement count.
//
// ANOTHER JUDGEMENT, WRITTEN DOWN AS ONE:
//
//	raw-host          builds in-tree with the host Go toolchain. One step.
//	host-kitgen       drives kitgen, which it may have to build from the repo
//	                  first — a one-time extra build before the real one.
//	docker            builds inside a container: an image to have or pull, and
//	                  a daemon that has to be up.
//	release-download  fetches a prebuilt kitgen over the network before
//	                  anything local happens.
var directness = map[string]int{
	"raw-host": 0, "host-kitgen": 1, "docker": 2, "release-download": 3,
}

// Plans proposes two configurations and says plainly when neither exists.
//
//	minimal — the fewest requirements that still produces an artefact.
//	best    — the most capable thing that works on THIS host right now.
//
// They are frequently the same, and when they are, saying so is more useful
// than offering two buttons that do the same thing.
func Plans(present map[string]bool, opt Options) (minimal *Plan, best *Plan, honesty []string) {
	workable := map[string][]string{} // mode -> strategies that work
	for _, v := range Evaluate(present, opt) {
		if v.Workable {
			workable[v.Mode] = append(workable[v.Mode], v.Strategy)
		}
	}

	// MINIMAL is chosen by requirement count, not by preference: the point is
	// "what can I build at all", so it takes the pair with the fewest needs and
	// drops garble, which is an addition rather than a necessity.
	minOpt := opt
	minOpt.Garble = false
	type cand struct {
		s, m string
		n    int
	}
	var cands []cand
	for _, v := range Evaluate(present, minOpt) {
		// SHELLCODE IS ELIGIBLE HERE, and excluding it was a measured defect: on
		// a host with only nim and mingw installed, four combinations are
		// workable (shellcode under any strategy, since it ignores the strategy)
		// and this function reported "NOTHING CAN BE BUILT ON THIS HOST RIGHT
		// NOW" — flatly false. It is only ever workable when the operator has
		// actually supplied shellcode, so when it is workable it is the job they
		// asked for.
		if !v.Workable {
			continue
		}
		req, _, _, _ := needs(v.Strategy, v.Mode, minOpt)
		cands = append(cands, cand{v.Strategy, v.Mode, len(req)})
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].n != cands[j].n {
			return cands[i].n < cands[j].n
		}
		// A deterministic tie-break, so the same host always gets the same
		// suggestion and a changed suggestion means a changed host.
		if capability[cands[i].m] != capability[cands[j].m] {
			return capability[cands[i].m] < capability[cands[j].m]
		}
		// A TIE ON REQUIREMENT COUNT IS BROKEN BY DIRECTNESS, not alphabetically.
		//
		// With only `go` installed, raw-host and host-kitgen both need exactly one
		// tool — go for the first, and go-or-kitgen for the second. Alphabetical
		// order then picked host-kitgen, which may have to BUILD kitgen from the
		// repo before it builds anything at all. For a plan whose whole claim is
		// "the least that works", that is the wrong tie-break, and it was an
		// accident of string comparison rather than a decision.
		if directness[cands[i].s] != directness[cands[j].s] {
			return directness[cands[i].s] < directness[cands[j].s]
		}
		return cands[i].s < cands[j].s
	})
	if len(cands) > 0 {
		c := cands[0]
		req, _, _, _ := needs(c.s, c.m, minOpt)
		minimal = &Plan{
			Strategy: c.s, Mode: c.m, Garble: false,
			Label: "Minimal that works here",
			Why: fmt.Sprintf("%s + %s needs %s and nothing else. Garble is left off: "+
				"it is an addition, not a requirement, and this plan answers \"what "+
				"can I build at all\".", c.s, c.m, toolList(req)),
		}
	}

	// BEST takes the most capable mode that works, and keeps garble when it is
	// available — with the reason stated either way.
	bestMode, bestStrat := "", ""
	for _, m := range []string{"nim-loader", "stageless", "staged"} {
		if ss := workable[m]; len(ss) > 0 {
			sort.Strings(ss)
			bestMode, bestStrat = m, ss[0]
			break
		}
	}
	if bestMode != "" {
		g := opt.Garble
		why := fmt.Sprintf("%s is the most capable mode that works on this host: %s. "+
			"Driven by %s.", bestMode, capabilityWhy(bestMode), bestStrat)
		if !g {
			withG := opt
			withG.Garble = true
			for _, v := range Evaluate(present, withG) {
				if v.Strategy == bestStrat && v.Mode == bestMode && v.Workable {
					g = true
					why += " Garble is included because it is available here."
					break
				}
			}
			if !g {
				why += " Garble is left off: it is not available for this strategy."
			}
		}
		best = &Plan{Strategy: bestStrat, Mode: bestMode, Garble: g,
			Label: "Best this host can do", Why: why}
	}

	// ── what the operator must be told ───────────────────────────────────
	//
	// "NOTHING CAN BE BUILT" IS READ OFF THE VERDICTS, not off whether a plan
	// was produced. The first version inferred it from `minimal == nil && best
	// == nil` and therefore said it on a host where four combinations worked.
	// A claim about the host has to be derived from the host.
	//
	// THIS GUARD IS CURRENTLY REDUNDANT, AND DELIBERATELY SO. Now that the plan
	// search considers every workable mode, `minimal == nil` holds exactly when
	// nothing is workable — so the two tests are equivalent and a falsification
	// that swaps one for the other changes no behaviour. It is kept because the
	// equivalence is a property of the plan search, not of this claim: re-add an
	// exclusion there (which is precisely the bug that produced the false
	// "NOTHING CAN BE BUILT") and this guard is what keeps the sentence honest.
	// TestEveryWorkableHostGetsAPlan pins the equivalence, so if it ever stops
	// holding, that test says so rather than this sentence going quietly wrong.
	var workableCount int
	for _, v := range Evaluate(present, opt) {
		if v.Workable {
			workableCount++
		}
	}
	if workableCount == 0 {
		msg := "NOTHING CAN BE BUILT ON THIS HOST RIGHT NOW. " + whyNothingWorks(present, opt)
		// THE TAIL ONLY WHEN THERE IS A TAIL. Written as one concatenation, the
		// paragraph ended "…offering one that fails is worse than offering
		// none: " — colon, nothing after it. MEASURED 2026-12-04 over the 10752
		// inputs TestTheHonestyParagraphNeverLies sweeps: 143 at HEAD, and worse
		// under the first draft of this fix, 0 now. It promises the one thing the
		// operator opened the panel for and delivers an empty string.
		if adv := unlockAdvice(present, opt); adv != "" {
			msg += " No plan is offered, because offering one that fails is worse " +
				"than offering none: " + adv
		}
		honesty = append(honesty, msg)
		return nil, nil, honesty
	}

	// A note when shellcode is ALSO available, because it is a different job
	// rather than a better or worse one and the plans deliberately rank only
	// the rascal modes.
	if minimal != nil && minimal.Mode != "shellcode" {
		for _, v := range Evaluate(present, opt) {
			if v.Mode == "shellcode" && v.Workable {
				honesty = append(honesty, "shellcode mode also works here. It is not "+
					"in the plans above because it wraps YOUR shellcode rather than "+
					"the rascal — a different job, not a better one.")
				break
			}
		}
	}
	if s := unlockAdvice(present, opt); s != "" && len(honesty) == 0 {
		honesty = append(honesty, "What is NOT available here: "+s)
	}
	honesty = append(honesty, "A tool being on PATH is not proof that it works. "+
		"This preflight checks presence, not that `go build` succeeds or that the "+
		"docker daemon is running — those are reported by the build itself.")
	return minimal, best, honesty
}

// unlockAdvice names the missing tools and what each one would unlock, so the
// advice is actionable rather than a list.
func unlockAdvice(present map[string]bool, opt Options) string {
	// THE RUST PATH GETS THE RUST PATH'S ADVICE.
	//
	// This function took `opt` from its first version AND NEVER READ IT, so a
	// Rust query was answered with the Go path's list: go, nim, mingw, docker
	// and garble — not one of which unlocks a Rust build — while `cargo`, the
	// only tool that does, was never named at all.
	//
	// MEASURED 2026-12-04 against the lab's operator image (fld-a-op, kitgen
	// and nothing else): `GET /api/evasion/preflight?language=rust` returned
	// 0/16 workable, correctly, and then told the operator to install five
	// things that would not have helped. The build-time refusal was right the
	// whole time ("cargo was not found on $PATH nor at /root/.cargo/bin/cargo")
	// — this is the half an operator reads BEFORE pressing Execute.
	// WHICH TOOLS COULD CHANGE THE ANSWER AT ALL, read off the verdicts.
	//
	// A tool is named only when some pair's ONLY obstacle is a missing tool.
	// Never when every pair is Blocked (no install helps) or Unchecked (no
	// install settles it) — `Verdict.Blocked`'s own doc forbids exactly that:
	// "telling an operator to install nim for `raw-host + nim-loader` would be
	// a lie". MEASURED 2026-12-04 over the 10752 inputs
	// TestTheHonestyParagraphNeverLies sweeps: 8981 of them promised an unlock
	// while EVERY pair was Blocked or Unchecked — including every Apple target
	// on a Linux controller and every `--tls-mimic` request. 0 now.
	fixable := map[string]bool{}
	for _, v := range Evaluate(present, opt) {
		if v.Workable || v.Blocked != "" || v.Unchecked != "" {
			continue
		}
		for _, t := range v.Missing {
			fixable[t.Key] = true
			for _, a := range t.AnyOf {
				fixable[a] = true
			}
		}
	}

	switch opt.Language {
	case "rust":
	case "", "go":
	default:
		// AN UNKNOWN LANGUAGE IS REFUSED BY `needs`, and no install changes a
		// refusal. It used to fall into the Go arm and get the longest install
		// list in the package — five commands for a request the framework will
		// not accept at all.
		return ""
	}

	if opt.Language == "rust" {
		var parts []string
		if fixable[KeyCargo] {
			// THE LINKER CLAIM IS PER TARGET, and saying it for all six was the
			// twenty-minutes-too-late failure shape this branch has already paid
			// for twice. `core-rs/.cargo/config.toml` configures `linker=rust-lld`
			// under the two `*-unknown-linux-musl` triples ONLY; `rust.go` and
			// docs/RUST_BUILD_TARGETS.md record mingw-w64, nasm and cmake for
			// `x86_64-pc-windows-gnu` and llvm-mingw for the gnullvm one. An
			// operator reading "no C cross compiler is needed" for the Windows
			// core installs rustup, presses Execute, and learns otherwise at LINK
			// TIME, after a full cargo release build. Found by an adversarial
			// review 2026-12-04; the target's own tool list is right here.
			linker := "and the toolchain's own rust-lld does the linking, so no C cross " +
				"compiler is needed"
			if tgt, ok := rustTarget(opt.RustTarget); !ok || len(tgt.Tools) > 0 {
				linker = "and this target needs more than cargo on the host — only the two " +
					"*-unknown-linux-musl triples were measured as cargo-and-rust-lld alone"
			}
			parts = append(parts, KeyCargo+" would unlock the Rust path's two strategies, "+
				"raw-host and host-kitgen (rustup installs it, "+linker+"); a present "+
				"cargo still says nothing about which targets it can build, so "+
				"`rustup target add <triple>` is the other half")
		}
		// KITGEN **OR** GO, named only when NEITHER is here. The stamp step
		// needs one of them, and `resolveOrBuildKitgen` falls back to building
		// kitgen from the repo with go — so telling an operator who already has
		// kitgen to install go would send them after a toolchain this path does
		// not need. rustNeeds says the same thing with toolKitgenOrGo().
		if fixable[KeyKitgen] || fixable[KeyGo] {
			parts = append(parts, "kitgen or go would unlock the stamp step every Rust "+
				"build needs — an unstamped core carries no operator key and refuses "+
				"to start")
		}
		// BOTH, NOT EITHER, when both are named: `rustNeeds` appends cargo AND
		// kitgen-or-go, so installing only the first opens nothing. The Go arm's
		// items below are genuinely independent and keep the "; " idiom.
		if len(parts) == 2 {
			return parts[0] + "; and " + parts[1] + ". Both are required before either " +
				"strategy opens."
		}
		if len(parts) == 0 {
			return ""
		}
		return strings.Join(parts, "; ") + "."
	}

	type u struct{ tool, unlocks string }
	all := []u{
		{KeyGo, "the raw-host strategy, and building kitgen from the repo"},
		{KeyKitgen, "the host-kitgen strategy without a Go toolchain"},
		{KeyNim, "nim-loader and shellcode modes (with mingw-w64)"},
		{KeyMingw, "nim-loader and shellcode modes (with nim)"},
		{KeyDocker, "the docker strategy, which needs nothing else installed here"},
		{KeyGarble, "compile-time obfuscation outside the docker strategy"},
	}
	var parts []string
	for _, x := range all {
		if fixable[x.tool] {
			parts = append(parts, x.tool+" would unlock "+x.unlocks)
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, "; ") + "."
}

// whyNothingWorks states the reason FROM THE VERDICTS, and makes no claim about
// which tools the host has.
//
// IT TOOK THREE TRIES AND THE FIRST TWO WERE BOTH FALSE.
//
//  1. "Every strategy needs at least one toolchain and none of them is present"
//     was asserted unconditionally, and was emitted on the lab's operator image,
//     which HAS kitgen and reports present=true in the very same response.
//
//  2. Deriving the LIST from `present` fixed that and introduced a worse claim:
//     "What is here (garble, go, kitgen, mingw, nim) does not unlock any
//     strategy". On a working Go build station with a stale `rust_target` in the
//     query the text listed five functioning toolchains, denied their effect,
//     and sent the operator to install Docker. The list came from the host; the
//     VERDICT came from nothing.
//
//     THAT ONE WAS ENTIRELY MINE, and the sweep says so: over the 10752 inputs
//     TestTheHonestyParagraphNeverLies covers, "a tool named present AND needed
//     in one sentence" scores 0 at HEAD, hundreds under that draft, and 0 now.
//     Measured 2026-12-04, after an adversarial review found it.
//
// So it reports what the sixteen verdicts say and nothing else. The rule was
// already written above for "NOTHING CAN BE BUILT" itself: a claim about the
// host has to be derived from the host. Enumerating the host's tools is not the
// same as deriving from it.
func whyNothingWorks(present map[string]bool, opt Options) string {
	var blocked, unchecked, fixable int
	var firstBlocked, firstUnchecked string
	for _, v := range Evaluate(present, opt) {
		switch {
		case v.Blocked != "":
			blocked++
			if firstBlocked == "" {
				firstBlocked = v.Blocked
			}
		case v.Unchecked != "":
			unchecked++
			if firstUnchecked == "" {
				firstUnchecked = v.Unchecked
			}
		default:
			fixable++
		}
	}
	if fixable > 0 {
		return "Every combination that could work is missing a tool."
	}
	switch {
	case unchecked == 0:
		return "No install changes that: " + firstBlocked
	default:
		// UNCHECKED WINS THE MIXED CASE, because `Blocked` is reported in
		// Evaluate's sweep order — strategy-major, mode-minor — so the first one
		// is whatever pair came first, not the one that matters. Measured for
		// `aarch64-pc-windows-gnullvm`, a triple the console's own picker
		// offers: the operator was told `"staged" is a Go-path mode` while the
		// real reason — "no core has ever been built for this target… this
		// preflight will not claim a host can do it" — sat in firstUnchecked and
		// never reached the screen. A mode refusal is about one pair; an
		// Unchecked target is about all of them.
		return "This preflight cannot settle it, and no install would: " + firstUnchecked
	}
}

func capabilityWhy(mode string) string {
	switch mode {
	case "nim-loader":
		return "a native Nim PE wrapping an RC4-masked rascal — the only artefact " +
			"here that is not a Go binary on disk"
	case "stageless":
		return "the full rascal with the profile baked in, so nothing is fetched at " +
			"run time and nothing can fail at run time"
	case "staged":
		return "a small stub that fetches the rascal, which needs the channel to " +
			"work when it runs"
	}
	return mode
}

func toolList(req []Tool) string {
	if len(req) == 0 {
		return "no external tool"
	}
	var names []string
	for _, t := range req {
		names = append(names, t.Binary)
	}
	return strings.Join(names, " + ")
}
