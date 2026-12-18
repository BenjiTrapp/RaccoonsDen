package buildtag

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
)

// Stamp is overridden at build time via -ldflags -X to inject a per-build
// unique value. Combined with junk globals, this ensures every binary has
// a distinct hash.
var Stamp string

// BuildID is a per-build identifier baked at link time via -ldflags -X. Unlike
// Stamp (which exists only to perturb the hash and is never surfaced), BuildID is
// meant to be referenced: it ties a running agent to the operator's build record
// and to any canary tokens baked into the same build. It survives garble and is
// NOT touched by the pkg/mutate build-ID wipe (that pass only clears the Go
// toolchain build ID, not linker -X data). Empty when the builder did not set it.
var BuildID string

// CanaryTokensB64 carries this build's canary configuration as base64(JSON of
// canary.Config), injected at link time via -ldflags -X. It is decoy-token
// identity and self-check/reaction config only — no secrets — so its presence in
// .rodata is acceptable. Empty for builds with no canaries armed. This package
// deliberately does NOT import pkg/canary (buildtag must stay dependency-free and
// is imported very early); the consumer (rascal) decodes it.
var CanaryTokensB64 string

// Profile names the capability profile this binary was built with (sleeper /
// minimal / standard / full / custom), injected at link time via -ldflags -X.
// Empty means "unset" and is reported as "full": a plain `go build` keeps every
// capability, because the gating tags are negative (-tags nocap_*). It is a
// generic word, carries no secret, and lets the operator tell at a glance what a
// checked-in implant can actually do.
var Profile string

// Caps lists the capability groups compiled INTO this binary as a comma-separated
// allowlist of generic words ("recon,bof,creds"), injected at link time alongside
// Profile. The controller surfaces it per peer so a dispatch to a capability the
// build does not have fails with an explanatory error instead of a mystery.
// Empty + empty Profile means "everything" (see ProfileName).
var Caps string

// ModuleTableB64 carries this build's capability-module table as base64(JSON of
// the baked form pkg/capmod/plan emits), meant to be injected at link time via
// -ldflags -X, the way CanaryTokensB64 carries the canary configuration. NO
// BUILD CURRENTLY SETS IT: the stamping sites (Permute, kitgen, the controller's
// build engine) set other stamps and not this one. It names generic capability
// groups and module ids and pins a signer KID; it holds no key and no secret. Empty means the build has no table, and every gated command keeps
// the stub it was compiled with. buildtag deliberately does not import pkg/capmod
// (it must stay dependency-free); the consumer, rascal, decodes and parses it.
var ModuleTableB64 string

// ModuleSource is the libp2p peer ID of the one peer this build fetches modules
// from, meant to be injected at link time alongside ModuleTableB64. No build
// currently sets it either. A peer ID is a public hash of a public key, the same
// kind of value a bootstrap address already carries; it is not a credential.
// Empty means there is nowhere to fetch from.
var ModuleSource string

// ProfileName returns the profile label for display, mapping the unset default to
// "full" (a plain build has no capability switched off).
func ProfileName() string {
	if Profile == "" {
		return "full"
	}
	return Profile
}

// HasCap reports whether a capability group was compiled into this build. It
// answers true for every group when Caps is unset (plain build = full), so the
// check is safe to call from code paths that run in untagged test binaries.
func HasCap(name string) bool {
	if Caps == "" {
		return true
	}
	for _, c := range strings.Split(Caps, ",") {
		if strings.TrimSpace(c) == name {
			return true
		}
	}
	return false
}

// Permute applies per-build entropy to a workspace directory. It returns
// additional ldflags to pass to the Go linker. The workspace's pkg/buildtag/
// directory gets a generated junk.go with random globals, styled for the target
// GOOS so the injected data reads like idiomatic platform code.
func Permute(workDir, goos string) (ldExtra string, err error) {
	stamp, err := RandomHex(32)
	if err != nil {
		return "", fmt.Errorf("stamp: %w", err)
	}

	// A short, surfaced per-build identifier (distinct from Stamp) so the operator
	// can tie a check-in / canary trip back to this exact build.
	buildID, err := RandomHex(8)
	if err != nil {
		return "", fmt.Errorf("build id: %w", err)
	}

	if err := InjectJunkGlobal(workDir, goos); err != nil {
		return "", fmt.Errorf("junk global: %w", err)
	}

	ld := fmt.Sprintf(" -X 'internal/sync-mesh/pkg/buildtag.Stamp=%s'", stamp)
	ld += fmt.Sprintf(" -X 'internal/sync-mesh/pkg/buildtag.BuildID=%s'", buildID)
	return ld, nil
}

// InjectJunkGlobal creates a Go source file with random package-level globals.
// This shifts the .data/.bss section layout so the final binary has a unique
// structure even when the functional code is identical. Identifier casing and
// value shapes are styled for the target GOOS (see flavorFor) so the globals
// read like idiomatic platform code; an unknown GOOS falls back to the
// unix/linux style. Package-level vars may be unused in Go, so no retention
// sink is needed here.
func InjectJunkGlobal(workDir, goos string) error {
	dir := filepath.Join(workDir, "pkg", "buildtag")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	fl := flavorFor(goos)

	count := 4 + CryptoRandIntn(5) // 4-8 variables
	var sb strings.Builder
	sb.WriteString("package buildtag\n\n")

	for i := 0; i < count; i++ {
		suffix, _ := RandomHex(3)
		name := "_" + fl.stem() + suffix
		if CryptoRandIntn(2) == 0 {
			// string-valued global: a random blob to shift .data
			val, _ := RandomHex(16 + CryptoRandIntn(48))
			sb.WriteString(fmt.Sprintf("var %s = %q\n", name, val))
		} else {
			// int-valued global with an OS-idiomatic constant shape
			sb.WriteString(fmt.Sprintf("var %s = %s\n", name, fl.konst()))
		}
	}

	return os.WriteFile(filepath.Join(dir, "junk.go"), []byte(sb.String()), 0o644)
}

// InjectJunkCode writes a generated pkg/buildtag/junkcode.go with 3–6 junk
// FUNCTIONS whose bodies carry random control flow — a loop with a branch, an
// arithmetic identity, a multi-arm switch — so each build emits distinct basic
// blocks and call-graph nodes in .text (control-flow-level polymorphism), not
// just a different .data layout like InjectJunkGlobal.
//
// Two mechanisms keep the junk in the final binary without ever running it:
//   - a package-level `_junkSink` slice takes the address of every junk func in
//     its initializer, so the linker's dead-code pass cannot strip them; and
//   - an init() calls them behind `_opaqueFalse()`, a predicate that sums the
//     bytes of the ldflags-injected Stamp and tests `< 0`. A byte sum is never
//     negative, so the junk never executes at runtime — but Stamp is a var set
//     at link time, so the compiler cannot fold the predicate away and prove the
//     branch dead. Net: real basic blocks, zero behavioural change, no startup
//     cost beyond one cheap byte-sum.
//
// The junk is styled for the target GOOS (see flavorFor): local-identifier
// casing (snake_case on linux, CamelCase on darwin, Hungarian-ish on windows),
// the arithmetic operators, and the shape of the integer constants (octal
// file-mode / errno-ish on linux, mach / kqueue-ish on darwin, access-mask /
// handle-ish on windows) all follow the platform, so the dead code reads like
// idiomatic Go for that OS instead of one template shared by every build. It is
// only APPEARANCE: still pure Go, imports nothing, is randomized per build, and
// never executes. All generated constants stay within int32 range so the junk
// compiles for 32-bit targets (386/arm) too.
//
// Honest scope: this is SOURCE-level junk-code insertion into buildtag's own
// unit, NOT instruction-level rewriting interleaved inside the rascal's real
// functions (Go's gc compiler exposes no control-flow-flattening pass). It
// defeats naive whole-.text hashing and simple CFG/basic-block signatures; a
// data-flow-aware analyzer can still isolate the junk as a never-taken,
// side-effect-free component.
// It is the zero-option form of InjectJunkCodeWith; see JunkOptions in
// junkimports.go for the sizing knobs and for the import camouflage, which is
// off unless asked for.
func InjectJunkCode(workDir, goos string) error {
	return InjectJunkCodeWith(workDir, goos, JunkOptions{})
}

func injectJunkFuncs(workDir, goos string, want int) error {
	dir := filepath.Join(workDir, "pkg", "buildtag")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	fl := flavorFor(goos)

	count := 3 + CryptoRandIntn(4) // 3-6 junk functions
	if want > 0 {
		// An explicit count is still jittered by a few, because a build whose
		// function count is exactly 64 every time has traded one constant for
		// another.
		count = want + CryptoRandIntn(5) - 2
		if count < 1 {
			count = 1
		}
	}
	names := make([]string, count)
	var sb strings.Builder
	sb.WriteString("package buildtag\n\n")

	for i := 0; i < count; i++ {
		h, _ := RandomHex(6)
		names[i] = "_j" + h
		writeJunkFunc(&sb, names[i], fl)
	}

	// Retention sink: address-taking every junk func in a package-level
	// initializer keeps them past the linker's dead-code elimination.
	sb.WriteString("var _junkSink = []func() int{")
	for i, n := range names {
		if i > 0 {
			sb.WriteString(", ")
		}
		sb.WriteString(n)
	}
	sb.WriteString("}\n\n")

	// _opaqueFalse: always false at runtime (a byte sum is never < 0), but not
	// compile-time-foldable because Stamp is set via -ldflags -X.
	sb.WriteString("func _opaqueFalse() bool {\n")
	sb.WriteString("\tn := 0\n")
	sb.WriteString("\tfor i := 0; i < len(Stamp); i++ {\n")
	sb.WriteString("\t\tn += int(Stamp[i])\n")
	sb.WriteString("\t}\n")
	sb.WriteString("\treturn n < 0\n")
	sb.WriteString("}\n\n")

	// init: adds live call-graph edges to the junk under a never-taken guard.
	sb.WriteString("func init() {\n")
	sb.WriteString("\tif _opaqueFalse() {\n")
	sb.WriteString("\t\tfor _, f := range _junkSink {\n")
	sb.WriteString("\t\t\t_ = f()\n")
	sb.WriteString("\t\t}\n")
	sb.WriteString("\t}\n")
	sb.WriteString("}\n")

	return os.WriteFile(filepath.Join(dir, "junkcode.go"), []byte(sb.String()), 0o644)
}

// writeJunkFunc emits one `func <name>() int` with randomized-but-valid control
// flow, styled per the given flavor. Every local is used and every path
// returns, so it always compiles; all arithmetic is overflow-safe (Go wraps
// signed ints) and divisor-safe (mod ≥ 3). Constants come from the flavor's
// int32-safe pool so the code also compiles for 32-bit targets.
func writeJunkFunc(sb *strings.Builder, name string, fl junkFlavor) {
	l := fl.pickLocals(3)
	l0, l1, l2 := l[0], l[1], l[2]
	k1, k2, k3 := fl.konst(), fl.konst(), fl.konst()
	iters := 3 + CryptoRandIntn(8)
	mod := 3 + CryptoRandIntn(6)
	fmt.Fprintf(sb, "func %s() int {\n", name)
	fmt.Fprintf(sb, "\t%s := %s\n", l0, k1)
	fmt.Fprintf(sb, "\t%s := %s\n", l1, k2)
	fmt.Fprintf(sb, "\tfor %s := 0; %s < %d; %s++ {\n", l2, l2, iters, l2)
	fmt.Fprintf(sb, "\t\t%s %s (%s + %s) * %s\n", l0, fl.loopOp, l1, l2, k3)
	fmt.Fprintf(sb, "\t\tif %s%%%d == 0 {\n", l0, mod)
	fmt.Fprintf(sb, "\t\t\t%s += %s >> 1\n", l1, l0)
	fmt.Fprintf(sb, "\t\t} else {\n")
	fmt.Fprintf(sb, "\t\t\t%s = %s %s (%s + %s)\n", l1, l1, fl.elseOp, l0, k3)
	fmt.Fprintf(sb, "\t\t}\n")
	fmt.Fprintf(sb, "\t}\n")
	fmt.Fprintf(sb, "\tswitch (%s ^ %s) %% %d {\n", l0, l1, mod)
	fmt.Fprintf(sb, "\tcase 0:\n\t\treturn %s + %s\n", l0, l1)
	fmt.Fprintf(sb, "\tcase 1:\n\t\treturn %s - %s\n", l0, l1)
	fmt.Fprintf(sb, "\tdefault:\n\t\treturn %s ^ %s\n", l0, l1)
	fmt.Fprintf(sb, "\t}\n")
	fmt.Fprintf(sb, "}\n\n")
}

// junkFlavor styles generated junk (globals + functions) for a target GOOS so
// the dead code reads like idiomatic platform Go rather than one template shared
// by every OS. It shapes APPEARANCE only — identifier casing, the arithmetic
// operators, and the shape of integer constants — never behaviour: the junk is
// pure Go, imports nothing, is randomized per build, and never executes.
type junkFlavor struct {
	goos   string
	locals []string // idiomatic local-identifier pool
	stems  []string // idiomatic global-identifier stems
	loopOp string   // compound-assign op in the loop body
	elseOp string   // binary op in the else branch
}

// flavorFor returns the junk styling for a target GOOS. linux (and any other
// unix) is the default.
func flavorFor(goos string) junkFlavor {
	switch goos {
	case "windows":
		return junkFlavor{
			goos:   "windows",
			locals: []string{"dwAcc", "dwVal", "cbLen", "hKey", "nIdx", "uMask", "wCode", "dwTmp", "lpBuf", "fFlag"},
			stems:  []string{"dwAcc", "hVal", "cbData", "uMask", "wCode", "lpTmp"},
			loopOp: "|=",
			elseOp: "&",
		}
	case "darwin":
		return junkFlavor{
			goos:   "darwin",
			locals: []string{"accVal", "keyIdx", "tmpAcc", "maskVal", "nodeRef", "portTmp", "sumAcc", "filtVal", "idxPos", "refCnt"},
			stems:  []string{"accVal", "keyIdx", "maskVal", "nodeRef", "portTmp", "sumAcc"},
			loopOp: "+=",
			elseOp: "+",
		}
	default: // linux + other unix
		return junkFlavor{
			goos:   "linux",
			locals: []string{"acc_val", "key_idx", "tmp_acc", "mask_val", "mode_bits", "sum_acc", "page_off", "idx_pos", "err_no", "bit_set"},
			stems:  []string{"acc_val", "key_idx", "mask_val", "mode_bits", "sum_acc", "page_off"},
			loopOp: "^=",
			elseOp: "^",
		}
	}
}

// konst returns one OS-idiomatic but per-build-randomized integer constant
// literal. Every value stays within int32 range (max 1<<30) so the junk
// compiles for 32-bit targets (386/arm) too.
func (f junkFlavor) konst() string {
	switch f.goos {
	case "windows":
		switch CryptoRandIntn(3) {
		case 0:
			return fmt.Sprintf("(1 << %d)", CryptoRandIntn(31)) // access-mask bit
		case 1:
			return fmt.Sprintf("0x%X", CryptoRandIntn(1<<28)+1) // handle-ish
		default:
			return fmt.Sprintf("0x%04X", CryptoRandIntn(0xFFFF)+1) // error-code-ish
		}
	case "darwin":
		switch CryptoRandIntn(3) {
		case 0:
			return fmt.Sprintf("0x%X", CryptoRandIntn(1<<28)+1) // mach-ish
		case 1:
			return fmt.Sprintf("-%d", CryptoRandIntn(15)+1) // kqueue EVFILT-ish
		default:
			return fmt.Sprintf("(1 << %d)", CryptoRandIntn(31)) // option flag
		}
	default: // linux
		switch CryptoRandIntn(4) {
		case 0:
			return fmt.Sprintf("0o%03o", CryptoRandIntn(0o777)+1) // file-mode-ish
		case 1:
			return fmt.Sprintf("%d", CryptoRandIntn(133)+1) // errno-ish
		case 2:
			return fmt.Sprintf("(1 << %d)", CryptoRandIntn(31)) // mask bit
		default:
			return fmt.Sprintf("(1 << %d)", CryptoRandIntn(9)+12) // page-size-ish
		}
	}
}

// stem returns a random idiomatic global-identifier stem.
func (f junkFlavor) stem() string {
	return f.stems[CryptoRandIntn(len(f.stems))]
}

// pickLocals returns n distinct idiomatic local identifiers (crypto-shuffled).
func (f junkFlavor) pickLocals(n int) []string {
	pool := make([]string, len(f.locals))
	copy(pool, f.locals)
	for i := len(pool) - 1; i > 0; i-- {
		j := CryptoRandIntn(i + 1)
		pool[i], pool[j] = pool[j], pool[i]
	}
	return pool[:n]
}

func RandomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func CryptoRandIntn(max int) int {
	if max <= 0 {
		return 0
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(max)))
	if err != nil {
		return 0
	}
	return int(n.Int64())
}
