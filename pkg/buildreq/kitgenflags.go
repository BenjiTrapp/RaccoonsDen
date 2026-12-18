package buildreq

// KITGEN FLAG COMPATIBILITY — does the kitgen that is about to RUN understand
// the argv that is about to be passed to it?
//
// MEASURED DEFECT. An Evasion build died with:
//
//	[*] using kitgen on PATH: /usr/local/bin/kitgen
//	unknown flag: --transport
//	✗ build exited with error: exit status 1
//
// followed by kitgen's entire generate usage. Nothing was wrong with the repo:
// `kitgen generate` has parsed --transport since 0f6b8c3b and the controller has
// passed it since the same commit, and both halves are pinned by tests. What was
// wrong was the BINARY — an install from before that commit, found on PATH and
// preferred over the source tree without anyone asking it what it could do.
//
// THIS CLASS HAS HAPPENED HERE BEFORE. kitgen/permute_test.go carries three
// tests written because `kitgen generate --junk-code` once died the same way.
// All three compare SOURCE WITH SOURCE, which is why they were green while an
// operator's build was failing: the repo agreed with itself, and the repo was
// not what ran.
//
// WHY A VERSION NUMBER CANNOT DO THIS JOB. kitgen/main.go pins
// `const version = "1.1.0"` and controller/buildengine.go mirrors it as
// releaseVersion. Neither is bumped per feature, so the stale binary and the
// current source BOTH answer `kitgen v1.1.0` — measured on both — and a version
// comparison sees two equal strings. The only question that has an honest answer
// is the capability one: name the flags, ask the binary which it declares.
//
// WHY THE REQUEST IS THE ARGV AND NOT A LIST KEPT HERE. A list of "flags the
// controller can emit" would be a THIRD place that has to learn every new flag,
// and two places disagreeing about a flag is the defect being fixed. The argv is
// the request, the help text is the answer, and both are read from the run that
// is actually happening, so a flag added tomorrow is covered by this check the
// day it is added.
//
// PURE ON PURPOSE, like the rest of this package: the rule is tested against a
// stated help text instead of against whatever kitgen happens to be installed on
// the machine running the tests. Running the binary is the caller's half.

import (
	"regexp"
	"strings"
)

// declaredFlag matches a flag DECLARATION in `kitgen generate --help`: exactly
// the two spaces of kitgen's flag column, then the flag itself.
//
// THE ANCHOR IS THE WHOLE POINT. Scanning the help for every `--word` would also
// collect the flags its PROSE mentions, and that prose is dense with them:
// --transport is named in the descriptions of --ovl-allow, --rly-host and
// --ratatoskr, --iat-camouflage's text names --junk-code, and --garble's names
// --garble-literals. A stale binary that merely TALKS about a flag it cannot
// parse would then be declared compatible and the build would still die on the
// unknown flag — the exact failure this file exists to prevent. kitgen indents
// every continuation line to its description column, so the two-space anchor
// separates a declaration from a mention with no list to maintain.
//
// Measured against the current `kitgen generate --help`: 68 declarations, no
// false positives from the prose.
var declaredFlag = regexp.MustCompile(`(?m)^  (--[a-z0-9][a-z0-9-]*)`)

// flagShape is what an argv entry must look like to be CHECKED as a flag.
var flagShape = regexp.MustCompile(`^--[a-z0-9][a-z0-9-]*$`)

// DeclaredKitgenFlags returns the generate flags a `kitgen generate --help` text
// advertises. Strip ANSI first — kitgen prints a colored banner above the usage.
func DeclaredKitgenFlags(help string) map[string]bool {
	out := make(map[string]bool)
	for _, m := range declaredFlag.FindAllStringSubmatch(help, -1) {
		out[m[1]] = true
	}
	return out
}

// UnsupportedKitgenFlags returns the flags argv passes that help does not
// declare, in argv order and without repeats.
//
// IT REPORTS NOTHING WHEN THE HELP DECLARES NOTHING. An empty, truncated or
// unreadable help text is not evidence that a flag is missing, and refusing a
// build on a failed probe would turn a diagnostic into an outage. This function
// only ever speaks from POSITIVE evidence: a help text that listed other flags
// and not this one.
func UnsupportedKitgenFlags(help string, argv []string) []string {
	declared := DeclaredKitgenFlags(help)
	if len(declared) == 0 {
		return nil
	}
	var missing []string
	seen := make(map[string]bool)
	for _, a := range argv {
		name, ok := kitgenFlagName(a)
		if !ok || declared[name] || seen[name] {
			continue
		}
		seen[name] = true
		missing = append(missing, name)
	}
	return missing
}

// kitgenFlagName reduces an argv entry to the flag it names, or reports that the
// entry is not a flag at all.
//
// `--mutate=conform` is the controller's own spelling for a flag the help
// declares as `--mutate[=<goal>]`, so the value is cut at the `=` on both sides.
//
// ANYTHING THAT IS NOT `--lowercase-with-dashes` IS A VALUE and is deliberately
// not checked: an output path, a `quic://host:443?key=<hex>` peering, a comma
// list of capabilities. Values are kitgen's business, and kitgen refuses a bad
// one by naming the flag it belongs to — which is a message an operator can act
// on, unlike this check guessing at it.
func kitgenFlagName(arg string) (string, bool) {
	if !strings.HasPrefix(arg, "--") {
		return "", false
	}
	name := arg
	if i := strings.IndexByte(name, '='); i >= 0 {
		name = name[:i]
	}
	if !flagShape.MatchString(name) {
		return "", false
	}
	return name, true
}
