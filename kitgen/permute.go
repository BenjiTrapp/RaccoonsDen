package main

import (
	"fmt"
	"strconv"

	"internal/sync-mesh/pkg/buildtag"
)

// permute applies the always-on per-build entropy (random junk data globals +
// a random Stamp ldflag). When junkCode is set it ALSO injects control-flow
// junk functions and, on Windows, benign import-table entries
// (buildtag.InjectJunkCodeWith) so each build's .text differs, not just its
// .data layout, and the import table stops being the language-wide constant a
// static classifier learns. Both are styled for the target goos so the
// injected junk reads like idiomatic platform code.
//
// iatCamo: "" = the measured default band, "off" = control-flow junk only, a
// number = exactly that many (jittered draw, same pool).
func permute(workDir string, junkCode bool, goos, iatCamo string) (string, error) {
	ldExtra, err := buildtag.Permute(workDir, goos)
	if err != nil {
		return "", err
	}
	if junkCode {
		o := buildtag.JunkOptions{Imports: buildtag.RandomImports}
		switch iatCamo {
		case "", "auto":
		case "off", "none", "0":
			o.Imports = 0
		default:
			n, cerr := strconv.Atoi(iatCamo)
			if cerr != nil || n < 0 {
				return "", errBadIATCamo(iatCamo)
			}
			o.Imports = n
		}
		if err := buildtag.InjectJunkCodeWith(workDir, goos, o); err != nil {
			return "", err
		}
	}
	return ldExtra, nil
}

// errBadIATCamo keeps the message in one place: the flag accepts a count, "off"
// or nothing, and a typo must not silently become "off" — a build that quietly
// skipped the camouflage would be measured as if it had it.
func errBadIATCamo(v string) error {
	return fmt.Errorf("--iat-camouflage: %q is neither a count nor \"off\"", v)
}

// junkCodeFlags is the single place that knows these names. cmdGenerate's
// unknown-flag arm consults it through isJunkCodeFlag, so the parser cannot
// reject a flag this function consumes — which is the defect a reviewer found:
// nothing reached the dedicated case arm, so deleting it left every test green
// while `kitgen generate --junk-code` died with "unknown flag" and broke every
// stored command line.
var junkCodeFlags = []string{"--junk-code", "--no-junk-code"}

func isJunkCodeFlag(a string) bool {
	for _, f := range junkCodeFlags {
		if a == f {
			return true
		}
	}
	return false
}

// junkCodeFromArgs returns whether control-flow junk is on, and whether a flag
// said so explicitly.
//
// A pure function over the raw argv so the DEFAULT is testable: cmdGenerate is
// ~890 lines and reads os.Args inline, with no config object to assert against,
// and the default is the part worth pinning.
//
// WHY THE DEFAULT IS ON. Measured on a 41,164,800-byte windows/amd64 rascal:
// two builds that differ only in their junk DATA globals and their Stamp
// ldflag differ by 59 bytes — Go's own build id — because those globals are
// unused and the linker eliminates them, and because `Stamp`'s only reader
// lives in the junkcode.go that this flag generates. Without control-flow junk
// there is effectively no permutation, so "off" is not a sane default for a
// framework that treats per-build uniqueness as load-bearing.
//
// --junk-code is kept and still means "on" so that every stored operator
// command line and every copy-paste from the Builder keeps working; the
// switch in cmdGenerate keeps an arm for each because its default arm rejects
// unknown flags. Last flag wins, like every other flag in that parser.
//
// `explicit` exists because without it this function cannot be tested: it
// starts at true, so "--junk-code was accepted" and "--junk-code was ignored"
// give the same answer, and a test asserting only the first passes when the
// flag has been dropped entirely.
func junkCodeFromArgs(args []string) (on, explicit bool) {
	on = true
	for _, a := range args {
		switch a {
		case "--junk-code":
			on, explicit = true, true
		case "--no-junk-code":
			on, explicit = false, true
		}
	}
	return on, explicit
}
