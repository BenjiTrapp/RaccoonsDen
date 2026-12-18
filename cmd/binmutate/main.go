// Command binmutate is a standalone post-compilation metadata cleaner for
// already-built PE (Windows) and ELF (Unix) binaries. It is the operator-facing
// entrypoint to pkg/mutate — the same pass kitgen runs with `generate --mutate`,
// exposed here so any binary can be cleaned out of band without a rebuild.
//
// It strips loader-irrelevant toolchain fingerprints — the Go build ID, build
// timestamps, section names, debug/PDB paths, the PE Rich header, and the ELF
// section-header table — while leaving every byte the OS loader consults intact,
// so the mutated binary still runs unchanged. It is NOT a packer, cryptor, or
// code obfuscator; it composes with the compile-time garble/permute/strip
// pipeline. Formats it cannot safely edit (e.g. darwin/Mach-O) are left untouched.
//
// The PE half is a Go port of Astral-PE (https://github.com/DosX-dev/Astral-PE,
// MIT, © 2025 DosX); see pkg/mutate for the honesty contract on which of its
// modules are ported and which higher-risk ones are intentionally left as
// documented rest-gaps.
//
// Usage:
//
//	binmutate <file> [<file> ...]   # mutate each file in place (atomic replace)
//	binmutate -n <file> ...         # dry-run: report what WOULD change, write nothing
package main

import (
	"flag"
	"fmt"
	"os"

	"internal/sync-mesh/pkg/mutate"
)

func main() {
	// -conform is a PRESET, and every knob it sets is also an individual flag.
	// The combinations are not all sensible — keeping an ELF's section table
	// while zeroing a PE's checksum mixes two goals — but they are legitimate:
	// the two goals disagree on specific fields, not wholesale, and an operator
	// who knows which field matters for their target should not have to accept
	// a bundle. flag.Visit is used so an explicit flag overrides the preset
	// while an absent one does not, which a plain bool cannot express.
	var (
		dryRun      = flag.Bool("n", false, "dry run: report what would change, write nothing")
		conform     = flag.Bool("conform", false, "preset: look like ordinary installed software (see -h)")
		ml          = flag.Bool("ml", false, "deprecated alias for -conform; see -h")
		checksum    = flag.String("checksum", "zero", "PE checksum: zero | valid | keep")
		timestamp   = flag.String("timestamp", "zero", "PE build timestamp: zero | plausible | keep")
		zeroLinker  = flag.Bool("zero-linker", false, "PE: zero Major/MinorLinkerVersion (measured harmful, see -h)")
		keepNames   = flag.Bool("keep-section-names", false, "PE: do not wipe the section names")
		keepStruct  = flag.Bool("keep-structure", false, "ELF: keep the section table, names and a build-id note")
		stripSymtab = flag.Bool("strip-symtab", false, "ELF: drop the .symtab/.strtab entries from the kept table")
		resign      = flag.Bool("resign", false, "Mach-O: re-sign ad-hoc after editing (needs codesign)")
		allowSigned = flag.Bool("allow-signed", false, "PE: mutate an Authenticode-signed image anyway")
	)
	flag.BoolVar(dryRun, "dry-run", false, "alias for -n")
	flag.BoolVar(conform, "conformity", false, "alias for -conform")
	flag.BoolVar(ml, "ml-hygiene", false, "deprecated alias for -conform")
	flag.Usage = usage
	flag.Parse()

	opts := mutate.Options{}
	if *conform || *ml {
		opts = mutate.Conformity()
	}
	if *ml {
		// Loud, because the preset a script asked for is not the one it gets.
		// -ml used to zero the linker version and wipe the section names; both
		// measured badly and both are out, so silently honouring the old name
		// would hand back different bytes under the same label.
		fmt.Fprintln(os.Stderr, "binmutate: -ml is now -conform. The old preset also zeroed the "+
			"linker version and wiped the section names; both measured WORSE on two "+
			"classifiers and occur in 0 of 171 System32 PEs, so neither is in the preset "+
			"any more. Use -zero-linker to ask for the old behaviour explicitly.")
	}
	// Explicit flags win over the preset, regardless of order on the line.
	var bad string
	flag.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "checksum":
			switch *checksum {
			case "zero":
				opts.Checksum = mutate.ChecksumZero
			case "valid":
				opts.Checksum = mutate.ChecksumRecompute
			case "keep":
				opts.Checksum = mutate.ChecksumKeep
			default:
				bad = "unknown -checksum value " + *checksum + " (zero | valid | keep)"
			}
		case "timestamp":
			switch *timestamp {
			case "zero":
				opts.Timestamp = mutate.TimestampZero
			case "plausible":
				opts.Timestamp = mutate.TimestampPlausible
			case "keep":
				opts.Timestamp = mutate.TimestampKeep
			default:
				bad = "unknown -timestamp value " + *timestamp + " (zero | plausible | keep)"
			}
		case "zero-linker":
			opts.LinkerVersion = *zeroLinker
		case "keep-section-names":
			opts.KeepSectionNames = *keepNames
		case "keep-structure":
			opts.KeepStructure = *keepStruct
		case "strip-symtab":
			opts.StripSymtab = *stripSymtab
		case "resign":
			opts.AdHocResign = *resign
		case "allow-signed":
			opts.AllowSigned = *allowSigned
		}
	})
	if bad != "" {
		fmt.Fprintln(os.Stderr, "binmutate: "+bad)
		os.Exit(2)
	}

	args := flag.Args()
	if len(args) == 0 {
		usage()
		os.Exit(2)
	}

	exit := 0
	for _, path := range args {
		if *dryRun {
			rep, err := mutate.PreviewWith(path, opts)
			if err != nil {
				fmt.Fprintf(os.Stderr, "[✗] %s: %v\n", path, err)
				exit = 1
				continue
			}
			fmt.Printf("[dry-run] %s: %s\n", path, rep)
			continue
		}
		rep, err := mutate.FileWith(path, opts)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[✗] %s: %v\n", path, err)
			exit = 1
			continue
		}
		fmt.Printf("[✓] %s: %s\n", path, rep)
	}
	os.Exit(exit)
}

func usage() {
	w := os.Stderr
	fmt.Fprintln(w, "usage: binmutate [flags] <file> [<file> ...]")
	fmt.Fprintln(w, "  post-compilation metadata pass for PE, ELF and Mach-O, in place")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "TWO GOALS, AND THEY DISAGREE. The default defeats MATCHING: wipe the")
	fmt.Fprintln(w, "Rich header, section names, build ID, debug/PDB path, and set the PE")
	fmt.Fprintln(w, "checksum to 0 so it cannot be compared with a known-good value. -conform")
	fmt.Fprintln(w, "aims at the opposite — looking like the software a system already")
	fmt.Fprintln(w, "carries: a correct checksum, kept section names, an ELF that keeps the")
	fmt.Fprintln(w, "structure ordinary binaries keep. Pick one; chaining them is a")
	fmt.Fprintln(w, "contradiction.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "  -n, -dry-run          report what would change, write nothing")
	fmt.Fprintln(w, "  -conform, -conformity preset: -checksum=valid -timestamp=plausible")
	fmt.Fprintln(w, "                        -keep-section-names -keep-structure")
	fmt.Fprintln(w, "                        -strip-symtab -resign")
	fmt.Fprintln(w, "  -ml, -ml-hygiene      deprecated alias for -conform. It used to mean")
	fmt.Fprintln(w, "                        \"evade a static ML classifier\" and additionally")
	fmt.Fprintln(w, "                        set -zero-linker and wiped the section names; see")
	fmt.Fprintln(w, "                        the measurement at the bottom for why both are out.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Individual knobs (an explicit one overrides the preset):")
	fmt.Fprintln(w, "  -checksum=zero        PE: wipe it (default, anti-matching)")
	fmt.Fprintln(w, "  -checksum=valid       PE: compute a correct one (anti-classifier)")
	fmt.Fprintln(w, "  -checksum=keep        PE: leave the field alone")
	fmt.Fprintln(w, "  -timestamp=zero       PE: wipe the build time (default, anti-matching).")
	fmt.Fprintln(w, "                        Go already emits 0, so this is usually a no-op.")
	fmt.Fprintln(w, "  -timestamp=plausible  PE: write a random recent date. 0 is the one value")
	fmt.Fprintln(w, "                        every measured population rejects — 0 of 171 in")
	fmt.Fprintln(w, "                        System32 and 4 of 364 under Program Files. Which")
	fmt.Fprintln(w, "                        REPLACEMENT conforms depends on the population:")
	fmt.Fprintln(w, "                        a readable date is carried by 25.7% of System32")
	fmt.Fprintln(w, "                        (Microsoft builds with /Brepro, which writes a")
	fmt.Fprintln(w, "                        hash) but by 47-68% of third-party software, which")
	fmt.Fprintln(w, "                        is the reference these artefacts actually need.")
	fmt.Fprintln(w, "  -timestamp=keep       PE: leave the field alone")
	fmt.Fprintln(w, "  -zero-linker          PE: zero Major/MinorLinkerVersion. MEASURED HARMFUL")
	fmt.Fprintln(w, "                        and no longer in any preset: Go emits 3.0, which no")
	fmt.Fprintln(w, "                        real compiler does, but 0.0 is emitted by no compiler")
	fmt.Fprintln(w, "                        AT ALL — 0 of 171 System32 PEs carry it, so the edit")
	fmt.Fprintln(w, "                        writes a value with no false positives for whoever")
	fmt.Fprintln(w, "                        hunts it, and both models penalised it most.")
	fmt.Fprintln(w, "  -keep-section-names   PE: leave the section names alone. An all-zero name")
	fmt.Fprintln(w, "                        occurs in 0 of those 171 PEs, so wiping them trades")
	fmt.Fprintln(w, "                        \"not matchable by name\" for \"matchable by a shape no")
	fmt.Fprintln(w, "                        real binary has\". Set by -conform.")
	fmt.Fprintln(w, "  -keep-structure       ELF: keep the section table, the section names and")
	fmt.Fprintln(w, "                        a build-id note (refilled with a random ID).")
	fmt.Fprintln(w, "                        Counted: of 724 system binaries on Alpine+Debian,")
	fmt.Fprintln(w, "                        0 lack the table and 99.9% carry the note — so")
	fmt.Fprintln(w, "                        removing them is the anomaly. The cost points the")
	fmt.Fprintln(w, "                        other way: a kept table gives YARA more to match.")
	fmt.Fprintln(w, "  -strip-symtab         ELF: also remove the .symtab/.strtab ENTRIES from the")
	fmt.Fprintln(w, "                        kept section table, so the image reads as stripped")
	fmt.Fprintln(w, "                        rather than as carrying a blank symbol table. Of 331")
	fmt.Fprintln(w, "                        system binaries on Alpine and Debian only 3 (0.9%)")
	fmt.Fprintln(w, "                        have a .symtab at all. Declines, with the reason, if")
	fmt.Fprintln(w, "                        another section's sh_link or sh_info points at what")
	fmt.Fprintln(w, "                        would go. Needs -keep-structure to mean anything.")
	fmt.Fprintln(w, "  -resign               Mach-O: re-sign ad-hoc with codesign after editing.")
	fmt.Fprintln(w, "                        REQUIRED for that format — the platform enforces the")
	fmt.Fprintln(w, "                        signature and one flipped UUID bit is SIGKILL — and")
	fmt.Fprintln(w, "                        it costs the linker-signed flag, trading one")
	fmt.Fprintln(w, "                        toolchain fingerprint for another. Needs a Mac.")
	fmt.Fprintln(w, "  -allow-signed         PE: mutate an Authenticode-signed image anyway. The")
	fmt.Fprintln(w, "                        signature cannot survive, and a broken one still")
	fmt.Fprintln(w, "                        advertises a certificate.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "WHY -ml WAS RENAMED. It promised evasion of a static ML classifier, so")
	fmt.Fprintln(w, "two were finally asked. Both said no: on a commercial static-AI engine")
	fmt.Fprintln(w, "and on the published EMBER2024 model, the old bundle RAISED the malware")
	fmt.Fprintln(w, "score of every file measured, and -zero-linker moved it the wrong way")
	fmt.Fprintln(w, "every time. A conformity count against 171 System32 PEs agreed, from the")
	fmt.Fprintln(w, "other direction: zeroed linker versions and zeroed section names occur")
	fmt.Fprintln(w, "in NONE of them. So the preset now keeps only the edits a measured")
	fmt.Fprintln(w, "population supports, and claims nothing about any model. The numbers are")
	fmt.Fprintln(w, "in pkg/mutate/conformity.go. Measure the product you care about.")
}
