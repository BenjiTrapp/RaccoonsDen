package mutate

// ML-FEATURE HYGIENE: the same bytes, the opposite goal.
//
// Everything else in this package exists to defeat MATCHING — strip the Rich
// header, the build ID, the PDB path, the timestamp, so an image stops looking
// like a known artefact of a known toolchain. A field that no longer matches
// the original has done its job.
//
// A static machine-learning classifier is not matching. It scores a feature
// vector, and several of the features it reads are exactly these header fields
// — so "scrambled" and "benign-looking" are not the same target, and on one
// field they are direct opposites:
//
//	CHECKSUM. The anti-matching pass ZEROES it (see pe.go, step 2) so it cannot
//	be compared with a known-good value. For a classifier, a zero checksum is
//	itself a signal: real signed software almost always carries a correct one,
//	and Go does not write one at all. Making it VALID moves that feature toward
//	goodware — and undoes what zeroing it achieved.
//
// Because they conflict, the goal is an explicit option and never a default.
// Running both passes in sequence is a contradiction, and the Report says which
// one ran.
//
// PROVENANCE, AND WHAT IS NOT TAKEN FROM WHERE. The four-field recipe —
// debug directory, linker version, COFF timestamp, valid checksum — is the one
// demonstrated publicly by BinarySoap (github.com/kyle41111/BinarySoap), itself
// crediting @0xTriboulet's 44CON talk on evading the machine classifier. That
// repository ships NO LICENSE, so nothing in it may be copied, and nothing is:
// this is a clean-room implementation in Go against the PE specification, with
// its own checksum routine, its own bounds handling and its own signed-image
// refusal. Its published per-field model attributions are not reproduced here
// either — they were measured against a model this tree does not have, and
// repeating somebody else's numbers as if they were ours is the kind of claim
// this package's tests exist to prevent.
//
// MEASURED AGAINST A REAL ENGINE, AND IT DID NOT WORK.
//
// This goal shipped with the honest caveat that no model had been consulted.
// One since has been (see cmd/aiscore, which takes an operator-supplied engine
// by path), and the result contradicts the premise. One commercial static-AI
// engine, API 6.0.0, two files — a 1.6 MB Go hello-world and this tree's own
// 41 MB rascal build — scored before and after, with the bundle decomposed into
// its individual edits:
//
//	                        hello.exe              rascal.exe
//	baseline                0.6186                 0.0678
//	valid checksum only     0.5627   (-0.056)      0.0954   (+0.028)
//	linker 0.0 only         0.7608   (+0.142)      0.1223   (+0.055)
//	both                    0.7176   (+0.099)      0.1691   (+0.101)
//	wipes only (default)    0.6422   (+0.024)      0.0785   (+0.011)
//	old -ml bundle (all)    0.7802   (+0.162)      0.2315   (+0.164)
//
// Higher is worse. The bundle RAISED the score on both files, substantially.
// Zeroing the linker version — the field with the largest published credit in
// the recipe this implements — moved it the wrong way on both. The valid
// checksum, the one field that behaved as advertised, did so on only one of the
// two files and hurt on the other.
//
// With hindsight the linker result agrees with this tree's own reasoning: 0.0 is
// emitted by NO real compiler, so it is not a benign value but an impossible
// one. The comment below still says 3.0 reads as "built by Go"; 0.0 reads as
// "built by nothing", which is more anomalous, not less.
//
// A SECOND, PUBLIC MODEL AGREES, AND MORE SHARPLY. The commercial engine cannot
// be shipped or named, so its numbers are not reproducible from this repository.
// EMBER2024 is: Apache-2.0, published extractor, downloadable LightGBM models
// (scripts/ember_score.py). Same two files, same decomposition:
//
//	                        hello.exe              rascal.exe
//	baseline                0.9934                 0.0932
//	wipes only (default)    0.9963   (+0.003)      0.2515   (+0.158)
//	wipes + valid checksum  0.9961   (+0.003)      0.2652   (+0.172)
//	wipes + linker 0.0      0.9982   (+0.005)      0.3921   (+0.299)
//	old -ml bundle (all)    0.9981   (+0.005)      0.4092   (+0.316)
//
// Higher is worse here too, and the same field is responsible: zeroing the
// linker version accounts for most of the rise. hello.exe is saturated — an
// unmodified Go hello-world already scores 0.993 — so it can barely move, which
// is itself worth knowing about Go artefacts and this model.
//
// AND IT IS ONE FEATURE OUT OF 2568. Measured with --vs: against the default
// goal, the checksum edit moves 1 of the 74 hashed header features and the
// linker edit moves 1 — the rest of the diff is byte-histogram noise from four
// changed bytes in a 41 MB file. So +0.141 of score came from a single hashed
// header bucket flipping. That is the shape of the finding: not "the technique
// is backwards" but "the model is extremely sensitive to one feature, and this
// recipe moves it in the unhelpful direction".
//
// WHAT THAT DOES AND DOES NOT SETTLE. Two models, two files. It is
// enough to say the premise does not hold FOR THOSE MODELS; it is not enough to
// discard the technique, and it is not enough to flip a default on n=2. The
// options are therefore left as they are and the measurement is put here, where
// somebody decides whether to use them, rather than in a changelog. Anyone
// turning this on against a specific product should measure that product.
//
// WINDOWS DEFENDER, FOR COMPLETENESS: no detection on any variant, before or
// after, with real-time protection on and the directory not excluded. A null
// result with no headroom — the unmutated baseline is already clean, so it
// cannot distinguish a working mutation from an irrelevant one.
//
// RE-MEASURED AFTER THE PRESET WAS CHANGED, AND IT WORKED. The edits those
// numbers condemned (zeroing the linker version, wiping the section names) are
// out of the preset. Same two files, same two models:
//
//	                        EMBER2024              commercial engine
//	                        hello    rascal        hello    rascal
//	baseline                0.9934   0.0932        0.6186   0.0678
//	old -ml bundle          0.9981   0.4092        0.7802   0.2315
//	Conformity(), no ts     0.9924   0.1033        0.5627   0.0954
//	Conformity() (current)  0.9943   0.1296        0.5627   0.0954
//
// On hello.exe the preset now scores BELOW the unmutated baseline on both
// models — the first time any mutation here improved a score rather than
// worsening it. On rascal it is 0.1296 against the old bundle's 0.4092, so most
// of the damage is gone, though it is still a little above the untouched file.
//
// AND THE CONFORMITY COUNT REACHES ZERO. Properties a file is ALONE on, against
// 171 PEs in C:\Windows\System32:
//
//	unmutated               3   checksum_valid=false, checksum_zero, timestamp_zero
//	default goal            4   + any_section_name_wiped
//	old -ml bundle          3   traded one anomaly set for another
//	Conformity(), no ts     1   timestamp_zero
//	Conformity() (current)  0
//
// THE TIMESTAMP IS THE FIRST EDIT WHERE THE TWO AXES DISAGREE, and that is
// stated rather than smoothed over. It removes the last anomaly on the
// population (0 is carried by 0 of 171 System32 PEs and 4 of 364 under Program
// Files) and the commercial engine does not react to it at all — identical
// scores to six decimals, so that engine evidently does not read the field.
// EMBER2024 reads it and dislikes the change: +0.026 on rascal, +0.002 on
// hello. It stays in the preset because the goal is named conformity and 0 is
// measurably the worst value in every population measured, but a caller who
// cares more about that one model's score than about a header-anomaly hunt
// should pass -timestamp=keep.
//
// THEN IT WAS MEASURED ON A CORPUS, AND THE CORPUS CHANGED THE CONCLUSION.
//
// Everything above is n=2. Repeated across 28 real programs from this tree
// (every cmd/* plus rascal and a hello-world, 1.6-41 MB), paired per program:
//
//	                              EMBER2024              commercial engine
//	fingerprint vs. baseline      26/28 worse  +0.019    28/28 worse  +0.021
//	conformity  vs. baseline      14/14 split  -0.000    12 worse/16 better
//	conformity  vs. fingerprint   27/28 better -0.015    18/28 better -0.022
//
// (medians). So the direction found on two files holds on twenty-eight: the
// default goal is reliably worse than doing nothing, and this goal is reliably
// better than the default while being a wash against an untouched binary.
//
// AND NONE OF IT MATTERS AT THIS SCALE, which is the finding. Scored against
// the software actually installed on the same machine:
//
//	                              EMBER2024 median    engine median
//	150 System32 DLLs             0.0001              (all 120 refused)
//	98-132 Program Files EXEs     0.0038              0.0139
//	our 28 artefacts, untouched   0.9444              0.4130
//	our 28 artefacts, conformity  0.9417              0.3634
//
// Real third-party software sits at 0.004 and 0.014. These artefacts sit at 0.94
// and 0.41 — two to three orders of magnitude away on one model and thirty times
// on the other — and every mutation here moves the number by 0.02 to 0.04. The
// header fields this package edits are 74 of EMBER's 2568 features and one
// hashed bucket per edit; the distance is in what the binary CONTAINS (byte and
// entropy histograms, strings, imports), which no in-place metadata pass
// touches.
//
// THE VERDICT NEVER CHANGED. Across all three variants the commercial engine
// returned the same 24 suspicious / 4 benign. Not one file crossed its
// threshold in either direction.
//
// So: use this goal in preference to the default, because it is measurably less
// bad and costs nothing. Do not expect it to decide anything. If a static
// classifier is the threat, the lever is the content and the toolchain, not the
// header.
//
// WHAT THIS STILL DOES NOT ESTABLISH. It changes feature inputs. The numbers
// above are two models' opinions, and a score is not a detection: what a
// deployed agent does with one depends on policy no harness here can see. The
// Program Files comparison is also not like-for-like — that software is signed
// and resource-rich, and both may well be in EMBER's goodware training set.
// The conformity count is also not a detection, and it SATURATES on a diverse
// population: against C:\Program Files every variant scores 0 ALONE, including
// the unmutated file, because 1.1% of that population carries a zero timestamp
// and 2.5% a zero checksum. "Alone" only discriminates on a homogeneous
// population; the System32 numbers above are the strict case, not the typical
// one.

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"time"
)

// ChecksumMode selects what happens to the PE checksum, which is the field the
// two goals disagree about.
type ChecksumMode int

const (
	// ChecksumZero wipes the checksum so it cannot be compared against a
	// known-good value. The default, and what this package has always done.
	ChecksumZero ChecksumMode = iota
	// ChecksumRecompute writes a CORRECT checksum for the mutated image, which
	// is what ordinary software carries.
	ChecksumRecompute
	// ChecksumKeep leaves the field alone, for a caller that wants neither.
	ChecksumKeep
)

// TimestampMode selects what happens to IMAGE_FILE_HEADER.TimeDateStamp.
//
// MEASURED, AND THE POPULATION DISAGREES WITH ITSELF. Go writes 0, which is the
// one answer every population rejects: 0 of 171 PEs in System32 carry it and 4
// of 364 under Program Files (1.1%). But the conformant REPLACEMENT depends on
// whose software you are trying to resemble:
//
//	share whose timestamp reads as an actual date
//	  C:\Windows\System32        25.7%  (171 PEs)
//	  C:\Program Files           47.3%  (364 PEs)
//	  C:\Program Files (x86)     67.8%  (258 PEs)
//
// Microsoft builds its own system binaries with /Brepro, which puts a hash of
// the build inputs in the field instead of a date, so System32 argues for a
// non-date. Third-party software mostly carries a real date. This tree's
// artefacts do not pose as Microsoft system components, so the third-party
// populations are the right reference and TimestampPlausible writes a date —
// but the number above is why that is a CHOICE with a stated basis rather than
// an obvious fix, and why it is a mode rather than a boolean.
type TimestampMode int

const (
	// TimestampZero wipes the field. The default, and what this package has
	// always done: a build time is a correlator, so anti-matching removes it.
	// On a Go-linked PE it is already 0, so this is usually a no-op.
	TimestampZero TimestampMode = iota
	// TimestampPlausible writes a random recent date. Random rather than fixed:
	// a constant would be a fingerprint of this tool, which is the mistake the
	// linker-version edit made in the other direction.
	TimestampPlausible
	// TimestampKeep leaves the field alone.
	TimestampKeep
)

// Options selects what a mutation pass is trying to defeat. The zero value is
// the behaviour this package had before Options existed, so every existing
// caller keeps its semantics without saying anything.
type Options struct {
	// Checksum: see ChecksumMode.
	Checksum ChecksumMode
	// Timestamp: see TimestampMode.
	Timestamp TimestampMode
	// LinkerVersion zeroes MajorLinkerVersion/MinorLinkerVersion. A Go-linked
	// PE carries 3.0, which no real compiler emits, so the pair is a plain
	// "built by Go" tell rather than a mere version.
	//
	// MEASURED AND NOT RECOMMENDED; it is no longer in the Conformity preset.
	// 0.0 is emitted by no compiler AT ALL, which is worse than an unusual
	// version: of 171 PEs in C:\Windows\System32, ZERO carry 0.0, so the edit
	// writes a value with no false positives for anyone hunting it. Both models
	// measured agreed, each penalising it more than any other field. Kept as a
	// flag because the reasoning may not hold for another toolchain or model,
	// but a caller has to ask for it by name.
	LinkerVersion bool
	// KeepSectionNames leaves the PE section names alone.
	//
	// The wipe used to be unconditional in both goals, and it is the one edit
	// that measured badly on BOTH axes: an all-zero section name occurs in 0 of
	// 171 System32 PEs, and on EMBER2024 the wipes alone raised this tree's
	// rascal build from 0.093 to 0.251. It survives as the default only because
	// defeating a signature is the default goal's actual job and names are what
	// signatures key on — but a caller aiming at a classifier, or at anything
	// that hunts header anomalies, wants them kept.
	KeepSectionNames bool

	// KeepStructure keeps the parts of a container that ORDINARY software has,
	// instead of removing everything that is not strictly needed to run. It is
	// the ELF half of the same disagreement as the checksum, and it is bigger:
	// of 724 ELF64 binaries in /bin, /usr/bin and /usr/sbin across Alpine and
	// Debian, ZERO lack a section-header table and 99.9% carry a build-id note.
	// The anti-matching pass removes both — correct for defeating a signature,
	// and a shape that occurs in none of those 724 files. With this set the
	// contents are still zeroed (symbols, debug, .comment) but the table and the
	// section names stay, and the build-id note is refilled with random bytes
	// rather than emptied: present-but-unique reads as ordinary, absent does
	// not.
	//
	// The cost is real and points the other way: a kept section table gives
	// signature and YARA matching more to work with. That is why it is a goal
	// and not an improvement.
	KeepStructure bool
	// StripSymtab removes the .symtab and .strtab ENTRIES from an ELF's section
	// header table, so the image reads as stripped rather than as carrying a
	// blank symbol table.
	//
	// MEASURED: of 331 ELF64 binaries in /bin, /usr/bin and /usr/sbin across
	// Alpine (64) and Debian (267), only 3 — 0.9% — carry a .symtab at all,
	// because distribution binaries are stripped. KeepStructure alone zeroes
	// the contents and keeps the section, which matches the population on
	// emptiness but leaves the artefact in the 0.9% on presence. This closes
	// that, and declines rather than risking it when another section's sh_link
	// or sh_info points at what would be removed.
	//
	// Only meaningful together with KeepStructure: the anti-matching goal
	// removes the whole table anyway.
	StripSymtab bool

	// AdHocResign re-signs a Mach-O with `codesign -s -` after editing it.
	// Required for that format rather than optional: the platform enforces the
	// signature and every edit breaks it, so without this the pass refuses
	// instead of writing an image that cannot start. See macho.go for what the
	// re-signing itself costs.
	AdHocResign bool

	// AllowSigned proceeds even when the image carries an Authenticode
	// signature. Off by default: ANY edit here invalidates that signature, and
	// a silently broken signature is worse than an unmutated file, because the
	// image then advertises a certificate that no longer verifies.
	AllowSigned bool
}

// Conformity is the option set for making an artefact look like the software a
// system already carries. Every edit in it is one a measured population
// supports: a correct PE checksum (0 of 171 System32 PEs carry a zero one),
// kept PE section names and a kept ELF section table with a fresh build-id
// note (0 of 724 Linux system binaries lack that table), and a Mach-O re-sign
// without which the edited image will not start at all.
//
// IT USED TO BE CALLED MLHygiene, AND THE RENAME IS THE POINT. That name
// promised evasion of a static ML classifier, and when two were finally asked
// (see the measurement at the top of this file) both said the bundle made
// things worse. The two edits responsible — zeroing the linker version and
// wiping the section names — are gone from the preset; what is left is the part
// that the population measurement supports rather than the part a recipe
// claimed. The honest name for that is conformity, not hygiene, and it is not a
// claim about any model.
func Conformity() Options {
	return Options{
		Checksum:         ChecksumRecompute,
		Timestamp:        TimestampPlausible,
		KeepSectionNames: true,
		KeepStructure:    true,
		StripSymtab:      true,
		AdHocResign:      true,
	}
}

// randomizeNoteDesc refills only the DESCRIPTOR of an ELF note, leaving the
// note header and its name intact.
//
// The first version of this randomised the whole section and the measurement
// caught it: the note header (namesz=4, descsz=0x53, type=4, name="Go") became
// random bytes too, so the note was no longer well-formed. That is worse than
// what it replaced — a malformed note is a louder anomaly than a missing one,
// and anything walking .note.* sections would trip over it. Only the ID itself
// is the correlator, so only the ID is replaced.
//
//	Elf_Nhdr{ namesz u32; descsz u32; type u32 }  name[namesz]→4  desc[descsz]
func randomizeNoteDesc(raw []byte, off, size int) bool {
	if off < 0 || size < 12 || off+size > len(raw) {
		return false
	}
	namesz := int(binary.LittleEndian.Uint32(raw[off:]))
	descsz := int(binary.LittleEndian.Uint32(raw[off+4:]))
	if namesz < 0 || descsz <= 0 {
		return false
	}
	align4 := func(n int) int { return (n + 3) & ^3 }
	descOff := off + 12 + align4(namesz)
	if descOff+descsz > off+size {
		return false
	}
	return randomize(raw, descOff, descsz)
}

// randomize overwrites n bytes at off with random data and reports whether it
// changed anything. Used where ABSENCE is the anomaly and uniqueness is not:
// a build-id note that is present but correlates with nothing looks like every
// other binary on the system, while an empty one looks like a tool ran.
func randomize(raw []byte, off, n int) bool {
	if off < 0 || n <= 0 || off+n > len(raw) {
		return false
	}
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return false
	}
	changed := !bytes.Equal(raw[off:off+n], buf)
	copy(raw[off:off+n], buf)
	return changed
}

// peSecurityDirIndex is IMAGE_DIRECTORY_ENTRY_SECURITY — the Authenticode
// certificate table.
const peSecurityDirIndex = 4

// peIsSigned reports whether the image carries a certificate table. ddAbs is
// the ABSOLUTE offset of the data-directory array (optStart+ddArrayOff): the
// constants in pe.go are relative to the optional header, and reading them as
// absolute made an unsigned Go binary look signed — caught immediately by the
// package's existing round-trip test.
func peIsSigned(raw []byte, ddAbs int) bool {
	off := ddAbs + peSecurityDirIndex*ddEntrySize
	if off+ddEntrySize > len(raw) {
		return false
	}
	return binary.LittleEndian.Uint32(raw[off+4:]) != 0 // Size != 0
}

// zeroLinkerVersion clears the two linker-version bytes at the start of the
// optional header (magic u16, then Major u8, Minor u8).
func zeroLinkerVersion(raw []byte, optStart int, r *Report) {
	if optStart+4 > len(raw) {
		r.skip("linker-version", "optional header out of bounds")
		return
	}
	maj, min := raw[optStart+2], raw[optStart+3]
	if maj == 0 && min == 0 {
		r.skip("linker-version", "already 0.0")
		return
	}
	raw[optStart+2], raw[optStart+3] = 0, 0
	r.apply(fmt.Sprintf("linker-version(%d.%d\u21920.0)", maj, min))
}

// peChecksum computes the image checksum the way the Windows loader's
// CheckSumMappedFile does: a 16-bit one's-complement sum over the WHOLE file
// with the checksum field itself read as zero, folded, plus the file length.
//
// Two details that are easy to get wrong, and both are wrong in the direction
// of a checksum that looks computed and is not:
//
//   - the checksum field must be excluded, not included-then-subtracted;
//   - a file with an ODD length has a trailing byte, and it counts as the low
//     half of a final word. Truncating to an even length silently drops it and
//     produces a value that is wrong for exactly those files.
func peChecksum(raw []byte, checksumOff int) uint32 {
	var sum uint32
	fold := func() {
		for sum > 0xFFFF {
			sum = (sum & 0xFFFF) + (sum >> 16)
		}
	}
	readByte := func(i int) uint32 {
		// The four checksum bytes read as zero rather than being skipped, so
		// the word alignment of everything after them is unchanged.
		if i >= checksumOff && i < checksumOff+4 {
			return 0
		}
		return uint32(raw[i])
	}
	n := len(raw)
	for i := 0; i+1 < n; i += 2 {
		sum += readByte(i) | readByte(i+1)<<8
		fold()
	}
	if n%2 == 1 {
		sum += readByte(n - 1)
		fold()
	}
	return sum + uint32(n)
}

// applyChecksum writes the checksum according to the mode and reports the
// transition, so a dry run can show the value that WOULD be written.
func applyChecksum(raw []byte, optStart int, mode ChecksumMode, r *Report) {
	off := optStart + checkSumOff
	if off+4 > len(raw) {
		r.skip("checksum", "optional header out of bounds")
		return
	}
	before := binary.LittleEndian.Uint32(raw[off:])
	switch mode {
	case ChecksumKeep:
		r.skip("checksum", fmt.Sprintf("kept (0x%x)", before))
	case ChecksumRecompute:
		want := peChecksum(raw, off)
		if before == want {
			r.skip("checksum", fmt.Sprintf("already correct (0x%x)", want))
			return
		}
		binary.LittleEndian.PutUint32(raw[off:], want)
		r.apply(fmt.Sprintf("checksum(0x%x\u21920x%x valid)", before, want))
	default:
		if before == 0 {
			r.skip("checksum", "already 0")
			return
		}
		zero(raw, off, 4)
		r.apply(fmt.Sprintf("checksum(0x%x\u21920)", before))
	}
}

// Sniff reports the container a byte image is, using the same magic checks the
// mutation passes use. Exported so a measurement tool can classify a file
// without duplicating the sniffing — two copies of "what is this" is how two
// tools end up disagreeing about the same file.
func Sniff(raw []byte) Format { return sniff(raw) }

// PEChecksum reports the checksum an image CARRIES and the one it SHOULD carry.
// Exported because "is the checksum correct" is a property a measurement wants
// to read, and recomputing it elsewhere would mean two implementations of the
// one algorithm this package already had to get right (including the trailing
// byte of an odd-length image).
//
// ok is false when the image is not a PE this package can locate the field in.
func PEChecksum(raw []byte) (carried, want uint32, ok bool) {
	if len(raw) < elfanewOff+4 {
		return 0, 0, false
	}
	eLfanew := int(binary.LittleEndian.Uint32(raw[elfanewOff:]))
	if eLfanew <= 0 || eLfanew+peSigSize+coffSize > len(raw) {
		return 0, 0, false
	}
	off := eLfanew + peSigSize + coffSize + checkSumOff
	if off+4 > len(raw) {
		return 0, 0, false
	}
	return binary.LittleEndian.Uint32(raw[off:]), peChecksum(raw, off), true
}

// PELinkerVersion reports the Major/Minor linker version bytes.
func PELinkerVersion(raw []byte) (major, minor byte, ok bool) {
	if len(raw) < elfanewOff+4 {
		return 0, 0, false
	}
	eLfanew := int(binary.LittleEndian.Uint32(raw[elfanewOff:]))
	optStart := eLfanew + peSigSize + coffSize
	if eLfanew <= 0 || optStart+4 > len(raw) {
		return 0, 0, false
	}
	return raw[optStart+2], raw[optStart+3], true
}

// MachOUUID reports the LC_UUID payload of a 64-bit Mach-O, if it has one.
func MachOUUID(raw []byte) ([]byte, bool) { return machoUUID(raw) }

// plausibleTimestamp returns a random recent build time.
//
// The window is the last two years, which is inside the observed distribution
// rather than at its edge: dates under C:\Program Files run to 2027 with a 75th
// percentile in 2025. A value in the far past would contradict a freshly
// written file, and one in the future is what /Brepro hashes look like — the
// thing this mode exists to avoid.
//
// Random, and from crypto/rand rather than math/rand, for the same reason the
// build-id descriptor is: a value that is identical across every artefact this
// tool touches is a fingerprint of the tool, which is exactly the class of
// problem being removed.
func plausibleTimestamp() uint32 {
	const twoYears = 2 * 365 * 24 * 60 * 60
	now := time.Now().Unix()
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		// Degrade to the midpoint rather than to a constant 0, which is the one
		// value every measured population rejects.
		return uint32(now - twoYears/2)
	}
	off := int64(binary.BigEndian.Uint32(b[:])) % twoYears
	return uint32(now - off)
}

// PlausibleTimestamp reports whether a TimeDateStamp reads as an actual build
// DATE rather than as a hash or as zero.
//
// Exported and canonical: pkg/conform asks the same question of a population,
// and two implementations of "is this a date" would eventually disagree about
// the same file — which is how a mutation and the measurement that judges it
// end up grading each other on different scales.
//
// The window is deliberately wide (1995 to a year ahead) because the point is
// to separate dates from hashes, not to judge whether a 2003 build is old.
// MSVC's /Brepro writes a hash of the build inputs here, which lands far in the
// future; Go writes zero. The upper bound tracks the clock, since a hardcoded
// one would start calling ordinary future builds implausible.
func PlausibleTimestamp(ts uint32) bool {
	if ts == 0 {
		return false
	}
	const y1995 = 788918400 // before any PE this would examine
	return int64(ts) >= y1995 && int64(ts) <= time.Now().AddDate(1, 0, 0).Unix()
}
