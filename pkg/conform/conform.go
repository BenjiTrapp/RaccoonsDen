package conform

// CONFORMITY, NOT CLASSIFICATION — and the distinction is the whole package.
//
// pkg/mutate's ml-hygiene goal changes the header and structure features a
// static classifier reads, and it is deliberate about proving nothing: no model
// is consulted, so no verdict is claimed. The obvious next step is to bring in
// a real engine, and that is a separate, licensed, provenance-laden problem.
//
// This package does the other half, the half that can be done honestly and in
// CI: it measures how far an artefact sits from the population of ORDINARY
// BINARIES ON A REAL SYSTEM. That is the question ml-hygiene actually poses.
// When a mutation leaves an ELF with no section-header table, the useful fact is
// not a score — it is that ZERO of the 724 binaries in /bin, /usr/bin and
// /usr/sbin across two distributions look like that. This package turns that
// hand measurement into a tool.
//
// WHAT IT IS NOT, and every output says so:
//
//	– NOT a malware classifier. It has no notion of malicious; it compares an
//	  artefact with a reference population and reports the distance.
//	– NOT a verdict, and NOT a statement about any product. A file that matches
//	  the population perfectly may still be detected by everything; a file that
//	  stands out may be detected by nothing.
//	– NOT a model. There are no trained parameters, which is also why it can
//	  live in this tree: there is nothing here that belongs to somebody else.
//
// Why that is still worth having: it is EXPLAINABLE per field and reproducible
// by anyone with the same system. A score from a model tells you a number; this
// tells you "your artefact's section count is in the 2nd percentile and its
// missing build-id note is shared by 0.1% of the population", which is the kind
// of statement a mutation can be designed against.

import (
	"debug/elf"
	"debug/pe"
	"encoding/binary"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"internal/sync-mesh/pkg/mutate"
)

// Kind separates a yes/no property from a measured quantity, because the honest
// summary differs: a boolean is compared by the SHARE of the population that
// agrees with it, a number by where it falls in the population's distribution.
type Kind int

const (
	KindBool Kind = iota
	KindNum
)

// Feature is one documented, structural property of a binary. Only properties
// that can be read directly out of the container are included — nothing is
// inferred, and nothing is weighted.
type Feature struct {
	Name string  `json:"name"`
	Kind Kind    `json:"kind"`
	Bool bool    `json:"bool,omitempty"`
	Num  float64 `json:"num,omitempty"`
	// Why records what the property means, so a report does not need a legend.
	Why string `json:"why,omitempty"`
}

func b(name string, v bool, why string) Feature {
	return Feature{Name: name, Kind: KindBool, Bool: v, Why: why}
}
func n(name string, v float64, why string) Feature {
	return Feature{Name: name, Kind: KindNum, Num: v, Why: why}
}

// Extract reads the structural features of one image. The set is deliberately
// the one pkg/mutate can change: measuring features no pass touches would pad
// the output without making any mutation answerable.
func Extract(raw []byte) ([]Feature, mutate.Format, error) {
	switch f := mutate.Sniff(raw); f {
	case mutate.FormatPE:
		fs, err := extractPE(raw)
		return fs, f, err
	case mutate.FormatELF:
		fs, err := extractELF(raw)
		return fs, f, err
	case mutate.FormatMachO:
		fs, err := extractMachO(raw)
		return fs, f, err
	default:
		return nil, f, fmt.Errorf("unsupported container")
	}
}

func extractPE(raw []byte) ([]Feature, error) {
	f, err := pe.NewFile(readerAt(raw))
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var dd []pe.DataDirectory
	switch oh := f.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		dd = oh.DataDirectory[:]
	case *pe.OptionalHeader64:
		dd = oh.DataDirectory[:]
	default:
		return nil, fmt.Errorf("no optional header")
	}
	hasDir := func(i int) bool { return i < len(dd) && dd[i].Size > 0 }

	carried, want, okChk := mutate.PEChecksum(raw)
	maj, min, okLink := mutate.PELinkerVersion(raw)

	var namesWiped int
	for _, s := range f.Sections {
		if strings.TrimRight(s.Name, "\x00 ") == "" {
			namesWiped++
		}
	}

	out := []Feature{
		b("pe.checksum_valid", okChk && carried != 0 && carried == want,
			"ordinary software carries a correct checksum; Go writes none at all"),
		b("pe.checksum_zero", okChk && carried == 0, "a zero checksum is a tool's own trace"),
		b("pe.linker_version_zero", okLink && maj == 0 && min == 0,
			"0.0 is emitted by no real compiler; Go emits 3.0"),
		b("pe.timestamp_zero", peTimestamp(raw) == 0,
			"a zeroed build timestamp"),
		b("pe.timestamp_plausible_date", plausibleEpoch(peTimestamp(raw)),
			"a timestamp that reads as a date in the PE era rather than as a hash; "+
				"MSVC /Brepro and Go's reproducible builds both emit non-dates"),
		n("pe.timestamp_year", epochYear(peTimestamp(raw)),
			"the build year the timestamp claims, 0 when it is not a date"),
		b("pe.has_debug_dir", hasDir(6), "a debug directory, usually with a PDB path"),
		b("pe.has_signature", hasDir(4), "an Authenticode certificate table"),
		b("pe.has_resources", hasDir(2), "a resource directory (icons, version info)"),
		b("pe.has_tls_dir", hasDir(9), "TLS callbacks"),
		b("pe.any_section_name_wiped", namesWiped > 0,
			"an all-zero section name, which no linker emits"),
		n("pe.section_count", float64(len(f.Sections)), "number of sections"),
		n("pe.size_kib", float64(len(raw))/1024, "image size"),
	}
	return out, nil
}

// coffTimestampOff is IMAGE_FILE_HEADER+8. Guarded by the caller having already
// sniffed a PE; a short buffer returns an offset that reads as zero below.
func coffTimestampOff(raw []byte) int {
	if len(raw) < 0x40 {
		return 0
	}
	e := int(binary.LittleEndian.Uint32(raw[0x3c:]))
	off := e + 4 + 4
	if off+4 > len(raw) || e <= 0 {
		return 0
	}
	return off
}

func extractELF(raw []byte) ([]Feature, error) {
	f, err := elf.NewFile(readerAt(raw))
	if err != nil {
		return nil, err
	}
	defer f.Close()

	has := func(name string) bool { return f.Section(name) != nil }
	nonEmpty := func(name string) bool {
		s := f.Section(name)
		if s == nil || s.FileSize == 0 {
			return false
		}
		d, err := s.Data()
		if err != nil {
			return false
		}
		for _, c := range d {
			if c != 0 {
				return true
			}
		}
		return false
	}
	var namedSections int
	for _, s := range f.Sections {
		if s.Name != "" {
			namedSections++
		}
	}

	return []Feature{
		b("elf.has_section_headers", len(f.Sections) > 0,
			"the section-header table; strip(1) keeps it, packers remove it"),
		b("elf.has_section_names", namedSections > 0, "readable section names (.text, .data)"),
		b("elf.has_build_id_note", has(".note.gnu.build-id") || has(".note.go.buildid"),
			"a build-id note, present on almost all distribution binaries"),
		b("elf.build_id_has_content", nonEmpty(".note.gnu.build-id") || nonEmpty(".note.go.buildid"),
			"a build-id note that is not blanked out"),
		b("elf.has_comment", has(".comment"), "the compiler-version string"),
		b("elf.comment_has_content", nonEmpty(".comment"), "a .comment that is not blanked out"),
		b("elf.has_symtab", has(".symtab"), "a symbol table"),
		b("elf.symtab_has_content", nonEmpty(".symtab"), "a .symtab that is not blanked out"),
		n("elf.section_count", float64(len(f.Sections)), "number of sections"),
		n("elf.size_kib", float64(len(raw))/1024, "image size"),
	}, nil
}

func extractMachO(raw []byte) ([]Feature, error) {
	uuid, hasUUID := mutate.MachOUUID(raw)
	allZero := len(uuid) > 0
	for _, c := range uuid {
		if c != 0 {
			allZero = false
			break
		}
	}
	// Code signature presence is read from the load commands by walking them,
	// which mutate already does; here only the two properties a mutation moves
	// are needed, so the walk is kept to those.
	return []Feature{
		b("macho.has_uuid", hasUUID, "LC_UUID, a build correlator present on normal builds"),
		b("macho.uuid_zeroed", allZero, "an all-zero UUID, which no linker emits"),
		n("macho.size_kib", float64(len(raw))/1024, "image size"),
	}, nil
}

// Population is a reference set of real binaries. It stores distributions, not
// files: the point is to answer "how many of them look like this", and the
// answer has to survive the files being gone.
type Population struct {
	// Source records WHERE the population came from, because a conformity
	// number without its population is meaningless — /usr/bin on Debian and
	// System32 on Windows are different worlds.
	Source  string          `json:"source"`
	Format  mutate.Format   `json:"format"`
	N       int             `json:"n"`
	Bools   map[string]int  `json:"bools"`   // feature → count of true
	Nums    map[string]Dist `json:"nums"`    // feature → sorted values
	Skipped map[string]int  `json:"skipped"` // reason → count, never silent
}

// Dist is a sorted sample of a numeric feature.
type Dist struct {
	Values []float64 `json:"values"`
}

// BuildPopulation reads every file under the given roots, keeps the ones that
// are the SAME container as each other, and records their feature
// distributions. Mixed formats are refused rather than averaged: the section
// count of a PE and of an ELF are not the same quantity.
func BuildPopulation(source string, paths []string) (*Population, error) {
	p := &Population{
		Source: source, Bools: map[string]int{}, Nums: map[string]Dist{},
		Skipped: map[string]int{},
	}
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			p.Skipped["unreadable"]++
			continue
		}
		fs, format, err := Extract(raw)
		if err != nil {
			p.Skipped["unparseable: "+err.Error()]++
			continue
		}
		if p.Format == "" {
			p.Format = format
		}
		if format != p.Format {
			p.Skipped["other container ("+string(format)+")"]++
			continue
		}
		p.N++
		for _, f := range fs {
			switch f.Kind {
			case KindBool:
				if f.Bool {
					p.Bools[f.Name]++
				} else if _, seen := p.Bools[f.Name]; !seen {
					p.Bools[f.Name] = 0 // so the feature exists with count 0
				}
			case KindNum:
				d := p.Nums[f.Name]
				d.Values = append(d.Values, f.Num)
				p.Nums[f.Name] = d
			}
		}
	}
	for name, d := range p.Nums {
		sort.Float64s(d.Values)
		p.Nums[name] = d
	}
	if p.N == 0 {
		return p, fmt.Errorf("no usable binaries under %s", source)
	}
	return p, nil
}

// Delta is one feature compared with the population.
type Delta struct {
	Feature
	// Share is the fraction of the population that AGREES with this boolean
	// (0.0 means the artefact's value occurs in none of them).
	Share float64 `json:"share,omitempty"`
	// Percentile is where a numeric value falls in the population.
	Percentile float64 `json:"percentile,omitempty"`
	// Alone marks a value that NO member of the population shares. This is the
	// finding, not the number: "0 of 724" is what made the ELF goal change
	// direction.
	Alone bool `json:"alone,omitempty"`
	// Unknown marks a feature the population has no data for, so the comparison
	// is withheld rather than reported as 0.
	Unknown bool `json:"unknown,omitempty"`
}

// Compare scores features against the population.
func (p *Population) Compare(fs []Feature) []Delta {
	out := make([]Delta, 0, len(fs))
	for _, f := range fs {
		d := Delta{Feature: f}
		switch f.Kind {
		case KindBool:
			trues, ok := p.Bools[f.Name]
			if !ok || p.N == 0 {
				d.Unknown = true
				out = append(out, d)
				continue
			}
			agree := trues
			if !f.Bool {
				agree = p.N - trues
			}
			d.Share = float64(agree) / float64(p.N)
			d.Alone = agree == 0
		case KindNum:
			dist, ok := p.Nums[f.Name]
			if !ok || len(dist.Values) == 0 {
				d.Unknown = true
				out = append(out, d)
				continue
			}
			below := sort.SearchFloat64s(dist.Values, f.Num)
			d.Percentile = float64(below) / float64(len(dist.Values)) * 100
			// "Alone" for a number means outside the observed range entirely.
			d.Alone = f.Num < dist.Values[0] || f.Num > dist.Values[len(dist.Values)-1]
		}
		out = append(out, d)
	}
	return out
}

// Summary renders the comparison, leading with what stands out. The ordering is
// the point: a report that lists forty matching features before the one that
// occurs in none of the population buries its own finding.
func Summary(p *Population, ds []Delta) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "population: %s · %d × %s\n", p.Source, p.N, p.Format)
	if len(p.Skipped) > 0 {
		fmt.Fprintf(&sb, "  (skipped: ")
		first := true
		for k, v := range p.Skipped {
			if !first {
				fmt.Fprintf(&sb, ", ")
			}
			fmt.Fprintf(&sb, "%d %s", v, k)
			first = false
		}
		fmt.Fprintf(&sb, ")\n")
	}
	sorted := append([]Delta(nil), ds...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].Alone != sorted[j].Alone {
			return sorted[i].Alone
		}
		return sorted[i].Share < sorted[j].Share
	})
	for _, d := range sorted {
		val := fmt.Sprintf("%v", d.Bool)
		if d.Kind == KindNum {
			val = fmt.Sprintf("%.1f", d.Num)
		}
		switch {
		case d.Unknown:
			fmt.Fprintf(&sb, "  %-28s %-8s  (population has no data)\n", d.Name, val)
		case d.Alone:
			fmt.Fprintf(&sb, "  %-28s %-8s  ALONE — 0 of %d share this. %s\n",
				d.Name, val, p.N, d.Why)
		case d.Kind == KindBool:
			fmt.Fprintf(&sb, "  %-28s %-8s  %.1f%% of the population agree\n",
				d.Name, val, d.Share*100)
		default:
			fmt.Fprintf(&sb, "  %-28s %-8s  %.0fth percentile\n", d.Name, val, d.Percentile)
		}
	}
	sb.WriteString("\nThis is a CONFORMITY measure against that population, not a verdict: " +
		"it has no notion of malicious, consults no model, and says nothing about " +
		"what any product would decide.\n")
	return sb.String()
}

// readerAt adapts a byte slice for debug/pe and debug/elf, which both want an
// io.ReaderAt. Kept here so Extract can work on bytes already in memory: the
// mutation passes operate on buffers, and writing them to a temp file just to
// measure them would be a round trip with its own failure modes.
type sliceReaderAt []byte

func (s sliceReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 || off >= int64(len(s)) {
		return 0, fmt.Errorf("offset %d out of range", off)
	}
	n := copy(p, s[off:])
	if n < len(p) {
		return n, nil // short read; debug/* handles this
	}
	return n, nil
}

func readerAt(raw []byte) sliceReaderAt { return sliceReaderAt(raw) }

// peTimestamp reads IMAGE_FILE_HEADER.TimeDateStamp.
func peTimestamp(raw []byte) uint32 {
	off := coffTimestampOff(raw)
	if off == 0 || off+4 > len(raw) {
		return 0
	}
	return binary.LittleEndian.Uint32(raw[off:])
}

// plausibleEpoch defers to pkg/mutate's exported check rather than repeating
// it. Deliberate: the mutation decides whether to write a date and this package
// decides whether a file has one, so two implementations would eventually
// disagree about the same bytes — the measurement and the thing it measures
// grading each other on different scales.
func plausibleEpoch(ts uint32) bool { return mutate.PlausibleTimestamp(ts) }

// epochYear is the year a timestamp claims, or 0 when it is not a date. Zero
// rather than a wrong year: feeding a /Brepro hash through time.Unix yields
// something like the year 2070, and averaging that into a population's
// distribution would quietly wreck it.
func epochYear(ts uint32) float64 {
	if !plausibleEpoch(ts) {
		return 0
	}
	return float64(time.Unix(int64(ts), 0).UTC().Year())
}

// Describe renders the population ITSELF, without comparing anything to it.
//
// Added because designing a mutation needs the distribution, not a verdict
// about one file: the question "what should a conformant timestamp be" is
// answered by what the population carries, and guessing it from intuition
// produced the wrong answer once already (a plausible build DATE, when 74% of
// System32 carries a /Brepro hash instead).
func (p *Population) Describe() string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "population: %s · %d × %s\n", p.Source, p.N, p.Format)
	if len(p.Skipped) > 0 {
		keys := make([]string, 0, len(p.Skipped))
		for k := range p.Skipped {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(&sb, "  skipped %6d  %s\n", p.Skipped[k], k)
		}
	}

	names := make([]string, 0, len(p.Bools))
	for k := range p.Bools {
		names = append(names, k)
	}
	sort.Strings(names)
	sb.WriteString("\n  boolean features — share of the population that is TRUE\n")
	for _, k := range names {
		fmt.Fprintf(&sb, "    %-30s %6.1f%%  (%d/%d)\n", k,
			float64(p.Bools[k])/float64(p.N)*100, p.Bools[k], p.N)
	}

	names = names[:0]
	for k := range p.Nums {
		names = append(names, k)
	}
	sort.Strings(names)
	sb.WriteString("\n  numeric features — quantiles\n")
	for _, k := range names {
		v := p.Nums[k].Values
		if len(v) == 0 {
			continue
		}
		q := func(f float64) float64 {
			i := int(f * float64(len(v)-1))
			return v[i]
		}
		fmt.Fprintf(&sb, "    %-30s min=%.0f p25=%.0f p50=%.0f p75=%.0f max=%.0f\n",
			k, v[0], q(0.25), q(0.50), q(0.75), v[len(v)-1])
	}
	return sb.String()
}
