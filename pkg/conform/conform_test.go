package conform

// Tests for the conformity measure. Two of them exist to pin the HONESTY of the
// output rather than its arithmetic: that a feature the population knows nothing
// about is withheld instead of reported as zero, and that the summary keeps
// saying it is not a verdict. A conformity number that reads as a verdict is the
// failure mode this package was written to avoid.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/mutate"
)

// buildFor cross-compiles a trivial program and returns its bytes, skipping if
// the host toolchain cannot target it.
func buildFor(t *testing.T, goos, goarch string) []byte {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join(dir, "main.go")
	if err := os.WriteFile(src,
		[]byte("package main\nimport \"fmt\"\nfunc main(){ fmt.Println(\"hi\") }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "bin")
	cmd := exec.Command("go", "build", "-o", out, src)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=0")
	if o, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("cannot cross-compile %s/%s: %v\n%s", goos, goarch, err, o)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// writeN writes n copies of raw and returns their paths, so a population can be
// built without needing n genuinely different binaries. A population of clones
// is enough to test the arithmetic; the real populations come from a system.
func writeN(t *testing.T, raw []byte, n int) []string {
	t.Helper()
	dir := t.TempDir()
	var out []string
	for i := 0; i < n; i++ {
		p := filepath.Join(dir, "bin"+string(rune('a'+i)))
		if err := os.WriteFile(p, raw, 0o755); err != nil {
			t.Fatal(err)
		}
		out = append(out, p)
	}
	return out
}

// THE CENTRAL ASSERTION. "0 of N share this" is the finding that made the ELF
// mutation goal change direction, so the tool has to produce it — and has to
// stop producing it once the mutation conforms.
func TestAloneIsTheFindingAndMlHygieneRemovesIt(t *testing.T) {
	raw := buildFor(t, "linux", "amd64")
	pop, err := BuildPopulation("clones", writeN(t, raw, 8))
	if err != nil {
		t.Fatalf("BuildPopulation: %v", err)
	}
	if pop.N != 8 || pop.Format != mutate.FormatELF {
		t.Fatalf("population = %d × %s, want 8 × elf", pop.N, pop.Format)
	}

	find := func(ds []Delta, name string) Delta {
		t.Helper()
		for _, d := range ds {
			if d.Name == name {
				return d
			}
		}
		t.Fatalf("no feature %q", name)
		return Delta{}
	}

	// The anti-matching goal removes the section table: a shape no member of the
	// population has.
	def, _, err := mutate.Bytes(append([]byte(nil), raw...), mutate.FormatELF)
	if err != nil {
		t.Fatal(err)
	}
	dfs, _, err := Extract(def)
	if err != nil {
		t.Fatal(err)
	}
	d := find(pop.Compare(dfs), "elf.has_section_headers")
	if !d.Alone || d.Share != 0 {
		t.Errorf("default goal: alone=%v share=%v, want alone with share 0 — the whole "+
			"point of the measure is to notice this", d.Alone, d.Share)
	}

	// The classifier-facing goal keeps it: every member agrees.
	ml, _, err := mutate.BytesWith(append([]byte(nil), raw...), mutate.FormatELF, mutate.Conformity())
	if err != nil {
		t.Fatal(err)
	}
	mfs, _, err := Extract(ml)
	if err != nil {
		t.Fatal(err)
	}
	m := find(pop.Compare(mfs), "elf.has_section_headers")
	if m.Alone || m.Share != 1 {
		t.Errorf("ml goal: alone=%v share=%v, want share 1.0 and not alone",
			m.Alone, m.Share)
	}
	// And the build-id note is present-but-random, which is what the population
	// looks like.
	bid := find(pop.Compare(mfs), "elf.build_id_has_content")
	if !bid.Bool || bid.Alone {
		t.Errorf("build_id_has_content = %v (alone=%v), want present content like the "+
			"population", bid.Bool, bid.Alone)
	}
}

// A feature the population has no data for must be WITHHELD, not reported as a
// 0% match. Reporting "0% agree" for something never measured would be the
// measure inventing a finding.
func TestUnknownFeatureIsWithheldRatherThanScoredZero(t *testing.T) {
	raw := buildFor(t, "linux", "amd64")
	pop, err := BuildPopulation("clones", writeN(t, raw, 3))
	if err != nil {
		t.Fatal(err)
	}
	ds := pop.Compare([]Feature{
		b("elf.invented_property", true, "a feature no population was built for"),
		n("elf.invented_number", 42, "likewise"),
	})
	for _, d := range ds {
		if !d.Unknown {
			t.Errorf("%s: unknown=false share=%v percentile=%v — a feature the population "+
				"never measured must be withheld", d.Name, d.Share, d.Percentile)
		}
		if d.Alone {
			t.Errorf("%s was reported ALONE on no data", d.Name)
		}
	}
	if !strings.Contains(Summary(pop, ds), "population has no data") {
		t.Error("the summary does not say the comparison was withheld")
	}
}

// Containers are not comparable. A section count means different things in a PE
// and an ELF, so a mixed population must be refused rather than averaged.
func TestMixedContainersAreSkippedNotAveraged(t *testing.T) {
	elfRaw := buildFor(t, "linux", "amd64")
	peRaw := buildFor(t, "windows", "amd64")

	dir := t.TempDir()
	ep := filepath.Join(dir, "a.elf")
	pp := filepath.Join(dir, "b.exe")
	if err := os.WriteFile(ep, elfRaw, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pp, peRaw, 0o755); err != nil {
		t.Fatal(err)
	}

	pop, err := BuildPopulation("mixed", []string{ep, pp})
	if err != nil {
		t.Fatal(err)
	}
	if pop.N != 1 {
		t.Errorf("population N = %d, want 1: the second container must not be counted", pop.N)
	}
	var skippedOther bool
	for reason := range pop.Skipped {
		if strings.Contains(reason, "other container") {
			skippedOther = true
		}
	}
	if !skippedOther {
		t.Errorf("the mismatch was not recorded as skipped: %v", pop.Skipped)
	}
	if !strings.Contains(Summary(pop, nil), "skipped") {
		t.Error("the summary hides what was skipped")
	}
}

// The ordering is the point: a report that lists matching features before the
// one shared by nobody buries its own finding.
func TestSummaryLeadsWithWhatStandsOut(t *testing.T) {
	raw := buildFor(t, "linux", "amd64")
	pop, err := BuildPopulation("clones", writeN(t, raw, 4))
	if err != nil {
		t.Fatal(err)
	}
	def, _, err := mutate.Bytes(append([]byte(nil), raw...), mutate.FormatELF)
	if err != nil {
		t.Fatal(err)
	}
	fs, _, err := Extract(def)
	if err != nil {
		t.Fatal(err)
	}
	out := Summary(pop, pop.Compare(fs))
	alone := strings.Index(out, "ALONE")
	agree := strings.Index(out, "% of the population agree")
	if alone < 0 {
		t.Fatalf("no ALONE line in:\n%s", out)
	}
	if agree >= 0 && alone > agree {
		t.Errorf("a matching feature is listed before the one shared by nobody:\n%s", out)
	}
}

// The disclaimer is a contract, not decoration. If this measure ever gets read
// as a verdict, that is the failure, so the sentence is asserted.
func TestSummaryRefusesToReadAsAVerdict(t *testing.T) {
	raw := buildFor(t, "linux", "amd64")
	pop, err := BuildPopulation("clones", writeN(t, raw, 2))
	if err != nil {
		t.Fatal(err)
	}
	fs, _, err := Extract(raw)
	if err != nil {
		t.Fatal(err)
	}
	out := Summary(pop, pop.Compare(fs))
	for _, want := range []string{"not a verdict", "no notion of malicious", "consults no model"} {
		if !strings.Contains(out, want) {
			t.Errorf("the summary omits %q — without it a conformity number reads as a "+
				"detection result", want)
		}
	}
	if !strings.Contains(out, pop.Source) {
		t.Error("the summary does not name the population; a conformity number without " +
			"its population is meaningless")
	}
}

// PE features have to be readable too, including the checksum validity that the
// two mutation goals disagree about.
func TestPEFeaturesIncludeTheChecksumTheGoalsDisagreeAbout(t *testing.T) {
	raw := buildFor(t, "windows", "amd64")
	base, format, err := Extract(raw)
	if err != nil {
		t.Fatal(err)
	}
	if format != mutate.FormatPE {
		t.Fatalf("format = %s, want pe", format)
	}
	get := func(fs []Feature, name string) Feature {
		t.Helper()
		for _, f := range fs {
			if f.Name == name {
				return f
			}
		}
		t.Fatalf("no feature %q", name)
		return Feature{}
	}
	// Go writes no checksum at all, so the baseline is zero and invalid.
	if get(base, "pe.checksum_valid").Bool {
		t.Error("a freshly built Go PE reports a valid checksum; it writes none")
	}
	if !get(base, "pe.checksum_zero").Bool {
		t.Error("a freshly built Go PE should report checksum_zero")
	}

	ml, _, err := mutate.BytesWith(append([]byte(nil), raw...), mutate.FormatPE, mutate.Conformity())
	if err != nil {
		t.Fatal(err)
	}
	after, _, err := Extract(ml)
	if err != nil {
		t.Fatal(err)
	}
	if !get(after, "pe.checksum_valid").Bool {
		t.Error("after the conformity goal the checksum should read as valid")
	}
	// AND THE LINKER VERSION MUST NOT HAVE MOVED. This package is why: measured
	// against 171 PEs in C:\Windows\System32, 0 carry linker 0.0 and 0 carry a
	// zero checksum. So the two edits point in OPPOSITE directions — fixing the
	// checksum moves a Go binary from alone-in-171 to agreeing with all of them,
	// while zeroing the linker version moves it from agreeing with all of them
	// to alone. The preset used to do both; it now does only the first, and this
	// assertion is what stops that regressing.
	if get(after, "pe.linker_version_zero").Bool {
		t.Error("the conformity goal zeroed the linker version; 0 of 171 System32 PEs " +
			"carry 0.0, so that edit creates the anomaly this package exists to measure")
	}
	if get(after, "pe.any_section_name_wiped").Bool {
		t.Error("the conformity goal wiped a section name; an all-zero name likewise " +
			"occurs in none of that population")
	}
}
