package privesc

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"
)

// The GTFOBins table is data an exploit depends on, so its invariants are guarded:
// a template that silently forgot to reference the command env var would "run"
// nothing and look like a broken exploit at a bad moment.
func TestGTFOTableInvariants(t *testing.T) {
	seen := map[string]bool{}
	for _, e := range GTFObins {
		if e.Bin == "" {
			t.Errorf("entry with empty Bin: %+v", e)
			continue
		}
		if seen[e.Bin] {
			t.Errorf("duplicate GTFObins entry for %q", e.Bin)
		}
		seen[e.Bin] = true
		if e.Ref == "" {
			t.Errorf("%q has no GTFOBins reference", e.Bin)
		}
		// THIS INVARIANT USED TO BE WRONG and it is worth saying how. It
		// demanded that every template reference $RD_PRIVESC_CMD — which is
		// exactly the thing that does not survive sudo, so the test passed on
		// nine templates that produced silence on a real host. The invariant
		// is now "carries a command placeholder of some kind"; which KIND is
		// correct where is checked by the three tests at the end of this file.
		for name, tmpl := range map[string]string{"sudo": e.Sudo, "suid": e.SUID, "cap": e.Cap} {
			if tmpl == "" {
				continue
			}
			if !strings.Contains(tmpl, "@CMD@") && !strings.Contains(tmpl, "@B64@") &&
				!strings.Contains(tmpl, "RD_PRIVESC_CMD") {
				t.Errorf("%s template for %q carries no command placeholder: %q",
					name, e.Bin, tmpl)
			}
		}
	}
	if len(GTFObins) < 15 {
		t.Errorf("only %d GTFOBins entries — the catalogue looks truncated", len(GTFObins))
	}
}

func TestGTFOLookup(t *testing.T) {
	if _, ok := GTFOLookup("bash"); !ok {
		t.Error("bash should be in the table")
	}
	if _, ok := GTFOLookup("definitely-not-a-gtfobin"); ok {
		t.Error("unexpected lookup hit")
	}
}

func TestParseKernAndCompare(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"5.15.0-91-generic", "5.15.0"},
		{"6.1.0-13-amd64", "6.1.0"},
		{"5.10", "5.10.0"},
		{"", ""},
		{"abc", ""},
	}
	for _, c := range cases {
		v, ok := parseKern(c.in)
		if c.want == "" {
			if ok {
				t.Errorf("parseKern(%q) = %v, want failure", c.in, v)
			}
			continue
		}
		if !ok {
			t.Errorf("parseKern(%q) failed", c.in)
			continue
		}
		if got := formatKver(v); got != c.want {
			t.Errorf("parseKern(%q) = %s, want %s", c.in, got, c.want)
		}
	}
	lo, _ := parseKern("5.8")
	hi, _ := parseKern("5.16.11")
	if lo.lt(lo) {
		t.Error("a version must not be less than itself")
	}
	if !lo.lt(hi) {
		t.Error("5.8 < 5.16.11 should hold")
	}
}

func TestSemverPatchOrdering(t *testing.T) {
	a, _ := parseSemverPatch("1.9.5p1")
	b, _ := parseSemverPatch("1.9.5p2")
	if !a.lt(b) {
		t.Error("1.9.5p1 < 1.9.5p2 should hold")
	}
	if b.lt(a) {
		t.Error("1.9.5p2 < 1.9.5p1 must not hold")
	}
	c, _ := parseSemverPatch("1.8.28")
	if !c.lt(b) {
		t.Error("1.8.28 < 1.9.5p2 should hold")
	}
}

func TestKernelCVERanges(t *testing.T) {
	var dirtyPipe *kernelCVE
	for i := range kernelCVEs {
		if kernelCVEs[i].ID == "CVE-2022-0847" {
			dirtyPipe = &kernelCVEs[i]
		}
	}
	if dirtyPipe == nil {
		t.Fatal("Dirty Pipe missing from the table")
	}
	in, _ := parseKern("5.15.0-91-generic")
	if !dirtyPipe.inRange(in) {
		t.Error("5.15.0 should be in the Dirty Pipe range")
	}
	fixed, _ := parseKern("5.15.25")
	if dirtyPipe.inRange(fixed) {
		t.Error("5.15.25 should be past the Dirty Pipe range")
	}
	way, _ := parseKern("6.8.0")
	if dirtyPipe.inRange(way) {
		t.Error("6.8.0 should be past the Dirty Pipe range")
	}
}

func TestFindingsAreSeveritySorted(t *testing.T) {
	rep := &Report{Findings: []Finding{
		{ID: "b", Severity: SevLow},
		{ID: "a", Severity: SevCritical},
		{ID: "c", Severity: SevHigh},
	}}
	sortFindings(rep.Findings)
	got := []string{rep.Findings[0].ID, rep.Findings[1].ID, rep.Findings[2].ID}
	want := []string{"a", "c", "b"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("sort order = %v, want %v", got, want)
		}
	}
}

func TestReportStringRenders(t *testing.T) {
	rep := &Report{
		User: "bob", Hostname: "h", Platform: "linux", Kernel: "5.15.0",
		UID: 1000, ChecksRun: 3,
		Findings: []Finding{{ID: "suid-bash", Title: "SUID bash", Category: "suid",
			Severity: SevCritical, Exploitable: true, ExploitKind: ExploitGTFOBins}},
		Gaps: []string{"a gap"},
	}
	rep.Summary = summarize(rep)
	s := rep.String()
	for _, want := range []string{"privesc scan", "SUID bash", "suid-bash", "privesc exploit suid-bash", "a gap"} {
		if !strings.Contains(s, want) {
			t.Errorf("report output missing %q:\n%s", want, s)
		}
	}
}

// Enumerate must always return a usable report, on every platform, even where the
// checks cannot run — never nil, never a panic.
func TestEnumerateAlwaysReturns(t *testing.T) {
	rep := Enumerate(context.Background(), Options{})
	if rep == nil {
		t.Fatal("Enumerate returned nil")
	}
	if rep.Summary == "" {
		t.Error("Enumerate left the summary empty")
	}
}

func formatKver(v kver) string {
	return itoa(v.a) + "." + itoa(v.b) + "." + itoa(v.c)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

// ── the structural guard that would have caught nine broken templates ───────
//
// `sudo` resets the environment (env_reset is in every stock sudoers), so a
// sudo template that reads $RD_PRIVESC_CMD *inside* the sudo'd process reads
// nothing. Nine of fourteen shipped templates did exactly that and were
// reported to the operator as `critical` + `exploitable` while returning
// silence. Measured in a lab container against the real binaries — and this
// test is what makes that measurement durable, because CI has no sudo rule and
// no SUID binary to run them against.
func TestNoSudoTemplateReadsTheEnvironmentInsideTheSudoedProcess(t *testing.T) {
	for _, g := range GTFObins {
		if g.Sudo == "" {
			continue
		}
		if strings.Contains(g.Sudo, EnvCmd) {
			t.Errorf("%s's sudo template reads %s inside the sudo'd process:\n  %s\n"+
				"sudo resets the environment, so that variable is empty there. Use @CMD@ "+
				"(a safely-quoted shell word) or @B64@ (raw base64 to decode in place).",
				g.Bin, EnvCmd, g.Sudo)
		}
	}
}

// Every runnable template must carry a placeholder, or it runs a fixed command
// and silently ignores what the operator asked for — which is worse than
// failing, because the output looks like a success.
func TestEveryTemplateCarriesACommandPlaceholder(t *testing.T) {
	for _, g := range GTFObins {
		for name, tmpl := range map[string]string{
			"sudo": g.Sudo, "suid": g.SUID, "cap": g.Cap,
		} {
			if tmpl == "" {
				continue
			}
			if !strings.Contains(tmpl, "@CMD@") && !strings.Contains(tmpl, "@B64@") &&
				!strings.Contains(tmpl, EnvCmd) {
				t.Errorf("%s's %s template has no command placeholder, so it would run a "+
					"fixed command and ignore the operator's:\n  %s", g.Bin, name, tmpl)
			}
		}
	}
}

// @CMD@ expands to a double-quoted command substitution, so it cannot be used
// inside a context that is ALREADY double-quoted: its opening quote closes the
// outer one. Measured — tar and zip both failed that way, tar reporting "you
// may not specify more than one '-Acdtrux'" and zip "short option ';' not
// supported", neither of which points at quoting.
func TestCmdPlaceholderIsNotUsedInsideDoubleQuotes(t *testing.T) {
	for _, g := range GTFObins {
		for name, tmpl := range map[string]string{
			"sudo": g.Sudo, "suid": g.SUID, "cap": g.Cap,
		} {
			i := strings.Index(tmpl, "@CMD@")
			if i < 0 {
				continue
			}
			// Count unescaped double quotes before the placeholder: an odd
			// number means it sits inside one.
			var quotes int
			for j := 0; j < i; j++ {
				if tmpl[j] == '"' && (j == 0 || tmpl[j-1] != '\\') {
					quotes++
				}
			}
			if quotes%2 == 1 {
				t.Errorf("%s's %s template puts @CMD@ inside double quotes:\n  %s\n"+
					"@CMD@ expands to \"$(…)\" and its opening quote closes the enclosing "+
					"one. Use @B64@ with a pipeline there instead.", g.Bin, name, tmpl)
			}
		}
	}
}

// The expansion must never put the operator's command text into the template,
// because the whole point is that no quoting layer can break on it.
func TestExpansionNeverEmbedsTheCommandText(t *testing.T) {
	nasty := `echo "it's a; pipe | and a $(subshell)" && printf 'x\ny'`
	for _, g := range GTFObins {
		for _, tmpl := range []string{g.Sudo, g.SUID, g.Cap} {
			if tmpl == "" || (!strings.Contains(tmpl, "@CMD@") &&
				!strings.Contains(tmpl, "@B64@")) {
				continue
			}
			out := expandTemplateForTestPortable(tmpl, nasty)
			if strings.Contains(out, "it's a; pipe") {
				t.Errorf("%s: the command text itself ended up in the expanded template:\n  %s",
					g.Bin, out)
			}
			if strings.Contains(out, "@CMD@") || strings.Contains(out, "@B64@") {
				t.Errorf("%s: a placeholder survived expansion:\n  %s", g.Bin, out)
			}
			// base64's alphabet has nothing a shell treats specially, which is
			// the property the whole design rests on.
			if b := base64.StdEncoding.EncodeToString([]byte(nasty)); !strings.Contains(out, b) {
				t.Errorf("%s: the base64 payload is not in the expansion", g.Bin)
			}
		}
	}
}

// An entry that claims no runnable vector must say WHY in its Note. Silence
// there is the engine failing to explain itself, and the three measured
// impossibilities (gawk and tar dropping setuid, ruby refusing -e) are exactly
// the facts an operator needs instead of an empty field.
func TestAnEntryWithNoRunnableVectorExplainsItself(t *testing.T) {
	for _, g := range GTFObins {
		if g.Runnable() {
			continue
		}
		if strings.TrimSpace(g.Note) == "" {
			t.Errorf("%s has no runnable vector and no Note saying why", g.Bin)
		}
	}
	// And the three measured impossibilities must stay documented, because
	// each cost a lab run to establish.
	want := map[string]string{
		"awk": "drop setuid", "tar": "drops setuid", "zip": "drops setuid",
		"ruby": "refuses it when setuid",
	}
	for bin, phrase := range want {
		g, ok := GTFOLookup(bin)
		if !ok {
			t.Errorf("%s is no longer in the table", bin)
			continue
		}
		if !strings.Contains(g.Note, phrase) {
			t.Errorf("%s's Note no longer records the measured reason (%q): %q",
				bin, phrase, g.Note)
		}
	}
}

// Every sudo template must say WHERE sudo goes. Without this the engine ran the
// binary unprivileged and reported a success — measured against the real engine
// in a lab container: `exploit sudo-awk` returned "1001 rd2".
func TestEverySudoTemplateSaysWhereSudoGoes(t *testing.T) {
	for _, g := range GTFObins {
		if g.Sudo == "" {
			continue
		}
		if !strings.Contains(g.Sudo, SudoPrefix) {
			t.Errorf("%s's sudo template has no %s, so it would run the binary as the "+
				"CURRENT user and report a success:\n  %s", g.Bin, SudoPrefix, g.Sudo)
		}
	}
	// And the expansion must produce a real invocation.
	if got := ExpandSudo("@SUDO@awk 'x'"); got != "sudo -n awk 'x'" {
		t.Errorf("ExpandSudo = %q", got)
	}
	// A pipe-shaped template puts it after the pipe, not at the front — the
	// front is where prepending would have put it, and that runs the wrong
	// half privileged.
	g, ok := GTFOLookup("tclsh")
	if ok && strings.HasPrefix(g.Sudo, SudoPrefix) {
		t.Error("tclsh's template is pipe-shaped and @SUDO@ is at the front; that elevates " +
			"the echo and leaves tclsh unprivileged")
	}
}

// No template may carry a literal `sudo`, because then @SUDO@ and the literal
// both appear and the finding's hint shows two.
func TestNoTemplateHardcodesSudo(t *testing.T) {
	for _, g := range GTFObins {
		for name, tmpl := range map[string]string{
			"sudo": g.Sudo, "suid": g.SUID, "cap": g.Cap,
		} {
			if strings.Contains(tmpl, "sudo ") && !strings.Contains(tmpl, SudoPrefix) {
				t.Errorf("%s's %s template hardcodes sudo: %s", g.Bin, name, tmpl)
			}
		}
	}
}
