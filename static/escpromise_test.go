package static

import (
	"regexp"
	"sort"
	"strings"
	"testing"
)

// escBranch returns the body of the console's single `if (e.key === 'Escape')`
// branch, delimited by counting braces from that line. Everything this file
// checks lives inside it, so the extraction is where a silent failure would
// start: a runaway count that swallowed the rest of the file would make every
// call "present" and the lint would pass on anything. Both ends are therefore
// failures with their own message rather than a best effort.
func escBranch(t *testing.T, page string) string {
	t.Helper()
	lines := strings.Split(page, "\n")
	start := -1
	for i, ln := range lines {
		if !strings.Contains(ln, "if (e.key === 'Escape')") {
			continue
		}
		if start >= 0 {
			t.Fatalf("two lines open an Escape branch (%d and %d); this lint reads the first and "+
				"would silently ignore whatever the second handles", start+1, i+1)
		}
		start = i
	}
	if start < 0 {
		t.Fatal("no `if (e.key === 'Escape')` line in graph.gohtml; this lint read nothing")
	}
	depth := 0
	for j := start; j < len(lines); j++ {
		depth += strings.Count(lines[j], "{") - strings.Count(lines[j], "}")
		if j > start && depth <= 0 {
			return strings.Join(lines[start:j+1], "\n")
		}
	}
	t.Fatal("the Escape branch never closes by brace count, so the extraction is unreliable and " +
		"this lint would match against the rest of the file")
	return ""
}

// TestEveryEscPromiseIsHonoured: a close control whose tooltip reads
// "Close (Esc)" tells the operator a key works. Thirty-three controls make that
// promise and the Escape branch is one ordered chain of `if ... return`, so a
// card added without a branch there keeps the tooltip and loses the key, and
// nothing anywhere reports it — the string is simply false.
//
// Measured on 2026-11-25, before this lint existed: 9 of 33 promises had no
// branch (smb and rly embed cards, planner, rw, lc, intel, rr, fpb-overlay and
// mir). That is the whole reason the lint exists; the two that had been noted by
// hand were the two someone happened to look at.
//
// What this cannot see, stated rather than implied: it matches call text, so it
// cannot tell whether the branch is reachable, correctly ordered among its
// siblings, or gated on focus when it should be. Those are judgements. It only
// refuses the case where the promise has no counterpart at all.
func TestEveryEscPromiseIsHonoured(t *testing.T) {
	page := string(GraphHTML)
	branch := escBranch(t, page)

	// NON-VACUITY, first way: the branch is ~165 lines of a file of tens of
	// thousands. If it came back as most of the page, a match inside it would
	// prove nothing at all.
	if len(branch) >= len(page)/10 {
		t.Fatalf("the extracted Escape branch is %d bytes of a %d-byte page — too much of the file "+
			"to be one branch, so a match inside it would prove nothing", len(branch), len(page))
	}

	// Only executable lines may satisfy a promise. A comment inside the branch
	// that happens to name a close function must not count — that is how a
	// guard starts passing on prose. Full-line comments are dropped; a trailing
	// comment after code is not, and this lint does not claim to tell those apart.
	var exec []string
	for _, ln := range strings.Split(branch, "\n") {
		if strings.HasPrefix(strings.TrimSpace(ln), "//") {
			continue
		}
		exec = append(exec, ln)
	}
	code := strings.Join(exec, "\n")
	if len(code) == 0 {
		t.Fatal("the Escape branch is nothing but comments after stripping them, which cannot be " +
			"right; the stripping is wrong")
	}

	tags := regexp.MustCompile(`<[^>]*title="Close \(Esc\)"[^>]*>`).FindAllString(page, -1)
	// NON-VACUITY, second way: no promises found means the selector is wrong,
	// not that the console is honest.
	if len(tags) == 0 {
		t.Fatal(`no element in graph.gohtml carries title="Close (Esc)"; this lint read nothing`)
	}

	onclick := regexp.MustCompile(`onclick="([^"]+)"`)
	var problems []string
	honoured := 0
	for _, tag := range tags {
		m := onclick.FindStringSubmatch(tag)
		if m == nil {
			short := tag
			if len(short) > 90 {
				short = short[:90] + "…"
			}
			problems = append(problems, "an element promises Esc and carries no onclick at all: "+short)
			continue
		}
		call := strings.TrimSuffix(strings.TrimSpace(m[1]), ";")
		if strings.Contains(code, call) {
			honoured++
			continue
		}
		problems = append(problems, call+`: its tooltip promises "Close (Esc)" and no executable line `+
			`of the Escape branch calls it, so the key does nothing`)
	}

	// NON-VACUITY, third way: if not one promise matched, the matching itself is
	// broken and the 33 errors below would be noise pointing at the wrong thing.
	if honoured == 0 {
		t.Fatalf("none of the %d promises was found in the Escape branch; the matching is broken, "+
			"not the console", len(tags))
	}

	sort.Strings(problems)
	for _, p := range problems {
		t.Error(p)
	}
	if len(problems) > 0 {
		t.Logf("%d of %d close controls promising Esc are honoured", honoured, len(tags))
	}
}
