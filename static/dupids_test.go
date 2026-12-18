package static

// No page may declare the same element id twice.
//
// WHY THIS IS WORTH A TEST. getElementById returns the FIRST match, so a
// duplicate id does not fail — it silently redirects every read and write to
// somebody else's element. Measured while adding the shellcode section to the
// Evasion Builder: it used id="sc-format", which the Delivery section's
// shellcode-wrap controls already owned. The new dropdown stayed empty while
// eight entries were appended to the EXISTING one, corrupting a working
// feature. Nothing threw, nothing logged, and the new section's other controls
// all worked — which is what made it look finished.
//
// HTML ids are also a shared namespace across a whole page, so a prefix is the
// only protection, and a prefix is only protection if somebody checks.

import (
	"regexp"
	"sort"
	"strings"
	"testing"
)

var idAttrRe = regexp.MustCompile(`\sid="([a-zA-Z][a-zA-Z0-9_.:-]*)"`)

func TestNoPageDeclaresTheSameIdTwice(t *testing.T) {
	for _, page := range []struct {
		name string
		body []byte
	}{
		{"graph.gohtml", GraphHTML},
		{"evasion.gohtml", EvasionHTML},
		{"rly.gohtml", RlyHTML},
	} {
		if len(page.body) == 0 {
			t.Errorf("%s is empty — the embed is not wired", page.name)
			continue
		}
		count := map[string]int{}
		for _, m := range idAttrRe.FindAllStringSubmatch(string(page.body), -1) {
			count[m[1]]++
		}
		if len(count) < 20 {
			t.Errorf("%s: only %d ids found; the regexp is not matching the markup",
				page.name, len(count))
			continue
		}
		var dups []string
		for id, n := range count {
			if n > 1 && !mutuallyExclusiveBranches(string(page.body), id) {
				dups = append(dups, id)
			}
		}
		sort.Strings(dups)
		if len(dups) > 0 {
			t.Errorf("%s declares %d duplicate id(s): %s\n"+
				"getElementById returns the FIRST match, so every read and write for these "+
				"goes to whichever element the parser saw first — silently.",
				page.name, len(dups), strings.Join(dups, ", "))
		}
	}
}

// mutuallyExclusiveBranches allows the one shape where two source occurrences of
// an id are never two DOM elements: the arms of a JavaScript ternary that emits
// either an <img> or a placeholder <div>.
//
//	tpEditImage
//	    ? '<img id="te-logo-img" src="…">'
//	    : '<div class="tb-ph" id="te-logo-img">🎭</div>'
//
// NARROW ON PURPOSE. This is not an allow-list of ids — it is a check that both
// occurrences sit on lines beginning with a ternary arm (`?` or `:`), which is
// something a genuine duplicate in markup cannot look like. A third occurrence,
// or one of the two moving into real markup, fails again.
func mutuallyExclusiveBranches(page, id string) bool {
	needle := `id="` + id + `"`
	var arms int
	for _, line := range strings.Split(page, "\n") {
		if !strings.Contains(line, needle) {
			continue
		}
		s := strings.TrimSpace(line)
		if strings.HasPrefix(s, "? ") || strings.HasPrefix(s, ": ") {
			arms++
			continue
		}
		return false // an occurrence that is not a ternary arm
	}
	return arms == 2
}
