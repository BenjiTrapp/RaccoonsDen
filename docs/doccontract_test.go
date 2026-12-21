package docs

// THE DOCUMENTATION HAS TO DESCRIBE THE CONSOLE THAT SHIPS.
//
// docs/FEATURES.md carries a table of the Tools menu. Nothing connected the two,
// so the table drifted: it listed EIGHT entries while the menu had eighteen, in
// no groups, and it still told the reader to reach the command palette through
// "Tools ▾ → Commands" after that entry had become a header button. A reader
// following it would look for something that is not there.
//
// This is the same shape as scripts/demo_contract_test.go: a script or a
// document that drives, or describes, code nothing in the Go build checks. The
// test reads both sides and fails when they disagree, which is the only thing
// that makes a prose table maintainable.
//
// It lives in docs/ as its own package so `go test ./...` covers it without
// pulling markdown into any binary.

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
)

func readRepoFile(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile("../" + rel)
	if err != nil {
		t.Fatalf("cannot read %s: %v", rel, err)
	}
	return string(b)
}

var (
	headRe   = regexp.MustCompile(`<div class="hdr-menu-head"[^>]*>(.*?)</div>`)
	stripTag = regexp.MustCompile(`<[^>]+>`)
	entityRe = regexp.MustCompile(`&#x[0-9A-Fa-f]+;`)
)

// toolsMenu returns the Tools menu as the shipped page defines it: the section
// names in order, and the entry labels under each.
//
// Parsed by walking forward to each </button> rather than with one regex,
// because Traffic Bender's tooltip contains the literal text
// "intercept start <lib> -- <cmd>": a `[^>]*>` pattern stops inside the
// attribute and the entry silently disappears from the result. That cost a
// miscount of 17 of 18 once already.
func toolsMenu(t *testing.T) ([]string, map[string][]string) {
	t.Helper()
	page := readRepoFile(t, "static/graph.gohtml")
	i := strings.Index(page, `id="tools-menu"`)
	if i < 0 {
		t.Fatal("the console has no Tools menu")
	}
	j := strings.Index(page[i:], `id="crackcoon-btn"`)
	if j < 0 {
		t.Fatal("could not find the end of the Tools menu")
	}
	block := page[i : i+j]

	type mark struct {
		at   int
		head bool
		text string
	}
	var marks []mark
	for _, m := range headRe.FindAllStringSubmatchIndex(block, -1) {
		name := strings.TrimSpace(stripTag.ReplaceAllString(block[m[2]:m[3]], ""))
		if k := strings.Index(name, "·"); k >= 0 {
			name = strings.TrimSpace(name[:k])
		}
		marks = append(marks, mark{m[0], true, name})
	}
	const marker = `class="hdr-menu-item"`
	for off := 0; ; {
		k := strings.Index(block[off:], marker)
		if k < 0 {
			break
		}
		k += off
		end := strings.Index(block[k:], "</button>")
		if end < 0 {
			break
		}
		inner := block[k : k+end]
		label := inner
		if p := strings.LastIndex(inner, ">"); p >= 0 {
			label = inner[p+1:]
		}
		marks = append(marks, mark{k, false,
			strings.TrimSpace(entityRe.ReplaceAllString(label, ""))})
		off = k + end
	}
	sort.Slice(marks, func(a, b int) bool { return marks[a].at < marks[b].at })

	var order []string
	items := map[string][]string{}
	cur := ""
	for _, mk := range marks {
		if mk.head {
			cur = mk.text
			order = append(order, cur)
			items[cur] = nil
			continue
		}
		if cur == "" {
			t.Errorf("menu entry %q sits above every heading", mk.text)
			continue
		}
		items[cur] = append(items[cur], mk.text)
	}
	return order, items
}

// featuresToolsEntries returns the bold first-column cells of every table row
// inside the Tools section of docs/FEATURES.md.
func featuresToolsEntries(t *testing.T) []string {
	t.Helper()
	doc := readRepoFile(t, "docs/FEATURES.md")
	i := strings.Index(doc, "### Tools ▾")
	if i < 0 {
		t.Fatal("FEATURES.md has no Tools section")
	}
	// Past the heading's own line first. Slicing at i+1 and then looking for
	// the next `^#{1,3} ` found the heading itself — Go's (?m)^ matches at the
	// start of the text as well as after a newline — so the section came out
	// empty and the test reported "documents 0" for a table that was there.
	nl := strings.IndexByte(doc[i:], '\n')
	if nl < 0 {
		t.Fatal("the Tools heading is the last line of FEATURES.md")
	}
	rest := doc[i+nl+1:]
	// Up to the next heading at the same level or above.
	if j := regexp.MustCompile(`(?m)^#{1,3} `).FindStringIndex(rest); j != nil {
		rest = rest[:j[0]]
	}
	var out []string
	for _, m := range regexp.MustCompile(`(?m)^\|\s*\*\*([^*]+)\*\*\s*\|`).
		FindAllStringSubmatch(rest, -1) {
		out = append(out, strings.TrimSpace(m[1]))
	}
	return out
}

func TestFeaturesDocListsEveryToolInTheMenu(t *testing.T) {
	_, items := toolsMenu(t)
	var menu []string
	for _, labels := range items {
		menu = append(menu, labels...)
	}
	doc := featuresToolsEntries(t)

	inDoc := map[string]bool{}
	for _, d := range doc {
		inDoc[d] = true
	}
	inMenu := map[string]bool{}
	for _, m := range menu {
		inMenu[m] = true
	}

	var missing, extra []string
	for _, m := range menu {
		if !inDoc[m] {
			missing = append(missing, m)
		}
	}
	for _, d := range doc {
		if !inMenu[d] {
			extra = append(extra, d)
		}
	}
	sort.Strings(missing)
	sort.Strings(extra)

	if len(missing) > 0 {
		t.Errorf("the console has %d tools and FEATURES.md documents %d; undocumented: %v",
			len(menu), len(doc), missing)
	}
	if len(extra) > 0 {
		t.Errorf("FEATURES.md documents tools the menu does not have: %v — a reader "+
			"following it looks for something that is not there", extra)
	}
}
