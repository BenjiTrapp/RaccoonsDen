package main

// The coverage guard. "The tour shows all the features" is only worth saying if something
// fails when it stops being true, so this test derives the inventories from the code and the
// wiki itself:
//
//	controller/cmdhelp.go  — every documented command must appear in the manifest
//	static/graph.gohtml    — every card the manifest photographs must actually exist
//	docs/wiki/build-wiki.py — the tour's pages must be real wiki pages
//
// It reads other files' source, which is deliberate: the alternative is a second list of
// features maintained by hand, and that list would be wrong within a week.

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func repoFile(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", rel))
	if err != nil {
		t.Fatalf("cannot read %s: %v", rel, err)
	}
	return string(b)
}

func TestEveryDocumentedCommandIsInTheTour(t *testing.T) {
	help := repoFile(t, "controller/cmdhelp.go")
	re := regexp.MustCompile(`\n\t"([a-z0-9-]+)": \{\n\t\ttagline:`)
	var commands []string
	for _, m := range re.FindAllStringSubmatch(help, -1) {
		commands = append(commands, m[1])
	}
	if len(commands) < 40 {
		t.Fatalf("only found %d commands in cmdhelp.go — the parse is wrong, and a wrong "+
			"parse would make this guard pass vacuously", len(commands))
	}

	inTour := map[string]bool{}
	for _, e := range AllEntries() {
		inTour[e.ID] = true
	}
	var missing []string
	for _, c := range commands {
		if !inTour[c] {
			missing = append(missing, c)
		}
	}
	if len(missing) > 0 {
		t.Errorf("%d documented commands are missing from the tour: %s\n\nEvery command needs "+
			"an entry — either a way to demonstrate it, or KindNone with the reason it cannot "+
			"run here. A tour that silently omits a command is the thing this test exists to "+
			"prevent.", len(missing), strings.Join(missing, ", "))
	}
}

func TestNoTourEntryInventsACommandOrACard(t *testing.T) {
	help := repoFile(t, "controller/cmdhelp.go")
	page := repoFile(t, "static/graph.gohtml")

	for _, e := range AllEntries() {
		switch e.Kind {
		case KindCard:
			// The card must exist in the page, and its opener must be a real function.
			id := e.ID
			// A spawned card is not declared in the page, so its SPAWNER has to exist
			// instead — the id prefix must appear as a JS literal.
			spawned := strings.Contains(page, `'`+id+`-`) || strings.Contains(page, `"`+id+`-`)
			if spawned {
				continue
			}
			// The real rule is "the thing being photographed exists in the page", and the
			// entry's own Ready predicate names it: every element id it mentions must be
			// in graph.gohtml. That covers card ids, the panes of a multi-tab card and a
			// tab inside another card, without this guard carrying a list of naming
			// conventions that goes stale (it only knew `rr-`-prefixed panes before).
			ids := regexp.MustCompile(`getElementById\('([a-zA-Z0-9_-]+)'\)`).FindAllStringSubmatch(e.Ready, -1)
			sel := regexp.MustCompile(`querySelectorAll?\('#([a-zA-Z0-9_-]+)`).FindAllStringSubmatch(e.Ready, -1)
			var named []string
			for _, m := range append(ids, sel...) {
				named = append(named, m[1])
			}
			for _, n := range named {
				if !strings.Contains(page, `id="`+n+`"`) {
					t.Errorf("card %q waits on #%s, which is not an element in graph.gohtml — "+
						"the shot would capture an unchanged page", id, n)
				}
			}
			idKnown := strings.Contains(page, `id="`+id+`"`) ||
				strings.Contains(page, `id="`+strings.TrimSuffix(id, "-card")+`-card"`) ||
				strings.Contains(page, `id="`+strings.TrimSuffix(id, "-card")+`"`)
			if !idKnown && len(named) == 0 && id != "topology" {
				t.Errorf("the tour photographs %q, which is neither an element in "+
					"graph.gohtml nor pinned by a readiness predicate naming one", id)
			}
			for _, fn := range regexp.MustCompile(`\b([a-zA-Z][a-zA-Z0-9_]*)\(`).FindAllStringSubmatch(e.Open, -1) {
				name := fn[1]
				if name == "if" || name == "function" || name == "catch" {
					continue
				}
				if !strings.Contains(page, "function "+name+"(") &&
					!strings.Contains(page, "async function "+name+"(") &&
					!strings.Contains(page, "."+name+"(") {
					t.Errorf("card %q is opened with %s(), which graph.gohtml does not define — "+
						"the shot would capture an unchanged page", id, name)
				}
			}
			if e.Ready == "" {
				t.Errorf("card %q has no readiness predicate. Screenshots without one slipped "+
					"by a whole state once already; the file was named after a refusal and "+
					"contained the plan", id)
			}
		case KindExec:
			if e.Cmd == "" {
				continue
			}
			verb := strings.Fields(e.Cmd)[0]
			if !strings.Contains(help, "\n\t\""+verb+"\": {") {
				t.Errorf("tour entry %q runs %q, which has no cmdhelp entry — either it is not "+
					"a real command or the help is missing", e.ID, verb)
			}
		}
	}
}

func TestEveryEntryThatCannotRunSaysWhy(t *testing.T) {
	for _, e := range AllEntries() {
		if e.Kind != KindNone && e.Cmd != "" {
			continue
		}
		if e.Kind == KindCard {
			continue
		}
		if len(strings.TrimSpace(e.Reason)) < 30 {
			t.Errorf("%q has no real reason for not running: %q. \"Not supported\" tells an "+
				"operator nothing; \"needs a domain controller, the lab has none\" tells them "+
				"whether it would work on their engagement", e.ID, e.Reason)
		}
	}
}

func TestTheTourOnlyFilesEntriesUnderRealWikiPages(t *testing.T) {
	build := repoFile(t, "docs/wiki/build-wiki.py")
	// PAGES is the single ordering source for the wiki; a tour entry filed under a page that
	// does not exist would silently vanish from the built HTML.
	block := build[strings.Index(build, "PAGES = ["):]
	block = block[:strings.Index(block, "]")]
	real := map[string]bool{}
	for _, m := range regexp.MustCompile(`"([A-Za-z0-9-]+)"`).FindAllStringSubmatch(block, -1) {
		real[m[1]] = true
	}
	if len(real) < 15 {
		t.Fatalf("parsed only %d wiki pages", len(real))
	}
	for _, e := range AllEntries() {
		if !real[e.Page] {
			t.Errorf("tour entry %q is filed under %q, which is not a wiki page", e.ID, e.Page)
		}
	}
	if !real["Feature-Tour"] {
		t.Error("Feature-Tour is not in build-wiki.py's PAGES, so the generated page would " +
			"never appear in the built wiki")
	}
}

// The generated page must keep its own caveats: it is the document most likely to be read as
// a capability list.
func TestTheGeneratedPageCarriesItsLimits(t *testing.T) {
	md, err := os.ReadFile(filepath.Join("..", "..", "docs", "wiki", "Feature-Tour.md"))
	if err != nil {
		t.Skip("Feature-Tour.md has not been generated yet")
	}
	s := string(md)
	for _, want := range []string{
		"Generated, not written",
		"not demonstrable in this lab",
		"What this page is not",
		"Nothing below was evaded; it was simply not opposed",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("the generated tour does not state %q", want)
		}
	}
	// Every ⚪ entry must carry a reason line, or the page hides its gaps.
	for _, block := range strings.Split(s, "### ")[1:] {
		if !strings.Contains(block, "⚪ not here") {
			continue
		}
		if !strings.Contains(block, "**Not demonstrated here:**") {
			id := strings.SplitN(block, " ", 2)[0]
			t.Errorf("entry %s is marked not-here without a reason in the page", id)
		}
	}
}

// Page coverage. "All the features in the wiki" is only a checked claim if a wiki page cannot
// quietly have no tour entry at all — so every page must either be demonstrated or be named
// as prose, with the reason.
func TestEveryWikiPageIsEitherDemonstratedOrNamedAsProse(t *testing.T) {
	build := repoFile(t, "docs/wiki/build-wiki.py")
	block := build[strings.Index(build, "PAGES = ["):]
	block = block[:strings.Index(block, "]")]
	var pages []string
	for _, m := range regexp.MustCompile(`"([A-Za-z0-9-]+)"`).FindAllStringSubmatch(block, -1) {
		pages = append(pages, m[1])
	}

	covered := map[string]bool{}
	for _, e := range AllEntries() {
		covered[e.Page] = true
	}
	var bare []string
	for _, p := range pages {
		if p == "Feature-Tour" {
			continue // the tour does not tour itself
		}
		if !covered[p] {
			bare = append(bare, p)
		}
	}
	if len(bare) > 0 {
		t.Errorf("%d wiki pages have no tour entry at all: %s\n\nEvery page needs either "+
			"something demonstrated from it or a KindProse entry saying it documents reasoning "+
			"rather than a runnable feature. A page silently absent from the tour is how "+
			"\"covers everything\" stops being true.", len(bare), strings.Join(bare, ", "))
	}
}
