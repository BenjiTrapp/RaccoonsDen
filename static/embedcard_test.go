package static

import (
	"regexp"
	"sort"
	"strings"
	"testing"
)

// embedDefsBlock returns the text of `const EMBED_DEFS = { ... };` from the console.
func embedDefsBlock(t *testing.T, page string) string {
	t.Helper()
	i := strings.Index(page, "const EMBED_DEFS = {")
	if i < 0 {
		t.Fatal("graph.gohtml has no `const EMBED_DEFS = {`")
	}
	j := strings.Index(page[i:], "\n};")
	if j < 0 {
		t.Fatal("cannot find the end of EMBED_DEFS")
	}
	return page[i : i+j]
}

// TestEveryEmbedDefHasACardAndADockRow: an EMBED_DEFS entry that names ids the
// markup does not carry makes openEmbed() return silently (it bails when the
// card or frame is missing), and an entry with no DOCK_WINDOWS row cannot be
// minimised or restored. Neither throws, so a missing piece has to be named by
// a test. The expectation is read from EMBED_DEFS itself, never listed here.
//
// And the other direction, which is just as silent: a card with an
// .embed-frame, a dock row and a menu item but NO entry is dead markup — the
// menu item calls openEmbed('x') with no def to look up, and nothing reports
// it. So every embed card in the markup must have an entry too, and the floor
// on the number of entries is the number of those cards rather than a literal
// that has to be remembered.
func TestEveryEmbedDefHasACardAndADockRow(t *testing.T) {
	page := string(GraphHTML)
	defs := embedDefsBlock(t, page)

	entry := regexp.MustCompile(`(?m)^\s*(\w+):\s*\{\s*card:'([^']+)',\s*head:'([^']+)',\s*frame:'([^']+)',\s*veil:'([^']+)',\s*url:'([^']+)'\s*\}`)
	entries := entry.FindAllStringSubmatch(defs, -1)

	// Every embed card in the markup: an element with id="*-card" whose body
	// holds an .embed-frame iframe. That is what openEmbed drives, so it is the
	// set EMBED_DEFS has to cover.
	cardIDs := embedCardIDs(page)
	if len(cardIDs) == 0 {
		t.Fatal("no id=\"*-card\" element containing an .embed-frame was found in graph.gohtml; " +
			"this lint read nothing")
	}
	if len(entries) < len(cardIDs) {
		t.Fatalf("parsed %d EMBED_DEFS entries for %d embed card(s) in the markup (%s); either the "+
			"shape changed or an entry is missing", len(entries), len(cardIDs), strings.Join(cardIDs, ", "))
	}

	// The entry regexp needs one exact one-line shape, so an entry written with
	// another key order or split across lines would be skipped without a word.
	// Every entry has a card:'...' key, so counting those verifies the shape
	// instead of assuming it.
	if cards := strings.Count(defs, "card:'"); cards != len(entries) {
		t.Fatalf("EMBED_DEFS holds %d card:'...' keys but the entry pattern parsed %d entries; "+
			"an entry has a shape this lint cannot read, and it would go unchecked", cards, len(entries))
	}

	var problems []string
	defined := map[string]bool{}
	for _, e := range entries {
		key, card, head, frame, veil, url := e[1], e[2], e[3], e[4], e[5], e[6]
		defined[card] = true
		for _, id := range []string{card, head, frame, veil} {
			if !strings.Contains(page, `id="`+id+`"`) {
				problems = append(problems, key+": the markup has no id=\""+id+"\"")
			}
		}
		if !strings.Contains(page, `data-src="`+url) {
			problems = append(problems, key+": the frame has no data-src beginning "+url)
		}
		// EVERY frame must pass ?embedded=1. The flag is how a framed page knows
		// to hide the chrome the card already provides — its own title block,
		// its own branding. /rdpview was framed WITHOUT it until 2026-11-25
		// while the other five got it, so the card head said "RDP Viewer" and
		// the page said it again underneath, and nothing reported it because
		// nothing compared the six. The flag is only half of it: the page has to
		// honour it. That half cannot be checked from here for /rdpview, whose
		// HTML lives in pkg/rdpclient, and the guide records the browser
		// measurement instead.
		if !strings.Contains(page, `data-src="`+url+`?embedded=1"`) {
			problems = append(problems, key+`: the frame's data-src is not "`+url+
				`?embedded=1" — a framed page that is not told it is framed cannot hide the `+
				`chrome the card already draws`)
		}
		row := regexp.MustCompile(`\{\s*id:\s*'` + regexp.QuoteMeta(card) + `'[^}]*open:\s*function\s*\(\)\s*\{\s*openEmbed\('` + regexp.QuoteMeta(key) + `'\)`)
		if !row.MatchString(page) {
			problems = append(problems, key+": DOCK_WINDOWS has no row { id: '"+card+"', ... open: openEmbed('"+key+"') }")
		}
		menu := regexp.MustCompile(`class="hdr-menu-item"[^>]*onclick="[^"]*openEmbed\('` + regexp.QuoteMeta(key) + `'\)`)
		if !menu.MatchString(page) {
			problems = append(problems, key+": no menu item calls openEmbed('"+key+"')")
		}
		// wireEmbedCard is what binds the head's mousedown (drag) and the
		// .embed-resize grip. An entry with no call gets a card that opens,
		// loads and closes perfectly and CANNOT BE MOVED, while its siblings
		// can — and nothing throws, because the call is simply absent rather
		// than wrong. Measured in a real browser on 2026-11-25, before the
		// call for 'rly' was added: dragging smb-card by +120px moved it
		// dx120, topology-card dx120, rly-card dx0.
		if !strings.Contains(page, "wireEmbedCard('"+key+"')") {
			problems = append(problems, key+": nothing calls wireEmbedCard('"+key+"'), so the card "+
				"cannot be dragged or resized while every other embed card can")
		}
	}
	for _, card := range cardIDs {
		if !defined[card] {
			problems = append(problems, card+": an embed card with an .embed-frame and no EMBED_DEFS "+
				"entry — openEmbed() has nothing to look up, so the card, its dock row and its menu "+
				"item are dead and silent")
		}
	}
	sort.Strings(problems)
	for _, p := range problems {
		t.Error(p)
	}
}

// embedCardIDs returns the id of every element with an id ending in "-card"
// whose markup, up to the next such element, contains an iframe of class
// "embed-frame" — the shape openEmbed() drives. The class is matched exactly:
// `ia-card` holds two `ia-embed-frame` iframes it loads itself, and it is not
// an embed card.
func embedCardIDs(page string) []string {
	cardOpen := regexp.MustCompile(`id="([a-z0-9-]+-card)"`)
	frame := regexp.MustCompile(`class="embed-frame"`)
	locs := cardOpen.FindAllStringSubmatchIndex(page, -1)
	var out []string
	for i, loc := range locs {
		end := len(page)
		if i+1 < len(locs) {
			end = locs[i+1][0]
		}
		if frame.MatchString(page[loc[1]:end]) {
			out = append(out, page[loc[2]:loc[3]])
		}
	}
	sort.Strings(out)
	return out
}
