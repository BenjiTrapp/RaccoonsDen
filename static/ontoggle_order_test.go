package static

// An inline event handler on an element that is OPEN in the markup is a trap: the HTML
// parser treats a literal `open` attribute as the attribute being ADDED, which queues a
// toggle event. That event fires while the rest of the document is still being parsed, so a
// handler calling a function defined further down throws `ReferenceError` on every single
// page load.
//
// That is exactly what `<details id="planning-block" open ontoggle="…loadPlanning()">` did:
// loadPlanning() sits ~2600 lines below, so the console carried a permanent uncaught error.
// It was not functionally fatal — showPlanner() loads the section explicitly — which is
// precisely why it survived: a persistent error that breaks nothing is one nobody chases,
// and it masks the next error that does matter.

import (
	"regexp"
	"strings"
	"testing"
)

// scanTag returns the full tag starting at `<` on or before pos, parsed QUOTE-AWARE so a
// `>` inside an attribute value (an arrow function, a comparison) does not end it early.
// It returns the tag text and the index it starts at.
func scanTag(page string, pos int) (string, int) {
	start := strings.LastIndex(page[:pos], "<")
	if start < 0 {
		return "", -1
	}
	var quote byte
	for i := start; i < len(page); i++ {
		c := page[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '>':
			return page[start : i+1], start
		}
	}
	return "", -1
}

// attrSkeleton blanks out every quoted value in a tag, so a search for an attribute NAME
// cannot be fooled by the same word appearing inside a handler body — `this.open` inside an
// ontoggle is not an `open` attribute.
func attrSkeleton(tag string) string {
	var b strings.Builder
	var quote byte
	for i := 0; i < len(tag); i++ {
		c := tag[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
			b.WriteByte(' ')
		case c == '"' || c == '\'':
			quote = c
			b.WriteByte(' ')
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// attrValue returns the quoted value of attr in tag.
func attrValue(tag, attr string) (string, bool) {
	at := strings.Index(tag, attr+"=")
	if at < 0 {
		return "", false
	}
	rest := tag[at+len(attr)+1:]
	if rest == "" {
		return "", false
	}
	q := rest[0]
	if q != '"' && q != '\'' {
		return "", false
	}
	end := strings.IndexByte(rest[1:], q)
	if end < 0 {
		return "", false
	}
	return rest[1 : 1+end], true
}

var (
	openAttrRe    = regexp.MustCompile(`\bopen\b`)
	handlerCallRe = regexp.MustCompile(`([A-Za-z_$][\w$]*)\s*\(`)
	// Reserved words that look like a call in a handler body.
	notAFunction = map[string]bool{
		"if": true, "for": true, "while": true, "switch": true,
		"return": true, "typeof": true, "catch": true, "function": true,
	}
)

func TestNoOpenElementCallsALaterFunctionOnToggle(t *testing.T) {
	pages := map[string][]byte{
		"graph.gohtml":       GraphHTML,
		"filebrowser.gohtml": FileBrowserHTML,
		"smbbrowser.gohtml":  SmbBrowserHTML,
		"topology.gohtml":    TopologyHTML,
		"evasion.gohtml":     EvasionHTML,
	}
	checked := 0
	for name, raw := range pages {
		page := string(raw)
		for off := 0; ; {
			i := strings.Index(page[off:], "ontoggle=")
			if i < 0 {
				break
			}
			i += off
			tag, start := scanTag(page, i)
			if tag == "" {
				off = i + 1
				continue
			}
			off = start + len(tag)

			// Only elements that are open IN THE MARKUP are affected; one opened later
			// by script toggles after the whole document has been parsed.
			if !openAttrRe.MatchString(attrSkeleton(tag)) {
				continue
			}
			body, ok := attrValue(tag, "ontoggle")
			if !ok {
				continue
			}
			checked++
			for _, m := range handlerCallRe.FindAllStringSubmatch(body, -1) {
				fn := m[1]
				if notAFunction[fn] {
					continue
				}
				def := regexp.MustCompile(`(?m)^\s*(?:async\s+)?function\s+` + regexp.QuoteMeta(fn) + `\s*\(`)
				at := def.FindStringIndex(page)
				if at == nil {
					// Not a top-level function declaration (a method, a built-in).
					continue
				}
				if at[0] > start {
					t.Errorf("%s: an element that is `open` in the markup calls %s() on toggle, but "+
						"%s() is only defined %d bytes later — the parser-queued toggle event fires "+
						"first and throws ReferenceError on every page load. Drop the `open` attribute "+
						"and let the code that reveals the element set .open instead.\n  tag: %s",
						name, fn, fn, at[0]-start, strings.TrimSpace(tag))
				}
			}
		}
	}
	t.Logf("checked %d markup-open elements with an ontoggle handler", checked)
}

// The specific element, pinned: `planning-block` must stay closed in the markup, and its
// loader must stay reachable the way showPlanner() reaches it.
func TestPlanningBlockIsNotOpenInMarkup(t *testing.T) {
	page := string(GraphHTML)
	at := strings.Index(page, `id="planning-block"`)
	if at < 0 {
		t.Fatal("planning-block is gone")
	}
	tag, _ := scanTag(page, at)
	if tag == "" {
		t.Fatal("could not parse the planning-block tag")
	}
	if openAttrRe.MatchString(attrSkeleton(tag)) {
		t.Errorf("planning-block is `open` in the markup again: %s", strings.TrimSpace(tag))
	}
	if !strings.Contains(tag, "loadPlanning()") {
		t.Error("planning-block lost its ontoggle loader; expanding it would show an empty body")
	}
	// showPlanner() is what actually reveals the block (its parent is collapsed), and it
	// must keep loading an already-open section explicitly — the ontoggle does not refire.
	if sp := extractJSFunc(t, page, "showPlanner"); !strings.Contains(sp, "loadPlanning()") {
		t.Error("showPlanner no longer loads planning-block explicitly; the panel can come up empty")
	}
}
