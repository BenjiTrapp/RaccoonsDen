package webweapon

// Splitting a cloned login page into the window and the backdrop behind it.
//
// THE PROBLEM THIS SOLVES, AND WHY IT IS NOT COSMETIC. A branded identity
// provider page is a full-screen wallpaper with a ~440 px sign-in card centred
// on it. Put that whole document into the fake window and the wallpaper — built
// for 1920 px — is cropped into a 660 px frame, which looks wrong in a way a
// victim notices immediately, while the lure page behind stays an empty grey
// rectangle. Both halves of the composition are wasted.
//
// So the wallpaper goes BEHIND the window, where a full-screen image belongs,
// and the window keeps the card. That is also what the real thing looks like
// when a sign-in popup opens over a branded page.
//
// WHY STRING SURGERY RATHER THAN A DOM PARSE. golang.org/x/net/html is
// vendored and would be the tidier tool, but re-rendering a 540 KB cloned
// document through it means trusting its serialiser not to change anything that
// matters in markup this project did not write — attribute order, implied tags,
// re-escaping inside inline styles and scripts. The operation needed here is
// ONE declaration in ONE attribute, so it is done as exactly that and the rest
// of the document is passed through untouched.

import (
	"html"
	"regexp"
	"strings"
)

// bgDeclRe matches a background-image declaration inside an inline style.
//
// Deliberately NOT anchored to any provider's ids or class names. Entra calls
// its carrier #backgroundImage, Okta and Google call theirs something else, and
// a tenant with custom CSS may call it nothing at all — but all of them end up
// with a `background-image: url(…)` on an element, because that is the only way
// to put a picture behind a page.
var bgDeclRe = regexp.MustCompile(`background-image\s*:\s*url\(\s*(?:&quot;|&#34;|["'])?([^)"'\s]+?)(?:&quot;|&#34;|["'])?\s*\)\s*;?`)

// CloneSplit is a cloned login page divided for the BITB composition.
type CloneSplit struct {
	// Window is the document to show inside the fake window: the clone with its
	// page wallpaper taken out, so the card sits on the page's own neutral
	// background.
	Window string
	// Background is the wallpaper, as a CSS url() value — usually a data URI,
	// because the clone step embeds what it can. Empty when the page had none,
	// in which case Window is byte-identical to the input.
	Background string
	// BackgroundBytes is the size of the background value, which is what makes
	// a clone large. Reported so the designer can say so rather than silently
	// producing a 500 KB page.
	BackgroundBytes int
}

// SplitClonedLogin takes the page wallpaper out of a cloned login document.
//
// WHICH DECLARATION IS THE WALLPAPER. The LONGEST url() in the document, which
// is a heuristic and is the right one: a login page's other background images
// are icons, gradients and 1-px textures, and the wallpaper is the one asset
// that is hundreds of kilobytes. Once the clone step embeds assets as data
// URIs, "longest" and "largest" are the same thing, so the heuristic is reading
// the file size rather than guessing at a name.
//
// A document with no background is returned unchanged, with an empty
// Background — the caller then composes exactly as it did before, which is the
// correct behaviour for an unbranded page where there is nothing to move.
func SplitClonedLogin(doc string) CloneSplit {
	ms := bgDeclRe.FindAllStringSubmatchIndex(doc, -1)
	if len(ms) == 0 {
		return CloneSplit{Window: doc}
	}

	best := -1
	bestLen := 0
	for i, m := range ms {
		// m[2]:m[3] is the captured URL.
		if n := m[3] - m[2]; n > bestLen {
			bestLen, best = n, i
		}
	}
	// A short url() is an icon or a gradient, not a wallpaper. 512 characters is
	// comfortably above any plain URL and far below an embedded image: a data
	// URI for even a 1 KB picture is already ~1 400 characters.
	if bestLen < 512 {
		return CloneSplit{Window: doc}
	}

	m := ms[best]
	url := html.UnescapeString(doc[m[2]:m[3]])
	// Remove the whole declaration, not just its value: an empty
	// `background-image:` would leave the element with a broken rule, and some
	// pages have a colour fallback underneath that should become visible.
	window := doc[:m[0]] + doc[m[1]:]

	return CloneSplit{
		Window:          window,
		Background:      url,
		BackgroundBytes: len(url),
	}
}

// CloneHasBackground reports whether a document carries a page wallpaper worth
// moving. Used by the designer to decide whether to offer the split at all,
// without building anything.
func CloneHasBackground(doc string) bool {
	return SplitClonedLogin(doc).Background != ""
}

// lureBackgroundCSS renders the page-background rule for a lure page.
//
// `cover` and `center`, with a colour underneath: a wallpaper that fails to
// load — which is what happens when the clone step could not embed it and left
// a CDN URL — then shows the page's own background colour rather than white,
// and the composition degrades instead of breaking.
func lureBackgroundCSS(url, fallback string) string {
	if strings.TrimSpace(url) == "" {
		return ""
	}
	// The value is embedded in a CSS url("…") inside a <style> block, so the one
	// character that could end the string or the block has to go.
	safe := strings.NewReplacer(`"`, "%22", "\\", "%5C", "<", "%3C", ">", "%3E").Replace(url)
	return `
  .lp-root{background-image:url("` + safe + `");background-size:cover;
    background-position:center;background-repeat:no-repeat;background-color:` + fallback + `}`
}
