package webweapon

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"html"
	"strings"
)

// Operator-supplied brand image for the ClickFix lure.
//
// The image is embedded as a data URI so the page stays what this package promises:
// ONE self-contained file with no outbound request. That is the same reason the
// brand layouts use system font stacks instead of the originals' Google-Fonts
// @import.
//
// THREE RULES, each for a concrete reason:
//
//  1. ALWAYS rendered through <img src="data:…">, NEVER inlined as markup. An SVG
//     can carry <script>, and inline SVG executes it — in a page the operator then
//     previews in their own browser. Inside an <img> element no script in the
//     referenced document runs, in any browser, which makes an SVG upload safe
//     without having to sanitise it.
//  2. The declared type comes from SNIFFED magic bytes, not from the filename or a
//     client-supplied MIME. A ".png" that is really something else would otherwise
//     get a PNG data URI and render as nothing.
//  3. A size cap, because the base64 inflates the document by ~4/3 and a lure that
//     is megabytes of base64 is itself conspicuous.
//
// HONEST CONSEQUENCE, surfaced in the rest-gaps: an embedded image is a byte-exact
// static artifact. Every copy of that lure carries the same bytes, so it is a
// perfect content signature for the campaign — and if the operator uploads a real
// brand logo, that is their trademark decision, not something this code can take
// for them. The built-in marks stay primitive SVG shapes precisely to avoid both.

// MaxLogoBytes caps an uploaded brand image. 256 KiB is generous for a logo and
// still only ~340 KiB of base64 in the document.
const MaxLogoBytes = 256 << 10

// logoMarkup returns the markup for the page's brand mark: the operator's image
// when one was supplied, otherwise the theme's own primitive-SVG mark.
func logoMarkup(o ClickFixOptions, theme Theme) (string, error) {
	if len(o.LogoImage) == 0 {
		return markSVG(theme), nil
	}
	if len(o.LogoImage) > MaxLogoBytes {
		return "", fmt.Errorf("logo image is %d bytes, over the %d-byte cap (base64 inflates the page by ~4/3)",
			len(o.LogoImage), MaxLogoBytes)
	}
	mime, ok := sniffImage(o.LogoImage)
	if !ok {
		name := o.LogoImageName
		if name == "" {
			name = "the upload"
		}
		return "", fmt.Errorf("%s is not a recognised image (expected PNG, JPEG, GIF, WebP or SVG)",
			html.EscapeString(name))
	}
	// alt="" keeps the mark decorative: a screen-reader string is noise here, and an
	// operator-supplied alt would be one more unescaped field for no benefit.
	return fmt.Sprintf(`<img class="logo-icon" src="data:%s;base64,%s" alt="" aria-hidden="true" `+
		`style="max-height:34px;max-width:160px;width:auto;height:auto;flex-shrink:0;object-fit:contain">`,
		mime, base64.StdEncoding.EncodeToString(o.LogoImage)), nil
}

// sniffImage identifies an image from its leading bytes. Deliberately narrow: only
// the formats a browser renders in an <img> without a plugin.
func sniffImage(b []byte) (string, bool) {
	switch {
	case len(b) >= 8 && bytes.Equal(b[:8], []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a}):
		return "image/png", true
	case len(b) >= 3 && bytes.Equal(b[:3], []byte{0xff, 0xd8, 0xff}):
		return "image/jpeg", true
	case len(b) >= 6 && (bytes.Equal(b[:6], []byte("GIF87a")) || bytes.Equal(b[:6], []byte("GIF89a"))):
		return "image/gif", true
	case len(b) >= 12 && bytes.Equal(b[:4], []byte("RIFF")) && bytes.Equal(b[8:12], []byte("WEBP")):
		return "image/webp", true
	case looksLikeSVG(b):
		// Safe because of rule 1 above: it goes into an <img>, where no script in
		// the SVG document executes.
		return "image/svg+xml", true
	}
	return "", false
}

// looksLikeSVG checks the first bytes for an XML/SVG opening, tolerating a BOM,
// leading whitespace, an XML declaration and comments.
func looksLikeSVG(b []byte) bool {
	s := b
	if len(s) > 3 && s[0] == 0xef && s[1] == 0xbb && s[2] == 0xbf {
		s = s[3:] // UTF-8 BOM
	}
	head := strings.ToLower(string(s[:min(len(s), 1024)]))
	head = strings.TrimSpace(head)
	if !strings.HasPrefix(head, "<") {
		return false
	}
	return strings.Contains(head, "<svg")
}

// LogoRestGaps is the honesty surface for an uploaded brand image.
func LogoRestGaps() []string {
	return []string{
		"An uploaded brand image is embedded as a data URI, which keeps the page self-contained — but it makes the artifact byte-exact: every copy of that lure carries the same image bytes, which is a perfect content signature for the campaign. The built-in marks are primitive SVG shapes to avoid exactly that.",
		"Uploading a real brand logo is a trademark decision this tool cannot make for you. The built-in themes deliberately only approximate.",
		"The image type is taken from sniffed magic bytes, not the filename: a mislabelled file is refused rather than silently rendered as nothing.",
		"An SVG upload is embedded through <img>, never inlined as markup, so script inside it cannot run — in the victim's browser or in the operator's own preview. The trade-off is that an SVG referencing external resources will not load them (which is also what keeps the page self-contained).",
		fmt.Sprintf("Images are capped at %d KiB; base64 inflates the document by roughly 4/3, and a lure that is megabytes of base64 is conspicuous in its own right.", MaxLogoBytes>>10),
	}
}

// ThemeModes lists the colour-scheme choices for the designer.
func ThemeModes() []ObfuscationInfo {
	return []ObfuscationInfo{
		{Key: "", Label: "Native (match the brand)",
			Note: "Renders the scheme the real brand page uses — dark for Cloudflare, Akamai, GitHub and Fastly, light for Microsoft, Google and the generic/custom themes. The faithful default."},
		{Key: "light", Label: "Light", Note: "Forces the light palette regardless of the brand's native scheme."},
		{Key: "dark", Label: "Dark", Note: "Forces the dark palette regardless of the brand's native scheme."},
		{Key: "auto", Label: "Auto (follow the victim's OS)",
			Note: "Renders the native scheme and adds a prefers-color-scheme block for the other one, so the page matches whatever the victim's system is set to. The most convincing option — and the only one whose appearance you cannot fully pin down in advance."},
	}
}
