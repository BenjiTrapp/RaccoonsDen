package webweapon

// The lure page: the landing page a BITB window is drawn on top of.
//
// WHY A BLOCK MODEL AND NOT A RICH-TEXT EDITOR. A real contenteditable WYSIWYG would
// need the designer to reach into the preview's DOM — and the preview iframe is
// sandboxed WITHOUT allow-same-origin precisely so it cannot be reached into. Widening
// that sandbox to get a nicer editor would trade a security property for a convenience,
// in a tool whose preview renders attack pages in the operator's own browser.
//
// So the page is a LIST OF TYPED BLOCKS instead. The operator picks a preset, clicks a
// block in the preview, edits its fields, and the server re-renders. That gives the
// thing WYSIWYG is actually for — see it as you change it, direct selection on the
// canvas — while the markup stays generated from a model that:
//
//   - ESCAPES every operator string, so a stray `<` is text and not markup. The raw
//     HTML escape hatch is still there (KindRawHTML) but it is explicit, named and
//     documented as unescaped, rather than being the only option,
//   - is a stable, diffable, reproducible description of the page, so two builds of the
//     same campaign are byte-identical, and
//   - carries no third-party request: images are embedded as data URIs by the same
//     sniffed-magic-bytes path as the ClickFix logo and the BITB favicon.
//
// HONEST LIMIT, in the rest-gaps: a block model cannot express an arbitrary cloned
// page. If the engagement needs a pixel copy of a customer's real intranet, clone it
// and paste it into the raw block — the presets here are deliberately BRAND-FREE
// generic shapes, for the same two reasons the ClickFix marks are primitive SVG: a
// built-in Microsoft landing page would be a trademark decision this tool cannot make
// for the operator, and a byte-identical one would be a perfect campaign signature.

import (
	"fmt"
	"html"
	"strings"
)

// LureBlockKind is a block type.
type LureBlockKind string

const (
	KindLogo     LureBlockKind = "logo"     // an uploaded image, or a neutral placeholder tile
	KindHeading  LureBlockKind = "heading"  // h1/h2/h3 by Size
	KindText     LureBlockKind = "text"     // a paragraph
	KindButton   LureBlockKind = "button"   // the call to action; Action="open" opens the BITB window
	KindNotice   LureBlockKind = "notice"   // a tinted info/warning strip
	KindFileList LureBlockKind = "filelist" // "shared with you" file rows — the most common BITB pretext
	KindImage    LureBlockKind = "image"    // a full-width uploaded image
	KindDivider  LureBlockKind = "divider"
	KindSpacer   LureBlockKind = "spacer"
	KindFooter   LureBlockKind = "footer" // small muted text; Variant="bar" = full-width chrome bar
	KindNav      LureBlockKind = "nav"    // header bar: brand + links + trailing text
	KindFields   LureBlockKind = "fields" // INERT form inputs — decoration, see lure_styles.go
	KindSocial   LureBlockKind = "social" // a row of circular social buttons
	// KindLinks is a row of inline links ("Forgot username or password?"). Every real
	// login page has one and the model had no way to express it, so the SAP Ariba page
	// could not be reproduced without faking it out of paragraph text.
	KindLinks LureBlockKind = "links"
	// KindBreak is a section boundary, not content. What it separates depends on the
	// layout — "gate": the visible-but-unreachable content from the modal that gates it;
	// "split": the left panel from the right one. In "card"/"page" it renders nothing.
	// One marker rather than two block kinds, because it is one idea: everything before
	// it is the backdrop, everything after it is the thing the victim must act on.
	KindBreak LureBlockKind = "break"
	// KindRawHTML is the escape hatch: inlined VERBATIM, unescaped, scripts and all.
	// It exists because a block model cannot express a cloned page, and it is named so
	// nobody reaches for it by accident.
	KindRawHTML LureBlockKind = "raw"
)

// LureBlock is one element of the lure page. Unused fields are ignored per kind, which
// keeps the JSON the designer posts flat and the UI a single form.
type LureBlock struct {
	Kind LureBlockKind `json:"kind"`
	Text string        `json:"text"` // heading/text/button/notice/footer/raw body
	Sub  string        `json:"sub"`  // secondary line (filelist meta, button hint)
	// Items are the filelist rows, as "name|meta" or just "name".
	Items []string `json:"items"`
	// Size is sm|md|lg: heading level, logo/image width, spacer height.
	Size string `json:"size"`
	// Variant tints a notice (info|warn) and styles a button (primary|secondary|link).
	Variant string `json:"variant"`
	// Align is left|center.
	Align string `json:"align"`
	// Action on a button: "open" draws the BITB window, "" is inert.
	Action string `json:"action"`
	// Image is an uploaded picture for logo/image blocks, embedded as a data URI.
	Image     []byte `json:"-"`
	ImageB64  string `json:"imageB64"`
	ImageName string `json:"imageName"`
}

// LurePage is the whole landing page.
type LurePage struct {
	Preset string `json:"preset"`
	// Style is the visual skin (see lure_styles.go): "neutral" or one of the ports from
	// the two BITB repos. Empty means neutral.
	Style string `json:"style"`
	// Layout: "card" centres a card on a tinted page (the usual pretext shape),
	// "page" is full-width content, "split" puts a tinted panel beside the card.
	Layout string `json:"layout"`
	// Palette. Empty values fall back to a neutral scheme that is intentionally bland:
	// a lure page should look like corporate boilerplate, not like a design exercise.
	Bg      string `json:"bg"`
	Surface string `json:"surface"`
	Text    string `json:"text"`
	Muted   string `json:"muted"`
	Accent  string `json:"accent"`
	Border  string `json:"border"`
	Font    string `json:"font"`
	// Background is a full-page wallpaper, as a CSS url() value — normally a data
	// URI lifted out of a cloned login page by SplitClonedLogin. It sits UNDER
	// everything, because that is the one place a 1920 px image composes: the
	// alternative is cropping it into a 660 px fake window, which is what the
	// Login Clone handoff did before and is the thing a victim notices first.
	Background string `json:"background"`
	// Dark renders the neutral palette dark. Explicit rather than following the
	// victim's OS: the page sits behind a window whose scheme the operator already
	// chose, and two independent auto-schemes would fight each other.
	Dark bool `json:"dark"`
	// Live turns the fields block into REAL, typeable inputs inside a form, and makes the
	// call-to-action submit it instead of opening a BITB window.
	//
	// Off by default and deliberately so: on a lure page the fields are decoration,
	// because the capture happens in the fake window — a form that looked like it posted
	// and silently dropped the input would be a trap for the operator, not the target.
	// Live is only correct where something is actually harvesting what is typed, which
	// today means the browser-hook `overlay` module.
	Live   bool        `json:"live,omitempty"`
	Blocks []LureBlock `json:"blocks"`
}

// LureBlockKinds describes the block types for the designer.
func LureBlockKinds() []ObfuscationInfo {
	return []ObfuscationInfo{
		{Key: string(KindLogo), Label: "Logo", Note: "An uploaded image, or a neutral placeholder tile when none is given. A real brand logo is a trademark decision and a byte-identical static signature — the placeholder exists so the default build is neither."},
		{Key: string(KindHeading), Label: "Heading", Note: "Size sm/md/lg maps to h3/h2/h1."},
		{Key: string(KindText), Label: "Paragraph", Note: "Plain text, escaped. Line breaks are kept."},
		{Key: string(KindButton), Label: "Button", Note: "Set Action=open and this is what draws the fake browser window. The FIRST open-button on the page gets the trigger id; the rest are wired too, so a page can offer several ways in."},
		{Key: string(KindNotice), Label: "Notice strip", Note: "A tinted info or warning line. The standard urgency device — and the one element a trained user is most likely to recognise as a pretext."},
		{Key: string(KindFileList), Label: "File list", Note: "\"Shared with you\" rows, one per line as name|meta. The most common BITB pretext: a document that needs a sign-in to open."},
		{Key: string(KindImage), Label: "Image", Note: "A full-width uploaded image, embedded as a data URI so the page stays self-contained. It also makes the artifact byte-exact — a perfect content signature for the campaign."},
		{Key: string(KindDivider), Label: "Divider", Note: "A hairline rule."},
		{Key: string(KindSpacer), Label: "Spacer", Note: "Vertical space; sm/md/lg."},
		{Key: string(KindFooter), Label: "Footer text", Note: "Small muted text at the end."},
		{Key: string(KindNav), Label: "Header bar", Note: "Brand, links and a trailing line. Rendered as page chrome ABOVE the layout's container whatever position it holds in the list. The links are href=\"#\" — a nav that navigates would take the victim off the lure, which has exactly one destination."},
		{Key: string(KindFields), Label: "Form fields (inert)", Note: "Fake inputs, one placeholder per line. INERT by construction: no form, no name attributes, no handler — the credential capture happens in the fake window. A form that looked like it posted and silently dropped the input would be a trap for the operator, not the target."},
		{Key: string(KindLinks), Label: "Link row", Note: "Inline links — \"Forgot username or password?\", \"Register now or learn more\". One label per line, Sub is the separator word, Text is optional leading prose. The links are href=\"#\": a lure page has exactly one destination."},
		{Key: string(KindSocial), Label: "Social buttons", Note: "A row of three circular buttons with generic mark shapes — not the real logotypes, and without upstream's remixicon CDN load."},
		{Key: string(KindBreak), Label: "Section break", Note: "A boundary, not content. In the GATE layout everything before it is the visible-but-unreachable backdrop and everything after it is the modal that gates it; in SPLIT it divides the left panel from the right. Ignored in card/page."},
		{Key: string(KindRawHTML), Label: "Raw HTML (unescaped)", Note: "Inlined VERBATIM — scripts included — and it runs in the lure's own origin. The escape hatch for a cloned page that a block model cannot express. Nothing in it is validated or escaped, which is the point and the risk."},
	}
}

// LurePresets lists the ready-made pages.
func LurePresets() []ObfuscationInfo {
	return []ObfuscationInfo{
		{Key: "doc-portal", Label: "Shared document portal", Note: "A document shared with the organisation that needs a sign-in to open. The default, and the pretext BITB was built for."},
		{Key: "file-share", Label: "File share — download blocked", Note: "A file list where the download needs re-authentication."},
		{Key: "meeting", Label: "Meeting invitation", Note: "A calendar invite whose join link asks for a sign-in."},
		{Key: "session-expired", Label: "Session expired", Note: "A VPN/portal notice that the session timed out. Short, urgent, and the most over-used of the set — expect trained users to be suspicious."},
		{Key: "invoice", Label: "Invoice ready", Note: "A finance pretext with an amount and a reference number."},
		{Key: "hr-review", Label: "HR action required", Note: "A benefits/review deadline. Authority plus a date."},
		{Key: "training-gate", Label: "Gated training page (frameless-bitb)", Note: "frameless-bitb's own landing page, reproduced as blocks: dark nav bar, a training panel the victim can SEE and cannot use (pointer-events:none, upstream's trick), a 70%-black veil and the modal holding the only way forward. The strongest of the set, because the pretext is visible proof that something real is behind the login."},
		{Key: "corp-dark", Label: "Corporate dark (frameless-bitb home)", Note: "The base-domain homepage skin from frameless-bitb: #212333 page, green pill buttons."},
		{Key: "split-signin", Label: "Split sign-up card (BITB-framwork)", Note: "BITB-framwork's split card: teal panel beside a sign-up form. The fields are INERT decoration — the capture happens in the fake window."},
		{Key: "vpn-portal", Label: "VPN / SSO gateway", Note: "The shape every SSL-VPN and SSO gateway has: vendor bar, terse heading, two fields, a terms line. Ships with the FortiGate skin; switch the style for Citrix, GlobalProtect, Ivanti, Cisco, AD FS or Keycloak. Remember to point the address bar at the CUSTOMER's host — a vendor example URL contradicts the pretext."},
		{Key: "captive-portal", Label: "Guest Wi-Fi captive portal", Note: "Ships with the Aruba ClearPass skin. The one pretext where being asked to sign in on a page you did not navigate to is completely normal, which is what makes it strong — and the one where a password manager's silence is least suspicious."},
		{Key: "supplier-login", Label: "SAP Ariba — supplier login", Note: "Reproduces the SAP Business Network supplier login: shell bar, a LEFT-ALIGNED white column rather than a centred card, a light-weight grey heading, tall square fields, the forgot-credentials link row and the \"new here?\" registration block. A supplier portal is a strong pretext because the recipient is an outside company with a standing reason to log in — and because they are far less likely to have the target's own security training."},
		{Key: "idp-signin", Label: "Identity provider — two-step sign-in", Note: "The shape every " +
			"major IdP uses now: the account field and a Next button, then the password on a SECOND " +
			"screen with the account name shown above it. A one-page username+password form is the " +
			"most visible tell left in a Microsoft or Google lure, because the real thing has not " +
			"looked like that for years. Brand-free — combine it with a brand skin. Use it when " +
			"there is no clone to put in the window, or as a standalone credential page."},
		{Key: "blank", Label: "Blank (one button)", Note: "An empty page with a single open-button, for building from scratch."},
	}
}

// LureRestGaps is the honesty surface for the lure page.
func LureRestGaps() []string {
	return []string{
		"The PRESETS are brand-free generic shapes — convincing as corporate boilerplate, and not a copy of your target's real intranet; if the engagement needs that, clone the page and paste it into a raw block. The BRAND SKINS are a separate choice: they approximate a named product's login page from its public colour and type conventions plus our own primitive-SVG marks. No trademarked logo path data and no brand font are embedded, but impersonating a brand is a trademark and authorisation decision that belongs to your rules of engagement, not to this generator.",
		"A brand skin only gets you the LOOK. Uploading the real logo closes the last visual gap and is exactly where the cost lands: a byte-identical brand asset is a trivial static IOC, so every copy of that campaign carries the same bytes. The built-in marks are approximations precisely so the default build is not that.",
		"A brand skin names the brand's font in the CSS stack (that is how a lookalike is built) but never loads it. On a machine without that font installed the page falls back to a system face and reads subtly wrong — which is one of the few cheap tells left on an otherwise good lure.",
		"Every preset is a known pattern. \"Session expired\", \"a document was shared with you\" and \"invoice ready\" are in every awareness-training deck, so a trained recipient may recognise the shape before they ever look at the window. The pretext is the weakest link here, not the window.",
		"The raw-HTML block is inlined VERBATIM and unescaped, scripts included, running in the lure's own origin. That is what makes a cloned page possible and it means nothing in it is checked — including whether it phones home, which would undo the self-contained property the rest of the builder maintains.",
		"An uploaded image is embedded as a data URI: the page stays self-contained, but the artifact becomes byte-exact, so every copy of the campaign carries the same bytes as a content signature.",
		"The block model cannot express arbitrary layout. Two columns, tables, sticky headers and responsive breakpoints are not in it; the three layouts (card, page, split) are what it does.",
		"A lure page is only half the delivery. Getting the link in front of the victim — mail, Teams, a QR code, a compromised internal sender — is a separate problem this builder does not touch.",
	}
}

// ── rendering ────────────────────────────────────────────────────────────────

// lurePalette resolves the page colours, defaulting to a bland neutral scheme.
func (p LurePage) palette() map[string]string {
	light := map[string]string{
		"bg": "#eef0f3", "surface": "#ffffff", "text": "#1f2328",
		"muted": "#5b6570", "accent": "#2f6feb", "border": "#d8dde3",
	}
	dark := map[string]string{
		"bg": "#15181d", "surface": "#1d2127", "text": "#e6e9ee",
		"muted": "#9aa3af", "accent": "#4a86f7", "border": "#2b3138",
	}
	st := LureStyleFor(p.Style)
	out := light
	if p.Dark && !st.IgnoresDark {
		out = dark
	}
	// A ported skin brings its own palette, which replaces the neutral base entirely:
	// half an Etech page in neutral grey is not a faithful reproduction of anything.
	if len(st.Pal) > 0 {
		out = map[string]string{}
		for k, v := range st.Pal {
			out[k] = v
		}
	}
	for k, v := range map[string]string{
		"bg": p.Bg, "surface": p.Surface, "text": p.Text,
		"muted": p.Muted, "accent": p.Accent, "border": p.Border,
	} {
		if strings.TrimSpace(v) != "" {
			out[k] = v
		}
	}
	return out
}

// RenderLure builds the landing-page HTML.
//
// designer adds the per-block selection hooks the preview uses for click-to-select.
// They exist ONLY in a preview build: a delivered lure must not carry data attributes
// that describe its own editor, and must not postMessage anything to anyone.
func RenderLure(p LurePage, designer bool) (string, error) {
	pal := p.palette()
	st := LureStyleFor(p.Style)
	font := firstNonEmpty(p.Font, st.Font)

	// Chrome (a nav bar, a footer bar) is page furniture: it belongs outside whichever
	// container the layout wraps the content in, whatever position it holds in the list.
	// Everything else is content, split at the first break marker.
	var chromeTop, chromeBottom, before, after strings.Builder
	triggerUsed := false
	seenBreak := false
	// Needed INSIDE the loop, not just after it: the steps layout wraps both
	// steps in one form, so the fields blocks must not each emit their own.
	layout := normLower(p.Layout)
	for i, b := range p.Blocks {
		kind := LureBlockKind(normLower(string(b.Kind)))
		if kind == KindBreak {
			seenBreak = true
			continue
		}
		h, usedTrigger, err := renderBlock(b, pal, st.Mark, i, designer, triggerUsed, p.Live, layout == "steps")
		if err != nil {
			return "", fmt.Errorf("block %d (%s): %w", i+1, b.Kind, err)
		}
		if usedTrigger {
			triggerUsed = true
		}
		switch {
		case kind == KindNav:
			chromeTop.WriteString(h)
		case kind == KindFooter && normLower(b.Variant) == "bar":
			chromeBottom.WriteString(h)
		case seenBreak:
			after.WriteString(h)
		default:
			before.WriteString(h)
		}
	}

	// Without a break marker everything is content, so it goes where a reader expects:
	// the card, the panel, the gate. Treating "no marker" as "all backdrop" would render
	// a gate page whose modal is empty.
	lead, rest := before.String(), after.String()
	if !seenBreak {
		lead, rest = "", before.String()
	}

	var shell string
	switch layout {
	case "page":
		shell = `<div class="lp-page">` + lead + rest + `</div>`
	case "split":
		shell = `<div class="lp-split"><div class="lp-splitcard">` +
			`<div class="lp-aside"><div>` + lead + `</div></div>` +
			`<div class="lp-main">` + rest + `</div></div></div>`
	case "gate":
		// frameless-bitb's device: content the victim can see and cannot touch, under a
		// dark veil, with a modal holding the only way forward.
		shell = `<div class="lp-gatewrap"><div class="lp-gated">` + lead + `</div>` +
			`<div class="lp-gateveil"></div><div class="lp-gatecard">` + rest + `</div></div>`
	case "steps":
		// THE TWO-STEP SIGN-IN, which is what every major IdP does now: the
		// account field and a Next button, then the password on its own screen.
		// A one-page username+password form is the single most visible tell left
		// in a Microsoft or Google lure, because the real thing has not looked
		// like that for years.
		//
		// It needs no new vocabulary: the first break already divides the blocks
		// into lead and rest, exactly as the gate and split layouts use it. Here
		// lead is step one and rest is step two, and step two starts hidden.
		inner := `<div class="lp-step" data-lp-step="1">` + lead + `</div>` +
			`<div class="lp-step" data-lp-step="2" hidden>` +
			`<button type="button" class="lp-back" data-lp-back>&#x2190;</button>` +
			`<div class="lp-acct" data-lp-acct></div>` + rest + `</div>`
		if p.Live {
			// The single form both steps live in. Step two's submit therefore
			// carries the account name from step one as well, which is what any
			// consumer of this page needs and what two separate forms could not
			// give it.
			inner = `<form id="` + liveFormID + `" class="lp-stepform" novalidate>` + inner + `</form>`
		}
		shell = `<div class="lp-wrap"><div class="lp-card">` + inner + `</div></div>` + lureStepsJS
	default: // card
		shell = `<div class="lp-wrap"><div class="lp-card">` + lead + rest + `</div></div>`
	}
	shell = chromeTop.String() + shell + chromeBottom.String()

	css := `
  .lp-root{--accent:` + pal["accent"] + `;--text:` + pal["text"] + `;--sub:` + pal["muted"] + `;
    min-height:100vh;display:flex;flex-direction:column;background:` + pal["bg"] + `;color:` + pal["text"] + `;font-family:` + font + `;
    font-size:15px;line-height:1.6;-webkit-font-smoothing:antialiased}
  .lp-wrap{display:flex;align-items:center;justify-content:center;padding:24px}` + lureBackgroundCSS(p.Background, pal["bg"]) + `
  .lp-card{width:100%;max-width:440px;background:` + pal["surface"] + `;border:1px solid ` + pal["border"] + `;
    border-radius:10px;padding:32px;box-shadow:0 1px 3px rgba(0,0,0,.07)}
  .lp-page{max-width:760px;margin:0 auto;padding:48px 24px;width:100%}
  .lp-wrap,.lp-page,.lp-split,.lp-gatewrap{flex:1 1 auto}
  .lp-split{display:flex}
  .lp-aside{flex:1 1 42%;background:` + pal["accent"] + `;opacity:.12}
  .lp-main{flex:1 1 58%;display:flex;align-items:center;justify-content:center;padding:24px}
  .lp-h1{font-size:24px;font-weight:600;line-height:1.3;margin:0 0 10px}
  .lp-h2{font-size:19px;font-weight:600;line-height:1.35;margin:0 0 8px}
  .lp-h3{font-size:16px;font-weight:600;margin:0 0 6px}
  .lp-p{margin:0 0 16px;color:` + pal["muted"] + `;white-space:pre-line}
  .lp-foot{margin:20px 0 0;font-size:12px;color:` + pal["muted"] + `}
  .lp-btn{display:block;width:100%;padding:11px 16px;border:0;border-radius:6px;background:` + pal["accent"] + `;
    color:#fff;font:600 14px inherit;cursor:pointer;margin:0 0 10px;text-align:center;text-decoration:none}
  .lp-btn.sec{background:transparent;color:` + pal["accent"] + `;border:1px solid ` + pal["border"] + `}
  .lp-btn.link{background:transparent;color:` + pal["accent"] + `;border:0;text-decoration:underline;width:auto;padding:2px 0}
  .lp-btn-hint{margin:-4px 0 14px;font-size:12px;color:` + pal["muted"] + `;text-align:center}
  .lp-note{display:flex;gap:9px;padding:10px 12px;border-radius:6px;margin:0 0 16px;font-size:13px;
    background:rgba(47,111,235,.09);border:1px solid rgba(47,111,235,.25)}
  .lp-note.warn{background:rgba(214,129,22,.11);border-color:rgba(214,129,22,.3)}
  .lp-note .lp-dot{flex:0 0 auto;width:7px;height:7px;border-radius:7px;margin-top:6px;background:` + pal["accent"] + `}
  .lp-note.warn .lp-dot{background:#d68116}
  .lp-files{border:1px solid ` + pal["border"] + `;border-radius:8px;margin:0 0 16px;overflow:hidden}
  .lp-file{display:flex;align-items:center;gap:10px;padding:10px 12px;font-size:13px;
    border-top:1px solid ` + pal["border"] + `}
  .lp-file:first-child{border-top:0}
  .lp-file .lp-ic{flex:0 0 auto;width:26px;height:26px;border-radius:4px;background:` + pal["bg"] + `;
    border:1px solid ` + pal["border"] + `}
  .lp-file .lp-meta{margin-left:auto;color:` + pal["muted"] + `;font-size:12px;white-space:nowrap}
  .lp-step[hidden]{display:none}
  .lp-acct{margin:0 0 14px;font-size:14px;color:` + pal["text"] + `}
  .lp-back{background:transparent;border:0;color:` + pal["muted"] + `;font:inherit;font-size:18px;
    cursor:pointer;padding:0 0 6px;margin:0;line-height:1}
  .lp-logo{display:block;margin:0 0 18px}
  .lp-logo.ctr{margin-left:auto;margin-right:auto}
  .lp-tile{width:40px;height:40px;border-radius:9px;background:` + pal["border"] + `}
  .lp-img{display:block;width:100%;height:auto;border-radius:8px;margin:0 0 16px}
  .lp-fields{display:flex;flex-direction:column;gap:10px;margin:18px 0}
  .lp-fields input{width:100%;height:40px;border:1px solid ` + pal["border"] + `;background:` + pal["surface"] + `;
    padding:10px;border-radius:6px;font:inherit;font-size:13px;color:` + pal["text"] + `;box-sizing:border-box}
  .lp-fields input::placeholder{color:` + pal["muted"] + `}
  .lp-nav .lp-brand{display:flex;align-items:center;gap:9px}
  .lp-navmark{display:flex;align-items:center;line-height:0}
  .lp-navmark svg{max-height:22px;width:auto}
  .lp-links{margin:0 0 14px;font-size:13px}
  .lp-links a{color:` + pal["accent"] + `;text-decoration:none}
  .lp-links a:hover{text-decoration:underline}
  .lp-social{display:flex;gap:12px;margin:14px 0}
  .lp-social span{width:35px;height:35px;border-radius:100%;background:` + pal["bg"] + `;
    border:1px solid ` + pal["border"] + `;display:flex;align-items:center;justify-content:center;
    color:` + pal["text"] + `}
  .lp-hr{border:0;border-top:1px solid ` + pal["border"] + `;margin:18px 0}
  .lp-ctr{text-align:center}
`
	css += st.Extra
	if designer {
		// Selection outline, preview only. A delivered lure carries none of this.
		css += `
  [data-lp]{position:relative;outline:1px dashed transparent;outline-offset:3px;transition:outline-color .12s}
  [data-lp]:hover{outline-color:rgba(127,127,127,.45);cursor:pointer}
  [data-lp].lp-sel{outline:2px solid #2f6feb;outline-offset:3px}
`
	}
	return `<div class="lp-root"><style>` + css + `</style>` + shell + `</div>`, nil
}

// lureStepsJS advances a two-step sign-in page.
//
// WHY THIS IS A SCRIPT AND NOT CSS. :target or a hidden radio can switch two
// panels without JavaScript, and that would be the cleaner trick — but neither
// can carry the ACCOUNT NAME to the second screen, and every real two-step
// sign-in shows it there. A password screen that has forgotten who is signing
// in is the tell the two-step layout exists to remove.
//
// WHAT IT DELIBERATELY DOES NOT DO. It does not validate, does not look at what
// was typed, and does not submit anything: step one's button advances and step
// two's button is a normal submit handled by whatever consumes the page. A
// layout that silently dropped the input would be a trap for the operator
// rather than for the target — the same reasoning that keeps the non-live
// fields inert.
const lureStepsJS = `
<script>
(function(){
  var root=document.currentScript?document.currentScript.parentNode:document;
  var s1=root.querySelector('[data-lp-step="1"]'), s2=root.querySelector('[data-lp-step="2"]');
  if(!s1||!s2){return;}
  function acct(){
    var el=s1.querySelector('input[name="username"]')||s1.querySelector('input:not([type=hidden])');
    return el?String(el.value||'').trim():'';
  }
  function go(n){
    s1.hidden=(n!==1); s2.hidden=(n!==2);
    if(n===2){
      var a=s2.querySelector('[data-lp-acct]');
      if(a){a.textContent=acct();}
      var p=s2.querySelector('input[type=password]')||s2.querySelector('input');
      if(p){try{p.focus();}catch(e){}}
    }
  }
  // Step one's call to action. A submit button inside the shared form would
  // post the page, so it is neutralised here rather than being rendered as a
  // different element: the block model has one button kind and the preset
  // should not need a special one.
  s1.addEventListener('click',function(e){
    var b=e.target.closest('button,a.lp-btn');
    if(!b||b.hasAttribute('data-lp-back')){return;}
    e.preventDefault(); go(2);
  });
  // Enter in the account field means "next", not "sign in".
  s1.addEventListener('keydown',function(e){
    if(e.key==='Enter'){ e.preventDefault(); go(2); }
  });
  var back=s2.querySelector('[data-lp-back]');
  if(back){back.addEventListener('click',function(e){e.preventDefault();go(1);});}
  go(1);
})();
</script>`

// renderBlock renders one block. It returns whether it consumed the trigger id, so the
// FIRST open-button gets `id="bitb-trigger"` (which the window code wires directly) and
// any further ones get the data attribute (wired by the same code) — a page can offer
// several ways in without two elements claiming one id.
func renderBlock(b LureBlock, pal map[string]string, mark string, idx int, designer, triggerUsed, live, outerForm bool) (string, bool, error) {
	sel := ""
	if designer {
		sel = fmt.Sprintf(` data-lp="%d"`, idx)
	}
	esc := html.EscapeString
	align := ""
	if normLower(b.Align) == "center" {
		align = " lp-ctr"
	}

	switch LureBlockKind(normLower(string(b.Kind))) {
	case KindHeading:
		cls := "lp-h2"
		switch normLower(b.Size) {
		case "lg":
			cls = "lp-h1"
		case "sm":
			cls = "lp-h3"
		}
		return `<div class="` + cls + align + `"` + sel + `>` + esc(b.Text) + `</div>`, false, nil

	case KindText:
		return `<p class="lp-p` + align + `"` + sel + `>` + esc(b.Text) + `</p>`, false, nil

	case KindFooter:
		if normLower(b.Variant) == "bar" {
			// Full-width chrome bar (upstream's sticky dark footer), rendered outside
			// the content container by RenderLure.
			var links strings.Builder
			for _, it := range b.Items {
				if strings.TrimSpace(it) == "" {
					continue
				}
				links.WriteString(`<a href="#">` + esc(strings.TrimSpace(it)) + `</a>`)
			}
			out := `<div class="lp-foot-bar"` + sel + `><span>` + esc(b.Text) + `</span>`
			if links.Len() > 0 {
				out += `<nav>` + links.String() + `</nav>`
			}
			return out + `</div>`, false, nil
		}
		return `<p class="lp-foot` + align + `"` + sel + `>` + esc(b.Text) + `</p>`, false, nil

	case KindButton:
		cls := "lp-btn"
		switch normLower(b.Variant) {
		case "secondary":
			cls += " sec"
		case "link":
			cls += " link"
		}
		attr := sel
		used := false
		if live {
			// The call-to-action submits the live form. The `form` attribute associates it
			// across the DOM, because the button is its own block and need not be a
			// descendant of the fields block. data-bitb-open is dropped: there is no fake
			// window here, so it would be a dead marker and a free string to detect on.
			out := `<button type="submit" form="` + liveFormID + `" class="` + cls + `"` + attr + `>` +
				esc(b.Text) + `</button>`
			if strings.TrimSpace(b.Sub) != "" {
				out += `<div class="lp-btn-hint">` + esc(b.Sub) + `</div>`
			}
			return out, false, nil
		}
		if normLower(b.Action) == "open" {
			// data-bitb-open is what the window code listens for; the first one also
			// gets the legacy id so an operator-written landing page keeps working.
			attr += ` data-bitb-open="1"`
			if !triggerUsed {
				attr += ` id="bitb-trigger"`
				used = true
			}
		}
		out := `<button type="button" class="` + cls + `"` + attr + `>` + esc(b.Text) + `</button>`
		if strings.TrimSpace(b.Sub) != "" {
			out += `<div class="lp-btn-hint">` + esc(b.Sub) + `</div>`
		}
		return out, used, nil

	case KindNotice:
		cls := "lp-note"
		if normLower(b.Variant) == "warn" {
			cls += " warn"
		}
		return `<div class="` + cls + `"` + sel + `><span class="lp-dot"></span><span>` + esc(b.Text) + `</span></div>`, false, nil

	case KindFileList:
		var rows strings.Builder
		for _, it := range b.Items {
			name, meta := it, ""
			if i := strings.Index(it, "|"); i >= 0 {
				name, meta = strings.TrimSpace(it[:i]), strings.TrimSpace(it[i+1:])
			}
			if strings.TrimSpace(name) == "" {
				continue
			}
			rows.WriteString(`<div class="lp-file"><span class="lp-ic"></span><span>` + esc(name) + `</span>`)
			if meta != "" {
				rows.WriteString(`<span class="lp-meta">` + esc(meta) + `</span>`)
			}
			rows.WriteString(`</div>`)
		}
		if rows.Len() == 0 {
			return "", false, nil
		}
		return `<div class="lp-files"` + sel + `>` + rows.String() + `</div>`, false, nil

	case KindLogo:
		px := map[string]int{"sm": 28, "md": 40, "lg": 56}[normLower(firstNonEmpty(b.Size, "md"))]
		if px == 0 {
			px = 40
		}
		cls := "lp-logo"
		if normLower(b.Align) == "center" {
			cls += " ctr"
		}
		if len(b.Image) == 0 {
			// A skin that has a mark draws it; only a skin without one falls back to the
			// neutral tile. That is what makes "pick GitLab" produce a GitLab-looking
			// page without the operator hunting for an asset.
			if mark != "" {
				return `<div class="` + cls + `"` + sel + ` style="line-height:0">` + mark + `</div>`, false, nil
			}
			return fmt.Sprintf(`<div class="%s lp-tile" style="width:%dpx;height:%dpx"%s></div>`,
				cls, px, px, sel), false, nil
		}
		uri, err := imgDataURI(b.Image, firstNonEmpty(b.ImageName, "the logo"))
		if err != nil {
			return "", false, err
		}
		return fmt.Sprintf(`<img class="%s" src="%s" alt="" style="height:%dpx;width:auto;max-width:100%%"%s>`,
			cls, uri, px, sel), false, nil

	case KindImage:
		if len(b.Image) == 0 {
			return "", false, nil
		}
		uri, err := imgDataURI(b.Image, firstNonEmpty(b.ImageName, "the image"))
		if err != nil {
			return "", false, err
		}
		return `<img class="lp-img" src="` + uri + `" alt=""` + sel + `>`, false, nil

	case KindNav:
		// Text is the brand, Items the links, Sub the trailing text (upstream's
		// "Contact us: +1 …"). The links are href="#": a nav that navigates would take
		// the victim off the lure, and a lure page has exactly one destination.
		var links strings.Builder
		for _, it := range b.Items {
			if strings.TrimSpace(it) == "" {
				continue
			}
			links.WriteString(`<a href="#">` + esc(strings.TrimSpace(it)) + `</a>`)
		}
		brand := esc(b.Text)
		if mark != "" {
			brand = `<span class="lp-navmark">` + mark + `</span>` + brand
		}
		out := `<div class="lp-nav"` + sel + `><span class="lp-brand">` + brand + `</span>`
		if links.Len() > 0 {
			out += `<nav>` + links.String() + `</nav>`
		}
		out += `<span class="lp-navend">` + esc(b.Sub) + `</span></div>`
		return out, false, nil

	case KindFields:
		if live {
			return renderLiveFields(b, sel, outerForm)
		}
		// INERT by construction: no form element, no name attributes, no handler. The
		// capture happens in the fake window. A form that looked like it posted and
		// silently dropped the input would be a trap for the operator, not the target.
		var rows strings.Builder
		for _, it := range b.Items {
			if strings.TrimSpace(it) == "" {
				continue
			}
			rows.WriteString(`<input type="text" placeholder="` + esc(strings.TrimSpace(it)) +
				`" readonly tabindex="-1" aria-hidden="true">`)
		}
		if rows.Len() == 0 {
			return "", false, nil
		}
		return `<div class="lp-fields"` + sel + `>` + rows.String() + `</div>`, false, nil

	case KindLinks:
		// Text is optional leading prose, Sub the separator between links ("or"), Items
		// the labels. href="#" for the same reason the nav's are: a lure page has exactly
		// one destination, and a link that navigates loses the victim.
		var parts []string
		for _, it := range b.Items {
			if strings.TrimSpace(it) == "" {
				continue
			}
			parts = append(parts, `<a href="#">`+esc(strings.TrimSpace(it))+`</a>`)
		}
		if len(parts) == 0 {
			return "", false, nil
		}
		sepRaw := strings.TrimSpace(b.Sub)
		sep := ", "
		if sepRaw != "" {
			sep = " " + esc(sepRaw) + " "
		}
		lead := ""
		if strings.TrimSpace(b.Text) != "" {
			lead = esc(b.Text) + " "
		}
		return `<div class="lp-links` + align + `"` + sel + `>` + lead +
			strings.Join(parts, sep) + `</div>`, false, nil

	case KindSocial:
		// Generic mark shapes, not the real logotypes — same reasoning as the ClickFix
		// marks, and upstream's remixicon CDN load is gone with them.
		return `<div class="lp-social"` + sel + `><span>` + icoSocialF + `</span><span>` +
			icoSocialG + `</span><span>` + icoSocialMail + `</span></div>`, false, nil

	case KindBreak:
		// Handled by the layout in RenderLure; reaching here means it was rendered
		// directly, which must stay a no-op rather than emitting a stray element.
		return "", false, nil

	case KindDivider:
		return `<hr class="lp-hr"` + sel + `>`, false, nil

	case KindSpacer:
		px := map[string]int{"sm": 8, "md": 18, "lg": 36}[normLower(firstNonEmpty(b.Size, "md"))]
		if px == 0 {
			px = 18
		}
		return fmt.Sprintf(`<div style="height:%dpx"%s></div>`, px, sel), false, nil

	case KindRawHTML:
		// Verbatim and unescaped — see KindRawHTML's doc comment. The selection hook
		// cannot be attached to arbitrary markup, so it is wrapped.
		if designer {
			return `<div` + sel + `>` + b.Text + `</div>`, false, nil
		}
		return b.Text, false, nil

	case "":
		return "", false, nil
	default:
		return "", false, fmt.Errorf("unknown block kind %q", b.Kind)
	}
}

// liveFormID is the id the live form carries, so a call-to-action rendered as a separate
// block can point its `form` attribute at it.
const liveFormID = "lp-f"

// renderLiveFields renders the fields block as real inputs inside a form.
//
// Field NAMES are canonical ("username", "password", "field3"), not slugs of the
// localised label: the operator reading the captured set should see the same two keys
// whether the overlay was German or Polish. The victim still sees the localised label,
// because that is the placeholder.
func renderLiveFields(b LureBlock, sel string, outerForm bool) (string, bool, error) {
	esc := html.EscapeString
	var rows strings.Builder
	n := 0
	userSeen := false
	for _, it := range b.Items {
		label := strings.TrimSpace(it)
		if label == "" {
			continue
		}
		n++
		name, typ, ac := fmt.Sprintf("field%d", n), "text", "off"
		switch {
		case IsPasswordLabel(label):
			name, typ, ac = "password", "password", "current-password"
		case !userSeen:
			// The first non-secret field is the account one in every preset that ships.
			name, ac = "username", "username"
			userSeen = true
		}
		rows.WriteString(`<input type="` + typ + `" name="` + name + `" placeholder="` + esc(label) +
			`" autocomplete="` + ac + `" autocapitalize="off" spellcheck="false">`)
	}
	if rows.Len() == 0 {
		return "", false, nil
	}
	// A hidden submit button, so pressing Enter submits. Without one, implicit submission
	// does not happen in a form with two or more fields — and a login prompt that ignores
	// the Enter key is the kind of small wrongness a victim notices.
	rows.WriteString(`<button type="submit" tabindex="-1" aria-hidden="true" style="display:none"></button>`)
	// ONE FORM PER PAGE, which the steps layout provides itself.
	//
	// Each fields block used to emit its own <form id="lp-f">, and a two-step
	// page has two fields blocks — so there would be two elements with the SAME
	// id, and the `form="lp-f"` a live call-to-action carries resolves to the
	// first one. Step two's "Sign in" would have submitted step one's form, and
	// the overlay that reads the live form would have harvested the account
	// name without the password.
	if outerForm {
		return `<div class="lp-fields"` + sel + `>` + rows.String() + `</div>`, false, nil
	}
	return `<form class="lp-fields" id="` + liveFormID + `" novalidate` + sel + `>` +
		rows.String() + `</form>`, false, nil
}

// IsPasswordLabel reports whether a field label is the secret field in any of the
// authored languages. It matches the PasswordLabel each locale declares, so a translation
// change cannot silently turn a password box into a plain text box.
//
// LIMIT: a hand-written label outside that set ("Kennwort", "PIN") renders as type="text",
// which shows the victim their own secret in clear. An operator writing custom fields for
// a live overlay has to either reuse a declared label or accept that.
func IsPasswordLabel(label string) bool {
	l := strings.ToLower(strings.TrimSpace(label))
	if l == "" {
		return false
	}
	for _, code := range LocaleKeys() {
		pw := strings.ToLower(strings.TrimSpace(LureTextFor(code).PasswordLabel))
		if pw != "" && strings.Contains(l, pw) {
			return true
		}
	}
	return false
}

// LureFieldPresets returns the presets whose blocks contain a fields block — the only
// ones a credential-harvesting overlay can use. Computed from the presets themselves
// rather than listed by hand, so a new preset with fields appears here on its own.
func LureFieldPresets() []ObfuscationInfo {
	var out []ObfuscationInfo
	for _, pr := range LurePresets() {
		page := LurePresetPage(pr.Key, LocaleFor("en"))
		for _, b := range page.Blocks {
			if LureBlockKind(normLower(string(b.Kind))) == KindFields {
				out = append(out, pr)
				break
			}
		}
	}
	return out
}

// ── presets ──────────────────────────────────────────────────────────────────

// LurePresetPage returns a ready-made page. The wording is localised, because a German
// victim on a German-language BITB window reading an English landing page is the same
// tell the English ClickFix steps were.
func LurePresetPage(preset string, loc Locale) LurePage {
	lt := LureTextFor(loc.Code)
	p := LurePage{Preset: normLower(preset), Layout: "card"}
	b := func(k LureBlockKind, text string) LureBlock { return LureBlock{Kind: k, Text: text} }

	switch p.Preset {
	case "file-share":
		p.Blocks = []LureBlock{
			{Kind: KindLogo, Size: "md"},
			b(KindHeading, lt.ShareTitle),
			b(KindText, lt.ShareNote),
			{Kind: KindFileList, Items: lt.ShareFiles},
			{Kind: KindNotice, Text: lt.ShareBlocked, Variant: "warn"},
			{Kind: KindButton, Text: loc.BITBSignIn, Action: "open"},
			b(KindFooter, lt.Footer),
		}
	case "meeting":
		p.Layout = "split"
		p.Blocks = []LureBlock{
			{Kind: KindLogo, Size: "md"},
			b(KindHeading, lt.MeetTitle),
			b(KindText, lt.MeetNote),
			{Kind: KindFileList, Items: lt.MeetRows},
			{Kind: KindButton, Text: lt.MeetJoin, Action: "open"},
			b(KindFooter, lt.Footer),
		}
	case "session-expired":
		p.Blocks = []LureBlock{
			{Kind: KindLogo, Size: "md", Align: "center"},
			{Kind: KindHeading, Text: lt.ExpiredTitle, Align: "center"},
			{Kind: KindText, Text: lt.ExpiredNote, Align: "center"},
			{Kind: KindButton, Text: lt.ExpiredBtn, Action: "open"},
			{Kind: KindFooter, Text: lt.Footer, Align: "center"},
		}
	case "invoice":
		p.Blocks = []LureBlock{
			{Kind: KindLogo, Size: "md"},
			b(KindHeading, lt.InvoiceTitle),
			b(KindText, lt.InvoiceNote),
			{Kind: KindFileList, Items: lt.InvoiceRows},
			{Kind: KindButton, Text: lt.InvoiceBtn, Action: "open"},
			b(KindFooter, lt.Footer),
		}
	case "hr-review":
		p.Layout = "page"
		p.Blocks = []LureBlock{
			{Kind: KindLogo, Size: "md"},
			{Kind: KindHeading, Text: lt.HRTitle, Size: "lg"},
			{Kind: KindNotice, Text: lt.HRDeadline, Variant: "warn"},
			b(KindText, lt.HRNote),
			{Kind: KindButton, Text: lt.HRBtn, Action: "open", Sub: lt.HRHint},
			{Kind: KindDivider},
			b(KindFooter, lt.Footer),
		}
	case "training-gate":
		// frameless-bitb's own page, reproduced as blocks: dark nav, a training panel the
		// victim can see and cannot use, and the modal that gates it.
		p.Style, p.Layout = "etech-gate", "gate"
		p.Blocks = []LureBlock{
			{Kind: KindNav, Text: "Etech IT", Items: lt.NavLinks, Sub: "Contact us: +1 (123) 456-7890"},
			{Kind: KindHeading, Text: lt.TrainingTitle, Size: "lg"},
			b(KindText, lt.TrainingNote),
			{Kind: KindFileList, Items: lt.MeetRows},
			{Kind: KindBreak},
			{Kind: KindHeading, Text: lt.GateTitle, Size: "sm"},
			b(KindText, lt.GateNote),
			{Kind: KindButton, Text: loc.BITBSignIn, Action: "open"},
			{Kind: KindFooter, Text: lt.Footer, Variant: "bar", Items: []string{"Privacy Policy", "Terms of Service"}},
		}
	case "corp-dark":
		// frameless-bitb's base-domain homepage skin.
		p.Style, p.Layout = "corp-dark", "card"
		p.Blocks = []LureBlock{
			{Kind: KindNav, Text: "Etech IT", Items: lt.NavLinks},
			{Kind: KindLogo, Size: "md", Align: "center"},
			{Kind: KindHeading, Text: lt.WelcomeTitle, Size: "lg", Align: "center"},
			{Kind: KindText, Text: lt.WelcomeNote, Align: "center"},
			{Kind: KindButton, Text: loc.BITBSignIn, Action: "open"},
			{Kind: KindFooter, Text: lt.Footer, Variant: "bar"},
		}
	case "split-signin":
		// BITB-framwork's split card: teal panel on the left, sign-up form on the right.
		p.Style, p.Layout = "split-auth", "split"
		p.Blocks = []LureBlock{
			{Kind: KindHeading, Text: lt.WelcomeTitle, Size: "md", Align: "center"},
			{Kind: KindText, Text: lt.WelcomeNote, Align: "center"},
			{Kind: KindBreak},
			{Kind: KindHeading, Text: lt.SignupTitle, Size: "md"},
			{Kind: KindSocial},
			{Kind: KindFields, Items: lt.SignupFields},
			{Kind: KindButton, Text: loc.BITBSignIn, Action: "open"},
		}
	case "vpn-portal":
		// The shape every SSL-VPN / SSO gateway has: vendor bar, terse heading, two
		// fields, a terms line. Terse and procedural is what makes it believable.
		p.Style, p.Layout = "fortinet", "card"
		p.Blocks = []LureBlock{
			{Kind: KindLogo, Size: "md"},
			{Kind: KindHeading, Text: lt.VPNTitle, Size: "md"},
			b(KindText, lt.VPNNote),
			{Kind: KindFields, Items: lt.PortalFields},
			{Kind: KindButton, Text: lt.VPNBtn, Action: "open"},
			b(KindFooter, lt.PortalTerms),
		}
	case "captive-portal":
		// Guest Wi-Fi. The one pretext where being asked to sign in on a page you did not
		// navigate to is completely normal — which is what makes it strong.
		p.Style, p.Layout = "aruba-clearpass", "card"
		p.Blocks = []LureBlock{
			{Kind: KindLogo, Size: "md", Align: "center"},
			{Kind: KindHeading, Text: lt.WifiTitle, Size: "md", Align: "center"},
			{Kind: KindText, Text: lt.WifiNote, Align: "center"},
			{Kind: KindFields, Items: lt.PortalFields},
			{Kind: KindNotice, Text: lt.PortalTerms, Variant: "info"},
			{Kind: KindButton, Text: lt.WifiBtn, Action: "open"},
		}
	case "supplier-login":
		// Reproduces the SAP Business Network supplier login: shell bar, left-aligned
		// white column, light grey heading, two tall square fields, the forgot-credentials
		// link row, a rule, and the "new here?" registration block.
		p.Style, p.Layout = "sap-ariba", "card"
		p.Blocks = []LureBlock{
			{Kind: KindNav, Text: "Business Network"},
			{Kind: KindHeading, Text: lt.SupplierTitle, Size: "lg"},
			{Kind: KindFields, Items: lt.PortalFields},
			{Kind: KindButton, Text: loc.BITBSignIn, Action: "open"},
			{Kind: KindLinks, Items: lt.SupplierForgot, Sub: lt.SupplierSep},
			{Kind: KindDivider},
			{Kind: KindHeading, Text: lt.SupplierNewTitle, Size: "sm"},
			{Kind: KindLinks, Items: lt.SupplierNewLinks, Sub: lt.SupplierSep},
		}
	case "idp-signin":
		// TWO FIELD BLOCKS SPLIT BY A BREAK, which is all the steps layout needs:
		// it divides at the first break exactly as the gate and split layouts do.
		//
		// The password field's label is lt.PasswordLabel rather than a string of
		// its own, because that is the one IsPasswordLabel() recognises — get it
		// wrong and a live overlay renders the victim's password in clear, which
		// is the loudest possible tell.
		//
		// NO BRAND and no logo block: this is a SHAPE, and the look comes from
		// whichever brand skin is selected. That keeps the trademark decision and
		// the static-signature cost where lure_brands.go put them — with the
		// operator — instead of baking a provider into a preset.
		p.Layout = "steps"
		p.Blocks = []LureBlock{
			{Kind: KindLogo, Size: "md"},
			{Kind: KindHeading, Text: lt.StepTitle, Size: "lg"},
			{Kind: KindFields, Items: []string{lt.StepAccount}},
			{Kind: KindButton, Text: lt.StepNext, Action: "open"},
			{Kind: KindBreak},
			{Kind: KindHeading, Text: lt.StepPwTitle, Size: "lg"},
			{Kind: KindFields, Items: []string{lt.PasswordLabel}},
			{Kind: KindLinks, Items: []string{lt.StepForgot}},
			{Kind: KindButton, Text: loc.BITBSignIn, Action: "open"},
		}
	case "blank":
		p.Blocks = []LureBlock{{Kind: KindButton, Text: loc.BITBSignIn, Action: "open"}}
	default: // doc-portal
		p.Preset = "doc-portal"
		p.Blocks = []LureBlock{
			{Kind: KindLogo, Size: "md", Align: "center"},
			{Kind: KindHeading, Text: loc.BITBPortalTitle, Align: "center"},
			{Kind: KindText, Text: loc.BITBPortalNote, Align: "center"},
			{Kind: KindFileList, Items: lt.DocRows},
			{Kind: KindButton, Text: loc.BITBSignIn, Action: "open"},
			{Kind: KindFooter, Text: lt.Footer, Align: "center"},
		}
	}
	return p
}
