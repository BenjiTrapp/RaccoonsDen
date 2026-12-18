package webweapon

import (
	"fmt"
	"html"
	"sort"
	"strings"
)

// Brand themes for the ClickFix lure.
//
// DESIGN DECISION — one parameterised template, not one HTML blob per brand.
// ClickMyPayload (shaheeryasirofficial/ClickMyPayload, MIT) ships six hand-written
// brand pages plus a custom one. Copying that shape here would mean seven large
// HTML strings to maintain and a WYSIWYG designer that has to understand each of
// them separately. Instead every brand is a small THEME (colours, mark, wording,
// default redirect) fed into a single template, which means:
//
//   - the designer can drive every knob generically (a theme is just defaults the
//     operator may override field by field),
//   - a fix to the page mechanics lands for all brands at once,
//   - a new brand is ~12 lines, not ~150.
//
// NO BRAND ASSETS ARE EMBEDDED. The marks are CSS/inline-SVG approximations drawn
// from primitive shapes. That is deliberate on two counts: shipping a real logo
// raises an obvious licensing problem, and a byte-identical logo file is a trivial
// static IOC that every one of these generators shares. The result is a stylistic
// *resemblance* — honest about what it is, and per-build malleable.

// Brand is a visual theme identifier.
type Brand string

// The supported themes. Generic is the project's original neutral check page and
// stays the default so existing callers are unaffected.
const (
	BrandGeneric    Brand = "generic"
	BrandCloudflare Brand = "cloudflare"
	BrandMicrosoft  Brand = "microsoft"
	BrandAkamai     Brand = "akamai"
	BrandGoogle     Brand = "google"
	BrandGitHub     Brand = "github"
	BrandFastly     Brand = "fastly"
	BrandCustom     Brand = "custom"
)

// Palette is one complete colour scheme for a layout. Every value lands in a CSS
// custom property, which is what lets a single `@media (prefers-color-scheme:dark)`
// block switch the whole page in "auto" mode without duplicating any rule.
type Palette struct {
	Bg      string // page background
	Surface string // card background
	Border  string
	Text    string
	Muted   string // secondary text
	CmdBg   string // decoy-token box background
	CmdText string // text inside it
}

// Theme holds everything the template needs to render one visual identity. Every
// field is overridable from ClickFixOptions, which is what makes the designer
// possible: the theme supplies defaults, the operator edits any of them.
type Theme struct {
	Key   Brand
	Label string // operator-facing name in the picker

	Accent     string // primary colour (checkbox, step bullets, button)
	AccentDark string // button hover

	// Light and Dark are the two complete palettes. Every brand has BOTH, so the
	// operator can render any layout in either scheme — or let the victim's own
	// prefers-color-scheme decide. NativeMode names the one the real brand page
	// uses, and is the default so a build stays 1:1 unless asked otherwise.
	Light      Palette
	Dark       Palette
	NativeMode string // "light" | "dark"

	// Mark is an inline SVG used as the brand mark. Kept to primitive shapes on
	// purpose — see the package note above.
	Mark string

	// Layout is the brand's HTML/CSS document (clickfix_layouts.go), ported 1:1
	// from the original's per-brand template.
	Layout string
	// BrandName is the wordmark text next to the logo.
	BrandName string
	// Font / Mono are system font stacks. The originals @import Google Fonts for
	// four of the seven brands; that would make the lure phone home and stop it
	// being one self-contained file, so these are system stacks instead.
	Font string
	Mono string
	// StepStyle selects how stepsHTML renders the three steps for this layout:
	// "num" (numbered pills), "dot", or "plain".
	StepStyle string
	// StatusMsgs are the rotating messages of the fake progress bar, per brand.
	StatusMsgs []string
	// FooterText is the small print under the card.
	FooterText string

	Title    string // document title
	Heading  string
	Note     string
	CheckLbl string // the clickable row's label

	// BadgeExcl marks the layouts whose "Copied" badge exclaims ("Copied!").
	// Microsoft's and Google's ported templates do, the rest do not — a per-brand
	// detail of the 1:1 port that survives translation (see badgeText).
	BadgeExcl bool
	Footer    string // small print on the right of the row
	Button    string // label of the confirm button shown after the check
	Redirect  string // default post-verification redirect
}

// themes is the brand table. Colours, wording, status messages and footers are
// taken from the corresponding ClickMyPayload template; the layouts live in
// clickfix_layouts.go. Ordered output comes from ThemeKeys().
//
// SYSTEM FONT STACKS, deliberately: the originals @import Inter / Instrument Sans /
// Roboto from fonts.googleapis.com for Cloudflare, Akamai, Google and Fastly. That
// turns the lure into a page that calls Google on open and is no longer a single
// self-contained file. The stacks below name the real font first (a target that has
// it installed renders identically) and fall back to the platform UI font.
var themes = map[Brand]Theme{
	BrandGeneric: {
		Key: BrandGeneric, Label: "Generic security check", BrandName: "Security",
		Layout: genericLayout, StepStyle: "num", NativeMode: "light",
		Accent: "#f38020", AccentDark: "#d96d12",
		Light: Palette{Bg: "#f4f5f7", Surface: "#ffffff", Border: "#e2e5e9",
			Text: "#1c1e21", Muted: "#6b7280", CmdBg: "#0d1117", CmdText: "#c9d1d9"},
		Dark: Palette{Bg: "#0f1115", Surface: "#171a21", Border: "#262b34",
			Text: "#e6e6e6", Muted: "#9aa0a6", CmdBg: "#0a0c10", CmdText: "#c9d1d9"},
		Font:  `-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif`,
		Mono:  `ui-monospace,Menlo,Consolas,monospace`,
		Mark:  `<svg width="26" height="26" viewBox="0 0 24 24" fill="var(--accent)" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M9 12l2 2 4-4" stroke="#fff" stroke-width="2" fill="none"/></svg>`,
		Title: "Verification Required", Heading: "Verify you are human",
		Note:     "Complete the following step to confirm you are not a robot.",
		CheckLbl: "I'm not a robot — verify", Button: "Verify",
		Footer:     "Security check",
		FooterText: "Automated security check",
		StatusMsgs: []string{"Checking connection…", "Reviewing session…", "Confirming details…", "Verification complete."},
	},
	BrandCloudflare: {
		Key: BrandCloudflare, Label: "Cloudflare — browser check", BrandName: "Cloudflare",
		Layout: cfLayout, StepStyle: "num", NativeMode: "dark",
		Accent: "#f6821f", AccentDark: "#d96d12",
		// The real interstitial ships both schemes; the dark one is what the
		// original template reproduces, so it stays the native default.
		Light: Palette{Bg: "#ffffff", Surface: "#ffffff", Border: "#e4e4e4",
			Text: "#313131", Muted: "#737373", CmdBg: "#f6f6f6", CmdText: "#0b6bcb"},
		Dark: Palette{Bg: "#1a1a1a", Surface: "#242424", Border: "#333333",
			Text: "#e0e0e0", Muted: "#999999", CmdBg: "#111111", CmdText: "#7dd3fc"},
		Font:  `Inter,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif`,
		Mono:  `ui-monospace,Menlo,Consolas,monospace`,
		Mark:  `<svg class="logo-icon" viewBox="0 0 32 32" fill="var(--accent)" aria-hidden="true"><path d="M4 21h17a5 5 0 0 0 .5-10A8 8 0 0 0 7 11a5 5 0 0 0-3 10z"/></svg>`,
		Title: "Just a moment…", Heading: "Verify you are human",
		Note:     "This page is protected by Cloudflare.<br>Complete the verification to continue.",
		CheckLbl: "Verify you are human", Button: "Click to Verify",
		Footer:     `Performance &amp; security by Cloudflare`,
		FooterText: `Performance &amp; security by <a href="#">Cloudflare</a>`,
		Redirect:   "https://www.cloudflare.com",
		StatusMsgs: []string{"Checking connection…", "Reviewing session…", "Confirming details…", "Verification complete."},
	},
	BrandMicrosoft: {
		Key: BrandMicrosoft, Label: "Microsoft — account verification", BrandName: "Microsoft",
		Layout: msLayout, StepStyle: "plain", NativeMode: "light", BadgeExcl: true,
		Accent: "#0078d4", AccentDark: "#106ebe",
		Light: Palette{Bg: "#f3f2f1", Surface: "#ffffff", Border: "#edebe9",
			Text: "#323130", Muted: "#605e5c", CmdBg: "#f8f8f8", CmdText: "#0070c0"},
		// Fluent dark, as the real account pages use.
		Dark: Palette{Bg: "#1b1a19", Surface: "#252423", Border: "#3b3a39",
			Text: "#f3f2f1", Muted: "#a19f9d", CmdBg: "#141312", CmdText: "#4cc2ff"},
		Font:  `"Segoe UI",-apple-system,Roboto,Helvetica,Arial,sans-serif`,
		Mono:  `"Cascadia Code",Consolas,ui-monospace,monospace`,
		Mark:  `<span class="ms-logo" style="display:grid;grid-template-columns:1fr 1fr;gap:2px;width:22px;height:22px;flex-shrink:0"><span style="background:#f25022"></span><span style="background:#7fba00"></span><span style="background:#00a4ef"></span><span style="background:#ffb900"></span></span>`,
		Title: "Verify your account", Heading: "Security verification",
		Note:     "To protect your account, please complete the following verification steps.",
		CheckLbl: "Confirm it's me", Button: "Verify Now",
		Footer:     "Microsoft Corporation",
		FooterText: `&copy; Microsoft Corporation. All rights reserved.`,
		Redirect:   "https://www.microsoft.com",
		StatusMsgs: []string{"Connecting to Microsoft…", "Checking account details…", "Confirming sign-in…", "Verification successful."},
	},
	BrandAkamai: {
		Key: BrandAkamai, Label: "Akamai — access check", BrandName: "Akamai",
		Layout: akLayout, StepStyle: "dot", NativeMode: "dark",
		Accent: "#00a4eb", AccentDark: "#0089c4",
		Light: Palette{Bg: "#f7f9fa", Surface: "#ffffff", Border: "#dde5e9",
			Text: "#1a2b34", Muted: "#5c6b73", CmdBg: "#f1f5f7", CmdText: "#0077a8"},
		Dark: Palette{Bg: "#0d0d0d", Surface: "#141414", Border: "#222222",
			Text: "#e8e8e8", Muted: "#888888", CmdBg: "#0a0a0a", CmdText: "#7fd4ff"},
		Font:  `"Instrument Sans",-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif`,
		Mono:  `ui-monospace,Menlo,Consolas,monospace`,
		Mark:  `<svg width="34" height="22" viewBox="0 0 24 24" fill="var(--accent)" aria-hidden="true"><path d="M12 2a10 10 0 1 0 10 10h-4.2a5.8 5.8 0 1 1-5.8-5.8z"/></svg>`,
		Title: "Access verification", Heading: "Additional Verification Required",
		Note:     "Your connection could not be validated automatically. Please complete the steps below to continue.",
		CheckLbl: "Validate this request", Button: "Continue",
		Footer:     "Akamai Technologies, Inc.",
		FooterText: "Akamai Technologies, Inc.",
		Redirect:   "https://www.akamai.com",
		StatusMsgs: []string{"Connecting…", "Checking session…", "Confirming request…", "Complete."},
	},
	BrandGoogle: {
		Key: BrandGoogle, Label: "Google — reCAPTCHA", BrandName: "reCAPTCHA",
		Layout: ggLayout, StepStyle: "plain", NativeMode: "light", BadgeExcl: true,
		Accent: "#1a73e8", AccentDark: "#1765cc",
		Light: Palette{Bg: "#ffffff", Surface: "#ffffff", Border: "#dadce0",
			Text: "#202124", Muted: "#5f6368", CmdBg: "#f9f9f9", CmdText: "#1967d2"},
		Dark: Palette{Bg: "#202124", Surface: "#292a2d", Border: "#3c4043",
			Text: "#e8eaed", Muted: "#9aa0a6", CmdBg: "#1b1c1e", CmdText: "#8ab4f8"},
		Font:  `Roboto,-apple-system,"Segoe UI",Helvetica,Arial,sans-serif`,
		Mono:  `"Roboto Mono",ui-monospace,Menlo,Consolas,monospace`,
		Mark:  `<svg width="44" height="44" viewBox="0 0 24 24" fill="none" aria-hidden="true"><circle cx="12" cy="12" r="9" stroke="var(--accent)" stroke-width="2.5"/><path d="M12 7.5v5l4 2" stroke="var(--accent)" stroke-width="2.5" stroke-linecap="round"/></svg>`,
		Title: "Privacy error — verification", Heading: "Verify you're not a robot",
		Note:     "Additional verification is required to access this page. Please complete the steps below.",
		CheckLbl: "I'm not a robot", Button: "Verify",
		Footer:     "Privacy · Terms",
		FooterText: `<a href="#">Privacy</a> &bull; <a href="#">Terms</a>`,
		Redirect:   "https://www.google.com",
		StatusMsgs: []string{"Checking session…", "Processing…", "Confirming details…", "Verification complete."},
	},
	BrandGitHub: {
		Key: BrandGitHub, Label: "GitHub — account verification", BrandName: "GitHub",
		Layout: ghLayout, StepStyle: "num", NativeMode: "dark",
		Accent: "#238636", AccentDark: "#1f7430",
		// GitHub's real light theme (primer).
		Light: Palette{Bg: "#f6f8fa", Surface: "#ffffff", Border: "#d0d7de",
			Text: "#1f2328", Muted: "#656d76", CmdBg: "#f6f8fa", CmdText: "#0969da"},
		Dark: Palette{Bg: "#0d1117", Surface: "#161b22", Border: "#30363d",
			Text: "#e6edf3", Muted: "#8b949e", CmdBg: "#0d1117", CmdText: "#58a6ff"},
		Font:  `-apple-system,"Segoe UI","Noto Sans",Helvetica,Arial,sans-serif`,
		Mono:  `ui-monospace,SFMono-Regular,Menlo,Consolas,monospace`,
		Mark:  `<svg width="28" height="28" viewBox="0 0 24 24" fill="var(--text)" aria-hidden="true"><path d="M12 3a9 9 0 0 0-3 17.5c0-.6 0-1.6 0-2.3-2.3.5-3-1.1-3-1.1-.4-1-1-1.3-1-1.3-.8-.6 0-.6 0-.6.9.1 1.4 1 1.4 1 .8 1.4 2.2 1 2.7.8.1-.6.3-1 .6-1.3-2-.2-4-1-4-4.4 0-1 .3-1.8.9-2.4-.1-.2-.4-1.1.1-2.3 0 0 .7-.2 2.4.9a8.5 8.5 0 0 1 4.4 0c1.7-1.1 2.4-.9 2.4-.9.5 1.2.2 2.1.1 2.3.6.6.9 1.4.9 2.4 0 3.4-2 4.2-4 4.4.4.4.7 1 .7 2v2.9A9 9 0 0 0 12 3z"/></svg>`,
		Title: "Account verification required", Heading: "Account verification required",
		Note:     "Suspicious activity was detected on your account. Complete verification to restore access.",
		CheckLbl: "Yes, this was me", Button: "Verify Account",
		Footer:     "GitHub, Inc.",
		FooterText: `GitHub, Inc. &bull; <a href="#" style="color:var(--sub)">Terms</a> &bull; <a href="#" style="color:var(--sub)">Privacy</a>`,
		Redirect:   "https://github.com",
		StatusMsgs: []string{"Checking account…", "Reviewing session…", "Confirming details…", "Account verified."},
	},
	BrandFastly: {
		Key: BrandFastly, Label: "Fastly — access verification", BrandName: "Fastly",
		Layout: ftLayout, StepStyle: "plain", NativeMode: "dark",
		Accent: "#ff282d", AccentDark: "#d81f24",
		Light: Palette{Bg: "#ffffff", Surface: "#ffffff", Border: "#e5e5e5",
			Text: "#1a1a1a", Muted: "#6b6b6b", CmdBg: "#f7f7f7", CmdText: "#c2181c"},
		Dark: Palette{Bg: "#0a0a0a", Surface: "#111111", Border: "#1e1e1e",
			Text: "#f0f0f0", Muted: "#777777", CmdBg: "#080808", CmdText: "#ff8e91"},
		Font:  `Inter,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif`,
		Mono:  `ui-monospace,Menlo,Consolas,monospace`,
		Mark:  `<svg width="28" height="28" viewBox="0 0 24 24" fill="var(--accent)" aria-hidden="true"><path d="M13 2L4 14h6l-1 8 9-12h-6z"/></svg>`,
		Title: "Access verification", Heading: "Access Verification",
		Note:     "Your request requires additional confirmation before it can be processed. Please complete the steps below.",
		CheckLbl: "Start verification", Button: "VERIFY NOW",
		Footer:     "Fastly, Inc.",
		FooterText: "Fastly, Inc. &bull; Edge Cloud Platform",
		Redirect:   "https://www.fastly.com",
		StatusMsgs: []string{"Checking session…", "Confirming request…", "Applying settings…", "Access granted."},
	},
	BrandCustom: {
		Key: BrandCustom, Label: "Custom (your colours and wording)", BrandName: "Verification",
		Layout: customLayout, StepStyle: "num", NativeMode: "light",
		Accent: "#6c5ce7", AccentDark: "#5a4bd1",
		Light: Palette{Bg: "#f5f5fa", Surface: "#ffffff", Border: "#e3e1ec",
			Text: "#1b1a21", Muted: "#6b6880", CmdBg: "#0d0b14", CmdText: "#c9c4e0"},
		Dark: Palette{Bg: "#121018", Surface: "#1b1922", Border: "#2a2733",
			Text: "#e8e6f0", Muted: "#9b97ad", CmdBg: "#0a0810", CmdText: "#c9c4e0"},
		Font:  `-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif`,
		Mono:  `ui-monospace,Menlo,Consolas,monospace`,
		Mark:  `<svg width="26" height="26" viewBox="0 0 24 24" fill="var(--accent)" aria-hidden="true"><rect x="4" y="4" width="16" height="16" rx="4"/></svg>`,
		Title: "Verification required", Heading: "One more step",
		Note:     "Complete the verification below to continue.",
		CheckLbl: "Continue", Button: "Continue",
		Footer:     "Security check",
		FooterText: "Security check",
		StatusMsgs: []string{"Checking…", "Processing…", "Confirming…", "Complete."},
	},
}

// ThemeKeys returns the brand keys in a stable, operator-friendly order: generic
// first (the default), then the brand themes alphabetically, custom last.
func ThemeKeys() []Brand {
	var mid []string
	for k := range themes {
		if k == BrandGeneric || k == BrandCustom {
			continue
		}
		mid = append(mid, string(k))
	}
	sort.Strings(mid)
	out := []Brand{BrandGeneric}
	for _, k := range mid {
		out = append(out, Brand(k))
	}
	return append(out, BrandCustom)
}

// ThemeFor resolves a brand key, falling back to the generic theme for an unknown
// or empty value rather than erroring: a lure with a slightly wrong skin is still
// usable, and the designer always sends a valid key anyway.
func ThemeFor(b Brand) Theme {
	if t, ok := themes[Brand(strings.ToLower(strings.TrimSpace(string(b))))]; ok {
		return t
	}
	return themes[BrandGeneric]
}

// BrandCatalogue describes the themes for the designer UI (one JSON round trip
// instead of duplicating the table in JavaScript).
type BrandCatalogue struct {
	Key      string `json:"key"`
	Label    string `json:"label"`
	Accent   string `json:"accent"`
	Title    string `json:"title"`
	Heading  string `json:"heading"`
	Note     string `json:"note"`
	CheckLbl string `json:"checkLabel"`
	Button   string `json:"button"`
	Redirect string `json:"redirect"`
}

// Brands returns the catalogue in display order.
func Brands() []BrandCatalogue {
	out := make([]BrandCatalogue, 0, len(themes))
	for _, k := range ThemeKeys() {
		t := themes[k]
		out = append(out, BrandCatalogue{
			Key: string(t.Key), Label: t.Label, Accent: t.Accent,
			Title: t.Title, Heading: t.Heading, Note: t.Note,
			CheckLbl: t.CheckLbl, Button: t.Button, Redirect: t.Redirect,
		})
	}
	return out
}

// merge applies the operator's overrides on top of a theme. Empty override fields
// keep the theme default, which is exactly the behaviour the designer needs: the
// operator edits a field and only that field changes.
//
// ESCAPING ASYMMETRY, and why it matters. Two fields reach the document as RAW
// markup because the ported themes legitimately contain it — Cloudflare's note has
// a <br>, several footers have an <a>. An OPERATOR-supplied value for those fields
// is attacker-controlled input from this code's point of view and is escaped here,
// at the merge, so the raw path stays limited to strings this package authored.
// Doing it any later would mean the renderer cannot tell the two apart.
func (t Theme) merge(o ClickFixOptions) Theme {
	t.Title = firstNonEmpty(o.Title, t.Title)
	t.Heading = firstNonEmpty(o.Heading, t.Heading)
	if s := strings.TrimSpace(o.Note); s != "" {
		t.Note = html.EscapeString(s)
	}
	t.CheckLbl = firstNonEmpty(o.CheckLabel, t.CheckLbl)
	t.Button = firstNonEmpty(o.ButtonLabel, t.Button)
	if s := strings.TrimSpace(o.Footer); s != "" {
		t.Footer = html.EscapeString(s)
		t.FooterText = html.EscapeString(s)
	}
	t.Accent = firstNonEmpty(o.Accent, t.Accent)
	t.Redirect = firstNonEmpty(o.Redirect, t.Redirect)
	// A colour override is applied to BOTH palettes: the operator picked that
	// colour for the page they are looking at, and it must survive a scheme switch
	// rather than silently reverting in the other one.
	t.Light = t.Light.override(o)
	t.Dark = t.Dark.override(o)
	return t
}

// override applies the operator's colour choices to one palette.
func (p Palette) override(o ClickFixOptions) Palette {
	p.Surface = firstNonEmpty(o.Surface, p.Surface)
	p.Bg = firstNonEmpty(o.Background, p.Bg)
	p.CmdBg = firstNonEmpty(o.CmdBg, p.CmdBg)
	p.CmdText = firstNonEmpty(o.CmdText, p.CmdText)
	return p
}

// resolve returns the palette for a requested mode plus the CSS block that
// implements "auto". Modes: "" (the brand's native scheme — the 1:1 default),
// "light", "dark", or "auto" (native as the base, the other scheme applied under
// prefers-color-scheme).
func (t Theme) resolve(mode string) (Palette, string) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "light":
		return t.Light, ""
	case "dark":
		return t.Dark, ""
	case "auto":
		base, alt, query := t.Light, t.Dark, "dark"
		if t.NativeMode == "dark" {
			base, alt, query = t.Dark, t.Light, "light"
		}
		return base, alt.mediaBlock(query)
	default: // native
		if t.NativeMode == "dark" {
			return t.Dark, ""
		}
		return t.Light, ""
	}
}

// mediaBlock renders this palette as a prefers-color-scheme override. Every value
// is a CSS custom property, so one block switches the whole document without
// duplicating a single rule.
func (p Palette) mediaBlock(scheme string) string {
	return fmt.Sprintf(
		"@media (prefers-color-scheme:%s){:root{--bg:%s;--card:%s;--bd:%s;--text:%s;--sub:%s;--cmdbg:%s;--cmdtext:%s}}",
		scheme, p.Bg, p.Surface, p.Border, p.Text, p.Muted, p.CmdBg, p.CmdText)
}

// stepsHTML renders the three paste-and-run instructions in the style the layout
// expects, in the requested language. The wording follows the original templates;
// the OS variants and the localisation are additions — the originals hardcode the
// Windows Run dialog, in English.
//
// The key names come from the locale rather than being substituted into one
// template, because they are locale-dependent and not just translated: a German
// Windows labels the key Strg, a French keyboard Maj, a Spanish one Intro.
func stepsHTML(os, style string, loc Locale) string {
	var one, two string
	switch strings.ToLower(strings.TrimSpace(os)) {
	case "macos", "mac", "darwin":
		one, two = loc.StepMacOpen, loc.StepMacPaste
	case "linux":
		one, two = loc.StepLinOpen, loc.StepLinPaste
	default:
		one, two = loc.StepWinOpen, loc.StepWinPaste
	}

	var b strings.Builder
	for i, s := range []string{one, two, loc.StepDone} {
		switch style {
		case "dot":
			b.WriteString(`<div class="step"><div class="step-dot"></div><div class="step-text">` + s + `</div></div>`)
		case "plain":
			b.WriteString(fmt.Sprintf(`<div class="step">%d. %s</div>`, i+1, s))
		default: // "num"
			b.WriteString(fmt.Sprintf(
				`<div class="step"><div class="step-num">%d</div><div class="step-text">%s</div></div>`, i+1, s))
		}
	}
	return b.String()
}

// markSVG returns the theme's brand mark. The marks reference var(--accent) /
// var(--text) directly — inline SVG inherits CSS custom properties, so a mark
// recolours itself when the scheme switches, with no substitution needed here.
//
// An operator-supplied image replaces this entirely; see logoMarkup.
func markSVG(t Theme) string { return t.Mark }
