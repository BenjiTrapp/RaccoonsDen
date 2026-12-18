package webweapon

// Lure-page STYLES: visual skins ported from the two BITB sources, so the designer can
// produce the pages those projects actually ship instead of only this one's neutral
// shape.
//
// WHAT IS PORTED, AND FROM WHERE:
//
//   etech-gate   frameless-bitb/pages/primary/{index.html,styles.css} — the "Etech IT"
//                security-awareness-training page: a dark #121212 header with nav links,
//                light #e0e0e0 content on a #f5f5f5 bordered panel, a sticky dark
//                footer, and the device this style exists for — a 70%-black overlay with
//                a centred white modal ("this training is exclusive for enterprise
//                customers, please login") gating content the victim can see but not
//                reach. The content panel keeps upstream's pointer-events:none, which is
//                what makes the gate feel like a real paywall rather than a dialog.
//
//   corp-dark    frameless-bitb/pages/home/style.css — the base-domain homepage: #212333
//                page, green #02D975 / #007840 accents, 100px pill buttons.
//
//   split-auth   BITB-framwork/{index.html,style2.css} — the split card: a teal
//                rgb(31,137,118) left panel with a pill button beside a white right panel
//                with a bold "Create Account" heading, a row of three 35px circular
//                social buttons and soft-grey inert inputs.
//
// THREE DEVIATIONS, the same ones the window chrome needed:
//
//  1. NO WEBFONTS. Upstream's home page pulls 'Exo 2' and the split card pulls
//     remixicon from a CDN. A lure that fetches fonts and an icon set before it renders
//     is not self-contained and each request is a detection opportunity, so the stacks
//     are system fonts and the social glyphs are inline SVG.
//  2. THE INPUTS ARE INERT AND SAY SO. The split card's form is decoration: it has no
//     action, no name attributes and no handler, because the credential capture happens
//     in the fake window, not here. A form that LOOKS like it posts but silently drops
//     what the victim types would be a trap for the operator, not for the target.
//  3. A STYLE IS ITS OWN SCHEME. Upstream's pages are each one fixed look. The page's
//     `dark` switch therefore applies only to the neutral style; for a ported skin it is
//     ignored, because "dark Etech" is a page that does not exist anywhere to be faithful
//     to.

import "strings"

// LureStyle is one visual skin.
type LureStyle struct {
	Key   string
	Label string
	Font  string
	// Pal is the skin's own palette, used as the base before operator overrides.
	Pal map[string]string
	// Extra is the skin-specific CSS appended after the shared block rules.
	Extra string
	// Source names the file this was ported from, for the catalogue note.
	Source string
	// IgnoresDark records that this skin is one fixed look (see deviation 3).
	IgnoresDark bool
	// Mark is the skin's own brand mark, rendered by an empty logo block. Three of the
	// brand skins reuse the ClickFix layouts' marks rather than drawing them twice; see
	// lure_brands.go.
	Mark string
	// LoginURL is a brand's real sign-in endpoint, offered for the fake address bar.
	LoginURL string
}

var lureStyles = map[string]LureStyle{
	"neutral": {
		Key: "neutral", Label: "Neutral (this project's own)",
		Source: "not a port — deliberately bland corporate boilerplate",
		Font:   `-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif`,
	},
	"etech-gate": {
		Key: "etech-gate", Label: "Etech IT — gated training page",
		Source:      "frameless-bitb/pages/primary (styles.css + index.html)",
		IgnoresDark: true,
		Font:        `Arial,Helvetica,sans-serif`,
		Pal: map[string]string{
			"bg": "#e0e0e0", "surface": "#f5f5f5", "text": "#1a1a1a",
			"muted": "#444444", "accent": "#007BFF", "border": "#dddddd",
		},
		// Upstream values kept: header/footer #121212, the panel's own border, the
		// 70%-black overlay, the modal's 2px #ddd border and black glow, and the
		// #2F2F2F → #000 login button.
		Extra: `
  .lp-nav{background:#121212;color:#fff;padding:10px 20px;display:flex;
    justify-content:space-between;align-items:center;font-size:15px}
  .lp-nav .lp-brand{font-size:24px}
  .lp-nav a{color:#fff;text-decoration:none;margin:0 15px;font-size:14px}
  .lp-nav a:hover{text-decoration:underline}
  .lp-nav .lp-navend{font-size:13px;opacity:.85}
  .lp-foot-bar{background:#121212;color:#fff;padding:15px 50px;display:flex;
    justify-content:space-between;align-items:center;font-size:13px}
  .lp-foot-bar a{color:#fff;text-decoration:none;margin:0 10px}
  .lp-foot-bar a:hover{text-decoration:underline}
  .lp-gatewrap{position:relative;padding:15px 10% 40px}
  /* pointer-events:none is upstream's: the content is visibly there and unusable,
     which is what makes the gate read as a paywall and not as a dialog. */
  .lp-gated{background:#f5f5f5;border:1px solid #ddd;padding:20px 10%;
    pointer-events:none;cursor:not-allowed;min-height:78vh}
  .lp-gateveil{position:absolute;inset:15px 10% 40px;background:rgb(0 0 0 / 70%);z-index:9}
  .lp-gatecard{position:absolute;top:50%;left:50%;transform:translate(-50%,-50%);
    background:#fff;padding:20px 36px;border:2px solid #ddd;width:45%;min-width:300px;
    text-align:center;z-index:10;border-radius:5px;box-shadow:0 0 5px 0 #000}
  .lp-gatecard .lp-h2,.lp-gatecard .lp-h1{text-align:left;font-weight:600}
  .lp-gatecard .lp-p{text-align:left;padding-left:5px;margin-bottom:0}
  .lp-gatecard .lp-btn{background:#2F2F2F;width:fit-content;min-width:180px;height:41px;
    margin:27px auto 0;font-size:15px;font-weight:500;border-radius:5px}
  .lp-gatecard .lp-btn:hover{background:#000}
`,
	},
	"corp-dark": {
		Key: "corp-dark", Label: "Corporate dark — green accents",
		Source:      "frameless-bitb/pages/home/style.css",
		IgnoresDark: true,
		// 'Exo 2' replaced by a system stack (deviation 1).
		Font: `"Segoe UI",system-ui,-apple-system,Helvetica,Arial,sans-serif`,
		Pal: map[string]string{
			"bg": "#212333", "surface": "#2a2c3e", "text": "#e2e2e2",
			"muted": "#c0c0c0", "accent": "#02D975", "border": "#383b50",
		},
		Extra: `
  .lp-nav{background:#121212;color:#fff;padding:12px 24px;display:flex;
    justify-content:space-between;align-items:center}
  .lp-nav .lp-brand{font-size:22px}
  .lp-nav a{color:#fff;text-decoration:none;margin:0 14px;font-size:14px}
  .lp-foot-bar{background:#121212;color:#e9e9e9;padding:15px 50px;text-align:center;font-size:13px}
  .lp-foot-bar a{color:#e9e9e9;text-decoration:none;margin:0 10px}
  /* Upstream's pill buttons, and its darker green for the pressed/secondary state. */
  .lp-btn{border-radius:100px;color:#06281a;font-weight:700}
  .lp-btn:hover{background:#007840;color:#e9e9e9}
  .lp-btn.sec{border-radius:100px;background:#277953;color:#e9e9e9;border:0}
  .lp-card{box-shadow:0 10px 30px rgba(0,0,0,.35)}
`,
	},
	"split-auth": {
		Key: "split-auth", Label: "Split card — teal panel + sign-up form",
		Source:      "BITB-framwork/style2.css + index.html",
		IgnoresDark: true,
		Font:        `"Segoe UI",system-ui,-apple-system,Helvetica,Arial,sans-serif`,
		Pal: map[string]string{
			"bg": "#fafafa", "surface": "#ffffff", "text": "#000000",
			"muted": "#5b5b5b", "accent": "rgb(31,137,118)", "border": "#e9e8e8",
		},
		Extra: `
  /* Upstream's 10px radius and the soft #e9e8e8 shadow on the whole card. */
  .lp-split{min-height:100vh;align-items:center;justify-content:center;padding:3% 0}
  .lp-split .lp-aside{flex:0 0 40%;background:rgb(31,137,118);opacity:1;color:#fff;
    display:flex;align-items:center;justify-content:center;padding:32px;text-align:center}
  .lp-split .lp-main{flex:0 0 60%;background:#fff;padding:32px 40px;
    display:flex;flex-direction:column;justify-content:center;align-items:stretch}
  .lp-splitcard{display:flex;width:84%;max-width:900px;min-height:460px;margin:0 auto;
    border-radius:10px;overflow:hidden;box-shadow:0 3px 6px 0 #e9e8e8}
  .lp-split .lp-aside .lp-h1,.lp-split .lp-aside .lp-h2{color:#fff;font-size:25px;font-weight:600}
  .lp-split .lp-aside .lp-p{color:rgba(255,255,255,.85);font-size:13px;font-weight:300}
  .lp-split .lp-aside .lp-btn{border-radius:25px;background:rgb(207,204,204);
    color:rgb(31,137,118);font-weight:700;font-size:12px;width:150px;height:40px;margin:30px auto 0}
  .lp-split .lp-main .lp-h1,.lp-split .lp-main .lp-h2{font-size:25px;font-weight:800}
  .lp-fields{display:flex;flex-direction:column;gap:10px;margin:22px 0}
  .lp-fields input{height:35px;border:0;background:#f0f0f0ef;padding:10px;
    border-radius:5px;font-size:12px;font-family:inherit;color:#333}
  .lp-social{display:flex;gap:14px;margin:16px 0}
  .lp-social span{width:35px;height:35px;border-radius:100%;background:rgb(243,243,243);
    box-shadow:0 4px 7px 0 hsla(215,21%,74%,.862);display:flex;align-items:center;
    justify-content:center;color:#000}
  .lp-split .lp-main .lp-btn{border-radius:25px;width:180px;height:44px;margin-left:0}
`,
	},
}

// init folds the brand skins into the one registry, and wires the three marks that
// already exist as ClickFix brand layouts instead of drawing them a second time — one
// mark per brand, in one place, is the only way they cannot drift apart.
func init() {
	reuse := map[string]Brand{
		"microsoft": BrandMicrosoft,
		"google":    BrandGoogle,
		"github":    BrandGitHub,
	}
	for _, family := range []map[string]LureStyle{brandSkins, portalSkins} {
		for k, s := range family {
			if b, ok := reuse[k]; ok && s.Mark == "" {
				s.Mark = themes[b].Mark
			}
			// A brand or portal page is one fixed look, exactly like a ported one.
			s.IgnoresDark = true
			lureStyles[k] = s
		}
	}
}

// isBrandSkin reports whether a key belongs to either impersonation family — the two
// share one honesty note and one "fixed look" rule, so they are asked about together.
func isBrandSkin(k string) bool {
	_, b := brandSkins[k]
	_, p := portalSkins[k]
	return b || p
}

// LureStyles lists the skins for the designer: the neutral default, the three ports from
// the source repos, then the brand approximations. Each names its source, because "which
// of these is a port and which is an approximation" is the first thing an operator needs
// to know about a style gallery.
func LureStyles() []ObfuscationInfo {
	// Grouped, because a flat dropdown of this many skins is a list nobody reads to the
	// end — and because "is this a port, a consumer brand or an enterprise portal" is the
	// first distinction an operator makes.
	groups := []struct {
		name string
		keys []string
	}{
		{"Own / ported", []string{"neutral", "etech-gate", "corp-dark", "split-auth"}},
		{"Enterprise & network portals", portalSkinOrder},
		{"Consumer & developer brands", brandSkinOrder},
	}
	var out []ObfuscationInfo
	for _, g := range groups {
		for _, k := range g.keys {
			s := lureStyles[k]
			var note string
			switch {
			case k == "neutral":
				note = "Not a port: " + s.Source + ". The default, because bland is what corporate boilerplate looks like."
			case isBrandSkin(k):
				note = brandSkinNote(s)
				if _, isPortal := portalSkins[k]; isPortal {
					note += portalSkinExtraNote
				}
			default:
				note = "Ported from " + s.Source + "."
			}
			switch {
			case s.IgnoresDark && !isBrandSkin(k):
				note += " One fixed look — the page's dark switch does not apply, because a dark variant of this skin does not exist upstream to be faithful to."
			case s.IgnoresDark:
				note += " One fixed look: the page's dark switch does not apply."
			}
			if k == "split-auth" {
				note += " Its form fields are INERT decoration: no action, no names, no handler. The credential capture happens in the fake window, not here."
			}
			out = append(out, ObfuscationInfo{Key: k, Label: s.Label, Note: note, Group: g.name})
		}
	}
	return out
}

// LureStyleFor resolves a skin, defaulting to neutral.
func LureStyleFor(key string) LureStyle {
	if s, ok := lureStyles[strings.ToLower(strings.TrimSpace(key))]; ok {
		return s
	}
	return lureStyles["neutral"]
}

// Inline social glyphs for the split-auth card. Upstream loads remixicon from a CDN;
// these are generic mark shapes (an f, a G, an envelope) drawn here so the page stays
// self-contained — and deliberately NOT the real brand logotypes, for the same reason the
// ClickFix marks are primitive SVG.
const (
	icoSocialF = `<svg viewBox="0 0 16 16" width="15" height="15" fill="currentColor" aria-hidden="true">` +
		`<path d="M10.2 3.2h1.6V1.1h-2c-1.9 0-3 1.1-3 3v1.6H5.1v2.1h1.7v6.1h2.3V7.8h1.9l.3-2.1H9.1V4.3c0-.7.3-1.1 1.1-1.1z"/></svg>`
	icoSocialG = `<svg viewBox="0 0 16 16" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.5" aria-hidden="true">` +
		`<path d="M14 8a6 6 0 1 1-1.8-4.2"/><path d="M14 8H8.6"/></svg>`
	icoSocialMail = `<svg viewBox="0 0 16 16" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.4" aria-hidden="true">` +
		`<rect x="1.8" y="3.6" width="12.4" height="8.8" rx="1.2"/><path d="M2.2 4.4L8 8.8l5.8-4.4"/></svg>`
)
