package webweapon

// Browser-in-the-Browser (BITB) window chrome.
//
// PORTED FROM: waelmas/frameless-bitb (BSD-3-Clause) — pages/secondary/win-chrome.css
// and mac-chrome.css, plus the injected markup in custom-subs/*.conf. The DOM ids and
// class names are kept (#pop-window, #pop-title-bar, #pop-uri-host, #pop-ssl, …) so an
// operator who knows that project recognises this one, and so the frameless bundle this
// package also emits stays compatible with its CSS.
//
// FOUR DELIBERATE DEVIATIONS, each for a reason:
//
//  1. ONLY TWO CHROME KINDS. Upstream ships exactly Chrome-on-Windows and
//     Chrome-on-macOS and says so ("both have auto-detection and styling for light/dark
//     mode and they should act as base templates to achieve the same for other
//     browser/OS combos"). Inventing a Firefox or Safari chrome would be guesswork
//     dressed as a port, so it is not offered. What IS added is the browser/OS
//     auto-detection upstream explicitly left to the user (see bitbAutoChromeJS).
//
//  2. COLOURS ARE CSS CUSTOM PROPERTIES. Upstream hardcodes light values and overrides
//     them in one `@media (prefers-color-scheme: dark)` block, which means dark mode can
//     only ever FOLLOW the victim's OS. Every value here is a variable instead, so the
//     operator can also FORCE light or dark — the same light/dark/auto control the
//     ClickFix designer has. The colour values themselves are upstream's, unchanged.
//
//  3. ICONS ARE INLINE SVG, NOT IMAGE FILES. Upstream references
//     /secondary/images/{ssl,cookies,settings,arrow-right,new-tab,close,minimize,
//     maximize,exit}.svg. A lure that fetches nine files is not self-contained and each
//     request is a detection opportunity, so these are drawn inline — the same decision
//     as the ClickFix brand marks. They are generic UI glyphs (padlock, cookie, gear,
//     chevron, external link, ×, −, □), so unlike a brand logo there is nothing
//     trademarked to approximate.
//
//  4. NO JQUERY. Upstream's script.js is jQuery-based and injects jQuery from
//     ajax.googleapis.com. That is an outbound request from the lure, so the behaviour
//     is reimplemented in plain DOM (see bitb.go).

// ChromeKind selects the fake window's browser/OS chrome.
type ChromeKind string

const (
	ChromeWindows ChromeKind = "win-chrome" // Chrome on Windows 10/11
	ChromeMac     ChromeKind = "mac-chrome" // Chrome on macOS
	// ChromeAuto renders the Windows chrome and adds a script that swaps to macOS
	// when the victim's platform says so. See bitbAutoChromeJS for what that costs.
	ChromeAuto ChromeKind = "auto"
)

// ChromePalette is one colour scheme of the fake window. The field set is browser-UI
// specific and deliberately NOT the brand Palette from brands.go: a title bar, a URL
// bar, window-control hovers and a site-information panel have nothing in common with
// a page's background/surface/accent, and sharing one struct would mean a pile of
// fields that are meaningless on one side or the other.
type ChromePalette struct {
	WindowBorder string // 1px window border, or "transparent"
	TitleBg      string
	TitleText    string
	UriBg        string
	UriBorder    string // bottom hairline under the URL bar, or "none"
	UriHost      string // the part the victim reads: the spoofed hostname
	UriDim       string // scheme + path, rendered grey as Chrome does
	SelFg, SelBg string // ::selection inside the URL bar
	CtlHover     string // window-control hover
	CtlClose     string // close-button hover (red on Windows)
	SslHover     string
	SslActive    string
	PanelBg      string
	PanelBorder  string
	PanelText    string
	PanelRowHov  string
	PanelEscHov  string
	ShellBg      string // the opaque sheet behind the framed content
}

// chromeTheme is one browser/OS chrome: both palettes plus the geometry that differs.
type chromeTheme struct {
	Kind       ChromeKind
	Label      string
	Font       string
	NativeMode string // the scheme the real OS uses by default
	Light      ChromePalette
	Dark       ChromePalette
	Layout     string // the window markup template
	KindCSS    string // the CSS that differs from bitbSharedCSS
}

var chromeThemes = map[ChromeKind]chromeTheme{
	ChromeWindows: {
		Kind: ChromeWindows, Label: "Google Chrome on Windows", NativeMode: "light",
		Font:   `'Segoe UI',Tahoma,Geneva,Verdana,sans-serif`,
		Layout: winChromeWindow, KindCSS: winKindCSS,
		Light: ChromePalette{
			WindowBorder: "transparent", TitleBg: "#dfe1e5", TitleText: "#000000",
			UriBg: "#f1f3f4", UriBorder: "none", UriHost: "#202124", UriDim: "#757778",
			SelFg: "#202124", SelBg: "#9bc2f5", CtlHover: "#c6cace", CtlClose: "#e81123",
			SslHover: "#dcdee0", SslActive: "#b9babc",
			PanelBg: "#ffffff", PanelBorder: "#dcdede", PanelText: "#202124",
			PanelRowHov: "#e3e3e4", PanelEscHov: "#eaebeb", ShellBg: "#ffffff",
		},
		Dark: ChromePalette{
			WindowBorder: "transparent", TitleBg: "#202124", TitleText: "#ffffff",
			UriBg: "#1d1d1d", UriBorder: "none", UriHost: "#ffffff", UriDim: "#909192",
			SelFg: "#ffffff", SelBg: "#536684", CtlHover: "#37383a", CtlClose: "#e81123",
			SslHover: "#88888826", SslActive: "#a4a4a438",
			PanelBg: "#292a2d", PanelBorder: "#393c3d", PanelText: "#e7eaed",
			PanelRowHov: "#424346", PanelEscHov: "#98959529", ShellBg: "#202124",
		},
	},
	ChromeMac: {
		Kind: ChromeMac, Label: "Google Chrome on macOS", NativeMode: "light",
		Font:   `-apple-system,BlinkMacSystemFont,'Helvetica Neue',Helvetica,sans-serif`,
		Layout: macChromeWindow, KindCSS: macKindCSS,
		Light: ChromePalette{
			WindowBorder: "#bbbcbd", TitleBg: "#dfe1e7", TitleText: "#3c4043",
			UriBg: "#f2f3f4", UriBorder: "#d3d3d3", UriHost: "#202124", UriDim: "#757778",
			SelFg: "#202124", SelBg: "#9bc2f5", CtlHover: "transparent", CtlClose: "transparent",
			SslHover: "#dcdee0", SslActive: "#b9babc",
			PanelBg: "#ffffff", PanelBorder: "#dcdede", PanelText: "#202124",
			PanelRowHov: "#e3e3e4", PanelEscHov: "#eaebeb", ShellBg: "#ffffff",
		},
		Dark: ChromePalette{
			WindowBorder: "#3a3b3c", TitleBg: "#323232", TitleText: "#e8eaed",
			UriBg: "#292a2d", UriBorder: "#3c4043", UriHost: "#ffffff", UriDim: "#909192",
			SelFg: "#ffffff", SelBg: "#536684", CtlHover: "transparent", CtlClose: "transparent",
			SslHover: "#88888826", SslActive: "#a4a4a438",
			PanelBg: "#292a2d", PanelBorder: "#393c3d", PanelText: "#e7eaed",
			PanelRowHov: "#424346", PanelEscHov: "#98959529", ShellBg: "#202124",
		},
	},
}

// ChromeKinds lists the chrome choices for the designer, auto last.
func ChromeKinds() []ObfuscationInfo {
	return []ObfuscationInfo{
		{Key: string(ChromeWindows), Label: "Google Chrome — Windows",
			Note: "Square window controls, Segoe UI, 30px title bar, red close hover. Ported 1:1 from frameless-bitb's win-chrome.css."},
		{Key: string(ChromeMac), Label: "Google Chrome — macOS",
			Note: "Traffic-light controls, centred title, 28px URL bar with a hairline. Ported 1:1 from frameless-bitb's mac-chrome.css."},
		{Key: string(ChromeAuto), Label: "Auto (detect the victim's OS)",
			Note: "Renders the Windows chrome and swaps to macOS when the platform says so. Upstream left this to the operator; the detection reads navigator.userAgentData.platform with a userAgent fallback, so it is a guess that a privacy browser can defeat — and a wrong guess is a very visible tell."},
	}
}

// resolveChrome returns the palette for a requested mode plus the CSS that implements
// "auto". Identical in shape to Theme.resolve so the two designers behave the same way.
func (c chromeTheme) resolve(mode string) (ChromePalette, string) {
	switch normLower(mode) {
	case "light":
		return c.Light, ""
	case "dark":
		return c.Dark, ""
	case "auto":
		base, alt, query := c.Light, c.Dark, "dark"
		if c.NativeMode == "dark" {
			base, alt, query = c.Dark, c.Light, "light"
		}
		return base, alt.mediaBlock(query)
	default:
		if c.NativeMode == "dark" {
			return c.Dark, ""
		}
		return c.Light, ""
	}
}

// mediaBlock renders this palette as a prefers-color-scheme override of the custom
// properties — one block switches the whole window with no duplicated rule.
func (p ChromePalette) mediaBlock(scheme string) string {
	return "@media (prefers-color-scheme:" + scheme + "){:root{" + p.vars() + "}}"
}

func (p ChromePalette) vars() string {
	return "--wbd:" + p.WindowBorder +
		";--tbg:" + p.TitleBg + ";--ttx:" + p.TitleText +
		";--ubg:" + p.UriBg + ";--ubd:" + p.UriBorder +
		";--uhost:" + p.UriHost + ";--udim:" + p.UriDim +
		";--selfg:" + p.SelFg + ";--selbg:" + p.SelBg +
		";--ctlh:" + p.CtlHover + ";--ctlx:" + p.CtlClose +
		";--sslh:" + p.SslHover + ";--ssla:" + p.SslActive +
		";--pbg:" + p.PanelBg + ";--pbd:" + p.PanelBorder + ";--ptx:" + p.PanelText +
		";--prh:" + p.PanelRowHov + ";--peh:" + p.PanelEscHov +
		";--shell:" + p.ShellBg
}

// ── inline icons ─────────────────────────────────────────────────────────────
//
// Drawn rather than referenced (deviation 3 above). currentColor everywhere, so one
// CSS rule recolours them when the scheme switches — which is also why upstream's pile
// of `filter: brightness()/contrast()` hacks for recolouring PNG/SVG files is gone.

const (
	icoSSL = `<svg viewBox="0 0 16 16" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.4" aria-hidden="true">` +
		`<rect x="3.2" y="7" width="9.6" height="6.3" rx="1.2"/><path d="M5.6 7V5.2a2.4 2.4 0 0 1 4.8 0V7"/></svg>`
	icoCookie = `<svg viewBox="0 0 16 16" width="14" height="14" fill="currentColor" aria-hidden="true">` +
		`<path d="M8 1.6a6.4 6.4 0 1 0 6.4 6.4 3.2 3.2 0 0 1-4-4A6.4 6.4 0 0 0 8 1.6z" fill="none" stroke="currentColor" stroke-width="1.3"/>` +
		`<circle cx="6" cy="7" r="1"/><circle cx="9.4" cy="10" r="1"/><circle cx="5.6" cy="10.6" r=".8"/></svg>`
	icoGear = `<svg viewBox="0 0 16 16" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.35" aria-hidden="true">` +
		`<path d="M2.4 5.2h11.2M2.4 10.8h11.2"/><circle cx="6" cy="5.2" r="1.7" fill="var(--pbg,#fff)"/>` +
		`<circle cx="10.4" cy="10.8" r="1.7" fill="var(--pbg,#fff)"/></svg>`
	icoChevron = `<svg viewBox="0 0 8 12" width="7" height="10" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true">` +
		`<path d="M2 1.5L6 6l-4 4.5"/></svg>`
	icoNewTab = `<svg viewBox="0 0 14 14" width="11" height="11" fill="none" stroke="currentColor" stroke-width="1.3" aria-hidden="true">` +
		`<path d="M7.5 2h4.5v4.5M12 2L6.5 7.5"/><path d="M10 9.5V12H2V4h2.5"/></svg>`
	icoClose = `<svg viewBox="0 0 12 12" width="10" height="10" fill="none" stroke="currentColor" stroke-width="1.4" aria-hidden="true">` +
		`<path d="M2.5 2.5l7 7M9.5 2.5l-7 7"/></svg>`
	icoMinimize = `<svg viewBox="0 0 12 12" width="10" height="10" fill="none" stroke="currentColor" stroke-width="1.2" aria-hidden="true">` +
		`<path d="M2 6.2h8"/></svg>`
	icoMaximize = `<svg viewBox="0 0 12 12" width="10" height="10" fill="none" stroke="currentColor" stroke-width="1.2" aria-hidden="true">` +
		`<rect x="2.3" y="2.3" width="7.4" height="7.4"/></svg>`
	// The default tab icon when the operator uploads none: a neutral globe, because a
	// real brand favicon would be both a trademark decision and a static IOC.
	icoGlobe = `<svg viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="#5f6368" stroke-width="1.2" aria-hidden="true">` +
		`<circle cx="8" cy="8" r="6.2"/><path d="M1.8 8h12.4M8 1.8c3 3.4 3 9 0 12.4M8 1.8c-3 3.4-3 9 0 12.4"/></svg>`
)

// winKindCSS / macKindCSS are the parts that actually differ between the two chromes:
// control geometry, title alignment, bar heights. They are named consts rather than
// being inlined into each layout because the chrome=auto swap injects macKindCSS at
// runtime — one source for the macOS look instead of a second copy that drifts.
//
// The macOS window is reachable by CSS alone even though its markup order differs,
// because `.pop-control-btns{order:-1}` moves the traffic lights ahead of the logo and
// title in the flex row. That is what makes the runtime swap possible at all.
const winKindCSS = `
  .pop-title-bar{padding:0 0 0 5px;height:30px}
  #pop-logo{padding-left:5px;width:18px;height:18px;margin-right:6px;pointer-events:none;display:flex;align-items:center}
  #pop-title-text{font-size:12px;font-weight:400;width:86%;justify-content:flex-start}
  #pop-uri-bar{height:34px;border-bottom:none}
  .pop-control-btns>div{padding:7px 17px;height:30px;color:var(--ttx)}
  .pop-control-btns div:first-child{opacity:.7}
  .pop-control-btns div:hover{background:var(--ctlh);opacity:1}
  .pop-control-btns div:last-child:hover{background:var(--ctlx);opacity:.9;color:#fff}
`

const macKindCSS = `
  #pop-window{border:1px solid var(--wbd)}
  .pop-title-bar{padding:0 10px;height:30px}
  #pop-logo{width:16px;height:16px;margin:0 6px 0 2px;pointer-events:none;display:flex;align-items:center}
  #pop-title-text{font-size:15px;font-weight:500;opacity:1;width:calc(90% - 62px);justify-content:center}
  #pop-uri-bar{height:28px;border-bottom:1px solid var(--ubd)}
  .pop-control-btns{order:-1;gap:8px;margin-right:6px}
  .pop-control-btns>div{width:12px;height:12px;border-radius:12px;padding:0;overflow:hidden;cursor:default}
  .pop-control-btns>div svg{display:none}
  #pop-control-esc{background:#ff5f57}
  #pop-control-min{background:#febc2e}
  #pop-control-max{background:#28c840}
  .pop-control-btns>div:hover{filter:brightness(.92)}
`

// ── shared window CSS ────────────────────────────────────────────────────────
//
// Every rule here is upstream's, with the colours lifted into the custom properties
// defined above. The two per-kind templates below add only what actually differs.

const bitbSharedCSS = `
  #pop-window{font-family:{{font}};background:transparent;border-radius:7px;position:fixed;
    overflow-y:auto;box-shadow:0 10px 30px rgba(0,0,0,.2);z-index:9999;pointer-events:none;display:none}
  #pop-shell{border-radius:7px;position:fixed;overflow:hidden;background:var(--shell);z-index:1000;display:none}
  #pop-frame{position:fixed;border:0;z-index:9998;pointer-events:auto!important;display:none;background:var(--shell)}
  #pop-head,#pop-ssl{pointer-events:auto}
  .pop-title-bar{user-select:none;border:none;display:flex;align-items:center;opacity:1;
    border-radius:7px 7px 0 0;position:initial!important;background:var(--tbg)}
  #pop-title-text{color:var(--ttx);vertical-align:middle;display:flex;align-items:center;
    white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  #pop-uri-bar{background:var(--ubg);width:100%;display:flex;align-items:center;white-space:nowrap;
    overflow:hidden;text-overflow:ellipsis;-ms-overflow-style:none;scrollbar-width:none;user-select:all}
  #pop-uri-bar::-webkit-scrollbar{display:none}
  #pop-uri-bar ::selection{color:var(--selfg);background:var(--selbg)}
  #pop-ssl-icon{height:25px;width:25px;min-height:25px;min-width:25px;border-radius:25px;
    margin:0 3px;display:flex;align-items:center;justify-content:center;cursor:pointer;color:var(--udim)}
  #pop-ssl-icon:hover{background:var(--sslh)}
  #pop-ssl-icon.visible{background:var(--ssla)}
  #pop-uri-prefix{width:0;height:0;opacity:0;color:var(--udim);font-size:14px}
  #pop-uri-host{color:var(--uhost);font-size:14px}
  #pop-uri-path{color:var(--udim);font-size:14px;white-space:nowrap;overflow:hidden;
    text-overflow:ellipsis;padding-right:3px}
  .pop-control-btns{display:flex;flex-direction:row;justify-content:right;align-items:center}
  .pop-control-btns>div{background:transparent;display:flex;justify-content:center;align-items:center;cursor:default}
  /* Realistic site-information panel (Chrome's padlock dropdown) */
  #pop-ssl{font-size:12px;line-height:1.5;color:var(--ptx);width:300px;background:var(--pbg);
    border-radius:0 0 3px 3px;position:relative;top:-1px;display:none;border:1px solid var(--pbd);
    box-shadow:0 4px 8px rgba(0,0,0,.1)}
  #pop-ssl.visible{display:block!important}
  #pop-ssl-container{display:flex;flex-direction:column;padding:7px 0}
  #pop-ssl-head{display:flex;flex-direction:row;align-items:center;justify-content:space-between;padding:9px 5px 9px 16px}
  #pop-ssl-head-title{font-size:16px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  #pop-ssl-head-esc{width:25px;height:25px;min-width:25px;border-radius:25px;background:transparent;
    display:flex;align-items:center;justify-content:center;cursor:pointer}
  #pop-ssl-head-esc:hover{background:var(--peh)}
  #pop-ssl-body{display:flex;flex-direction:column;padding-bottom:5px}
  .pop-ssl-row{display:flex;flex-direction:row;justify-content:space-between;align-items:center;
    padding:8px 14px 8px 13px;cursor:pointer}
  .pop-ssl-row:hover{background:var(--prh)}
  .pop-ssl-row-left{display:flex;flex-direction:row;justify-content:flex-start;align-items:center}
  .pop-ssl-row-pre{margin:3px 12px 3px 3px;display:flex;align-items:center}
  .pop-ssl-row-text{font-size:13px}
  .pop-ssl-row-post{display:flex;align-items:center;opacity:.75}
  /* Landing page behind the window, and the dimming sheet over it */
  #bitb-landing{position:fixed;inset:0;width:100%;height:100%;overflow:auto;z-index:1;background:#eef0f3}
  /* A cloned login page is a whole document and gets its own frame (see
     landingBody). It fills the landing area: the clone IS the lure page in that
     case, so anything less than the full area would show the landing div's own
     background around it and give the composition away. */
  #bitb-clone{position:absolute;inset:0;width:100%;height:100%;border:0;display:block}
  #bitb-dim{position:fixed;inset:0;background:rgba(0,0,0,.35);z-index:900;display:none}
`

// ── Chrome on Windows ────────────────────────────────────────────────────────
//
// Placeholders: {{font}} {{vars}} {{dark_block}} {{shared_css}} {{title}} {{favicon}}
// {{tabicon}} {{win_title}} {{uri_prefix}} {{uri_host}} {{uri_path}} {{ssl_host}}
// {{ssl_secure}} {{ssl_cookies}} {{ssl_settings}} {{landing}} {{frame}} {{banner}} {{js}}

const winChromeWindow = `<!DOCTYPE html>
<html lang="{{lang}}">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>{{title}}</title>
{{favicon}}
<style>
  :root{{{vars}}}
  {{dark_block}}
  *{box-sizing:border-box;margin:0;padding:0}
  html,body{height:100%;overflow:hidden}
  body{font-family:{{font}}}
{{shared_css}}
{{kind_css}}
</style>
</head>
<body>
{{banner}}
<div id="bitb-landing">{{landing}}</div>
<div id="bitb-dim"></div>
<div id="pop-shell"></div>
<div id="pop-window">
  <div id="pop-head">
    <div id="pop-title-bar" class="pop-title-bar">
      <span id="pop-logo">{{tabicon}}</span>
      <span id="pop-title-text">{{win_title}}</span>
      <div class="pop-control-btns">
        <div id="pop-control-min">` + icoMinimize + `</div>
        <div id="pop-control-max">` + icoMaximize + `</div>
        <div id="pop-control-esc">` + icoClose + `</div>
      </div>
    </div>
    <div id="pop-uri-bar">
      <div id="pop-ssl-icon">` + icoSSL + `</div>
      <span id="pop-uri-prefix">{{uri_prefix}}</span><span id="pop-uri-host">{{uri_host}}</span><span id="pop-uri-path">{{uri_path}}</span>
    </div>
  </div>
  <div id="pop-ssl">
    <div id="pop-ssl-container">
      <div id="pop-ssl-head">
        <div id="pop-ssl-head-title">{{ssl_host}}</div>
        <div id="pop-ssl-head-esc">` + icoClose + `</div>
      </div>
      <div id="pop-ssl-body">
        <div class="pop-ssl-row">
          <div class="pop-ssl-row-left"><div class="pop-ssl-row-pre">` + icoSSL + `</div>
            <div id="pop-ssl-text-1" class="pop-ssl-row-text">{{ssl_secure}}</div></div>
          <div class="pop-ssl-row-post">` + icoChevron + `</div>
        </div>
        <div class="pop-ssl-row">
          <div class="pop-ssl-row-left"><div class="pop-ssl-row-pre">` + icoCookie + `</div>
            <div id="pop-ssl-text-2" class="pop-ssl-row-text">{{ssl_cookies}}</div></div>
          <div class="pop-ssl-row-post">` + icoChevron + `</div>
        </div>
        <div class="pop-ssl-row">
          <div class="pop-ssl-row-left"><div class="pop-ssl-row-pre">` + icoGear + `</div>
            <div id="pop-ssl-text-3" class="pop-ssl-row-text">{{ssl_settings}}</div></div>
          <div class="pop-ssl-row-post">` + icoNewTab + `</div>
        </div>
      </div>
    </div>
  </div>
</div>
{{frame}}
<script>
{{js}}
</script>
</body>
</html>`

// ── Chrome on macOS ──────────────────────────────────────────────────────────
//
// The real differences: traffic-light controls on the LEFT, a centred 15px title, a
// 28px URL bar with a hairline, and a 1px window border.

const macChromeWindow = `<!DOCTYPE html>
<html lang="{{lang}}">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>{{title}}</title>
{{favicon}}
<style>
  :root{{{vars}}}
  {{dark_block}}
  *{box-sizing:border-box;margin:0;padding:0}
  html,body{height:100%;overflow:hidden}
  body{font-family:{{font}}}
{{shared_css}}
{{kind_css}}
</style>
</head>
<body>
{{banner}}
<div id="bitb-landing">{{landing}}</div>
<div id="bitb-dim"></div>
<div id="pop-shell"></div>
<div id="pop-window">
  <div id="pop-head">
    <div id="pop-title-bar" class="pop-title-bar">
      <div class="pop-control-btns">
        <div id="pop-control-esc">` + icoClose + `</div>
        <div id="pop-control-min">` + icoMinimize + `</div>
        <div id="pop-control-max">` + icoMaximize + `</div>
      </div>
      <span id="pop-logo">{{tabicon}}</span>
      <span id="pop-title-text">{{win_title}}</span>
    </div>
    <div id="pop-uri-bar">
      <div id="pop-ssl-icon">` + icoSSL + `</div>
      <span id="pop-uri-prefix">{{uri_prefix}}</span><span id="pop-uri-host">{{uri_host}}</span><span id="pop-uri-path">{{uri_path}}</span>
    </div>
  </div>
  <div id="pop-ssl">
    <div id="pop-ssl-container">
      <div id="pop-ssl-head">
        <div id="pop-ssl-head-title">{{ssl_host}}</div>
        <div id="pop-ssl-head-esc">` + icoClose + `</div>
      </div>
      <div id="pop-ssl-body">
        <div class="pop-ssl-row">
          <div class="pop-ssl-row-left"><div class="pop-ssl-row-pre">` + icoSSL + `</div>
            <div id="pop-ssl-text-1" class="pop-ssl-row-text">{{ssl_secure}}</div></div>
          <div class="pop-ssl-row-post">` + icoChevron + `</div>
        </div>
        <div class="pop-ssl-row">
          <div class="pop-ssl-row-left"><div class="pop-ssl-row-pre">` + icoCookie + `</div>
            <div id="pop-ssl-text-2" class="pop-ssl-row-text">{{ssl_cookies}}</div></div>
          <div class="pop-ssl-row-post">` + icoChevron + `</div>
        </div>
        <div class="pop-ssl-row">
          <div class="pop-ssl-row-left"><div class="pop-ssl-row-pre">` + icoGear + `</div>
            <div id="pop-ssl-text-3" class="pop-ssl-row-text">{{ssl_settings}}</div></div>
          <div class="pop-ssl-row-post">` + icoNewTab + `</div>
        </div>
      </div>
    </div>
  </div>
</div>
{{frame}}
<script>
{{js}}
</script>
</body>
</html>`
