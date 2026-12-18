package webweapon

import (
	"encoding/base64"
	"strings"
	"testing"
)

// ── chrome themes ────────────────────────────────────────────────────────────

func TestEveryChromeHasBothPalettes(t *testing.T) {
	if len(chromeThemes) != 2 {
		t.Errorf("%d chrome themes; upstream ships exactly two and inventing more would be guesswork", len(chromeThemes))
	}
	for kind, ct := range chromeThemes {
		if ct.Kind != kind {
			t.Errorf("%s: Kind field says %q", kind, ct.Kind)
		}
		if ct.Layout == "" || ct.KindCSS == "" || ct.Font == "" {
			t.Errorf("%s: missing layout, kind CSS or font", kind)
		}
		if ct.Light == ct.Dark {
			t.Errorf("%s: the palettes are identical — a scheme switch would do nothing", kind)
		}
		for name, pal := range map[string]ChromePalette{"light": ct.Light, "dark": ct.Dark} {
			for field, v := range map[string]string{
				"TitleBg": pal.TitleBg, "TitleText": pal.TitleText, "UriBg": pal.UriBg,
				"UriHost": pal.UriHost, "UriDim": pal.UriDim, "PanelBg": pal.PanelBg,
				"PanelBorder": pal.PanelBorder, "PanelText": pal.PanelText,
				"ShellBg": pal.ShellBg, "WindowBorder": pal.WindowBorder,
			} {
				if strings.TrimSpace(v) == "" {
					t.Errorf("%s %s palette: %s is empty", kind, name, field)
				}
			}
		}
		if luminance(ct.Light.TitleBg) <= luminance(ct.Dark.TitleBg) {
			t.Errorf("%s: the light title bar (%s) is not lighter than the dark one (%s)",
				kind, ct.Light.TitleBg, ct.Dark.TitleBg)
		}
	}
}

func TestChromeModeSelectsPalette(t *testing.T) {
	for kind, ct := range chromeThemes {
		light, err := BITB(bitbOpts(BITBOptions{Chrome: kind, ChromeMode: "light"}))
		if err != nil {
			t.Fatal(err)
		}
		dark, err := BITB(bitbOpts(BITBOptions{Chrome: kind, ChromeMode: "dark"}))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(light), "--tbg:"+ct.Light.TitleBg) {
			t.Errorf("%s light mode did not use the light title bar", kind)
		}
		if !strings.Contains(string(dark), "--tbg:"+ct.Dark.TitleBg) {
			t.Errorf("%s dark mode did not use the dark title bar", kind)
		}
		for mode, page := range map[string][]byte{"light": light, "dark": dark} {
			if strings.Contains(string(page), "prefers-color-scheme") {
				t.Errorf("%s %s mode emitted a media query; an explicit mode must pin the look", kind, mode)
			}
		}
		auto, err := BITB(bitbOpts(BITBOptions{Chrome: kind, ChromeMode: "auto"}))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(auto), "prefers-color-scheme:dark") ||
			!strings.Contains(string(auto), "--tbg:"+ct.Dark.TitleBg) {
			t.Errorf("%s auto mode does not carry the dark scheme", kind)
		}
	}
}

// chrome=auto must ship the macOS look AND the detection, and a fixed chrome neither.
func TestChromeAutoSwapsAtRuntime(t *testing.T) {
	auto, err := BITB(bitbOpts(BITBOptions{Chrome: ChromeAuto}))
	if err != nil {
		t.Fatal(err)
	}
	s := string(auto)
	for _, want := range []string{"userAgentData", "mac|darwin", "#pop-control-esc{background:#ff5f57}"} {
		if !strings.Contains(s, want) {
			t.Errorf("chrome=auto is missing %q", want)
		}
	}
	// The macOS geometry must come with it, or the frame would sit 6px wrong.
	if !strings.Contains(s, "HEAD=58") {
		t.Error("chrome=auto does not correct the head height for macOS")
	}
	fixed, err := BITB(bitbOpts(BITBOptions{Chrome: ChromeWindows}))
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"userAgentData", "#ff5f57"} {
		if strings.Contains(string(fixed), bad) {
			t.Errorf("a fixed chrome shipped the auto-detection artifact %q", bad)
		}
	}
}

// ── target URL ───────────────────────────────────────────────────────────────

// The URL bar IS the attack. A malformed target would render a bar that reads wrong,
// so it must fail the build rather than produce a broken lure.
func TestTargetURLValidation(t *testing.T) {
	bad := map[string]string{
		"empty":     "",
		"blank":     "   ",
		"no scheme": "login.microsoftonline.com/common",
		"host only": "https://",
		"ftp":       "ftp://files.example.com/",
		"data":      "data:text/html,<h1>x",
	}
	for name, raw := range bad {
		if _, err := BITB(BITBOptions{TargetURL: raw}); err == nil {
			t.Errorf("%s (%q) was accepted", name, raw)
		}
	}
	good := []string{
		"https://login.microsoftonline.com/",
		"https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=x&y=2",
		"https://accounts.google.com/signin/v2/identifier",
		"http://intranet.corp.local/sso", // internal targets are genuinely http sometimes
	}
	for _, raw := range good {
		if _, err := BITB(BITBOptions{TargetURL: raw}); err != nil {
			t.Errorf("%q was refused: %v", raw, err)
		}
	}
}

func TestURLBarSplit(t *testing.T) {
	b, err := BITB(BITBOptions{TargetURL: "https://login.microsoftonline.com/common/oauth2?a=1&b=2"})
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	// Chrome renders the host prominently and dims scheme and path; the markup has to
	// split them into the three spans for that to be possible at all.
	if !strings.Contains(s, `id="pop-uri-host">login.microsoftonline.com<`) {
		t.Error("the host is not in its own span")
	}
	if !strings.Contains(s, `id="pop-uri-path">/common/oauth2?a=1&amp;b=2<`) {
		t.Errorf("path+query not rendered as Chrome shows them")
	}
	if !strings.Contains(s, `id="pop-uri-prefix">https:<`) {
		t.Error("the scheme is not in its own (hidden) span")
	}
	// A bare host must still show a path, as a browser does.
	b2, _ := BITB(BITBOptions{TargetURL: "https://example.com"})
	if !strings.Contains(string(b2), `id="pop-uri-path">/<`) {
		t.Error("a bare host should display the root path")
	}
}

// ── artifact hygiene ─────────────────────────────────────────────────────────

func bitbOpts(o BITBOptions) BITBOptions {
	if o.TargetURL == "" {
		o.TargetURL = "https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=4765"
	}
	return o
}

// render() is single-pass, so a placeholder inside an inserted VALUE is not rescanned.
// That shipped a literal "{{font}}" into the stylesheet once; this is the guard.
func TestNoUnresolvedPlaceholdersInAnyBITBArtifact(t *testing.T) {
	n := 0
	for _, ck := range []ChromeKind{ChromeWindows, ChromeMac, ChromeAuto} {
		for _, mode := range []string{"", "light", "dark", "auto"} {
			for _, lang := range []string{"", "de", "pl", "auto"} {
				for _, obf := range []BITBObf{BITBObfNone, BITBObfRevB64, BITBObfCharCode} {
					for _, preview := range []bool{false, true} {
						b, err := BITB(bitbOpts(BITBOptions{
							Chrome: ck, ChromeMode: mode, Lang: lang,
							Obfuscate: obf, Preview: preview, AutoOpen: true,
						}))
						if err != nil {
							t.Fatalf("%s/%s/%s/%s: %v", ck, mode, lang, obf, err)
						}
						if i := strings.Index(string(b), "{{"); i >= 0 {
							t.Fatalf("%s/%s/%s/%s: unresolved placeholder %q",
								ck, mode, lang, obf, string(b)[i:i+40])
						}
						n++
					}
				}
			}
		}
	}
	t.Logf("checked %d page variants", n)
}

// THE anti-regression for the ported sources: BITB-framwork loads jQuery from
// googleapis, remixicon from jsdelivr and favicons from google.com/s2/favicons, and
// frameless-bitb injects jQuery too. A lure that makes three third-party requests
// before it renders is not self-contained, and each one is a detection opportunity.
func TestBITBPageIsSelfContained(t *testing.T) {
	for _, ck := range []ChromeKind{ChromeWindows, ChromeMac, ChromeAuto} {
		b, err := BITB(bitbOpts(BITBOptions{Chrome: ck, AutoOpen: true}))
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		for _, bad := range []string{
			"ajax.googleapis.com", "cdn.jsdelivr.net", "google.com/s2/favicons",
			"jquery", "remixicon", "@import", "assets.calendly.com",
		} {
			if strings.Contains(strings.ToLower(s), bad) {
				t.Errorf("%s: page references %q — it must be one self-contained file", ck, bad)
			}
		}
		// The ONLY external URL allowed is the spoofed target, which the frame loads
		// on purpose from JS. No TAG may reference anything off-host.
		for _, tag := range []string{"<script src=", "<link href=\"http", "<link rel=\"stylesheet\" href=\"http",
			"<img src=\"http", "<iframe src=\"http"} {
			if strings.Contains(s, tag) {
				t.Errorf("%s: an external resource reference survived (%s)", ck, tag)
			}
		}
	}
}

// ── preview safety ───────────────────────────────────────────────────────────

// A preview renders in the OPERATOR's browser. If it loaded the target, the operator's
// own console would fetch the phishing destination — into their history, their proxy
// log and the target's access log.
func TestPreviewDoesNotLoadTheTarget(t *testing.T) {
	target := "https://login.microsoftonline.com/common/oauth2/v2.0/authorize"
	prev, err := BITB(BITBOptions{TargetURL: target, Preview: true, AutoOpen: true})
	if err != nil {
		t.Fatal(err)
	}
	s := string(prev)
	// The URL may appear as DISPLAY text (that is the whole trick) but must never be
	// assigned to the frame — and in preview the assignment is not in the file at all,
	// so there is no runtime flag left to flip.
	if strings.Contains(s, ".src=") && strings.Contains(s, target+`";`) {
		t.Error("the preview assigns the target to the frame")
	}
	if !strings.Contains(s, "PREVIEW") {
		t.Error("the preview carries no banner saying it is inert")
	}
	live, err := BITB(BITBOptions{TargetURL: target, AutoOpen: true})
	if err != nil {
		t.Fatal(err)
	}
	ls := string(live)
	// A live build must contain NO preview strings at all — they are unique to this
	// generator and would be a giveaway in a delivered lure.
	for _, bad := range []string{"PREVIEW", "pvbanner", "inert"} {
		if strings.Contains(ls, bad) {
			t.Errorf("a live build contains the preview string %q", bad)
		}
	}
	if !strings.Contains(ls, jsString(target)) {
		t.Error("a live build does not load the target in the frame")
	}
}

// ── obfuscation ──────────────────────────────────────────────────────────────

func TestObfuscationHidesTheSpoofedHost(t *testing.T) {
	host := "login.microsoftonline.com"
	plain, err := BITB(bitbOpts(BITBOptions{Obfuscate: BITBObfNone}))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(plain), host) {
		t.Fatal("without obfuscation the host should be plain text")
	}
	for _, m := range []BITBObf{BITBObfRevB64, BITBObfCharCode} {
		b, err := BITB(bitbOpts(BITBOptions{Obfuscate: m, Landing: "<div>x</div>"}))
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		// The markup still carries the host for a no-JS fallback; what obfuscation
		// buys is that the JS does not ALSO hand a scanner the string. Assert on the
		// script block, which is where the method actually applies.
		i := strings.LastIndex(s, "<script>")
		if i < 0 {
			t.Fatal("no script block")
		}
		if strings.Contains(s[i:], host) {
			t.Errorf("%s: the host is still plain text in the script", m)
		}
	}
	// revb64 must be the exact scheme upstream uses, or an operator who knows
	// frameless-bitb's demo-obfuscator would be surprised.
	enc := revB64(host)
	if !strings.HasPrefix(enc, "OBFS") || !strings.HasSuffix(enc, "END") {
		t.Errorf("revB64 wrapper changed: %q", enc)
	}
	inner := enc[4 : len(enc)-3]
	rev := []rune(inner)
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	dec, err := base64.StdEncoding.DecodeString(string(rev))
	if err != nil || string(dec) != host {
		t.Errorf("revB64 does not round-trip: %v / %q", err, dec)
	}
}

// Non-ASCII must survive charcode, or every localised panel label breaks.
func TestCharCodeRoundTripsNonASCII(t *testing.T) {
	for _, s := range []string{"Die Verbindung ist sicher", "Połączenie jest bezpieczne", "La connessione è sicura"} {
		js := charCodeJS(s)
		if !strings.HasPrefix(js, "String.fromCharCode(") {
			t.Fatalf("unexpected form: %s", js)
		}
		var got []rune
		units := utf16Units(s)
		for _, u := range units {
			_ = u
		}
		// Reconstruct from the emitted numbers to prove the encoding is lossless.
		nums := strings.TrimSuffix(strings.TrimPrefix(js, "String.fromCharCode("), ")")
		var us []uint16
		for _, part := range strings.Split(nums, ",") {
			var n uint16
			for _, c := range part {
				n = n*10 + uint16(c-'0')
			}
			us = append(us, n)
		}
		got = utf16Decode(us)
		if string(got) != s {
			t.Errorf("charcode lost data: %q -> %q", s, string(got))
		}
	}
	if charCodeJS("") != `""` {
		t.Error("an empty string should emit an empty literal, not fromCharCode()")
	}
}

// ── localisation ─────────────────────────────────────────────────────────────

// The site-information panel shows Chrome's OWN localised labels. A German victim
// reading "Connection is secure" in an otherwise German window is the same tell the
// English ClickFix steps were.
func TestBITBPanelIsLocalised(t *testing.T) {
	for _, code := range LocaleKeys() {
		loc := locales[code]
		for field, v := range map[string]string{
			"SSLSecure": loc.SSLSecure, "SSLCookies": loc.SSLCookies,
			"SSLSettings": loc.SSLSettings, "BITBSignIn": loc.BITBSignIn,
			"BITBPortalTitle": loc.BITBPortalTitle, "BITBPortalNote": loc.BITBPortalNote,
		} {
			if strings.TrimSpace(v) == "" {
				t.Errorf("locale %q: %s is empty", code, field)
			}
		}
		b, err := BITB(bitbOpts(BITBOptions{Lang: code}))
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		for _, want := range []string{loc.SSLSecure, loc.SSLCookies, loc.SSLSettings} {
			if !strings.Contains(s, escAttr(want)) {
				t.Errorf("%s: panel label %q missing", code, want)
			}
		}
		if code == "en" {
			continue
		}
		for _, bad := range []string{"Connection is secure", "Cookies and site data", "Site settings"} {
			if strings.Contains(s, bad) {
				t.Errorf("%s: the English panel label %q survived", code, bad)
			}
		}
		if !strings.Contains(s, `<html lang="`+code+`">`) {
			t.Errorf("%s: html lang not set", code)
		}
	}
}

// ── assets ───────────────────────────────────────────────────────────────────

func TestFaviconAndTabIcon(t *testing.T) {
	png := pngBytes()
	b, err := BITB(bitbOpts(BITBOptions{Favicon: png, TabIcon: png}))
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	enc := base64.StdEncoding.EncodeToString(png)
	if !strings.Contains(s, `<link rel="icon" href="data:image/png;base64,`+enc) {
		t.Error("the favicon is not embedded as a data URI")
	}
	if strings.Count(s, "data:image/png;base64,"+enc) != 2 {
		t.Error("the tab icon was not embedded alongside the favicon")
	}
	// Without an upload the window gets a neutral globe, never a brand mark: a built-in
	// Microsoft favicon would be a trademark decision and a static IOC.
	plain, _ := BITB(bitbOpts(BITBOptions{}))
	if strings.Contains(string(plain), "data:image") {
		t.Error("a build without uploads embedded a raster asset")
	}
	if !strings.Contains(string(plain), `id="pop-logo"`) {
		t.Error("no tab icon slot at all")
	}

	// ICO is accepted here specifically because a favicon is the one place it is normal.
	ico := []byte{0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x10, 0x10, 0, 0, 0, 0, 0, 0}
	if _, err := BITB(bitbOpts(BITBOptions{Favicon: ico})); err != nil {
		t.Errorf("an ICO favicon was refused: %v", err)
	}
	if _, err := BITB(bitbOpts(BITBOptions{Favicon: []byte("MZ\x90\x00 not an image")})); err == nil {
		t.Error("a non-image favicon was accepted")
	}
	big := append(pngBytes(), make([]byte, MaxLogoBytes)...)
	if _, err := BITB(bitbOpts(BITBOptions{TabIcon: big})); err == nil {
		t.Error("an oversized tab icon was accepted")
	}
}

// ── landing page ─────────────────────────────────────────────────────────────

func TestLandingPage(t *testing.T) {
	// The operator's own HTML goes in verbatim — that is the contract.
	own := `<main id="mine"><h1>Acme Document Portal</h1><button id="bitb-trigger">Open</button></main>`
	b, err := BITB(bitbOpts(BITBOptions{Landing: own}))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), own) {
		t.Error("the operator's landing HTML was not inlined verbatim")
	}
	// The built-in one must carry a trigger wired to the window, or the lure is a
	// landing page with no way in.
	def, err := BITB(bitbOpts(BITBOptions{Lang: "de"}))
	if err != nil {
		t.Fatal(err)
	}
	s := string(def)
	if !strings.Contains(s, `id="bitb-trigger"`) {
		t.Error("the default landing page has no trigger")
	}
	if !strings.Contains(s, "window.bitbOpen") {
		t.Error("no public open hook for an operator's own landing page to call")
	}
	if !strings.Contains(s, escAttr(locales["de"].BITBPortalTitle)) {
		t.Error("the default landing page was not localised")
	}
	// AutoOpen is the aggressive variant and must actually open on load.
	auto, _ := BITB(bitbOpts(BITBOptions{AutoOpen: true}))
	if !strings.Contains(string(auto), "if(true){openWin();}") {
		t.Error("AutoOpen does not open the window on load")
	}
	noAuto, _ := BITB(bitbOpts(BITBOptions{}))
	if strings.Contains(string(noAuto), "if(true){openWin();}") {
		t.Error("the window opens without a gesture even though AutoOpen is off")
	}
}

// ── honesty surface ──────────────────────────────────────────────────────────

func TestBITBTechniquesAndRestGaps(t *testing.T) {
	for _, want := range []string{"T1566.002", "T1056.003", "T1036.005", "T1204.001"} {
		found := false
		for _, got := range BITBTechniques() {
			if got == want {
				found = true
			}
		}
		if !found {
			t.Errorf("technique %s not claimed", want)
		}
	}
	joined := strings.ToLower(strings.Join(BITBRestGaps(), " "))
	// The things an operator will otherwise discover the hard way.
	for _, must := range []string{
		"x-frame-options", "frameless", "password manager", "alt-tab",
		"mobile", "chrome-on-windows", "evilginx", "not a file",
	} {
		if !strings.Contains(joined, must) {
			t.Errorf("the BITB honesty surface does not mention %q", must)
		}
	}
	if len(BITBObfuscations()) != 3 {
		t.Errorf("%d obfuscation methods offered, want 3", len(BITBObfuscations()))
	}
	for _, m := range BITBObfuscations() {
		if m.Label == "" || m.Note == "" {
			t.Errorf("obfuscation %q has no label or note", m.Key)
		}
	}
	if len(ChromeKinds()) != 3 {
		t.Errorf("%d chrome choices, want 2 + auto", len(ChromeKinds()))
	}
}

func TestBITBUnknownMode(t *testing.T) {
	_, err := BITB(bitbOpts(BITBOptions{Mode: "popup"}))
	if err == nil || !strings.Contains(err.Error(), "unknown BITB mode") {
		t.Errorf("an unknown mode should be refused clearly, got %v", err)
	}
}

// utf16Decode is the test-side inverse of utf16Units.
func utf16Decode(us []uint16) []rune {
	return utf16DecodeImpl(us)
}
