package webweapon

// Brand skins for the lure page.
//
// THE DECISION THIS REVERSES, AND WHY THAT IS THE OPERATOR'S CALL. Everything in this
// builder was deliberately brand-free until now, for two stated reasons: a real brand
// logo is a trademark decision a tool must not make for its user, and a byte-identical
// brand asset is a trivial static IOC. Both reasons still hold — but "which brand do I
// impersonate on an authorised engagement" is exactly the kind of decision that belongs
// to the operator and their rules of engagement, not to the generator. So the skins
// exist, and the honesty moved into the notes instead of into a refusal.
//
// WHAT IS AND IS NOT COPIED. These are STYLE APPROXIMATIONS built from the brands'
// public colour and type conventions plus OUR OWN primitive-SVG marks. No trademarked
// logo path data is embedded, no brand font is loaded, and nothing is traced. That is
// the same line the ClickFix brand layouts draw, and three of the marks are literally
// reused from there (Microsoft's four tiles, Google's ring, GitHub's silhouette) rather
// than drawn twice.
//
// WHAT AN OPERATOR STILL HAS TO DO. A real campaign wants the brand's actual logo, and
// embedding it is one upload away (the logo block). That upload is where the trademark
// decision and the static-signature cost land, and the rest-gaps say so.

// brandSkins are the login-page looks. Each is a LureStyle like the ported ones, so a
// brand is orthogonal to the preset and the layout: "GitLab" + "shared document portal"
// + "gate layout" is a valid combination and needs no extra wiring.
//
// LoginURL is the brand's real sign-in endpoint. The designer offers it for the fake
// address bar when the operator has not typed one — the two have to agree or the whole
// trick collapses, and typing it by hand is where that goes wrong.
var brandSkins = map[string]LureStyle{
	"microsoft": {
		Key: "microsoft", Label: "Microsoft — Entra / Office 365",
		Source:   "colour and type conventions of the Entra ID sign-in page; mark reused from this project's ClickFix Microsoft layout",
		Font:     `"Segoe UI",system-ui,-apple-system,Roboto,Helvetica,Arial,sans-serif`,
		LoginURL: "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
		Pal: map[string]string{
			"bg": "#f3f2f1", "surface": "#ffffff", "text": "#1b1b1b",
			"muted": "#605e5c", "accent": "#0067b8", "border": "#d2d0ce",
		},
		// Fluent is square: 2px, not the 6-10px everything else uses.
		Extra: `
  .lp-card{border-radius:2px;box-shadow:0 2px 6px rgba(0,0,0,.13);max-width:440px;padding:44px}
  .lp-btn{border-radius:2px;min-width:108px}
  .lp-fields input{border-radius:0;border-bottom:1px solid #605e5c;background:#fff}
`,
	},
	"google": {
		Key: "google", Label: "Google — Workspace / accounts",
		Source:   "colour and type conventions of the Google accounts sign-in page; mark reused from this project's ClickFix Google layout",
		Font:     `Roboto,"Helvetica Neue",Arial,sans-serif`,
		LoginURL: "https://accounts.google.com/signin/v2/identifier",
		Pal: map[string]string{
			"bg": "#ffffff", "surface": "#ffffff", "text": "#202124",
			"muted": "#5f6368", "accent": "#1a73e8", "border": "#dadce0",
		},
		// Google's card is a hairline-bordered 8px box with no shadow, and its primary
		// action is a pill.
		Extra: `
  .lp-card{border-radius:8px;box-shadow:none;border:1px solid #dadce0;max-width:450px;padding:48px 40px}
  .lp-btn{border-radius:100px;width:auto;min-width:88px;margin-left:auto;display:block;padding:10px 24px}
  .lp-fields input{border:1px solid #dadce0;background:#fff;border-radius:4px;height:48px}
`,
	},
	"github": {
		Key: "github", Label: "GitHub — sign in",
		Source:   "colour conventions of GitHub's dark sign-in page; mark reused from this project's ClickFix GitHub layout",
		Font:     `-apple-system,"Segoe UI","Noto Sans",Helvetica,Arial,sans-serif`,
		LoginURL: "https://github.com/login",
		Pal: map[string]string{
			"bg": "#0d1117", "surface": "#161b22", "text": "#e6edf3",
			"muted": "#8b949e", "accent": "#238636", "border": "#30363d",
		},
		Extra: `
  .lp-card{border-radius:6px;max-width:348px;padding:16px;box-shadow:none}
  .lp-btn{border-radius:6px;border:1px solid rgba(240,246,252,.1)}
  .lp-fields input{background:#0d1117;border:1px solid #30363d;color:#e6edf3;border-radius:6px;height:34px}
  .lp-files{background:#161b22}
`,
	},
	"gitlab": {
		Key: "gitlab", Label: "GitLab — sign in",
		Source:   "colour conventions of the GitLab sign-in page; own primitive-SVG mark",
		Font:     `"GitLab Sans",system-ui,-apple-system,"Segoe UI",Helvetica,Arial,sans-serif`,
		LoginURL: "https://gitlab.com/users/sign_in",
		Pal: map[string]string{
			"bg": "#fafafa", "surface": "#ffffff", "text": "#303030",
			"muted": "#666666", "accent": "#1f75cb", "border": "#dbdbdb",
		},
		Extra: `
  .lp-card{border-radius:4px;max-width:400px;box-shadow:0 1px 2px rgba(0,0,0,.08)}
  .lp-btn{border-radius:4px}
  .lp-fields input{border:1px solid #dbdbdb;background:#fff;border-radius:4px;height:36px}
  /* GitLab's orange is the brand mark's, not the primary action's. */
  .lp-note{background:rgba(252,109,38,.1);border-color:rgba(252,109,38,.3)}
  .lp-note .lp-dot{background:#fc6d26}
`,
		Mark: `<svg viewBox="0 0 24 24" width="30" height="30" aria-hidden="true">` +
			`<path d="M12 21 4 11h5z" fill="#e24329"/><path d="M12 21 20 11h-5z" fill="#e24329"/>` +
			`<path d="M4 11 2.5 15.5 12 21z" fill="#fc6d26"/><path d="M20 11 21.5 15.5 12 21z" fill="#fc6d26"/>` +
			`<path d="M4 11 6 4l3 7z" fill="#fca326"/><path d="M20 11 18 4l-3 7z" fill="#fca326"/></svg>`,
	},
	"steam": {
		Key: "steam", Label: "Steam — community sign in",
		Source:   "colour conventions of the Steam sign-in page; own primitive-SVG mark",
		Font:     `"Motiva Sans",Arial,Helvetica,sans-serif`,
		LoginURL: "https://steamcommunity.com/login/home/",
		Pal: map[string]string{
			"bg": "#1b2838", "surface": "#171a21", "text": "#c7d5e0",
			"muted": "#8f98a0", "accent": "#5c7e10", "border": "#000000",
		},
		// Steam's chrome is near-black on dark blue with a green action and square corners.
		Extra: `
  .lp-card{border-radius:3px;max-width:390px;box-shadow:0 0 12px rgba(0,0,0,.55);border-color:#000}
  .lp-btn{border-radius:2px;background:linear-gradient(to bottom,#75b022 5%,#588a1b 95%);
    color:#d2e885;text-shadow:1px 1px 0 rgba(0,0,0,.3)}
  .lp-btn:hover{background:linear-gradient(to bottom,#8ed629 5%,#6aa621 95%);color:#fff}
  .lp-fields input{background:#32353c;border:0;color:#fff;border-radius:3px;height:34px}
  .lp-files{border-color:#000;background:#16202d}
  .lp-nav{background:#171a21;color:#c7d5e0}
  .lp-foot-bar{background:#171a21;color:#8f98a0}
`,
		Mark: `<svg viewBox="0 0 24 24" width="30" height="30" fill="none" stroke="#66c0f4" stroke-width="1.6" aria-hidden="true">` +
			`<circle cx="12" cy="12" r="9.2"/><circle cx="15.2" cy="8.8" r="2.6"/>` +
			`<circle cx="8" cy="15.4" r="1.9"/><path d="M13.1 10.7 9.5 14"/></svg>`,
	},
	"okta": {
		Key: "okta", Label: "Okta — SSO sign in",
		Source:   "colour conventions of the Okta sign-in widget; own primitive-SVG mark",
		Font:     `"Inter",system-ui,-apple-system,"Segoe UI",Helvetica,Arial,sans-serif`,
		LoginURL: "https://example.okta.com/oauth2/v1/authorize",
		Pal: map[string]string{
			"bg": "#f9f9f9", "surface": "#ffffff", "text": "#1d1d21",
			"muted": "#6e6e78", "accent": "#0054b9", "border": "#e1e1e9",
		},
		Extra: `
  .lp-card{border-radius:6px;max-width:400px;box-shadow:0 2px 6px rgba(29,29,33,.12)}
  .lp-btn{border-radius:6px}
  .lp-fields input{border:1px solid #a7a7b4;background:#fff;border-radius:6px;height:40px}
`,
		// Okta's mark is a ring, which is the one logo that is honestly reproducible as
		// pure geometry.
		Mark: `<svg viewBox="0 0 24 24" width="28" height="28" aria-hidden="true">` +
			`<circle cx="12" cy="12" r="9" fill="#0054b9"/><circle cx="12" cy="12" r="3.6" fill="#fff"/></svg>`,
	},
	"apple": {
		Key: "apple", Label: "Apple — Apple ID",
		Source:   "colour and type conventions of the Apple ID sign-in page; own ABSTRACT mark (the silhouette itself is the trademark and is not reproduced)",
		Font:     `-apple-system,BlinkMacSystemFont,"SF Pro Text","Helvetica Neue",Helvetica,Arial,sans-serif`,
		LoginURL: "https://appleid.apple.com/auth/authorize",
		Pal: map[string]string{
			"bg": "#f5f5f7", "surface": "#ffffff", "text": "#1d1d1f",
			"muted": "#6e6e73", "accent": "#0071e3", "border": "#d2d2d7",
		},
		Extra: `
  .lp-card{border-radius:18px;max-width:420px;padding:40px;box-shadow:0 4px 24px rgba(0,0,0,.08)}
  .lp-btn{border-radius:12px;font-weight:400}
  .lp-fields input{border:1px solid #d2d2d7;background:#fff;border-radius:12px;height:44px}
`,
		// Deliberately NOT an apple: a circle with a leaf stroke. The real silhouette is
		// the trademark, and tracing it would be the thing this file refuses to do.
		Mark: `<svg viewBox="0 0 24 24" width="26" height="26" fill="none" stroke="#1d1d1f" stroke-width="1.6" aria-hidden="true">` +
			`<circle cx="12" cy="13.5" r="6.6"/><path d="M12 6.9c1.8-1.4 3.4-1.6 3.4-1.6s-.2 1.9-1.7 3.1"/></svg>`,
	},
	"linkedin": {
		Key: "linkedin", Label: "LinkedIn — sign in",
		Source:   "colour conventions of the LinkedIn sign-in page; own primitive-SVG mark",
		Font:     `-apple-system,system-ui,"Segoe UI",Roboto,Helvetica,Arial,sans-serif`,
		LoginURL: "https://www.linkedin.com/uas/login",
		Pal: map[string]string{
			"bg": "#f3f2ef", "surface": "#ffffff", "text": "#1b1f23",
			"muted": "#56687a", "accent": "#0a66c2", "border": "#e0dfdc",
		},
		Extra: `
  .lp-card{border-radius:8px;max-width:400px;box-shadow:0 2px 6px rgba(0,0,0,.12)}
  .lp-btn{border-radius:100px;font-weight:600}
  .lp-fields input{border:1px solid rgba(0,0,0,.6);background:#fff;border-radius:4px;height:44px}
`,
		Mark: `<svg viewBox="0 0 24 24" width="28" height="28" aria-hidden="true">` +
			`<rect x="2" y="2" width="20" height="20" rx="3.4" fill="#0a66c2"/>` +
			`<circle cx="7.6" cy="7.9" r="1.6" fill="#fff"/><rect x="6.3" y="10.4" width="2.6" height="7.3" fill="#fff"/>` +
			`<path d="M11.4 17.7v-7.3h2.5v1a3 3 0 0 1 5.1 2.2v4.1h-2.6v-3.6a1.4 1.4 0 0 0-2.8 0v3.6z" fill="#fff"/></svg>`,
	},
	"dropbox": {
		Key: "dropbox", Label: "Dropbox — sign in",
		Source:   "colour conventions of the Dropbox sign-in page; own primitive-SVG mark",
		Font:     `"Atlas Grotesk",system-ui,-apple-system,"Segoe UI",Helvetica,Arial,sans-serif`,
		LoginURL: "https://www.dropbox.com/login",
		Pal: map[string]string{
			"bg": "#ffffff", "surface": "#ffffff", "text": "#1e1919",
			"muted": "#637282", "accent": "#0061ff", "border": "#d8dbdf",
		},
		Extra: `
  .lp-card{border-radius:4px;max-width:420px;box-shadow:0 0 0 1px #d8dbdf}
  .lp-btn{border-radius:4px;font-weight:600}
  .lp-fields input{border:1px solid #c1c7cd;background:#fff;border-radius:4px;height:44px}
`,
		// Two stacked diamonds: the geometry of a box, not the logotype.
		Mark: `<svg viewBox="0 0 24 24" width="28" height="28" fill="#0061ff" aria-hidden="true">` +
			`<path d="M7 3 2 6.4l5 3.4 5-3.4z"/><path d="M17 3l5 3.4-5 3.4-5-3.4z"/>` +
			`<path d="M2 13.2l5-3.4 5 3.4-5 3.4z"/><path d="M22 13.2l-5-3.4-5 3.4 5 3.4z"/></svg>`,
	},
	"slack": {
		Key: "slack", Label: "Slack — workspace sign in",
		Source:   "colour conventions of the Slack sign-in page; own primitive-SVG mark",
		Font:     `Lato,system-ui,-apple-system,"Segoe UI",Helvetica,Arial,sans-serif`,
		LoginURL: "https://slack.com/signin",
		Pal: map[string]string{
			"bg": "#ffffff", "surface": "#ffffff", "text": "#1d1c1d",
			"muted": "#616061", "accent": "#4a154b", "border": "#dddddd",
		},
		Extra: `
  .lp-card{border-radius:8px;max-width:420px;box-shadow:0 1px 3px rgba(0,0,0,.08)}
  .lp-btn{border-radius:4px;font-weight:700;letter-spacing:.02em}
  .lp-fields input{border:1px solid #868686;background:#fff;border-radius:4px;height:44px}
`,
		// Four bars in a pinwheel: the arrangement, in the brand's four hues, without
		// the logotype's exact lozenge geometry.
		Mark: `<svg viewBox="0 0 24 24" width="28" height="28" aria-hidden="true">` +
			`<rect x="10.4" y="2" width="3.2" height="9" rx="1.6" fill="#36c5f0"/>` +
			`<rect x="10.4" y="13" width="3.2" height="9" rx="1.6" fill="#2eb67d"/>` +
			`<rect x="2" y="10.4" width="9" height="3.2" rx="1.6" fill="#ecb22e"/>` +
			`<rect x="13" y="10.4" width="9" height="3.2" rx="1.6" fill="#e01e5a"/></svg>`,
	},
	"discord": {
		Key: "discord", Label: "Discord — sign in",
		Source:   "colour conventions of the Discord sign-in page; own ABSTRACT mark",
		Font:     `"gg sans",system-ui,-apple-system,"Segoe UI",Helvetica,Arial,sans-serif`,
		LoginURL: "https://discord.com/login",
		Pal: map[string]string{
			"bg": "#5865f2", "surface": "#313338", "text": "#f2f3f5",
			"muted": "#b5bac1", "accent": "#5865f2", "border": "#3f4147",
		},
		Extra: `
  .lp-card{border-radius:8px;max-width:420px;padding:32px;box-shadow:0 8px 16px rgba(0,0,0,.24)}
  .lp-btn{border-radius:3px;font-weight:500}
  .lp-fields input{background:#1e1f22;border:1px solid #1e1f22;color:#dbdee1;border-radius:3px;height:44px}
  .lp-files{background:#2b2d31;border-color:#3f4147}
`,
		Mark: `<svg viewBox="0 0 24 24" width="30" height="30" fill="#5865f2" aria-hidden="true">` +
			`<path d="M5.4 6.6A14 14 0 0 1 12 5.4a14 14 0 0 1 6.6 1.2c2 3 2.6 6.4 2.4 9.8a13 13 0 0 1-4 2 9 9 0 0 1-.8-1.4 11 11 0 0 0 4.4-2.2 11 11 0 0 1-17.2 0A11 11 0 0 0 7.8 17a9 9 0 0 1-.8 1.4 13 13 0 0 1-4-2c-.2-3.4.4-6.8 2.4-9.8z"/>` +
			`<circle cx="9.2" cy="13" r="1.5" fill="#313338"/><circle cx="14.8" cy="13" r="1.5" fill="#313338"/></svg>`,
	},
	"adobe": {
		Key: "adobe", Label: "Adobe — Creative Cloud sign in",
		Source:   "colour conventions of the Adobe sign-in page; own primitive-SVG mark",
		Font:     `"Adobe Clean",system-ui,-apple-system,"Segoe UI",Helvetica,Arial,sans-serif`,
		LoginURL: "https://auth.services.adobe.com/en_US/index.html",
		Pal: map[string]string{
			"bg": "#ffffff", "surface": "#ffffff", "text": "#2c2c2c",
			"muted": "#6e6e6e", "accent": "#1473e6", "border": "#e1e1e1",
		},
		Extra: `
  .lp-card{border-radius:4px;max-width:420px;box-shadow:0 1px 4px rgba(0,0,0,.1)}
  .lp-btn{border-radius:16px;font-weight:700}
  .lp-fields input{border:1px solid #6e6e6e;background:#fff;border-radius:4px;height:40px}
  .lp-note{background:rgba(235,16,0,.08);border-color:rgba(235,16,0,.28)}
  .lp-note .lp-dot{background:#eb1000}
`,
		// A triangular A in Adobe red: two strokes, not the logotype.
		Mark: `<svg viewBox="0 0 24 24" width="28" height="28" fill="#eb1000" aria-hidden="true">` +
			`<path d="M9.4 3 2 21h4.1l1.4-3.7h4.3L9.4 3z"/><path d="M14.6 3 22 21h-4.3l-4.6-11.4z"/></svg>`,
	},
}

// brandSkinOrder keeps the designer's list stable and groups the obvious enterprise SSO
// targets first — those are the ones a BITB window is usually pointed at.
var brandSkinOrder = []string{
	"microsoft", "google", "okta", "apple",
	"github", "gitlab", "slack", "dropbox", "adobe", "linkedin",
	"steam", "discord",
}

// brandSkinNote is the per-skin honesty line. Identical reasoning for every brand, so it
// is generated rather than copy-pasted twelve times and allowed to drift.
func brandSkinNote(s LureStyle) string {
	note := "Style approximation: " + s.Source + ". No trademarked logo path data and no brand font are embedded."
	if s.LoginURL != "" {
		note += " Offers " + s.LoginURL + " for the fake address bar — the displayed URL and the brand have to agree or the trick collapses."
	}
	return note + " Impersonating a brand is a trademark and authorisation decision that belongs to your rules of engagement, not to this generator; and a byte-identical brand asset (an uploaded real logo) is a trivial static IOC for the campaign."
}

// BrandSkinLoginURL returns a skin's real sign-in endpoint, or "" when it has none.
func BrandSkinLoginURL(key string) string { return LureStyleFor(key).LoginURL }
