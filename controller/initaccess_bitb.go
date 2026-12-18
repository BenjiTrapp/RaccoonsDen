package main

// Browser-in-the-Browser builder API. Replaces the former HTML-smuggling endpoint,
// which was removed because the RaccDrop tool page (/tools/raccdrop) is a strict
// superset of it — see pkg/webweapon's package comment and pkg/attack, where the
// T1027.006 token moved with the capability.

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"

	"internal/sync-mesh/pkg/webweapon"
)

// POST /api/initaccess/bitb
//
//	{ targetUrl, mode?, chrome?, chromeMode?, lang?, obfuscate?, windowTitle?,
//	  landing?, triggerText?, faviconB64?, tabIconB64?, autoOpen?, preview?,
//	  framelessDomain?, upstream?, contentSelector?, donePath?, filename? }
//	→ { ok, filename, mime, techniques, restgaps, dataB64 }
//
// The two modes return different artifact KINDS — one .html page, or a .tar.gz
// deployment bundle — so the response carries the mime type and the designer uses it
// for the download rather than assuming text/html.
func handleInitAccessBITB(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST")
		return
	}
	var body struct {
		TargetURL   string `json:"targetUrl"`
		Mode        string `json:"mode"`
		Chrome      string `json:"chrome"`
		ChromeMode  string `json:"chromeMode"`
		Lang        string `json:"lang"`
		Obfuscate   string `json:"obfuscate"`
		WindowTitle string `json:"windowTitle"`
		Landing     string `json:"landing"`
		// WindowHTML is the document shown INSIDE the fake window — where a
		// cloned login page belongs. Landing is the page BEHIND it.
		WindowHTML string `json:"windowHtml"`
		// PostCapture is what the window does after a harvest; PostCaptureText
		// overrides the message.
		PostCapture     string `json:"postCapture"`
		PostCaptureText string `json:"postCaptureText"`
		// Page is the lure page as a block model — what the WYSIWYG editor posts. It
		// wins over Landing, because it is what the operator can see on the canvas.
		Page *webweapon.LurePage `json:"page"`
		// Window geometry the operator dragged/resized in the preview.
		WinX        int    `json:"winX"`
		WinY        int    `json:"winY"`
		WinW        int    `json:"winW"`
		WinH        int    `json:"winH"`
		TriggerText string `json:"triggerText"`
		FaviconB64  string `json:"faviconB64"`
		TabIconB64  string `json:"tabIconB64"`
		AutoOpen    bool   `json:"autoOpen"`
		Preview     bool   `json:"preview"`

		FramelessDomain string `json:"framelessDomain"`
		Upstream        string `json:"upstream"`
		ContentSelector string `json:"contentSelector"`
		DonePath        string `json:"donePath"`

		Filename string `json:"filename"`
		Seed     int64  `json:"seed"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}

	favicon, err := decodeOptionalB64(body.FaviconB64, "faviconB64")
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	tabIcon, err := decodeOptionalB64(body.TabIconB64, "tabIconB64")
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	// Block images arrive as base64 beside the block, because JSON has no byte type.
	// Decoding here rather than in the renderer keeps pkg/webweapon free of transport
	// concerns and gives the operator an error that names the block.
	if body.Page != nil {
		for i := range body.Page.Blocks {
			b := &body.Page.Blocks[i]
			img, err := decodeOptionalB64(b.ImageB64, fmt.Sprintf("page.blocks[%d].imageB64", i))
			if err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			b.Image = img
		}
	}

	opts := webweapon.BITBOptions{
		TargetURL:       body.TargetURL,
		Mode:            body.Mode,
		Chrome:          webweapon.ChromeKind(body.Chrome),
		ChromeMode:      body.ChromeMode,
		Lang:            body.Lang,
		Obfuscate:       webweapon.BITBObf(body.Obfuscate),
		Seed:            body.Seed,
		WindowTitle:     body.WindowTitle,
		Landing:         body.Landing,
		WindowHTML:      body.WindowHTML,
		PostCapture:     body.PostCapture,
		PostCaptureText: body.PostCaptureText,
		Page:            body.Page,
		WinX:            body.WinX,
		WinY:            body.WinY,
		WinW:            body.WinW,
		WinH:            body.WinH,
		TriggerText:     body.TriggerText,
		Favicon:         favicon,
		TabIcon:         tabIcon,
		AutoOpen:        body.AutoOpen,
		Preview:         body.Preview,
		FramelessDomain: body.FramelessDomain,
		Upstream:        body.Upstream,
		ContentSelector: body.ContentSelector,
		DonePath:        body.DonePath,
	}
	out, err := webweapon.BITB(opts)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	frameless := strings.EqualFold(strings.TrimSpace(body.Mode), "frameless")
	filename, mime := "bitb.html", "text/html"
	if frameless {
		filename, mime = "bitb-frameless.tar.gz", "application/gzip"
	}
	filename = ensureSuffix(body.Filename, filename, suffixFor(frameless))

	// A preview is a render for the operator's own screen, not a build, so it is not
	// an engagement action and must not pollute the audit. Same rule as ClickFix.
	if !body.Preview {
		detail := fmt.Sprintf("built Browser-in-the-Browser lure (T1036.005/T1056.003) — mode=%s chrome=%s scheme=%s lang=%s obf=%s target=%s",
			firstNonEmptyStr(body.Mode, "iframe"), firstNonEmptyStr(body.Chrome, "win-chrome"),
			firstNonEmptyStr(body.ChromeMode, "native"), firstNonEmptyStr(body.Lang, "en"),
			firstNonEmptyStr(body.Obfuscate, "none"), strings.TrimSpace(body.TargetURL))
		iaAudit("bitb "+strings.TrimSpace(body.TargetURL), detail, len(out))
	}

	writeJSON(w, map[string]interface{}{
		"ok":         true,
		"filename":   filename,
		"mime":       mime,
		"techniques": webweapon.BITBTechniques(),
		"restgaps":   bitbRestGaps(),
		"dataB64":    base64.StdEncoding.EncodeToString(out),
	})
}

// GET /api/initaccess/bitb/catalogue → the chrome kinds, colour schemes, languages and
// obfuscation methods, so the designer does not duplicate those tables.
func handleInitAccessBITBCatalogue(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "GET")
		return
	}
	writeJSON(w, map[string]interface{}{
		"chromes":      webweapon.ChromeKinds(),
		"themeModes":   webweapon.ThemeModes(),
		"languages":    webweapon.Languages(),
		"obfuscations": webweapon.BITBObfuscations(),
		// The lure-page editor's vocabulary: which ready-made pages exist and which
		// block types can be added. Shipped from the server so the UI never holds a
		// second, drifting copy of either table.
		"lurePresets":    webweapon.LurePresets(),
		"lureBlockKinds": webweapon.LureBlockKinds(),
		"lureStyles":     webweapon.LureStyles(),
		"lureSections":   webweapon.LureSections(),
		"techniques":     webweapon.BITBTechniques(),
		// What the window does after a cloned page harvests credentials. Shipped
		// from the server for the same reason as the tables above: the dropdown
		// and the switch that implements it cannot drift apart.
		"postCaptureKinds": webweapon.PostCaptureKinds(),
		"restgaps":         bitbRestGaps(),
		// Defaults the designer shows as placeholders, so the one value that breaks a
		// frameless deployment is visible before the operator builds.
		"defaultUpstream":        webweapon.DefaultUpstream,
		"defaultContentSelector": webweapon.DefaultContentSelector,
		"maxIconBytes":           webweapon.MaxLogoBytes,
	})
}

// bitbRestGaps is the full honesty surface: the window itself plus the lure page the
// operator composes behind it. Two separate concerns, one list, because the operator
// reads one list.
func bitbRestGaps() []string {
	return append(webweapon.BITBRestGaps(), webweapon.LureRestGaps()...)
}

// GET /api/initaccess/bitb/preset?name=…&lang=… → { page }
//
// The designer needs the preset's BLOCK MODEL, not its rendered HTML: it has to be
// editable afterwards. Serving it from here means the presets exist once, in Go, and the
// UI never holds a second copy that drifts out of sync with what a build produces.
func handleInitAccessBITBPreset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "GET")
		return
	}
	name := r.URL.Query().Get("name")
	loc := webweapon.LocaleFor(r.URL.Query().Get("lang"))
	writeJSON(w, map[string]interface{}{
		"ok":   true,
		"page": webweapon.LurePresetPage(name, loc),
	})
}

// GET /api/initaccess/bitb/section?name=…&lang=… → { blocks }
//
// A section expands into ordinary blocks server-side, so the designer inserts real blocks
// it can then edit and take apart — rather than a special object that would need its own
// editor and its own renderer. Served from Go for the same reason the presets are: one
// definition, no second copy in the UI to drift.
func handleInitAccessBITBSection(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "GET")
		return
	}
	loc := webweapon.LocaleFor(r.URL.Query().Get("lang"))
	blocks := webweapon.LureSectionBlocks(r.URL.Query().Get("name"), loc)
	writeJSON(w, map[string]interface{}{"ok": true, "blocks": blocks})
}

// decodeOptionalB64 decodes an optional base64 field, naming the field on failure.
func decodeOptionalB64(s, field string) ([]byte, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", field, err)
	}
	return raw, nil
}

func suffixFor(frameless bool) string {
	if frameless {
		return ".tar.gz"
	}
	return ".html"
}
