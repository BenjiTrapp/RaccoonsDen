package static

// THE AD SYMBOL IS OURS, AND THE PAGE DOES NOT FETCH IT.
//
// A discovered AD domain gets its own node on the mesh graph, and the node
// needs a picture. Two ways to get one were refused: the vendor's logo (a
// trademark, and a static IOC in a binary that goes to targets) and a fetch
// from anywhere (the console makes no outbound request for its own chrome).
// So it is drawn by hand in static/ad.svg and inlined into the page as
// AD_NODE_URI. These tests hold both halves: the drawing is clean, and the
// inline copy is the drawing.

import (
	"regexp"
	"strings"
	"testing"
)

func TestTheADSymbolIsSelfContainedAndCarriesNoTrademark(t *testing.T) {
	s := string(ADIcon)

	if !strings.HasPrefix(s, "<svg") {
		t.Fatalf("ad.svg must start with <svg, starts with %q", s[:min(len(s), 12)])
	}
	if !strings.Contains(s, `viewBox="0 0 32 32"`) {
		t.Error(`ad.svg must be a 32x32 viewBox: it is drawn for 32px and has to read there`)
	}

	forbidden := map[string]string{
		"<image":            "an embedded raster is not a drawing of ours",
		"<filter":           "filters blur at 32px and vanish on a dark canvas",
		"<linearGradient":   "gradients muddy a flat symbol at 32px",
		"<radialGradient":   "gradients muddy a flat symbol at 32px",
		"<script":           "an icon runs nothing",
		"href":              "self-contained: nothing is referenced",
		"url(":              "self-contained: nothing is referenced",
		"data:":             "no raster smuggled in as a data URI",
		"Microsoft":         "the vendor's name is a trademark, and a string in a shipped binary",
		"Active Directory®": "the product mark must not ride along in the asset",
	}
	for needle, why := range forbidden {
		if strings.Contains(s, needle) {
			t.Errorf("ad.svg contains %q: %s", needle, why)
		}
	}

	// The brief: a dark rounded square, drawn in the console's accent green,
	// with round caps so thin strokes survive being scaled down.
	for _, want := range []string{`#141c26`, `#00ff88`, `stroke-linecap="round"`, `rx=`} {
		if !strings.Contains(s, want) {
			t.Errorf("ad.svg is missing %q", want)
		}
	}
}

func TestThePageInlinesTheSymbolRatherThanFetchingIt(t *testing.T) {
	page := string(GraphHTML)

	if !strings.Contains(page, "const AD_NODE_URI") {
		t.Fatal("graph.gohtml must define AD_NODE_URI next to RACCOON_URI")
	}
	if !strings.Contains(page, "data:image/svg+xml") {
		t.Error("AD_NODE_URI must be a data:image/svg+xml URI")
	}
	// Defined where the raccoon is defined, so the two stay together.
	if strings.Index(page, "const AD_NODE_URI") < strings.Index(page, "const RACCOON_URI") {
		t.Error("AD_NODE_URI is expected after RACCOON_URI, in the same block")
	}
	// The symbol is inlined; the page must not reach for the routed copy.
	if strings.Contains(page, "'/static/ad.svg'") || strings.Contains(page, `"/static/ad.svg"`) {
		t.Error("the page must use AD_NODE_URI, not fetch /static/ad.svg")
	}
}

// The inline copy cannot be generated at build time (graph.gohtml is served as
// raw bytes), so the guarantee is by construction plus this test: the template
// literal in the page is a verbatim copy of ad.svg, and a drift fails here.
func TestTheInlinedSymbolIsTheDrawingInTheFile(t *testing.T) {
	page := string(GraphHTML)

	m := regexp.MustCompile("(?s)const AD_NODE_URI = 'data:image/svg\\+xml,' \\+ encodeURIComponent\\(`(.*?)`\\);").FindStringSubmatch(page)
	if m == nil {
		t.Fatal("AD_NODE_URI must be: 'data:image/svg+xml,' + encodeURIComponent(`<the svg verbatim>`);")
	}
	inline := m[1]

	if strings.Contains(inline, "${") || strings.Contains(inline, "`") {
		t.Fatal("the inlined svg must not contain template-literal syntax")
	}
	if strings.TrimSpace(inline) != strings.TrimSpace(string(ADIcon)) {
		t.Errorf("AD_NODE_URI has drifted from static/ad.svg\n inline: %s\n file:   %s", inline, ADIcon)
	}

}
