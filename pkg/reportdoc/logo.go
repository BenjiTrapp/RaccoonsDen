package reportdoc

// The bundled cover logo.
//
// WHY A PNG IS SHIPPED AND NOT ONLY THE SVG. Two renderers draw the cover: a
// real TeX engine via \includegraphics, and the built-in renderer in
// pkg/texpdf. graphicx under pdflatex reads PNG directly and texpdf decodes
// PNG already, so ONE raster asset serves both — where an SVG would need a
// converter at compile time on a machine that may have no TeX at all.
//
// skel/assets/racoon.svg stays the editable source: it is what a designer
// changes. To regenerate this PNG from it, wrap the SVG in an <img> at
// 1200x936 and shoot it — there is no SVG converter in this toolchain and
// adding a compile-time one would put it on operator laptops that may have no
// TeX at all:
//
//	go run ./cmd/uishot -scale 1 -width 1300 -height 1050 -settle 3s \
//	  -url file://$PWD/<wrapper>.html -clip '#w' -pad 0 \
//	  -out pkg/reportdoc/assets/racoon.png
//
// It is a DEFAULT, not a fixture: Branding.LogoPath points here when the
// operator has not supplied their own, and a client-branded report overrides it
// like any other asset.

import _ "embed"

//go:embed assets/racoon.png
var defaultLogo []byte

// DefaultLogoPath is where the bundled logo lands in a report project.
const DefaultLogoPath = AssetDir + "racoon.png"

// DefaultLogo returns the bundled cover logo as PNG bytes.
func DefaultLogo() []byte {
	out := make([]byte, len(defaultLogo))
	copy(out, defaultLogo)
	return out
}
