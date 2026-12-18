package static

import _ "embed"

//go:embed graph.gohtml
var GraphHTML []byte

// RGAJS is the browser's half of the report editor's CRDT.
//
// Its own file, and served as its own script, because it is the only code in
// this package with a Go counterpart whose behaviour it must match exactly
// (pkg/rga). static/rga_conformance_test.go runs both implementations over the
// same operation sets and compares — a drift between them would produce text
// that is stable on each side and different between them, which is the one
// failure that looks like nothing is wrong anywhere.
//
//go:embed rga.js
var RGAJS []byte

//go:embed filebrowser.gohtml
var FileBrowserHTML []byte

//go:embed smbbrowser.gohtml
var SmbBrowserHTML []byte

//go:embed topology.gohtml
var TopologyHTML []byte

//go:embed evasion.gohtml
var EvasionHTML []byte

// RlyHTML is the guided relay posture page (/rly).
//
// IT CARRIES NO EXPLANATIONS OF ITS OWN. The four steps, their reasons, the
// three choice vocabularies and the two OpSec warnings are all fetched from
// /api/rly/steps, whose authority is controller/rlysteps.go (the terminal's
// `rly step` renders the same table). A page that held its own copy of that
// prose is the shape static/evasion.gohtml's STEPS already has — where nothing
// holds the page's version equal to anything — and this page exists on the
// other side of that lesson: controller/rly_test.go's single-source probe fails
// if any of the step prose appears verbatim in this file, HTML tags and
// entities included.
//
//go:embed rly.gohtml
var RlyHTML []byte

// Initial-Access generator pages: self-contained, offline single-file HTML
// tools served under /tools/raccshells and /tools/raccdrop. They are checked
// in as the build-time fallback and refreshed non-fatally by
// scripts/build/fetch-initial-access-assets.sh (the build never needs the net).
//
//go:embed raccshells.html
var RaccShellsHTML []byte

//go:embed raccdrop.html
var RaccDropHTML []byte

//go:embed racc_logo.png
var RaccLogo []byte

//go:embed rascal.png
var Rascal []byte

// ADIcon is the symbol of a discovered AD domain on the mesh graph.
//
// Hand-drawn for this console on purpose: the vendor's logo is a trademark and
// a static IOC in a binary that goes to targets. The page carries its own
// inline copy (AD_NODE_URI in graph.gohtml); this file is what that copy is
// tested against, and what /static/ad.svg serves.
//
//go:embed ad.svg
var ADIcon []byte

// RaccoonBandit is the project raccoon wearing a bandana, used as the mark
// beside the Bandit tab in the evasion builder.
//
// Derived from the project logo rather than drawn fresh: the two have to read
// as the same animal. The bandana is an added group that paints behind every
// logo path, so no logo path was edited and deleting that group restores the
// logo exactly. Operator-side only — this never reaches a target, so the IOC
// argument that governs ad.svg does not apply here.
//
//go:embed raccoon-bandit.svg
var RaccoonBandit []byte

// OVLIcon is the symbol of a peer reached over the overlay transport.
//
// A node on the overlay is drawn as the world tree instead of the raccoon, so
// an operator can see at a glance which side of the mesh a peer is on. The
// graph page carries its own inline copy (OVL_NODE_URI in graph.gohtml); this
// file is what that copy is tested against, and what /static/ovl.svg serves.
//
//go:embed ovl.svg
var OVLIcon []byte

// RaccoonVector is the project raccoon as a vector, for the small marks.
//
// The same drawing as RaccLogo, which is a 281 kB PNG — a quarter of a
// megabyte to render at 22-26 px. This is 29 kB and does not blur.
//
//go:embed raccoon.svg
var RaccoonVector []byte

//go:embed shell.svg
var ShellIcon []byte

//go:embed pipe.svg
var PipeIcon []byte

// GopherIcon and FerrisIcon are the Evasion Pipeline's two language marks.
//
// MASCOTS AND NOT LOGOS: the Rust trademark policy forbids adding elements to
// the logo or combining it with others, and the Go wordmark is Google's. Both
// files are drawn in-tree and carry their own provenance comment; the gopher's
// original is CC-BY, so THIRD-PARTY-NOTICES.md attribution is a condition of
// the licence rather than a courtesy, and static/langselector_test.go fails
// without it.

//go:embed gopher.svg
var GopherIcon []byte

//go:embed ferris.svg
var FerrisIcon []byte
