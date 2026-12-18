// Package reportdoc owns the engagement's LaTeX report project: the clean-room
// document template, the branding/configuration model that keeps every identity
// out of the template itself, and the offline ATT&CK bibliography.
//
// A report project is a set of named files. Three kinds, and the distinction is
// the whole design:
//
//	authored   main.tex, content/*.tex  — the operator writes prose here and
//	                                      OWNS it; sync never touches these
//	generated  config.tex, generated/*  — derived from engagement settings and
//	                                      the encrypted store; rewritten freely
//	asset      assets/*                 — images (notepad screenshots, logo)
//
// Nothing in the shipped template carries a company, a colour value or an
// identifier. Those live in config.tex, which is GENERATED from Branding, so
// changing the client in Engagement settings rewrites one generated file and
// leaves every authored word alone.
//
// CLEAN ROOM. The template adopts the *structure* of a red-team report — chapter
// order, a finding macro with an auto-incrementing identifier, severity
// chapters, an ATT&CK-keyed TTP chapter, a bibliography of cited techniques.
// It adopts no prose, no asset, no colour and no identifier scheme from any
// third-party or employer document. See docs/REPORT_ENGINE_BLUEPRINT.md §3.
//
// OPERATOR-ONLY. This package is imported by the controller and never by the
// rascal (enforced by pkg/browserhook/importguard_test.go): it embeds a document
// template and reaches the engagement store, neither of which has any business
// on a target host.
package reportdoc

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

// Kind classifies a project file by who owns it, which decides whether a sync
// may overwrite it.
type Kind string

const (
	// KindAuthored is operator prose. Sync NEVER writes these.
	KindAuthored Kind = "authored"
	// KindGenerated is derived from settings or the store. Sync rewrites these
	// wholesale, so an operator edit here is lost by design — the UI marks them
	// read-only and says why.
	KindGenerated Kind = "generated"
	// KindAsset is binary content (images) referenced by \includegraphics.
	KindAsset Kind = "asset"
)

// File is one file in a report project. Body carries text for authored and
// generated files; assets keep their bytes in the store's asset table and leave
// Body empty.
type File struct {
	Path string `json:"path"` // project-relative, forward slashes ("content/70-findings.tex")
	Kind Kind   `json:"kind"`
	Body string `json:"body,omitempty"`
}

// ── branding / configuration ──

// Branding is every identity, label and style knob the document exposes. Empty
// fields are filled by Normalize from the engagement name or a neutral default,
// so a project is always complete and never carries a placeholder into a PDF.
//
// Every field here reaches LaTeX through EscapeTeX (see TexConfig), so an
// operator may type a company name containing % or & or a backslash without
// breaking the document or smuggling a macro into it.
type Branding struct {
	// Who the report is about.
	Company      string `json:"company"`       // client organisation; derived from the engagement name when empty
	CompanyShort string `json:"company_short"` // short form for headers/footers
	Website      string `json:"website"`
	Address      string `json:"address"`

	// What the report is.
	Title      string `json:"title"`       // e.g. "Red Team Assessment"
	Subtitle   string `json:"subtitle"`    // e.g. the target scope label
	Operation  string `json:"operation"`   // operation / campaign name
	Assessment string `json:"assessment"`  // assessment ID; derived from the engagement name when empty
	Engagement string `json:"engagement"`  // the engagement this belongs to (not rendered; provenance)
	ReportDate string `json:"report_date"` // free text so an operator can write "November 2026"

	// Who wrote it.
	Vendor string `json:"vendor"` // the testing organisation
	Team   string `json:"team"`   // e.g. "Alpha Team"
	Author string `json:"author"` // operator handle

	// C2 names the command-and-control platform the engagement was run from.
	//
	// WHY IT IS ON THE COVER AND NOT ONLY IN A TOOLING SECTION. A reader who
	// has to reconcile this report with their own telemetry needs to know which
	// framework produced the traffic before they read a single finding — beacon
	// intervals, named pipes, JA3 fingerprints and user-agent strings are all
	// properties of the C2, not of the operator. Naming it up front is also the
	// honest counterpart to the indicator appendix: it says what the activity
	// in this document came from.
	//
	// Free text, and empty means the cover omits the line entirely: an
	// engagement that must not disclose its toolchain is a legitimate case, and
	// so is one run from a framework that is not this console.
	C2 string `json:"c2"`

	// Handling.
	// TLP is the Traffic Light Protocol level, as its own field rather than
	// part of the classification string.
	//
	// WHY SEPARATE. A TLP label is not free text: FIRST's TLP 2.0 defines five
	// of them and says the label should be shown in its own colour, so the
	// renderers need to know WHICH level rather than parse a sentence. Keeping
	// it apart also means an operator can change the handling caveat
	// ("Confidential", "Internal only") without touching the marking.
	//
	// It defaults to the most restrictive level on purpose: a report that is
	// accidentally under-marked is a disclosure, one that is over-marked is an
	// inconvenience.
	TLP            string `json:"tlp"`            // "", "CLEAR", "GREEN", "AMBER", "AMBER+STRICT", "RED"
	Classification string `json:"classification"` // e.g. "Confidential"
	FooterLeft     string `json:"footer_left"`
	FooterRight    string `json:"footer_right"`

	// Style. Colours are #RRGGBB; Normalize rejects anything else back to the
	// default rather than emitting an invalid \definecolor.
	ColorPrimary string `json:"color_primary"`
	ColorAccent  string `json:"color_accent"`
	ColorAlert   string `json:"color_alert"`
	ColorImpact  string `json:"color_impact"` // impact callout background
	ColorAdvice  string `json:"color_advice"` // recommendation callout background
	LogoPath     string `json:"logo_path"`    // project-relative asset path, or ""
	CoverPath    string `json:"cover_path"`   // cover image asset path, or ""
	CoverTone    string `json:"cover_tone"`   // cover ground fill
	// CoverAccent is the cover's own accent — the breach wedge, the rule under
	// the badge and the ring around it. It is SEPARATE from ColorAccent on
	// purpose: that one carries headings and callouts through the whole
	// document, so sharing it would either tint the report red or leave the
	// cover without its signature.
	CoverAccent string `json:"cover_accent"`
	// NoCoverGrid turns OFF the cover's measuring grid, corner brackets and the
	// tinted band behind the assessment id.
	//
	// Inverted, like NoRedactInjected and for the same reason: a plain bool
	// cannot tell "false because the operator switched it off" from "false
	// because this project was created before the field existed", and the
	// second must not silently change how an existing report looks. The grid is
	// on by default because a flat dark rectangle reads as an unfinished
	// template; it is a switch because a client with a house style will have an
	// opinion, and because a cover carrying a logo wants less behind it.
	NoCoverGrid  bool   `json:"no_cover_grid,omitempty"`
	Paper        string `json:"paper"`          // "a4paper" | "letterpaper"
	FontSize     string `json:"font_size"`      // "10pt" | "11pt" | "12pt"
	SecNumDepth  int    `json:"secnumdepth"`    // 0..3
	TocDepth     int    `json:"tocdepth"`       // 0..3
	BibStyle     string `json:"bib_style"`      // "numeric" | "alphabetic"
	ShowTechCite bool   `json:"show_tech_cite"` // render \cite keys as [Txxxx — Name]

	// NoRedactInjected turns OFF the secret mask on text injected from the
	// store (findings, notes, IOCs, flow annotations).
	//
	// The mask is a word-based heuristic and has false positives on prose:
	// "Password reuse across 212 workstations" becomes "Password ***** across
	// 212 workstations". In a client deliverable that is a sentence the client
	// cannot read — but the fields it guards, Evidence above all, are exactly
	// where a pasted credential ends up.
	//
	// Default (false) is therefore masked. Turning it off is an informed
	// operator decision and the UI states the consequence; what must not
	// happen is choosing silently in either direction.
	NoRedactInjected bool `json:"no_redact_injected,omitempty"`

	// Section switches. A report that does not want a chapter should not ship an
	// empty one, and commenting out an \input in main.tex is how an operator
	// would do it by hand — these make it a setting instead.
	Sections map[string]bool `json:"sections,omitempty"`
}

// SectionKeys are the toggleable top-level sections, in document order. The
// scaffolded main.tex guards each \input with the matching \rdShow… switch.
var SectionKeys = []string{
	"introduction", "methodology", "timeline", "executive_summary",
	"narrative", "attack_flow", "ttps", "findings", "appendix",
}

// defaults for the neutral, identity-free document.
const (
	defPrimary = "#1F3A5F"
	defAccent  = "#2E8B74"
	defAlert   = "#B3344A"
	defImpact  = "#FFF8E6"
	defAdvice  = "#EEF4FB"
	// The cover ground is the logo's navy, and the cover accent its red: the
	// title page is a house design, and a cover whose colours do not match the
	// mark on it looks like two documents stapled together.
	defCover       = "#171730"
	defCoverAccent = "#D7263D"
)

var hexColorRe = regexp.MustCompile(`^#[0-9A-Fa-f]{6}$`)

// tlpColour is the label colour FIRST's TLP 2.0 standard prescribes for each
// level. The standard asks for the label in these colours on a black
// background; the cover is near-black navy and the running head sits on white,
// so the colour is what carries the level in both places.
var tlpColour = map[string]string{
	"CLEAR":        "#FFFFFF",
	"GREEN":        "#33FF00",
	"AMBER":        "#FFC000",
	"AMBER+STRICT": "#FFC000",
	"RED":          "#FF2B2B",
}

// TLPLabel is the marking as it is printed, or "" when the engagement carries
// no TLP level.
func (b Branding) TLPLabel() string {
	if b.TLP == "" {
		return ""
	}
	return "TLP:" + b.TLP
}

// Normalize fills every empty field with a derived or neutral default and
// clamps anything out of range. It is idempotent: normalizing twice yields the
// same Branding, so it is safe to run on every load.
//
// engagement is the engagement name, used to derive Company and Assessment when
// the operator has not set them — "the name can come from the engagement name",
// as a default that is always overridable and never silently wrong.
func (b *Branding) Normalize(engagement string) {
	engagement = strings.TrimSpace(engagement)
	if b.Engagement == "" {
		b.Engagement = engagement
	}

	b.Company = strings.TrimSpace(b.Company)
	if b.Company == "" {
		b.Company = DeriveCompany(engagement)
	}
	if b.Company == "" {
		// Derivation declines on an all-numeric or empty name. Fall back to the
		// engagement name verbatim: a cover page that says "2026" is poor, but
		// one that says nothing at all is a document with a hole in it, and the
		// operator can always type the real name.
		b.Company = engagement
	}
	if strings.TrimSpace(b.CompanyShort) == "" {
		b.CompanyShort = b.Company
	}

	setDefault(&b.Title, "Red Team Assessment")
	setDefault(&b.Assessment, DeriveAssessmentID(engagement))
	setDefault(&b.Classification, "Confidential")
	setDefault(&b.TLP, "RED")
	// The field holds the LEVEL, but an operator will type the label — the
	// setting is called "tlp", so "TLP:RED" is the obvious thing to write. The
	// prefix is stripped rather than rejected.
	//
	// An unknown level IS dropped rather than printed: a marking nobody
	// recognises is worse than none, because a reader trusts it.
	lvl := strings.ToUpper(strings.TrimSpace(b.TLP))
	lvl = strings.TrimSpace(strings.TrimPrefix(lvl, "TLP:"))
	if _, ok := tlpColour[lvl]; ok {
		b.TLP = lvl
	} else {
		b.TLP = ""
	}
	// The bundled logo, unless the operator supplied one. A cover whose badge is
	// empty reads as an unfinished document, and the asset travels with the
	// package so there is nothing to install.
	setDefault(&b.LogoPath, DefaultLogoPath)
	setDefault(&b.FooterLeft, b.Classification)
	setDefault(&b.FooterRight, b.CompanyShort)
	setDefault(&b.ColorPrimary, defPrimary)
	setDefault(&b.ColorAccent, defAccent)
	setDefault(&b.ColorAlert, defAlert)
	setDefault(&b.ColorImpact, defImpact)
	setDefault(&b.ColorAdvice, defAdvice)
	setDefault(&b.CoverTone, defCover)
	setDefault(&b.CoverAccent, defCoverAccent)
	setDefault(&b.BibStyle, "numeric")

	// Colours must be #RRGGBB — an invalid value becomes the default rather
	// than an invalid \definecolor that fails the whole compile.
	for _, c := range []struct {
		p   *string
		def string
	}{
		{&b.ColorPrimary, defPrimary}, {&b.ColorAccent, defAccent},
		{&b.ColorAlert, defAlert}, {&b.ColorImpact, defImpact},
		{&b.ColorAdvice, defAdvice}, {&b.CoverTone, defCover},
		{&b.CoverAccent, defCoverAccent},
	} {
		if !hexColorRe.MatchString(*c.p) {
			*c.p = c.def
		}
	}

	switch b.Paper {
	case "a4paper", "letterpaper":
	default:
		b.Paper = "a4paper"
	}
	switch b.FontSize {
	case "10pt", "11pt", "12pt":
	default:
		b.FontSize = "11pt"
	}
	switch b.BibStyle {
	case "numeric", "alphabetic":
	default:
		b.BibStyle = "numeric"
	}
	// ZERO MEANS UNSET HERE, and that is a decision rather than an oversight.
	// Go's zero value for an int is 0, which is also a VALID depth, so
	// clampDepth could not tell "the operator chose 0" from "nobody filled this
	// in" — and since no part of the console offers these two fields, nobody
	// ever filled them in. Every report therefore carried secnumdepth 0 and
	// tocdepth 0, which a real TeX engine honours to the letter: unnumbered
	// headings and a "Contents" heading on an OTHERWISE BLANK PAGE, in every
	// delivered PDF. Measured against tectonic; the built-in renderer hid it by
	// ignoring the counters altogether.
	//
	// A deliberate 0 is not reachable through this field as a result. That costs
	// nothing today (nothing sets it) and the alternative — a *int purely to
	// encode "unset" — would spread through the store, the API and the settings
	// form to buy a style choice no one has asked for.
	b.SecNumDepth = depthOrDefault(b.SecNumDepth, 2)
	b.TocDepth = depthOrDefault(b.TocDepth, 3)

	// Sections default to on. An explicit false stays false.
	if b.Sections == nil {
		b.Sections = map[string]bool{}
	}
	known := map[string]bool{}
	for _, k := range SectionKeys {
		known[k] = true
		if _, ok := b.Sections[k]; !ok {
			b.Sections[k] = true
		}
	}
	// Drop keys we do not ship, so a stale setting cannot resurrect a section
	// that no longer exists.
	for k := range b.Sections {
		if !known[k] {
			delete(b.Sections, k)
		}
	}
}

func setDefault(p *string, def string) {
	if strings.TrimSpace(*p) == "" {
		*p = def
	}
}

// depthOrDefault clamps a depth to 0..3, treating 0 as unset. See Normalize.
func depthOrDefault(v, def int) int {
	if v == 0 {
		return def
	}
	return clampDepth(v, def)
}

func clampDepth(v, def int) int {
	if v < 0 || v > 3 {
		if def < 0 || def > 3 {
			return 3
		}
		return def
	}
	return v
}

// sepRe splits an engagement name on the separators its validator allows.
var sepRe = regexp.MustCompile(`[-_.+]+`)

// datePartRe matches a trailing token that is a date/quarter/sequence rather
// than part of a name: 2026, q1, 2026q1, h2, 01, v3.
var datePartRe = regexp.MustCompile(`^(?:[0-9]{1,4}|[qhQH][1-4]|[0-9]{4}[qhQH][1-4]|[vV][0-9]+)$`)

// DeriveCompany turns an engagement name into a plausible organisation name:
// "acme-q1-2026" → "Acme", "northwind_trading-2026" → "Northwind Trading".
// Trailing date/quarter/sequence tokens are dropped; the remainder is
// title-cased. An all-numeric or empty name yields "" so the caller can fall
// back rather than print a number as a company.
func DeriveCompany(engagement string) string {
	parts := sepRe.Split(strings.TrimSpace(engagement), -1)
	var kept []string
	for _, p := range parts {
		if p == "" {
			continue
		}
		kept = append(kept, p)
	}
	// Drop trailing date-ish tokens, but never drop everything.
	for len(kept) > 1 && datePartRe.MatchString(kept[len(kept)-1]) {
		kept = kept[:len(kept)-1]
	}
	if len(kept) == 1 && datePartRe.MatchString(kept[0]) {
		return ""
	}
	for i, p := range kept {
		kept[i] = titleWord(p)
	}
	return strings.Join(kept, " ")
}

// titleWord upper-cases the first rune and leaves the rest, so an acronym the
// operator typed in caps ("ACME") survives instead of becoming "Acme".
func titleWord(s string) string {
	if s == "" {
		return ""
	}
	r := []rune(s)
	allUpper := true
	for _, c := range r {
		if unicode.IsLetter(c) && !unicode.IsUpper(c) {
			allUpper = false
			break
		}
	}
	if allUpper {
		return s
	}
	return string(unicode.ToUpper(r[0])) + string(r[1:])
}

// DeriveAssessmentID turns an engagement name into an upper-case identifier:
// "acme-q1-2026" → "ACME-Q1-2026". Returns "" for an empty name.
func DeriveAssessmentID(engagement string) string {
	e := strings.TrimSpace(engagement)
	if e == "" {
		return ""
	}
	e = sepRe.ReplaceAllString(e, "-")
	return strings.ToUpper(strings.Trim(e, "-"))
}

// ── LaTeX escaping ──

// texReplacer escapes the ten characters that are special to LaTeX. Order
// matters: the backslash must be handled by the replacer in one pass (a
// sequential ReplaceAll would re-escape the backslashes it just introduced).
// texReplacer escapes the ten characters TeX treats as syntax, and — separately
// and for a different reason — every character the template's fonts get wrong.
//
// THE SECOND GROUP IS NOT COSMETIC. The template selects T1/EC fonts, and a raw
// non-ASCII byte reaches such a font as that byte, where the slot frequently
// holds a DIFFERENT glyph. Measured by compiling U+00A0–U+00FF with tectonic and
// reading the result back out of the PDF: 35 of 96 came out as something else,
// every one of them with no warning of any kind. A few examples of what a client
// would have received:
//
//	·  →  ů        °  →  ř        §  →  ğ        ©  →  ľ
//	×  →  Œ        ¿  →  £        ¾  →  ¿        ÿ  →  ß
//	ß  →  SS   ... so "Weiß Straße" printed "WeiSS StraSSe"
//
// Every substitution below was verified the same way: compile the command, read
// the character back, compare. \textasciicedilla does not exist (the cedilla is
// \c{}); \textellipsis and the superscripts render correctly but flatten under
// text extraction, which is a property of the extractor and not of the document.
//
// WHY NOT LEAVE IT TO THE RENDERERS. Operator text funnels through this one
// function on its way into config.tex and generated/*.tex — eighteen call sites
// across branding, sync and the bibliography — so this is the only place where
// one table fixes every path. pkg/texpdf carries the mirror table and turns the
// commands back into characters; a test compiles every one of them end to end,
// because two tables in two packages are exactly the kind of pair that drifts.
var texEscapes = []string{
	// TeX syntax.
	`\`, `\textbackslash{}`,
	`{`, `\{`,
	`}`, `\}`,
	`$`, `\$`,
	`&`, `\&`,
	`#`, `\#`,
	`_`, `\_`,
	`%`, `\%`,
	`~`, `\textasciitilde{}`,
	`^`, `\textasciicircum{}`,

	// Punctuation a word processor or an operator's keyboard produces.
	"\u2013", `\textendash{}`,
	"\u2014", `\textemdash{}`,
	"\u2018", `\textquoteleft{}`,
	"\u2019", `\textquoteright{}`,
	"\u201c", `\textquotedblleft{}`,
	"\u201d", `\textquotedblright{}`,
	"\u2026", `\textellipsis{}`,
	"\u2022", `\textbullet{}`,
	"\u2020", `\textdagger{}`,
	"\u2021", `\textdaggerdbl{}`,
	"\u2030", `\textperthousand{}`,
	"\u2039", `\guilsinglleft{}`,
	"\u203a", `\guilsinglright{}`,
	"\u20ac", `\texteuro{}`,
	"\u2122", `\texttrademark{}`,
	"\u2190", `\textleftarrow{}`,
	"\u2191", `\textuparrow{}`,
	"\u2192", `\textrightarrow{}`,
	"\u2193", `\textdownarrow{}`,

	// Latin-1 symbols. These are the silent ones.
	"\u00a0", `~`,
	"\u00a1", `\textexclamdown{}`,
	"\u00a2", `\textcent{}`,
	"\u00a3", `\textsterling{}`,
	"\u00a4", `\textcurrency{}`,
	"\u00a5", `\textyen{}`,
	"\u00a6", `\textbrokenbar{}`,
	"\u00a7", `\textsection{}`,
	"\u00a8", `\textasciidieresis{}`,
	"\u00a9", `\textcopyright{}`,
	"\u00aa", `\textordfeminine{}`,
	"\u00ab", `\guillemotleft{}`,
	"\u00ac", `\textlnot{}`,
	// A soft hyphen is an invisible line-break hint. \- is the TeX form, but it
	// is a control SYMBOL, which the console's scanner emits as a literal "-" —
	// so the two engines would disagree by a visible hyphen. Dropping it loses
	// nothing: both engines then break the word the same way.
	"\u00ad", ``,
	"\u00ae", `\textregistered{}`,
	"\u00af", `\textasciimacron{}`,
	"\u00b0", `\textdegree{}`,
	"\u00b1", `\textpm{}`,
	"\u00b2", `\texttwosuperior{}`,
	"\u00b3", `\textthreesuperior{}`,
	"\u00b4", `\textasciiacute{}`,
	"\u00b5", `\textmu{}`,
	"\u00b6", `\textparagraph{}`,
	"\u00b7", `\textperiodcentered{}`,
	"\u00b8", `\c{}`,
	"\u00b9", `\textonesuperior{}`,
	"\u00ba", `\textordmasculine{}`,
	"\u00bb", `\guillemotright{}`,
	"\u00bc", `\textonequarter{}`,
	"\u00bd", `\textonehalf{}`,
	"\u00be", `\textthreequarters{}`,
	"\u00bf", `\textquestiondown{}`,
	"\u00d7", `\texttimes{}`,
	"\u00f7", `\textdiv{}`,

	// Pictographs and relations. These have no text-mode command in base LaTeX
	// and no WinAnsi byte, so until now TeX dropped them (with a warning) while
	// the console substituted ASCII — two engines, two documents.
	//
	// Both sides now DRAW them, from the same two PDF base-14 faces: pifont's
	// \ding{N} is ZapfDingbats, and \geq and friends are set from Symbol. The
	// codes were read off a compiled \ding chart rather than guessed.
	//
	// BOX DRAWING IS DELIBERATELY ASCII. │ ─ ═ appear in pasted tool output
	// inside \texttt, where the column has to stay aligned, and ZapfDingbats has
	// no monospaced advance — so they become the ASCII characters they stand in
	// for, which both engines set identically.
	"\u2713", `\ding{51}`,
	"\u2717", `\ding{55}`,
	"\u25a0", `\ding{110}`,
	"\u25a1", `\ding{111}`,
	"\u25b2", `\ding{115}`,
	"\u25bc", `\ding{116}`,
	"\u25b8", `\ding{228}`,
	"\u2605", `\ding{72}`,
	"\u2606", `\ding{73}`,
	"\u25c6", `\ding{117}`,
	"\u25cf", `\ding{108}`,
	"\u25cb", `\ding{109}`,
	"\u2265", `$\geq$`,
	"\u2264", `$\leq$`,
	"\u2248", `$\approx$`,
	"\u2260", `$\neq$`,

	// ── Latin Extended-A: the client names ────────────────────────────────
	//
	// MEASURED: every one of U+0100–U+017F is DROPPED by the engine, with a
	// warning and nothing on the page. Kraków and Plzeň lost letters out of a
	// client name, silently as far as the document was concerned.
	//
	// The forms below are TeX accent commands, which work in every engine
	// (\={a} is ā, \v{e} is ě, \k{a} is ą). The table is GENERATED from the
	// Unicode canonical decompositions rather than typed, and then verified by
	// compiling all 124 and reading them back: 102 come out byte-identical and
	// the rest differ only in how the extractor decomposes the accent — checked
	// on the rendered page, where all of them are correct.
	//
	// Ŀ ŀ Ŧ ŧ have no decomposition and no standard command; they fall through to
	// the rule at the end of this table.
	"\u0100", `\={A}`,
	"\u0101", `\={a}`,
	"\u0102", `\u{A}`,
	"\u0103", `\u{a}`,
	"\u0104", `\k{A}`,
	"\u0105", `\k{a}`,
	"\u0106", `\'{C}`,
	"\u0107", `\'{c}`,
	"\u0108", `\^{C}`,
	"\u0109", `\^{c}`,
	"\u010a", `\.{C}`,
	"\u010b", `\.{c}`,
	"\u010c", `\v{C}`,
	"\u010d", `\v{c}`,
	"\u010e", `\v{D}`,
	"\u010f", `\v{d}`,
	"\u0110", `\DJ{}`,
	"\u0111", `\dj{}`,
	"\u0112", `\={E}`,
	"\u0113", `\={e}`,
	"\u0114", `\u{E}`,
	"\u0115", `\u{e}`,
	"\u0116", `\.{E}`,
	"\u0117", `\.{e}`,
	"\u0118", `\k{E}`,
	"\u0119", `\k{e}`,
	"\u011a", `\v{E}`,
	"\u011b", `\v{e}`,
	"\u011c", `\^{G}`,
	"\u011d", `\^{g}`,
	"\u011e", `\u{G}`,
	"\u011f", `\u{g}`,
	"\u0120", `\.{G}`,
	"\u0121", `\.{g}`,
	"\u0122", `\c{G}`,
	"\u0123", `\c{g}`,
	"\u0124", `\^{H}`,
	"\u0125", `\^{h}`,
	"\u0128", `\~{I}`,
	"\u0129", `\~{i}`,
	"\u012a", `\={I}`,
	"\u012b", `\={i}`,
	"\u012c", `\u{I}`,
	"\u012d", `\u{i}`,
	"\u012e", `\k{I}`,
	"\u012f", `\k{i}`,
	"\u0130", `\.{I}`,
	"\u0131", `\i{}`,
	"\u0134", `\^{J}`,
	"\u0135", `\^{j}`,
	"\u0136", `\c{K}`,
	"\u0137", `\c{k}`,
	"\u0139", `\'{L}`,
	"\u013a", `\'{l}`,
	"\u013b", `\c{L}`,
	"\u013c", `\c{l}`,
	"\u013d", `\v{L}`,
	"\u013e", `\v{l}`,
	"\u0141", `\L{}`,
	"\u0142", `\l{}`,
	"\u0143", `\'{N}`,
	"\u0144", `\'{n}`,
	"\u0145", `\c{N}`,
	"\u0146", `\c{n}`,
	"\u0147", `\v{N}`,
	"\u0148", `\v{n}`,
	"\u014a", `\NG{}`,
	"\u014b", `\ng{}`,
	"\u014c", `\={O}`,
	"\u014d", `\={o}`,
	"\u014e", `\u{O}`,
	"\u014f", `\u{o}`,
	"\u0150", `\H{O}`,
	"\u0151", `\H{o}`,
	"\u0152", `\OE{}`,
	"\u0153", `\oe{}`,
	"\u0154", `\'{R}`,
	"\u0155", `\'{r}`,
	"\u0156", `\c{R}`,
	"\u0157", `\c{r}`,
	"\u0158", `\v{R}`,
	"\u0159", `\v{r}`,
	"\u015a", `\'{S}`,
	"\u015b", `\'{s}`,
	"\u015c", `\^{S}`,
	"\u015d", `\^{s}`,
	"\u015e", `\c{S}`,
	"\u015f", `\c{s}`,
	"\u0160", `\v{S}`,
	"\u0161", `\v{s}`,
	"\u0162", `\c{T}`,
	"\u0163", `\c{t}`,
	"\u0164", `\v{T}`,
	"\u0165", `\v{t}`,
	"\u0168", `\~{U}`,
	"\u0169", `\~{u}`,
	"\u016a", `\={U}`,
	"\u016b", `\={u}`,
	"\u016c", `\u{U}`,
	"\u016d", `\u{u}`,
	"\u016e", `\r{U}`,
	"\u016f", `\r{u}`,
	"\u0170", `\H{U}`,
	"\u0171", `\H{u}`,
	"\u0172", `\k{U}`,
	"\u0173", `\k{u}`,
	"\u0174", `\^{W}`,
	"\u0175", `\^{w}`,
	"\u0176", `\^{Y}`,
	"\u0177", `\^{y}`,
	"\u0178", `\"{Y}`,
	"\u0179", `\'{Z}`,
	"\u017a", `\'{z}`,
	"\u017b", `\.{Z}`,
	"\u017c", `\.{z}`,
	"\u017d", `\v{Z}`,
	"\u017e", `\v{z}`,

	// The two LETTERS the font gets wrong. ß is the one that matters: it is in
	// every other German street and company name.
	"\u00df", `\ss{}`,
	"\u00ff", `\"{y}`,
}

// texOneWay are substitutions that CANNOT be inverted, and keeping them out of
// the reversible list is not tidiness — it is a bug fix.
//
// The first version put everything in one table and inverted the whole thing.
// Two of the entries are lossy on purpose: ſ resolves to "s" and the
// box-drawing characters to "|", "-", "=". Inverting those turned every "s" in
// the document into ſ and every pipe into │ — the generated file was called
// "generated/ttpſ.tex" and the ATT&CK tactic "Credential Access" came back
// mangled. Two tests that had nothing to do with this work caught it.
var texOneWay = []string{
	// Box drawing, because it has to stay monospaced.
	"\u2502", `|`,
	"\u2500", `-`,
	"\u2550", `=`,
	"\u2524", `|`,
	"\u251c", `|`,
	// Latin Extended-A letters with no decomposition and no command: resolved
	// to what they are made of rather than dropped.
	"\u017f", `s`,
	"\u0132", `IJ`,
	"\u0133", `ij`,
	"\u0126", `H`,
	"\u0127", `h`,
	"\u0138", `k`,
	"\u0149", `'n`,
	// ZapfDingbats has one down triangle, so ▾ normalises to ▼.
	"\u25be", `\ding{116}`,
	// ⚠ has NO source in either engine, measured: \textdanger is not defined,
	// ZapfDingbats 57–60 are crosses, and "▲!" reads as a triangle followed by
	// a bang. A stand-in that both engines set identically is the honest answer;
	// it is not the glyph and the docs say so.
	"\u26a0", `(!)`,
}

// texReplacer and texUnreplacer are built from the lists above, so the pair
// cannot drift inside this package. The inverse uses only the REVERSIBLE list,
// and skips any rule with an empty replacement — the soft hyphen is deliberately
// dropped and cannot come back.
var texReplacer = strings.NewReplacer(append(append([]string{}, texEscapes...), texOneWay...)...)

var texUnreplacer = strings.NewReplacer(func() []string {
	out := make([]string, 0, len(texEscapes))
	for i := 0; i+1 < len(texEscapes); i += 2 {
		if texEscapes[i+1] == "" {
			continue
		}
		out = append(out, texEscapes[i+1], texEscapes[i])
	}
	return out
}()...)

// EscapeTeX makes arbitrary operator text safe to drop into a LaTeX document.
//
// This is a correctness control AND a security control: unescaped input is how
// a pasted company name turns into a macro call. Combined with shell-escape
// being disabled unconditionally, an injected token cannot execute — but it can
// still wreck a compile, which is reason enough.
func EscapeTeX(s string) string {
	return guardHyphenRuns(substituteUnsettable(texReplacer.Replace(s)))
}

// guardHyphenRuns keeps a run of hyphens as hyphens.
//
// MEASURED: "foo --recursive" reaches a TeX engine as "foo –recursive", in
// \texttt as well as in prose, because "--" is the T1 input ligature for an en
// dash. A reader who retypes the flag out of the deliverable types the wrong
// thing — which is the whole reason the built-in renderer already skips
// ligatures in monospaced runs.
//
// microtype's \DisableLigatures is the usual answer and it is not available
// here: it needs pdfTeX, and the engine the archive's README recommends is
// tectonic. "-{}-" is the portable one.
//
// WHY THIS IS SAFE FOR OPERATOR TEXT AND WOULD NOT BE FOR PROSE. In a finding,
// a note or an IOC, "--" is a flag; an operator who wants a dash types the dash,
// and EscapeTeX already turns that into \textendash{}. The authored chapters in
// content/*.tex are written BY a LaTeX author, use "--" and "---" deliberately,
// and never pass through here.
func guardHyphenRuns(s string) string {
	if !strings.Contains(s, "--") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 8)
	for i := 0; i < len(s); i++ {
		if s[i] == '-' && i+1 < len(s) && s[i+1] == '-' {
			b.WriteString("-{}")
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// substituteUnsettable is the rule that closes the class, instead of chasing one
// character at a time.
//
// MEASURED BOUNDARY. Compiling U+0100–U+017F and a sample above it showed that
// this engine passes codepoints up to U+00FF through as bytes into the T1 font
// and DROPS everything above, with a warning and nothing on the page — 136 of
// 136. The table above now covers all of Latin-1 and Latin Extended-A, so
// whatever is left is a character neither engine can set: an emoji, a CJK
// glyph, a warning sign.
//
// Such a character becomes "?", which is exactly what the console's own encoder
// already does. That is lossy and it is meant to be: the alternative is a
// character that silently is not there, and a reader cannot tell the difference
// between a missing glyph and a word that never existed.
func substituteUnsettable(s string) string {
	if !hasUnsettable(s) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if unsettable(r) {
			b.WriteByte('?')
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// unsettable reports whether the fonts the template selects can set r at all.
// Everything from U+00A0 to U+00FF reaches a T1 slot as its own byte and the
// escape table has already dealt with the slots that hold something else.
func unsettable(r rune) bool {
	switch {
	case r < 0x80:
		return false
	case r >= 0xa0 && r <= 0xff:
		return false
	default:
		return true
	}
}

func hasUnsettable(s string) bool {
	for _, r := range s {
		if unsettable(r) {
			return true
		}
	}
	return false
}

// UnescapeTeX is the inverse: it turns the escapes and the text-symbol commands
// back into characters.
//
// It exists because the generated chapters are read by TWO consumers — a TeX
// engine, and tests and tools that need the text an operator typed. Before
// EscapeTeX handled the non-ASCII characters there was nothing to undo and the
// tests spelled the inverse out by hand; a third copy of a fifty-entry table is
// a copy that drifts.
func UnescapeTeX(s string) string {
	return texUnreplacer.Replace(s)
}

// EscapeTeXMultiline escapes text while preserving paragraph breaks: a blank
// line stays a paragraph break, a single newline becomes a space (LaTeX's own
// rule), so a multi-line note renders as prose instead of one long line.
func EscapeTeXMultiline(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	paras := regexp.MustCompile(`\n[ \t]*\n+`).Split(s, -1)
	out := make([]string, 0, len(paras))
	for _, p := range paras {
		p = strings.TrimSpace(strings.ReplaceAll(p, "\n", " "))
		if p == "" {
			continue
		}
		out = append(out, EscapeTeX(p))
	}
	return strings.Join(out, "\n\n")
}

// hexToTeX converts "#1F3A5F" to "1F3A5F" for xcolor's HTML model.
func hexToTeX(h string) string { return strings.TrimPrefix(h, "#") }

// ── config.tex ──

// TexConfig renders the generated config.tex: every identity, label, colour and
// switch as a LaTeX macro. The template references these and never a literal,
// which is what makes "everything is configurable" true rather than aspirational.
//
// Called after Normalize; calling it on a zero Branding is a programming error
// that would emit empty macros, so it normalizes defensively.
func (b Branding) TexConfig() string {
	b.Normalize(b.Engagement)

	var w strings.Builder
	w.WriteString(`% config.tex — GENERATED from the engagement's report settings.
%
% Do not edit: the console rewrites this file whenever a setting changes, and
% your edit would be lost. Everything here is a field in
% Report ▸ Settings; the document body references these macros and never a
% literal value, so re-branding a report touches this file only.
%
% Engagement: ` + EscapeTeX(b.Engagement) + `

`)

	w.WriteString("% ── identity ──\n")
	// \def rather than \newcommand: preamble.tex \providecommand's every one of
	// these so the project still builds if this file is missing, which means
	// \newcommand here would abort with "already defined". \def overrides
	// unconditionally and in either load order.
	str := func(name, val string) {
		fmt.Fprintf(&w, "\\def\\%s{%s}\n", name, EscapeTeX(val))
	}
	str("rdCompany", b.Company)
	str("rdCompanyShort", b.CompanyShort)
	str("rdWebsite", b.Website)
	str("rdAddress", b.Address)
	str("rdTitle", b.Title)
	str("rdSubtitle", b.Subtitle)
	str("rdOperation", b.Operation)
	str("rdAssessment", b.Assessment)
	str("rdReportDate", b.ReportDate)
	str("rdVendor", b.Vendor)
	// Letters only: a TeX macro name cannot contain a digit. \rdC2 would parse
	// as \rdC followed by the character "2", which silently works in a plain
	// \def and fails under \providecommand — the worst combination, because
	// the built-in renderer and a real engine would then disagree about it.
	// TestConfigMacroNamesAreLettersOnly pins this for every macro here.
	str("rdCommandControl", b.C2)
	str("rdTeam", b.Team)
	str("rdAuthor", b.Author)
	str("rdClassification", b.Classification)
	str("rdTLP", b.TLPLabel())
	str("rdFooterLeft", b.FooterLeft)
	str("rdFooterRight", b.FooterRight)

	w.WriteString("\n% ── palette ──\n")
	col := func(name, hex string) {
		fmt.Fprintf(&w, "\\definecolor{%s}{HTML}{%s}\n", name, hexToTeX(hex))
	}
	col("rdprimary", b.ColorPrimary)
	col("rdaccent", b.ColorAccent)
	col("rdalert", b.ColorAlert)
	col("rdimpact", b.ColorImpact)
	col("rdadvice", b.ColorAdvice)
	col("rdcover", b.CoverTone)
	col("rdcoveraccent", b.CoverAccent)
	// The TLP label's own colour, from the standard rather than from the
	// palette: an operator re-branding the report must not be able to turn a
	// TLP:RED marking amber.
	if c, ok := tlpColour[b.TLP]; ok {
		col("rdtlp", c)
	} else {
		col("rdtlp", "#FFFFFF")
	}

	// ── compatibility, for projects older than the macros they now receive ──
	//
	// WHY IT IS IN config.tex AND NOWHERE ELSE. preamble.tex is AUTHORED: it is
	// written once when a project is created and neither Sync nor a re-brand
	// ever rewrites it, because an operator is invited to edit it. config.tex is
	// the one file that is always regenerated — so it is the only place a project
	// created before \ding and \rdImage existed can still be handed them.
	//
	// MEASURED, not hypothetical: a project scaffolded before this work, re-synced
	// and compiled with tectonic, stopped with "Undefined control sequence" at
	// \ding{51} and produced no PDF at all. The escaper emits \ding for the
	// pictographs and Sync emits \rdImage for notepad screenshots.
	//
	// \providecommand means the current template still wins: main.tex inputs
	// preamble.tex first, so in an up-to-date project these three are already
	// defined and the lines below do nothing.
	w.WriteString("\n% ── compatibility for projects older than these macros ──\n")
	w.WriteString("% preamble.tex is authored and never rewritten, so a project created\n" +
		"% before \\ding or \\rdImage existed gets a fallback here instead of an\n" +
		"% \"Undefined control sequence\" and no PDF. An up-to-date preamble defines\n" +
		"% all three first, and \\providecommand then does nothing.\n")
	w.WriteString("\\providecommand{\\rdMissingAsset}[1]{\\textsf{\\small[missing asset: #1]}}\n")
	w.WriteString("\\providecommand{\\rdImage}[2]{%\n" +
		"  \\IfFileExists{#2}{\\includegraphics[#1]{#2}}{\\rdMissingAsset{#2}}}\n")
	// A visible marker rather than nothing: the pictograph is lost either way,
	// and a reader who can see that something was there can ask.
	w.WriteString("\\providecommand{\\ding}[1]{\\textbf{[?]}}\n")

	w.WriteString("\n% ── artwork (empty = the document omits it) ──\n")
	str("rdLogo", b.LogoPath)
	str("rdCover", b.CoverPath)
	fmt.Fprintf(&w, "\\def\\rdCoverGrid{%s}\n", boolTeX(!b.NoCoverGrid))

	w.WriteString("\n% ── layout ──\n")
	fmt.Fprintf(&w, "\\geometry{%s}\n", b.Paper)
	fmt.Fprintf(&w, "\\setcounter{secnumdepth}{%d}\n", b.SecNumDepth)
	fmt.Fprintf(&w, "\\setcounter{tocdepth}{%d}\n", b.TocDepth)

	if b.ShowTechCite {
		w.WriteString(`
% ── citation labels ──
% Render a cited technique as "[T1059.001 — PowerShell]" instead of a bare
% number, so a reader does not have to turn to the bibliography to learn which
% technique a sentence is about.
\DeclareFieldFormat{labelnumber}{\mkbibbrackets{\thefield{entrykey}\space--\space\thefield{title}}}
`)
	}

	w.WriteString("\n% ── section switches (\\rdShow… guards each \\input in main.tex) ──\n")
	keys := make([]string, 0, len(b.Sections))
	for k := range b.Sections {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(&w, "\\def\\rdShow%s{%s}\n", sectionMacro(k), boolTeX(b.Sections[k]))
	}
	return w.String()
}

// sectionMacro turns a section key into a macro-name fragment: "attack_flow" →
// "AttackFlow". LaTeX macro names cannot contain digits or underscores.
func sectionMacro(key string) string {
	parts := strings.Split(key, "_")
	for i, p := range parts {
		parts[i] = titleWord(p)
	}
	return strings.Join(parts, "")
}

// boolTeX renders a switch as the string the template tests with \ifnum.
func boolTeX(on bool) string {
	if on {
		return "1"
	}
	return "0"
}

// SectionOn reports whether a section is enabled, treating an unknown key as on
// (a section we ship but the settings predate should render, not vanish).
func (b Branding) SectionOn(key string) bool {
	if b.Sections == nil {
		return true
	}
	on, ok := b.Sections[key]
	return !ok || on
}
