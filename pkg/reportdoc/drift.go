package reportdoc

// Template drift: telling "this project is behind the engine" apart from "the
// operator wrote something here".
//
// WHY THIS IS NEEDED AT ALL. A project is scaffolded once and never again:
// Sync rewrites config.tex, the bibliography and generated/*, and deliberately
// touches nothing else, because an operator's prose must never be overwritten.
// The consequence went unnoticed for several releases — preamble.tex is
// MACHINERY, not prose, and it was frozen by the same rule. A project created
// before a template fix simply does not have it, and nobody finds out until a
// figure renders differently or a missing image takes down a compile that
// should have degraded to one line.
//
// THE HARD PART IS NOT COMPARING, IT IS ATTRIBUTION. "The stored body differs
// from today's skeleton" is true both when the engine moved on and when the
// operator edited the file, and those need opposite handling. The fingerprint
// recorded at scaffold time (store.ReportFile.TmplHash) separates them: if the
// current body still hashes to the template it came from, nobody has touched
// it and a refresh is safe; if it does not, there is work in there and
// replacing it is a decision, not a default.
//
// WHAT THIS PACKAGE WILL NOT DO. It never updates anything. It reports, and the
// caller decides — because the one thing worse than a stale preamble is a
// console that silently replaced a chapter somebody spent a day on.

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
)

// DriftState is what happened to one file.
type DriftState string

const (
	// DriftCurrent: the stored body is exactly today's template.
	DriftCurrent DriftState = "current"
	// DriftBehind: untouched since it was scaffolded, and the template has
	// moved on. Safe to refresh — this is the case the whole mechanism exists
	// to identify.
	DriftBehind DriftState = "behind"
	// DriftEdited: the operator changed it AND the template has moved on.
	// Refreshing would discard their work, so it needs an explicit decision.
	DriftEdited DriftState = "edited"
	// DriftUnknown: no fingerprint was recorded, so the difference cannot be
	// attributed. Projects created before the fingerprint existed are all in
	// this state, and none of them can be offered a safe refresh.
	DriftUnknown DriftState = "unknown"
	// DriftMissing: the template has a file the project does not. A new
	// chapter in the skeleton, or one the operator deleted.
	DriftMissing DriftState = "missing"
	// DriftExtra: the project has an authored file the template does not know.
	// Normal — operators add chapters — and never touched by a refresh.
	DriftExtra DriftState = "extra"
	// DriftYours: a PROSE chapter whose content no longer is the placeholder,
	// and which the engine therefore has nothing to say about.
	//
	// WHY THIS IS A STATE AND NOT JUST "edited". Measured on the real demo
	// project: nine of its ten authored files differed from the scaffold, each
	// with an eight-line diff — eighty lines of noise around the ONE line that
	// mattered. And it would never clear, because a prose chapter differing
	// from its placeholder is not drift, it is the product having been used.
	// Counting it means every working project reports drift forever, which
	// trains the operator to ignore the pane.
	//
	// Note what this state does and does not claim. It says content/ is the
	// OPERATOR'S, which is true by construction. It does not claim they typed
	// it — for a project predating the fingerprint that cannot be known, and
	// the state deliberately carries no provenance claim either way.
	//
	// Prose that is still untouched while the template moved on stays
	// DriftBehind: that is genuinely actionable and safe. Only the two states
	// with nothing to offer collapse into this one.
	DriftYours DriftState = "yours"
)

// DriftEntry is one file's comparison.
type DriftEntry struct {
	Path  string     `json:"path"`
	Kind  Kind       `json:"kind"`
	State DriftState `json:"state"`
	// Machinery marks a file that is the engine's rather than the operator's:
	// the preamble and the master document. Prose chapters are not machinery,
	// and the distinction is what lets a refresh default to the safe subset.
	Machinery bool `json:"machinery"`
	// StoredLines and TemplateLines are for the operator to judge the size of
	// the difference at a glance.
	StoredLines   int `json:"stored_lines"`
	TemplateLines int `json:"template_lines"`
	// Added and Removed are the non-comment code lines the template has and
	// the project does not, and vice versa — capped, because this goes into a
	// UI and a full diff of a 400-line preamble is not a summary.
	Added   []string `json:"added,omitempty"`
	Removed []string `json:"removed,omitempty"`
}

// Refreshable reports whether this entry can be updated without a decision.
func (e DriftEntry) Refreshable() bool {
	return e.State == DriftBehind || e.State == DriftMissing
}

// DriftReport is the whole comparison.
type DriftReport struct {
	Entries []DriftEntry `json:"entries"`
	// Behind, Edited and Unknown count the states worth acting on.
	Behind  int `json:"behind"`
	Edited  int `json:"edited"`
	Unknown int `json:"unknown"`
	Missing int `json:"missing"`
	// UpToDate is true when nothing differs that the engine owns.
	UpToDate bool `json:"up_to_date"`
}

// StoredFile is the subset of a stored file this comparison needs. Declared
// here rather than importing pkg/store, which would make the document model
// depend on its own persistence.
type StoredFile struct {
	Path     string
	Kind     Kind
	Body     string
	TmplHash string
}

// TemplateHash fingerprints a template body. Short on purpose: it is an
// identity check, not a signature, and it lands in a database column that is
// read by eye during debugging.
func TemplateHash(body string) string {
	sum := sha256.Sum256([]byte(body))
	return hex.EncodeToString(sum[:12])
}

// machineryPaths are the files that belong to the ENGINE rather than to the
// operator.
//
// The distinction is the whole reason a refresh can have a safe default.
// preamble.tex defines the document's macros and packages; main.tex wires the
// chapters together and carries the \documentclass. Nobody writes their report
// in either — but both were classified "authored" simply because they are not
// generated from engagement data, and that froze them.
//
// Everything in content/ is prose and is never machinery, however little of it
// the operator has changed.
var machineryPaths = map[string]bool{
	MainTeX:        true,
	"preamble.tex": true,
}

// IsMachinery reports whether a path is the engine's own scaffolding.
func IsMachinery(p string) bool { return machineryPaths[strings.TrimSpace(p)] }

// Drift compares a project's stored files against the template a project
// created NOW would get, for the given branding.
//
// Branding matters because the skeleton is templated: paper size, font size and
// bibliography style are substituted at creation time, so comparing against an
// unbranded skeleton would report every project as drifted.
func Drift(stored []StoredFile, b Branding) (DriftReport, error) {
	b.Normalize(b.Engagement)
	fresh, err := Scaffold(b)
	if err != nil {
		return DriftReport{}, err
	}

	tmpl := map[string]File{}
	for _, f := range fresh {
		tmpl[f.Path] = f
	}
	have := map[string]StoredFile{}
	for _, f := range stored {
		have[f.Path] = f
	}

	var rep DriftReport
	paths := make([]string, 0, len(tmpl)+len(have))
	seen := map[string]bool{}
	for p := range tmpl {
		if !seen[p] {
			paths = append(paths, p)
			seen[p] = true
		}
	}
	for p := range have {
		if !seen[p] {
			paths = append(paths, p)
			seen[p] = true
		}
	}
	sort.Strings(paths)

	for _, p := range paths {
		// Generated files cannot drift: Sync rewrites them from the store every
		// time, so a difference there is not drift but a pending sync.
		if IsGenerated(p) {
			continue
		}
		t, inTmpl := tmpl[p]
		h, inProject := have[p]

		switch {
		case inTmpl && !inProject:
			rep.Entries = append(rep.Entries, DriftEntry{
				Path: p, Kind: t.Kind, State: DriftMissing, Machinery: IsMachinery(p),
				TemplateLines: lineCount(t.Body),
			})
			rep.Missing++
		case !inTmpl && inProject:
			rep.Entries = append(rep.Entries, DriftEntry{
				Path: p, Kind: h.Kind, State: DriftExtra,
				StoredLines: lineCount(h.Body),
			})
		case h.Body == t.Body:
			rep.Entries = append(rep.Entries, DriftEntry{
				Path: p, Kind: h.Kind, State: DriftCurrent, Machinery: IsMachinery(p),
				StoredLines: lineCount(h.Body), TemplateLines: lineCount(t.Body),
			})
		default:
			state := DriftUnknown
			switch {
			case h.TmplHash == "":
				state = DriftUnknown
			case h.TmplHash == TemplateHash(h.Body):
				// The body is still exactly what the template gave us, and the
				// template has changed: nobody has touched this.
				state = DriftBehind
			default:
				state = DriftEdited
			}
			// A prose chapter that is no longer the placeholder is the
			// operator's, and the engine has nothing to offer for it. Saying so
			// once beats a diff nobody can act on — see DriftYours. Prose that
			// is still untouched (DriftBehind) is left alone: that one IS
			// actionable.
			if !IsMachinery(p) && state != DriftBehind {
				rep.Entries = append(rep.Entries, DriftEntry{
					Path: p, Kind: h.Kind, State: DriftYours,
					StoredLines: lineCount(h.Body), TemplateLines: lineCount(t.Body),
				})
				continue
			}
			added, removed := codeLineDiff(t.Body, h.Body)
			rep.Entries = append(rep.Entries, DriftEntry{
				Path: p, Kind: h.Kind, State: state, Machinery: IsMachinery(p),
				StoredLines: lineCount(h.Body), TemplateLines: lineCount(t.Body),
				Added: added, Removed: removed,
			})
			switch state {
			case DriftBehind:
				rep.Behind++
			case DriftEdited:
				rep.Edited++
			case DriftUnknown:
				rep.Unknown++
			}
		}
	}

	rep.UpToDate = rep.Behind == 0 && rep.Edited == 0 && rep.Unknown == 0 && rep.Missing == 0
	return rep, nil
}

// TemplateBodies returns the template content for the given paths, branded —
// what a refresh would write. Returns an error naming any path the template
// does not have, so a caller cannot be talked into writing a file from nowhere.
func TemplateBodies(paths []string, b Branding) ([]File, error) {
	b.Normalize(b.Engagement)
	fresh, err := Scaffold(b)
	if err != nil {
		return nil, err
	}
	byPath := map[string]File{}
	for _, f := range fresh {
		byPath[f.Path] = f
	}
	out := make([]File, 0, len(paths))
	for _, p := range paths {
		f, ok := byPath[strings.TrimSpace(p)]
		if !ok {
			return nil, &NotInTemplateError{Path: p}
		}
		if IsGenerated(f.Path) {
			// Refusing rather than allowing: a generated file is Sync's, and
			// writing template content over it would be undone by the next
			// sync while looking like it worked.
			return nil, &NotInTemplateError{Path: p, Generated: true}
		}
		out = append(out, f)
	}
	return out, nil
}

// NotInTemplateError is returned when a refresh names a path the template does
// not own.
type NotInTemplateError struct {
	Path      string
	Generated bool
}

func (e *NotInTemplateError) Error() string {
	if e.Generated {
		return e.Path + " is generated: Sync owns it, and template content written " +
			"there would be discarded by the next sync"
	}
	return e.Path + " is not part of the template, so there is nothing to refresh it from"
}

func lineCount(s string) int {
	if s == "" {
		return 0
	}
	return strings.Count(s, "\n") + 1
}

// codeLineDiff lists the non-comment, non-blank lines each side has and the
// other does not. Capped at a handful: this is a summary for a pane, and a
// reader who needs the whole difference opens the file.
//
// Comments are dropped because a template's prose changes constantly and says
// nothing about whether the MACHINERY moved — a diff full of reworded comments
// buries the one line that added a package.
func codeLineDiff(tmplBody, storedBody string) (added, removed []string) {
	const cap = 8
	code := func(s string) map[string]bool {
		out := map[string]bool{}
		for _, l := range strings.Split(s, "\n") {
			t := strings.TrimSpace(l)
			if t == "" || strings.HasPrefix(t, "%") {
				continue
			}
			out[t] = true
		}
		return out
	}
	inTmpl, inStored := code(tmplBody), code(storedBody)

	ordered := func(s string, absent map[string]bool) []string {
		var out []string
		for _, l := range strings.Split(s, "\n") {
			t := strings.TrimSpace(l)
			if t == "" || strings.HasPrefix(t, "%") || absent[t] {
				continue
			}
			out = append(out, t)
			if len(out) >= cap {
				break
			}
		}
		return out
	}
	return ordered(tmplBody, inStored), ordered(storedBody, inTmpl)
}
