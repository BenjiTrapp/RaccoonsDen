// Package logmark scans arbitrary log/event text for high-signal secrets,
// credential material, password hashes, and threat-intel-relevant indicators, and
// returns marked spans so a viewer can highlight them inline and aggregate them
// into a filterable findings panel.
//
// It is a CONTROLLER-SIDE analysis library — it is never imported by the rascal
// (that would drag the detection regexes and their OPSEC-sensitive strings onto
// the implant). The credential ruleset mirrors pkg/harvest/patterns.go (the proven
// on-target detector) so the two agree; the hash and IOC detectors are net-new.
//
// Posture, matching pkg/tlsview and pkg/harvest: values are masked by default. A
// Match carries the raw Value in memory (so a viewer can reveal it on an explicit
// operator action) but never serialises it — only the redacted Masked preview and
// the byte span cross the wire.
package logmark

import (
	"regexp"
	"sort"
	"strings"
)

// Category is the coarse bucket a match falls into; it drives the findings-panel
// filter (credential / hash / ioc / ti).
type Category string

const (
	CategoryCredential Category = "credential"
	CategoryHash       Category = "hash"
	CategoryIOC        Category = "ioc"
	CategoryTI         Category = "ti"
)

// Match is one detected indicator within a scanned string.
type Match struct {
	Category Category `json:"category"`
	// Kind is the specific detector, e.g. "aws_access_key", "jwt", "ntlm",
	// "pwdump", "ipv4", "cve".
	Kind string `json:"kind"`
	// Reason is a short human label for the findings panel.
	Reason string `json:"reason"`
	// Start/End are byte offsets of the matched span within the scanned text.
	Start int `json:"start"`
	End   int `json:"end"`
	// Masked is the redacted preview shown by default.
	Masked string `json:"masked"`
	// Value is the raw matched substring. It is deliberately NOT serialised
	// (json:"-"): a viewer keeps it in memory and reveals it only on an explicit
	// operator action, mirroring the never-log-the-secret posture in
	// pkg/tlsview/parse/ldapops.go and pkg/harvest/redact.go.
	Value string `json:"-"`
}

// detector pairs a compiled regex with how to classify what it matches.
//
// group selects which capture is the actual indicator span (0 = whole match) —
// used so a detector can require surrounding context (a keyword, an
// "Authorization:" prefix, an assignment key) yet only mark the secret itself.
//
// reject is an optional post-filter that sees the whole scanned text plus the
// submatch strings and can veto a hit. It carries the low-entropy gating that a
// regex alone cannot express: a bare 32-hex string is only a hash near a hash
// keyword, a "token = ..." assignment is noise when the name is benign
// (SSH_AUTH_SOCK) or the value is a filesystem path.
type detector struct {
	re       *regexp.Regexp
	category Category
	kind     string
	reason   string
	group    int
	reject   func(text string, groups []string) bool
}

// detectors is the full ordered ruleset, assembled from the per-category files.
// Order matters only for tie-breaking overlaps (earlier wins), so the
// higher-confidence structural detectors (pwdump, netntlmv2) precede the bare
// shapes.
var detectors = func() []detector {
	var d []detector
	d = append(d, credentialDetectors()...)
	d = append(d, hashDetectors()...)
	d = append(d, iocDetectors()...)
	d = append(d, tiDetectors()...)
	return d
}()

// Scan returns every indicator found in text, sorted by start offset with
// overlapping matches resolved (the earlier/longer detector wins). It is safe to
// call on every log line: all regexes are precompiled package-level vars.
func Scan(text string) []Match {
	if text == "" {
		return nil
	}
	var raw []Match
	for _, det := range detectors {
		for _, loc := range det.re.FindAllStringSubmatchIndex(text, -1) {
			if det.reject != nil && det.reject(text, submatchStrings(text, loc)) {
				continue
			}
			s, e := loc[0], loc[1]
			if det.group > 0 && len(loc) > 2*det.group+1 && loc[2*det.group] >= 0 {
				s, e = loc[2*det.group], loc[2*det.group+1]
			}
			if s < 0 || e <= s {
				continue
			}
			val := text[s:e]
			raw = append(raw, Match{
				Category: det.category,
				Kind:     det.kind,
				Reason:   det.reason,
				Start:    s,
				End:      e,
				Masked:   Mask(val),
				Value:    val,
			})
		}
	}
	return dedupe(raw)
}

// submatchStrings turns a FindAllStringSubmatchIndex location into the slice of
// captured strings ([0] is the whole match, [n] the nth group; "" for a group
// that did not participate), which is what a detector's reject hook inspects.
func submatchStrings(text string, loc []int) []string {
	g := make([]string, len(loc)/2)
	for i := range g {
		s, e := loc[2*i], loc[2*i+1]
		if s >= 0 && e >= s {
			g[i] = text[s:e]
		}
	}
	return g
}

// dedupe sorts matches by start offset and drops any that are fully contained in,
// or overlap the tail of, an already-accepted earlier match. This keeps a single
// mark per span when several detectors fire on the same substring.
func dedupe(in []Match) []Match {
	if len(in) < 2 {
		return in
	}
	sort.SliceStable(in, func(i, j int) bool {
		if in[i].Start != in[j].Start {
			return in[i].Start < in[j].Start
		}
		return (in[i].End - in[i].Start) > (in[j].End - in[j].Start) // longer first
	})
	out := in[:0]
	lastEnd := -1
	for _, m := range in {
		if m.Start < lastEnd {
			continue // overlaps a match we already kept
		}
		out = append(out, m)
		lastEnd = m.End
	}
	return out
}

// Has reports whether text contains any indicator — a cheap pre-filter for
// callers that only want to flag "this line is interesting" without the spans.
func Has(text string) bool {
	for _, det := range detectors {
		if det.re.MatchString(text) {
			return true
		}
	}
	return false
}

// Redact returns text with every matched span replaced by its masked preview, so
// a line can be shown or logged without leaking the secret. Spans are applied
// right-to-left so earlier offsets stay valid.
func Redact(text string) string {
	m := Scan(text)
	if len(m) == 0 {
		return text
	}
	sort.Slice(m, func(i, j int) bool { return m[i].Start > m[j].Start })
	b := []byte(text)
	for _, mm := range m {
		if mm.Start < 0 || mm.End > len(b) || mm.Start >= mm.End {
			continue
		}
		b = append(b[:mm.Start], append([]byte(mm.Masked), b[mm.End:]...)...)
	}
	return string(b)
}

// Mask renders a redacted preview of a value: enough to recognise the scheme
// without disclosing the secret. It mirrors pkg/harvest/redact.go's mask():
//
//	""            -> ""
//	"short"       -> "*****"          (<=8 runes: fully masked, length preserved)
//	"AKIA...W4B2" -> "AKIA…W4B2 (40)"  (first 4 + last 4 + length)
func Mask(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	r := []rune(s)
	if len(r) <= 8 {
		return strings.Repeat("*", len(r))
	}
	return string(r[:4]) + "…" + string(r[len(r)-4:]) + " (" + itoa(len(r)) + ")"
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
