package persist

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"unicode"
)

// Resolved is a technique with every parameter turned into the concrete value
// an executor will use. It is what crosses to the implant, so it carries no
// secrets and no catalogue metadata beyond the executor key. It carries no
// marker: the marker is keyed on the host identity, which does not exist when
// Resolve runs, so the install step derives it with Marker afterwards.
type Resolved struct {
	TechniqueID string
	ExecutorKey string
	Values      map[string]string
}

const (
	markerLen = 16

	// Lowercase and digits only, starting with a letter: the result is legal
	// as a unit name, a file name and a task name without any quoting.
	randomLen      = 10
	randomLetters  = "abcdefghijklmnopqrstuvwxyz"
	randomAlphabet = randomLetters + "0123456789"
)

// Marker derives the per-engagement tag that lets discover recognise our own
// artefacts. The NUL separator keeps ("ab","c") and ("a","bc") apart. Sixteen
// hex characters is long enough not to collide within an engagement and short
// enough to sit in a unit Description.
//
// It returns an error rather than a tag for an empty key: an HMAC under an
// empty key is computable by anyone, so the tag would mark nothing as ours. An
// error return makes the caller handle that; a sentinel empty string or a
// panic would let it slip into an artefact or take down the console.
func Marker(engagementKey []byte, techniqueID, target string) (string, error) {
	if len(engagementKey) == 0 {
		return "", errors.New("persist: refusing to derive a marker from an empty engagement key")
	}
	mac := hmac.New(sha256.New, engagementKey)
	mac.Write([]byte(techniqueID + "\x00" + target))
	return hex.EncodeToString(mac.Sum(nil))[:markerLen], nil
}

// Resolve turns a technique and the operator's input into concrete values.
//
// Precedence per param is the operator's value, then a fresh random value for
// a Randomize param, then the Default. A Randomize param with no Default is
// intentional: randomisation is its value source. Every final value is
// validated, defaults and generated ones included, so a catalogue mistake
// fails here rather than in a unit file on a host.
//
// Home-relative paths ("~/" and "$HOME/") are kept symbolic. Resolve runs on
// the console but the artefact lands under the implant host's home, so
// expanding them here would bake in the wrong machine's home. Refusing an
// unset home is likewise the implant executor's job, as that is the machine
// whose home it is.
func Resolve(t Technique, in map[string]string, engagementKey []byte) (Resolved, error) {
	if len(engagementKey) == 0 {
		// Resolve does not use the key itself; the install step that derives
		// the marker does. Checking here fails at the operator's entry point
		// instead of after the host has been probed. Marker enforces the same
		// rule independently for any other caller.
		return Resolved{}, fmt.Errorf("persist: refusing to resolve %s without an engagement key", t.ID)
	}
	known := make(map[string]bool, len(t.Params))
	for _, p := range t.Params {
		known[p.Name] = true
	}
	var unknown []string
	for k := range in {
		if !known[k] {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) > 0 {
		// A mistyped key that is dropped silently would install with the
		// default the operator believed they had overridden.
		sort.Strings(unknown)
		return Resolved{}, fmt.Errorf("persist: %s has no param %s", t.ID, strings.Join(unknown, ", "))
	}

	values := make(map[string]string, len(t.Params))
	for _, p := range t.Params {
		v := in[p.Name]
		switch {
		case v != "":
		case p.Randomize:
			var err error
			if v, err = randomToken(); err != nil {
				return Resolved{}, fmt.Errorf("persist: generating %s: %w", p.Name, err)
			}
		default:
			v = p.Default
		}
		if v == "" {
			if p.Required {
				return Resolved{}, fmt.Errorf("persist: %s requires param %q", t.ID, p.Name)
			}
			continue
		}
		if err := validate(p, v); err != nil {
			return Resolved{}, err
		}
		if p.Secret {
			// Presence and shape were checked; the value itself stays out of
			// anything that gets stored or rendered.
			continue
		}
		values[p.Name] = v
	}

	return Resolved{
		TechniqueID: t.ID,
		ExecutorKey: t.Executor,
		Values:      values,
	}, nil
}

// pathRefused is every character that has a meaning to a unit-file parser, a
// shell or a crontab. Values containing one are refused, not escaped: the same
// value needs different escaping in ExecStart=, a profile line and a Windows
// task argument, so no single escape function is right for all of them and a
// silently altered value would produce a broken artefact. Spaces are not in
// the set: a space is not injection, and refusing it would reject real paths
// such as /home/user/My Documents.
const pathRefused = "\"'`\\$;|&<>()%*?!#{}[]"

// winPathRefused is pathRefused minus the three characters that are not
// injection on Windows but are part of every real path there (spec §8.7,
// C12): '\' is the path separator, and '(' and ')' appear in directory names
// Windows itself ships, such as "Program Files (x86)". A backslash carries
// no meaning to a unit-file parser, a shell or a crontab — pathRefused's own
// rationale for excluding the space applies to it exactly, just on a
// different platform. '%' stays refused: %APPDATA%-style expansion is real
// on Windows, and a value reaching a registry value or a task argument must
// not carry an expansion the operator did not intend.
const winPathRefused = "\"'`$;|&<>%*?!#{}[]"

// homePrefixes are the two forms in which a path may name the implant's home.
// They are the only place a "$" is allowed, so a stray variable reference
// anywhere else is still refused.
var homePrefixes = []string{"~/", "$HOME/"}

// errUnvalidatedKind marks a param whose Kind has no validation rule yet.
var errUnvalidatedKind = errors.New("no validation rule for param kind")

func validate(p Param, v string) error {
	switch p.Kind {
	case KindEnum:
		for _, allowed := range p.Enum {
			if v == allowed {
				return nil
			}
		}
		return fmt.Errorf("persist: param %q: %q is not one of %s", p.Name, v, strings.Join(p.Enum, ", "))
	case KindPath:
		for _, prefix := range homePrefixes {
			if strings.HasPrefix(v, prefix) {
				v = strings.TrimPrefix(v, prefix)
				break
			}
		}
		for _, r := range v {
			// Control covers \n, \r and \t; the Unicode line and paragraph
			// separators are not control characters but end a line all the same.
			if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' || strings.ContainsRune(pathRefused, r) {
				return refused(p.Name, r)
			}
		}
	case KindWinPath:
		// A UNC path and a trailing separator are refused by name, before
		// the per-character loop runs, rather than accepted and left to fail
		// later: revert compares the resolved value against the ledger's
		// recorded path exactly, and neither form round-trips through that
		// comparison. (A UNC path's leading "\\" also collapses under
		// filepath.Clean on the implant, which the ledger comparison does
		// not undo.) Refusing here names the honest reason instead of a
		// late, confusing failure in a path comparison far from this input.
		//
		// BOTH SEPARATOR SPELLINGS, checked against one normalised copy
		// (D4 of the final review): the two refusals used to test the
		// backslash spellings only, so "//server/share/app/x.dll" and
		// "C:/app/" walked straight past an advertised refusal and became
		// the refused forms anyway under the implant's own filepath.Clean
		// — which on a windows GOOS build folds "/" to "\". The Windows
		// APIs accept either separator, so either spelling names the same
		// file and has to meet the same rule. Normalising a COPY, not v
		// itself: the per-character loop below must see the operator's own
		// bytes, and the value Resolve records has to stay the string the
		// operator typed, since that is what the ledger will compare
		// against later.
		norm := strings.ReplaceAll(v, "/", `\`)
		if strings.HasPrefix(norm, `\\`) {
			return fmt.Errorf("persist: param %q: a UNC path (%q) is refused: revert's exact-path comparison cannot round-trip it", p.Name, v)
		}
		if strings.HasSuffix(norm, `\`) {
			return fmt.Errorf("persist: param %q: a trailing %q is refused: revert's exact-path comparison cannot round-trip it", p.Name, `\`)
		}
		for _, r := range v {
			// Control covers \n, \r and \t; the Unicode line and paragraph
			// separators are not control characters but end a line all the same.
			if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' || strings.ContainsRune(winPathRefused, r) {
				return refused(p.Name, r)
			}
		}
	case KindName:
		for i, r := range v {
			alnum := r < unicode.MaxASCII && (unicode.IsLetter(r) || unicode.IsDigit(r))
			if !alnum && (i == 0 || !strings.ContainsRune("._@-", r)) {
				return refused(p.Name, r)
			}
		}
	case KindText:
		// textRefused refuses only the characters that would change what
		// a RENDERED FIELD says rather than how it reads — the systemd
		// unit Description= field this Kind was built for (I-7, final
		// review) supports %-specifier expansion exactly like
		// ExecStart= does, so '%' stays refused for the same reason
		// pathRefused refuses it; '"', '`' and '\' close or escape a
		// quoted value in the formats this subsystem writes into; '$'
		// triggers shell/unit-file substitution; ';', '|' and '&' are
		// refused too, defensively, for any FUTURE family that renders a
		// KindText value into a shell-adjacent context this one does
		// not. Ordinary prose punctuation — spaces, commas, periods,
		// hyphens, colons, parentheses, apostrophes, '!', '?', '#' — is
		// deliberately left alone: a plausible sentence needs it, and
		// refusing it would defeat the whole point of this Kind.
		const textRefused = "\"`\\$%;|&"
		for _, r := range v {
			if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' || strings.ContainsRune(textRefused, r) {
				return refused(p.Name, r)
			}
		}
	default:
		// Refusing is the only safe answer: returning nil here would report an
		// unchecked value as resolved. A new kind gets its rule added above.
		return fmt.Errorf("persist: param %q: %w: %q", p.Name, errUnvalidatedKind, p.Kind)
	}
	return nil
}

func refused(param string, r rune) error {
	return fmt.Errorf("persist: param %q: character %q is refused rather than escaped", param, r)
}

func randomToken() (string, error) {
	out := make([]byte, randomLen)
	for i := range out {
		alphabet := randomAlphabet
		if i == 0 {
			alphabet = randomLetters
		}
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		if err != nil {
			return "", err
		}
		out[i] = alphabet[n.Int64()]
	}
	return string(out), nil
}
