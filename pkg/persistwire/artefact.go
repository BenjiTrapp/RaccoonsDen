// Package persistwire is the artefact descriptor both sides of persistence
// agree on: the console decides what to install, the implant installs it and
// answers with where it put it, and remove and verify later use that answer to
// find it again.
//
// It exists as its own package because of an import boundary. The technique
// catalogue (pkg/persist) is console-side, so pkg/command must never import
// it, yet both need one wire format. Keeping the type and its codec here
// avoids a second copy of the codec on the implant side. For that reason this
// package holds no technique data, no paths and no catalogue, and imports
// nothing from this repository. A test pins that.
//
// Comments here citing a numbered `Ruling R<n>` resolve at
// docs/superpowers/rulings-persistence.md (see pkg/persist/technique.go's
// package doc for why that file, not the gitignored planning ledger, is the
// one to check).
package persistwire

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// ArtefactKind says whether an artefact was created or edited into place,
// which decides how it is removed and in what order it can be reconfigured.
type ArtefactKind string

const (
	// KindDiscrete is something that was created, such as a new unit file or
	// scheduled task. Removing it means deleting it, and a second one can
	// exist beside the first, so reconfiguring may install before removing.
	KindDiscrete ArtefactKind = "discrete"

	// KindSlot is a single slot, or an edit to a shared file that already
	// existed: a registry value, an authorized_keys line. There is only one,
	// so reconfiguring has to remove before installing, and removing means
	// restoring Previous rather than deleting.
	KindSlot ArtefactKind = "slot"
)

// Artefact is the handle to one thing an install left on a host.
type Artefact struct {
	Kind ArtefactKind

	// Locator is whatever the executor needs to find the artefact again: a
	// file path, a registry value, a task name. It is opaque to this package.
	Locator string

	// Previous is the value a slot held before the install replaced it. It is
	// the only copy: without it, reverting a slot could only delete it and
	// would destroy what was there. A discrete artefact has nothing to
	// restore, so it must leave this empty.
	Previous string

	// PreviousExisted separates a slot that held nothing from one that held
	// the empty string. Both have an empty Previous, yet revert must delete
	// the first and restore the second to "": a registry value left set to ""
	// is a different host state from one that is absent, and it would stay
	// that way. It lives in the wire format because the descriptor is
	// persisted in ledger rows that outlive a session, and adding it later
	// would invalidate every row already written.
	PreviousExisted bool
}

// Artefacts is everything one install produced. A technique can leave more
// than one thing behind, such as a unit file and its timer.
type Artefacts []Artefact

// Verdict is what verify concludes about an artefact. Unknown is distinct from
// Absent: a probe that could not look must not be read as "it is gone".
type Verdict string

const (
	VerdictPresent Verdict = "present"
	VerdictAbsent  Verdict = "absent"
	VerdictUnknown Verdict = "unknown"
)

// wireArtefact is Artefact as it sits inside the JSON. Locator and Previous
// are base64 here, not plain strings, because a JSON string can only hold
// valid UTF-8 and encoding/json replaces anything else with U+FFFD without
// reporting an error. Previous is the only copy of a value that can truly
// hold such bytes (a Latin-1 comment in authorized_keys, an unpaired UTF-16
// surrogate), so a lossy encoding would have revert restore a mangled value
// and report success. Kind stays plain: it is a closed set of ASCII values
// and encoding it would only make descriptors unreadable.
type wireArtefact struct {
	Kind            ArtefactKind `json:"kind"`
	Locator         string       `json:"locator"`
	Previous        string       `json:"previous,omitempty"`
	PreviousExisted bool         `json:"previous_existed,omitempty"`
}

// bytesEnc is shared by the descriptor and its fields. Strict rejects a final
// character whose unused trailing bits are non-zero, which would otherwise
// let two different strings decode to the same bytes.
var bytesEnc = base64.RawURLEncoding.Strict()

// Encode renders the artefacts as base64url-wrapped JSON.
//
// The descriptor travels as a command-line argument (persist revert
// --artefact=<descriptor>), and a locator legitimately holds spaces, quotes
// and backslashes: a registry path, a directory with a space. Wrapping makes
// the output nothing but letters, digits, "-" and "_", so no shell or argument
// parser can alter it. Padding is left off because "=" would sit ambiguously
// next to the flag's own.
func (a Artefacts) Encode() string {
	wire := make([]wireArtefact, len(a))
	for i, art := range a {
		wire[i] = wireArtefact{
			Kind:            art.Kind,
			Locator:         bytesEnc.EncodeToString([]byte(art.Locator)),
			Previous:        bytesEnc.EncodeToString([]byte(art.Previous)),
			PreviousExisted: art.PreviousExisted,
		}
	}
	// Marshalling strings and bools cannot fail, so the error is unreachable.
	// Encode has no error return so that callers building an argument do not
	// each carry a branch that cannot happen.
	raw, err := json.Marshal(wire)
	if err != nil {
		panic(fmt.Sprintf("persistwire: encoding artefacts: %v", err))
	}
	return bytesEnc.EncodeToString(raw)
}

// DecodeArtefacts is the inverse of Encode. It is strict, because the input
// arrives from a command line that may have been mistyped or truncated, and
// acting on a half-understood descriptor means deleting or overwriting the
// wrong thing on a host.
func DecodeArtefacts(s string) (Artefacts, error) {
	if s == "" {
		return nil, errors.New("persistwire: empty artefact descriptor")
	}
	raw, err := bytesEnc.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("persistwire: artefact descriptor is not base64url: %w", err)
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	// A field this version does not know is a descriptor from a different
	// version; reading it anyway could drop an instruction it carried.
	dec.DisallowUnknownFields()
	var wire []wireArtefact
	if err := dec.Decode(&wire); err != nil {
		return nil, fmt.Errorf("persistwire: artefact descriptor is not valid: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("persistwire: artefact descriptor has data after the artefact list")
	}

	var out Artefacts
	for i, w := range wire {
		locator, err := bytesEnc.DecodeString(w.Locator)
		if err != nil {
			return nil, fmt.Errorf("persistwire: artefact %d: locator is not base64url: %w", i, err)
		}
		previous, err := bytesEnc.DecodeString(w.Previous)
		if err != nil {
			return nil, fmt.Errorf("persistwire: artefact %d: previous is not base64url: %w", i, err)
		}
		art := Artefact{
			Kind:            w.Kind,
			Locator:         string(locator),
			Previous:        string(previous),
			PreviousExisted: w.PreviousExisted,
		}
		if err := art.validate(); err != nil {
			return nil, fmt.Errorf("persistwire: artefact %d: %w", i, err)
		}
		out = append(out, art)
	}
	return out, nil
}

// ArtefactLinePrefix marks the one line of a persist-apply verb's output that
// carries an artefact descriptor, on both its success and (per R29) its
// error-carrying paths: "artefact=<Encode output>".
const ArtefactLinePrefix = "artefact="

// EncodeArtefactLine renders that line. It is the ONE renderer both of
// persistApplyVerb's reply shapes use — the plain success body, and, when
// apply's write half landed before a later step failed, the error text — so
// those two shapes cannot drift apart from each other (R29/R30).
func EncodeArtefactLine(a Artefacts) string {
	return ArtefactLinePrefix + a.Encode()
}

// ParseArtefactLine is EncodeArtefactLine's inverse, built to read EITHER
// shape back out of an arbitrary response string. That is what R30 needs:
// handler.go's shared "error: "+err.Error() convention is left untouched, so
// the console sees one plain string whether apply succeeded or failed
// partway through, and must recover the descriptor from whichever shape that
// string turns out to be. It walks every line — once an artefact line is
// folded into error text it is no longer necessarily the last one — and
// returns the first that both carries the prefix and decodes to at least one
// artefact. ok is false when no line does: "apply produced nothing to
// record", not a parse error to paper over — and an ENCODED EMPTY LIST
// decodes without error (Artefacts(nil).Encode() is valid input), so a line
// that names nothing is treated the same as no line at all (Ruling R32).
// Without the length check, ParseArtefactLine(EncodeArtefactLine(nil)) would
// read ok=true for a descriptor with nothing in it, and a caller two layers
// away (Install's MarkUnknownWithArtefacts) would reject that empty
// Artefacts, surfacing as a confusing error far from where it was produced.
func ParseArtefactLine(s string) (Artefacts, bool) {
	for _, line := range strings.Split(s, "\n") {
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), ArtefactLinePrefix)
		if !ok {
			continue
		}
		if arts, err := DecodeArtefacts(rest); err == nil && len(arts) > 0 {
			return arts, true
		}
	}
	return nil, false
}

func (a Artefact) validate() error {
	switch a.Kind {
	case KindDiscrete:
		if a.Previous != "" {
			return errors.New("a discrete artefact has nothing to restore but carries a previous value")
		}
		if a.PreviousExisted {
			return errors.New("a discrete artefact was created, not edited in place, but claims a previous value existed")
		}
	case KindSlot:
		if a.Previous != "" && !a.PreviousExisted {
			return errors.New("a slot carries a previous value but says nothing existed before, so revert could not tell whether to delete or restore")
		}
	default:
		return fmt.Errorf("unknown kind %q", a.Kind)
	}
	if a.Locator == "" {
		return errors.New("no locator")
	}
	return nil
}
