//go:build !windows

package command

import (
	"fmt"
	"runtime"

	"internal/sync-mesh/pkg/persistwire"
)

// dllProxyFamily on any OS other than Windows stands in for the real
// implementation in persist_apply_dllproxy_windows.go. A DLL proxy only
// means something to a Windows loader; reporting "not applicable here"
// honestly on every verb — never guessing at what Windows would have done —
// is the same discipline systemdUnitFamily's own !linux stand-in already
// holds (persist_apply_other.go), for the same reason: this family's
// mechanism simply does not exist on this platform.
type dllProxyFamily struct {
	kind persistwire.ArtefactKind
}

func (f dllProxyFamily) unsupported() error {
	return fmt.Errorf("dll-proxy requires windows, running on %s", runtime.GOOS)
}

func (f dllProxyFamily) apply(map[string]string) (persistwire.Artefacts, error) {
	return nil, f.unsupported()
}

func (f dllProxyFamily) revert(persistwire.Artefacts) error {
	return f.unsupported()
}

func (dllProxyFamily) verify(persistwire.Artefacts) (persistwire.Verdict, error) {
	// Unknown, not an error: this host cannot look, and persistwire's own
	// vocabulary exists precisely so "could not look" is never read as
	// "it is gone".
	return persistwire.VerdictUnknown, nil
}

func (f dllProxyFamily) locate(map[string]string) (locateResult, error) {
	return locateResult{Reason: fmt.Sprintf("dll-proxy requires windows, running on %s", runtime.GOOS)}, nil
}

func (dllProxyFamily) scan() ([]scanHit, error) {
	return nil, nil // nothing to find: the mechanism cannot exist on this host
}

// artefactKind reports the SAME kind the Windows implementation's apply for
// this key actually writes (persist_apply_dllproxy_windows.go), carried in
// the kind field rather than hardcoded so the two registered keys
// (dll-proxy -> discrete, dll-proxy-slot -> slot) each answer their own
// truth even though this stand-in cannot run apply at all here.
// FamilyArtefactKind must still answer for both keys off-Windows (spec C6) —
// the same reason systemdUnitFamily's own stand-in exists.
func (f dllProxyFamily) artefactKind() persistwire.ArtefactKind { return f.kind }

func init() {
	execFamilies["dll-proxy"] = dllProxyFamily{kind: persistwire.KindDiscrete}
	execFamilies["dll-proxy-slot"] = dllProxyFamily{kind: persistwire.KindSlot}
}
