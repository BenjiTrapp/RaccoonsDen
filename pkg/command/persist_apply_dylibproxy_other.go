//go:build !darwin

package command

import (
	"fmt"
	"runtime"

	"internal/sync-mesh/pkg/persistwire"
)

// dylibProxyFamily on any OS other than darwin stands in for the real
// implementation in persist_apply_dylibproxy_darwin.go — the same
// discipline dllProxyFamily's own !windows stand-in holds (spec C6): a
// dylib proxy only means something to dyld, so reporting "not applicable
// here" honestly on every verb is correct, never guessing at what darwin
// would have done.
type dylibProxyFamily struct {
	kind persistwire.ArtefactKind
}

func (f dylibProxyFamily) unsupported() error {
	return fmt.Errorf("dylib-proxy requires darwin, running on %s", runtime.GOOS)
}

func (f dylibProxyFamily) apply(map[string]string) (persistwire.Artefacts, error) {
	return nil, f.unsupported()
}

func (f dylibProxyFamily) revert(persistwire.Artefacts) error {
	return f.unsupported()
}

func (dylibProxyFamily) verify(persistwire.Artefacts) (persistwire.Verdict, error) {
	// Unknown, not an error: this host cannot look, and persistwire's own
	// vocabulary exists precisely so "could not look" is never read as
	// "it is gone".
	return persistwire.VerdictUnknown, nil
}

func (f dylibProxyFamily) locate(map[string]string) (locateResult, error) {
	return locateResult{Reason: fmt.Sprintf("dylib-proxy requires darwin, running on %s", runtime.GOOS)}, nil
}

func (dylibProxyFamily) scan() ([]scanHit, error) {
	return nil, nil // nothing to find: the mechanism cannot exist on this host
}

// artefactKind reports the SAME kind the darwin implementation's apply
// for this key actually writes, carried in the kind field rather than
// hardcoded so the two registered keys (dylib-proxy -> discrete,
// dylib-proxy-slot -> slot) each answer their own truth even though this
// stand-in cannot run apply at all here. FamilyArtefactKind must still
// answer for both keys off-darwin (spec C6) — the same reason
// dllProxyFamily's own stand-in exists.
func (f dylibProxyFamily) artefactKind() persistwire.ArtefactKind { return f.kind }

func init() {
	execFamilies["dylib-proxy"] = dylibProxyFamily{kind: persistwire.KindDiscrete}
	execFamilies["dylib-proxy-slot"] = dylibProxyFamily{kind: persistwire.KindSlot}
}
