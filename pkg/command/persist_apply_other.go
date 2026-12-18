//go:build !linux

package command

import (
	"fmt"
	"runtime"

	"internal/sync-mesh/pkg/persistwire"
)

// systemdUnitFamily on any OS other than Linux stands in for the real
// implementation in persist_apply_linux.go. systemd units are a Linux-only
// mechanism; reporting "not applicable here" honestly (never guessing at
// what Linux would have done) is the correct answer on every verb — the
// same honesty requirement loadLaunchAgent already applies to a launchctl
// rejection in persist.go.
type systemdUnitFamily struct{}

func (systemdUnitFamily) unsupported() error {
	return fmt.Errorf("systemd-unit requires linux, running on %s", runtime.GOOS)
}

func (f systemdUnitFamily) apply(map[string]string) (persistwire.Artefacts, error) {
	return nil, f.unsupported()
}

func (f systemdUnitFamily) revert(persistwire.Artefacts) error {
	return f.unsupported()
}

func (systemdUnitFamily) verify(persistwire.Artefacts) (persistwire.Verdict, error) {
	// Unknown, not an error: this host cannot look, and persistwire's own
	// vocabulary exists precisely so "could not look" is never read as
	// "it is gone".
	return persistwire.VerdictUnknown, nil
}

func (systemdUnitFamily) locate(map[string]string) (locateResult, error) {
	return locateResult{Reason: fmt.Sprintf("systemd-unit requires linux, running on %s", runtime.GOOS)}, nil
}

func (systemdUnitFamily) scan() ([]scanHit, error) {
	return nil, nil // nothing to find: the mechanism cannot exist on this host
}

// artefactKind reports the same persistwire.KindDiscrete the Linux
// implementation's apply writes (persist_apply_linux.go). This stand-in
// cannot run apply at all on this platform, but FamilyArtefactKind must
// still answer for a registered key with what the mechanism IS — a new
// unit file, never a slot — so link 1 vs link 2's agreement
// (controller/persist_kind_agreement_test.go) holds the same on every
// platform the family is registered on, not only Linux.
func (systemdUnitFamily) artefactKind() persistwire.ArtefactKind { return persistwire.KindDiscrete }

func init() { execFamilies["systemd-unit"] = systemdUnitFamily{} }
