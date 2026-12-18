package command

import (
	"testing"

	"internal/sync-mesh/pkg/persistwire"
)

// TestDylibProxyRegistersTwoKeysAndAnswersArtefactKindEverywhere mirrors
// dllProxyFamily's pair of registration tests (persist_apply_dllproxy_test.go)
// as one test, per the brief's own naming: two registered keys, each
// answering its own ArtefactKind, and FamilyArtefactKind answering ok=true
// for both regardless of which GOOS backs them (persist_apply_dylibproxy_darwin.go
// on darwin, persist_apply_dylibproxy_other.go everywhere else) — spec C6,
// the reason dllProxyFamily's own !windows stand-in exists.
func TestDylibProxyRegistersTwoKeysAndAnswersArtefactKindEverywhere(t *testing.T) {
	discrete, ok := execFamilies["dylib-proxy"]
	if !ok {
		t.Fatal(`"dylib-proxy" is not a registered executor key`)
	}
	if got := discrete.artefactKind(); got != persistwire.KindDiscrete {
		t.Errorf(`"dylib-proxy" artefactKind() = %q, want %q`, got, persistwire.KindDiscrete)
	}

	slot, ok := execFamilies["dylib-proxy-slot"]
	if !ok {
		t.Fatal(`"dylib-proxy-slot" is not a registered executor key`)
	}
	if got := slot.artefactKind(); got != persistwire.KindSlot {
		t.Errorf(`"dylib-proxy-slot" artefactKind() = %q, want %q`, got, persistwire.KindSlot)
	}

	kind, ok := FamilyArtefactKind("dylib-proxy")
	if !ok {
		t.Fatal(`FamilyArtefactKind("dylib-proxy"): ok=false, want true on every platform`)
	}
	if kind != persistwire.KindDiscrete {
		t.Errorf(`FamilyArtefactKind("dylib-proxy") = %q, want %q`, kind, persistwire.KindDiscrete)
	}

	kind, ok = FamilyArtefactKind("dylib-proxy-slot")
	if !ok {
		t.Fatal(`FamilyArtefactKind("dylib-proxy-slot"): ok=false, want true on every platform`)
	}
	if kind != persistwire.KindSlot {
		t.Errorf(`FamilyArtefactKind("dylib-proxy-slot") = %q, want %q`, kind, persistwire.KindSlot)
	}
}
