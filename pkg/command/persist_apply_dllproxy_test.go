package command

import (
	"testing"

	"internal/sync-mesh/pkg/persistwire"
)

// TestDllProxyRegistersTwoKeysOneForEachArtefactKind pins spec §8.3's
// resolution to the "one key, two kinds" seam (§10 gap 1): artefactKind()
// takes no parameters, so one registered key cannot answer for both
// KindDiscrete and KindSlot. Two keys, both backed by dllProxyFamily, each
// answering its own kind, is the fix — and this test is what would catch
// a future change collapsing them back into one.
func TestDllProxyRegistersTwoKeysOneForEachArtefactKind(t *testing.T) {
	discrete, ok := execFamilies["dll-proxy"]
	if !ok {
		t.Fatal(`"dll-proxy" is not a registered executor key`)
	}
	if got := discrete.artefactKind(); got != persistwire.KindDiscrete {
		t.Errorf(`"dll-proxy" artefactKind() = %q, want %q`, got, persistwire.KindDiscrete)
	}

	slot, ok := execFamilies["dll-proxy-slot"]
	if !ok {
		t.Fatal(`"dll-proxy-slot" is not a registered executor key`)
	}
	if got := slot.artefactKind(); got != persistwire.KindSlot {
		t.Errorf(`"dll-proxy-slot" artefactKind() = %q, want %q`, got, persistwire.KindSlot)
	}
}

// TestDllProxyArtefactKindAnswersOnEveryPlatform runs on every GOOS this
// test suite builds for, on purpose: it is the one guarantee that must hold
// regardless of which of persist_apply_dllproxy_windows.go (GOOS=windows)
// or persist_apply_dllproxy_other.go (every other GOOS) backs the two keys —
// spec C6, the reason persist_apply_other.go's systemd-unit stand-in exists
// at all. FamilyArtefactKind answering ok=false here would mean
// controller/persist_kind_agreement_test.go has nothing to compare the
// catalogue's own Technique.Kind against, silently, on whatever platform
// this binary was built for.
func TestDllProxyArtefactKindAnswersOnEveryPlatform(t *testing.T) {
	kind, ok := FamilyArtefactKind("dll-proxy")
	if !ok {
		t.Fatal(`FamilyArtefactKind("dll-proxy"): ok=false, want true on every platform`)
	}
	if kind != persistwire.KindDiscrete {
		t.Errorf(`FamilyArtefactKind("dll-proxy") = %q, want %q`, kind, persistwire.KindDiscrete)
	}

	kind, ok = FamilyArtefactKind("dll-proxy-slot")
	if !ok {
		t.Fatal(`FamilyArtefactKind("dll-proxy-slot"): ok=false, want true on every platform`)
	}
	if kind != persistwire.KindSlot {
		t.Errorf(`FamilyArtefactKind("dll-proxy-slot") = %q, want %q`, kind, persistwire.KindSlot)
	}
}
