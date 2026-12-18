package attack

import "testing"

// TestBarePersistProbeTagsNothing is the spec's explicit requirement (§8):
// a bare feasibility probe must not claim a technique, however persist's
// install/remove/reconfigure/discover/verify-callback verbs are tagged
// elsewhere (console-side, from the catalogue). IDs() itself — the
// command-line mapper — must keep returning nothing for every shape a
// probe can take.
func TestBarePersistProbeTagsNothing(t *testing.T) {
	for _, cmd := range []string{"persist", "persist probe", "persist probe --technique=systemd-user"} {
		if got := IDs(cmd); len(got) != 0 {
			t.Errorf("IDs(%q) = %v, want empty — a probe must not claim a technique", cmd, got)
		}
	}
}

// TestInstallTagsExactlyTheCatalogueMITREIDs is TagPersistInstall's basic
// contract: handed a resolved technique id and its catalogue MITRE list, the
// result is exactly that list (every id here is already known to this
// package's own catalog, so none of it is filtered).
func TestInstallTagsExactlyTheCatalogueMITREIDs(t *testing.T) {
	got := TagPersistInstall("systemd-user", []string{"T1543.002"})
	want := []string{"T1543.002"}
	if !eq(got, want) {
		t.Fatalf("TagPersistInstall(systemd-user, [T1543.002]) = %v, want %v", got, want)
	}
}

// TestTagPersistInstallDedupsAndRefusesUnknownTechniques is why
// TagPersistInstall is not a pure pass-through: several catalogue entries
// can cite the same MITRE id (the fixture below mirrors systemd-user and
// systemd-system both citing T1543.002 in the real catalogue), and an id
// this package's catalog has never heard of must not be claimed just
// because a caller handed it in — the same honesty rule Techniques()
// already applies when resolving IDs() output.
func TestTagPersistInstallDedupsAndRefusesUnknownTechniques(t *testing.T) {
	got := TagPersistInstall("fixture-technique", []string{"T1543.002", "T1543.002", "T9999.999"})
	want := []string{"T1543.002"}
	if !eq(got, want) {
		t.Fatalf("TagPersistInstall(fixture-technique, [T1543.002 T1543.002 T9999.999]) = %v, want %v (dedup + unknown refused)", got, want)
	}
}

// TestTagPersistInstallRefusesWithNoTechniqueID: an empty techniqueID means
// the caller never actually resolved a catalogue entry, so there is nothing
// in hand to vouch for the MITRE list — even one made entirely of otherwise
// valid ids must not be claimed on that basis.
func TestTagPersistInstallRefusesWithNoTechniqueID(t *testing.T) {
	if got := TagPersistInstall("", []string{"T1543.002"}); len(got) != 0 {
		t.Errorf(`TagPersistInstall("", [T1543.002]) = %v, want empty`, got)
	}
}

// TestPersistSubsIsGone: the keyword scan cannot survive
// `persist apply --exec=<family-key>` — the spec's own prediction (§8) was
// only half true before this: "systemd-unit" contains the substring
// "systemd" and kept matching under the old scan, while "shell-profile"
// matched nothing at all. Both must now come back empty, uniformly,
// because the scan itself is gone rather than patched to catch the half it
// used to miss.
func TestPersistSubsIsGone(t *testing.T) {
	for _, cmd := range []string{
		"persist apply --exec=systemd-unit",
		"persist apply --exec=shell-profile",
	} {
		if got := IDs(cmd); len(got) != 0 {
			t.Errorf("IDs(%q) = %v, want empty — persistSubs is retired", cmd, got)
		}
	}
}
