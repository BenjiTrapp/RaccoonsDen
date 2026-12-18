package capset

import (
	"sort"
	"strings"
	"testing"
)

// The profile tables are the single source of truth for every scoped build
// (kitgen, the Evasion Builder, CI). These tests lock the invariants that make
// them safe to drive from a UI: no silent fallback on a typo, a tag for every
// dropped group, and "core" always present in the stamp.

func TestResolveProfile_FullIsUngated(t *testing.T) {
	for _, name := range []string{"", "full"} {
		tags, caps, err := ResolveProfile(name)
		if err != nil {
			t.Fatalf("ResolveProfile(%q): %v", name, err)
		}
		if len(tags) != 0 || caps != "" {
			t.Errorf("ResolveProfile(%q) = (%v, %q), want no gating", name, tags, caps)
		}
	}
}

func TestResolveProfile_UnknownIsAnError(t *testing.T) {
	// A typo must NOT quietly ship a full implant where a scoped one was asked for.
	if _, _, err := ResolveProfile("minimnal"); err == nil {
		t.Fatal("ResolveProfile(typo) succeeded; want an error")
	}
}

func TestResolveProfile_TagsAreTheComplementOfCaps(t *testing.T) {
	for _, name := range ProfileNames() {
		tags, caps, err := ResolveProfile(name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if name == "full" {
			continue
		}
		kept := map[string]bool{}
		for _, c := range strings.Split(caps, ",") {
			kept[c] = true
		}
		if !kept["core"] {
			t.Errorf("%s: caps %q is missing the mandatory \"core\" entry", name, caps)
		}
		gated := map[string]bool{}
		for _, tg := range tags {
			if !strings.HasPrefix(tg, "nocap_") {
				t.Errorf("%s: tag %q does not use the negative nocap_ form", name, tg)
			}
			gated[strings.TrimPrefix(tg, "nocap_")] = true
		}
		for _, g := range CapGroupNames() {
			if kept[g] == gated[g] {
				t.Errorf("%s: group %q is %s in BOTH caps and tags (must be exactly one)",
					name, g, map[bool]string{true: "present", false: "absent"}[kept[g]])
			}
		}
	}
}

func TestProfileLattice(t *testing.T) {
	// sleeper ⊂ minimal ⊂ standard ⊂ full. A profile that is "narrower" must never
	// keep a capability a wider one drops, or the operator mental model breaks.
	caps := map[string]map[string]bool{}
	for _, name := range ProfileNames() {
		_, c, err := ResolveProfile(name)
		if err != nil {
			t.Fatal(err)
		}
		set := map[string]bool{}
		if name == "full" {
			for _, g := range CapGroupNames() {
				set[g] = true
			}
		} else {
			for _, g := range strings.Split(c, ",") {
				if g != "core" {
					set[g] = true
				}
			}
		}
		caps[name] = set
	}
	order := []string{"sleeper", "minimal", "standard", "full"}
	for i := 0; i+1 < len(order); i++ {
		narrow, wide := order[i], order[i+1]
		for g := range caps[narrow] {
			if !caps[wide][g] {
				t.Errorf("%s keeps %q but the wider %s does not", narrow, g, wide)
			}
		}
	}
	if len(caps["sleeper"]) != 0 {
		t.Errorf("sleeper should keep no gateable capability, got %v", caps["sleeper"])
	}
	if !caps["minimal"]["bof"] {
		t.Error("minimal must keep the bof capability — it is the runtime extension path")
	}
}

func TestResolveCaps(t *testing.T) {
	tags, caps, err := ResolveCaps("bof, recon")
	if err != nil {
		t.Fatalf("ResolveCaps: %v", err)
	}
	if caps != "core,bof,recon" {
		t.Errorf("caps = %q, want core,bof,recon (sorted, core first)", caps)
	}
	sorted := append([]string(nil), tags...)
	sort.Strings(sorted)
	for _, want := range []string{"nocap_cloud", "nocap_media", "nocap_tap", "nocap_vmloot"} {
		if !contains(tags, want) {
			t.Errorf("tags %v missing %s", tags, want)
		}
	}
	for _, unwanted := range []string{"nocap_bof", "nocap_recon"} {
		if contains(tags, unwanted) {
			t.Errorf("tags %v must not gate a kept capability (%s)", tags, unwanted)
		}
	}
	if _, _, err := ResolveCaps("recon,nosuchgroup"); err == nil {
		t.Error("ResolveCaps with an unknown group succeeded; want an error")
	}
}

func TestEveryGroupIsDocumented(t *testing.T) {
	for _, g := range CapGroupNames() {
		if strings.TrimSpace(GroupDoc(g)) == "" {
			t.Errorf("capability %q has no description (it is shown in the Evasion Builder)", g)
		}
	}
	for _, p := range ProfileNames() {
		if strings.TrimSpace(Doc(p)) == "" {
			t.Errorf("profile %q has no operator-facing doc line", p)
		}
	}
}

func TestProfileSummaryMentionsEveryProfileAndGroup(t *testing.T) {
	s := ProfileSummary()
	for _, p := range ProfileNames() {
		if !strings.Contains(s, p) {
			t.Errorf("ProfileSummary omits profile %q", p)
		}
	}
	for _, g := range CapGroupNames() {
		if !strings.Contains(s, g) {
			t.Errorf("ProfileSummary omits capability %q", g)
		}
	}
	// The honesty lines are part of the contract, not decoration.
	for _, must := range []string{"--via", "statically linked", "static surface"} {
		if !strings.Contains(s, must) {
			t.Errorf("ProfileSummary lost the honesty note containing %q", must)
		}
	}
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
