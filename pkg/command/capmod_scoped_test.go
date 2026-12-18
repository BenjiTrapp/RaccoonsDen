//go:build nocap_recon && nocap_lateral && nocap_media && nocap_tap && nocap_relay && nocap_creds && nocap_cloud && nocap_vmloot && nocap_mail && nocap_netintel && nocap_ioring && nocap_privesc

package command

import (
	"context"
	"errors"
	"sort"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/capmod"
)

// capmod_test.go enumerates stubs it registers itself, using a copy of the
// command names in caps_<group>_off.go. A copy can go stale while that file
// stays green, which would defeat the point of enumerating stubs: the names are
// meant to be single-sourced in the _off files. This file runs
// RegisterModuleCommands over the REAL registrations, so it can only compile in
// a build where every group is stubbed (the same gate as capprofile_scoped_test.go):
//
//	go test -tags "nocap_recon,nocap_lateral,nocap_media,nocap_tap,nocap_relay,\
//	  nocap_creds,nocap_cloud,nocap_vmloot,nocap_mail,nocap_netintel,nocap_ioring,\
//	  nocap_privesc" ./pkg/command/ -run Scoped -v
//
// The only knowledge held here is which GROUPS are deliverable (their verdicts,
// as in pkg/capmod/plan's manifest); no command name other than the two the
// rulings single out, smb and rly, is written down.
var realDeliverableGroups = map[string]bool{
	"recon": true, "lateral": true, "creds": true, "cloud": true, "vmloot": true, "mail": true,
}

func TestScopedRealRegistrationsAreEnumeratedAndRouted(t *testing.T) {
	operators(t)

	e := NewExecutor()
	registerOptional(e, nil, nil)

	before := map[string]capStub{}
	groups := map[string]int{}
	for name, c := range e.commands {
		if s, ok := c.(capStub); ok {
			// The bof group's verdict is "plane": its stubs keep an empty cause, so
			// neither the baked-only nor the deliverable expectations apply to them.
			if s.group == "bof" {
				continue
			}
			before[name] = s
			groups[s.group]++
		}
	}
	if len(before) == 0 {
		t.Fatal("registerOptional registered no stubs in a fully scoped build; the enumeration under test has nothing to enumerate")
	}

	var entries []capmod.BakedEntry
	for g := range groups {
		if realDeliverableGroups[g] {
			entries = append(entries, deliverable(g, kidA))
		} else {
			entries = append(entries, bakedOnly(g))
		}
	}
	// Both sides must be represented, or the loops below pass without testing
	// the thing they are named for.
	for g := range realDeliverableGroups {
		if groups[g] == 0 {
			t.Errorf("deliverable group %q has no stubs in a fully scoped build; its caps_%s_off.go no longer registers through registerStubs, so nothing could be delivered for it", g, g)
		}
	}

	src := &countingSource{err: errors.New("source down")}
	run := &fakeRunner{}
	useRunner(t, run)
	RegisterModuleCommands(e, bakedWith(t, entries...), capmod.NewCache(src, modPSK), nopHost{}, capmod.RunOptions{})

	excluded := map[string]bool{}
	for g, names := range ModuleExcludedCommands() {
		for _, n := range names {
			excluded[g+"/"+n] = true
		}
	}
	for _, n := range []string{"smb", "rly"} {
		if s, ok := before[n]; !ok || s.group != "lateral" {
			t.Fatalf("%s is not a lateral stub in the real registrations (%+v); the ruling's whole-command exclusions have drifted from caps_lateral_off.go", n, s)
		}
		if !excluded["lateral/"+n] {
			t.Errorf("%s is not excluded from delivery; it would be fetched into a process that cannot run it", n)
		}
	}

	var delivered, kept []string
	for name, s := range before {
		switch got := e.commands[name].(type) {
		case *moduleCommand:
			delivered = append(delivered, name)
			if !realDeliverableGroups[s.group] || excluded[s.group+"/"+name] {
				t.Errorf("%s (group %s) became a module command, but it must stay baked-only", name, s.group)
			}
		case capStub:
			kept = append(kept, name)
			if realDeliverableGroups[s.group] && !excluded[s.group+"/"+name] {
				t.Errorf("%s (group %s) is a deliverable command still stubbed (cause %q): the enumeration missed a real registration", name, s.group, got.cause)
			}
			if got.cause != CauseBakedOnly {
				t.Errorf("%s keeps a stub with cause %q, want %q", name, got.cause, CauseBakedOnly)
			}
		default:
			t.Errorf("%s became a %T, want a module command or a capStub", name, got)
		}
	}
	if len(delivered) == 0 || len(kept) == 0 {
		t.Fatalf("delivered=%v kept=%v: one side is empty, so this test proved nothing about it", delivered, kept)
	}

	// Routing: each delivered name reaches the module plane, and each kept name
	// never does.
	sort.Strings(kept)
	for _, name := range kept {
		_, err := e.Execute(context.Background(), name)
		if err == nil || !strings.Contains(err.Error(), CauseBakedOnly) {
			t.Errorf("%s: err = %v, want a %s refusal", name, err, CauseBakedOnly)
		}
	}
	if n := src.count(); n != 0 {
		t.Fatalf("baked-only commands %v consulted the module plane (%d fetches)", kept, n)
	}
	for _, name := range delivered {
		_, err := e.Execute(context.Background(), name)
		if err == nil || !strings.HasPrefix(err.Error(), CapUnavailablePrefix) || !strings.Contains(err.Error(), CauseModuleUnavailable) {
			t.Errorf("%s: err = %v, want a %s refusal from the failing source", name, err, CauseModuleUnavailable)
		}
	}
	if n := src.count(); n != len(delivered) {
		t.Errorf("source consulted %d times for %d delivered commands, want one fetch each", n, len(delivered))
	}
	if run.calls != 0 {
		t.Errorf("runner invoked %d times though no module ever verified", run.calls)
	}
}
