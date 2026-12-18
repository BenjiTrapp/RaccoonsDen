package capmodplan_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"testing"

	"internal/sync-mesh/pkg/capmod"
	capmodplan "internal/sync-mesh/pkg/capmod/plan"
	"internal/sync-mesh/pkg/capset"
	"internal/sync-mesh/pkg/command"
)

func TestEveryCapGroupHasAVerdict(t *testing.T) {
	m := capmodplan.Manifest()
	for _, g := range capset.CapGroupNames() {
		p, ok := m[g]
		if !ok {
			t.Fatalf("capability group %q has no verdict in the manifest — a new capset group must be classified before it can ship", g)
		}
		if p.Verdict == "" {
			t.Errorf("group %q has an empty verdict", g)
		}
		if p.Group != g {
			t.Errorf("manifest entry keyed %q names itself %q — BakedForm would emit the wrong group", g, p.Group)
		}
	}
	if len(m) != len(capset.CapGroupNames()) {
		t.Errorf("manifest has %d groups, capset has %d — the manifest invented or dropped a group", len(m), len(capset.CapGroupNames()))
	}
}

// The verdict table is the spec's §3a, transcribed. This pins it so that moving a
// group between verdicts is a deliberate edit to two places, not a drive-by.
func TestVerdictsMatchTheSpecTable(t *testing.T) {
	want := map[capmod.Verdict][]string{
		capmod.VerdictDeliverable: {"cloud", "creds", "lateral", "mail", "recon", "vmloot"},
		capmod.VerdictPlane:       {"bof"},
		capmod.VerdictBakedOnly:   {"ioring", "media", "netintel", "privesc", "relay", "tap"},
	}
	got := map[capmod.Verdict][]string{}
	for g, p := range capmodplan.Manifest() {
		got[p.Verdict] = append(got[p.Verdict], g)
	}
	for v := range got {
		sort.Strings(got[v])
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("verdicts drifted from spec §3a:\n got  %v\n want %v", got, want)
	}
}

func TestClassFollowsVerdict(t *testing.T) {
	for g, p := range capmodplan.Manifest() {
		var want capmod.Class
		switch p.Verdict {
		case capmod.VerdictDeliverable:
			want = capmod.ClassII
		case capmod.VerdictPlane:
			want = capmod.ClassI
		case capmod.VerdictBakedOnly:
			want = capmod.ClassNone
		}
		if p.Class != want {
			t.Errorf("group %q: verdict %q implies class %d, manifest says %d", g, p.Verdict, want, p.Class)
		}
	}
}

func TestBakedOnlyGroupsStateAReason(t *testing.T) {
	for g, p := range capmodplan.Manifest() {
		if p.Verdict == capmod.VerdictBakedOnly && len(p.Reason) < 20 {
			t.Errorf("group %q is baked-only with no usable reason (%q) — the Builder would have nothing to show the operator", g, p.Reason)
		}
	}
}

func TestDeliverableGroupsHaveAModuleAndCommands(t *testing.T) {
	seen := map[capmod.ModuleID]string{}
	for g, p := range capmodplan.Manifest() {
		if p.Verdict != capmod.VerdictDeliverable {
			if p.ModuleID != "" {
				t.Errorf("group %q is %q but names module %q — only deliverable groups have one", g, p.Verdict, p.ModuleID)
			}
			continue
		}
		if p.ModuleID == "" {
			t.Errorf("deliverable group %q has no module id — nothing could be fetched for it", g)
		}
		if len(p.Commands) == 0 {
			t.Errorf("deliverable group %q has no commands — the module would never be invoked", g)
		}
		if other, dup := seen[p.ModuleID]; dup {
			t.Errorf("groups %q and %q share module id %q — a fetch would be ambiguous", other, g, p.ModuleID)
		}
		seen[p.ModuleID] = g
	}
}

// offStubRe pulls the command names a group's caps_<g>_off.go registers as stubs.
// That file is what keeps a scoped build from degrading to "unknown command", so
// it is the list of names the executor really has for a group.
var offStubRe = func(group string) *regexp.Regexp {
	return regexp.MustCompile(`registerStubs\(e,\s*"` + group + `"((?:,\s*"[^"]+")+)\s*\)`)
}

// stubNames reads the command names the real executor registers for a group.
func stubNames(t *testing.T, group string) []string {
	t.Helper()
	src, err := os.ReadFile(filepath.Join("..", "..", "command", "caps_"+group+"_off.go"))
	if err != nil {
		t.Fatalf("cannot read the %q stub registrations: %v", group, err)
	}
	m := offStubRe(group).FindSubmatch(src)
	if m == nil {
		t.Fatalf("caps_%s_off.go has no registerStubs call this test can parse", group)
	}
	var names []string
	for _, q := range regexp.MustCompile(`"([^"]+)"`).FindAllSubmatch(m[1], -1) {
		names = append(names, string(q[1]))
	}
	return names
}

// Commands this plan deliberately keeps OUT of a deliverable group's Commands,
// because the whole command (not a subcommand of it) cannot survive a process
// boundary, each with the cause. Everything else a group registers must be
// listed. Their stubs stay, so they answer honestly rather than "unknown command".
var wholeCommandBakedOnly = map[string]map[string]string{
	"lateral": {
		"smb": "a stateful smbclient session; a session does not survive a process boundary (spec §3a)",
		"rly": "configures a long-lived relay transport on the core's libp2p host, which a sidecar does not have; " +
			"the host services (scope.check, loot.write, mesh.dial, progress) do not cover transport setup",
	},
	"recon": {
		"bloodhound": "streams its collection to the operator through the core's FileHandler rather than making discrete calls, " +
			"and a collection does not fit a result frame; no host service carries a stream",
	},
}

func TestCommandsAgreeWithWhatTheExecutorRegisters(t *testing.T) {
	for g, p := range capmodplan.Manifest() {
		registered := stubNames(t, g)
		want := append([]string(nil), registered...)
		if excl := wholeCommandBakedOnly[g]; len(excl) > 0 {
			var keep []string
			for _, n := range want {
				if _, out := excl[n]; !out {
					keep = append(keep, n)
				}
			}
			want = keep
		}
		if p.Verdict != capmod.VerdictDeliverable {
			want = registered
		}
		got := append([]string(nil), p.Commands...)
		sort.Strings(got)
		sort.Strings(want)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("group %q: manifest commands %v disagree with the executor's %v — a command would be un-routable or claimed by a module that cannot run it", g, got, want)
		}
	}
}

// An exclusion that names a command the group does not register is a dead entry,
// and a command that is both excluded and listed would be delivered into a
// process that cannot run it.
func TestWholeCommandExclusionsAreRealAndRefused(t *testing.T) {
	m := capmodplan.Manifest()
	for g, excl := range wholeCommandBakedOnly {
		registered := stubNames(t, g)
		for cmd, why := range excl {
			if !contains(registered, cmd) {
				t.Errorf("group %q excludes %q, which the executor does not register — dead entry", g, cmd)
			}
			if contains(m[g].Commands, cmd) {
				t.Errorf("group %q lists %q as deliverable though it is baked-only: %s", g, cmd, why)
			}
			if len(why) < 20 {
				t.Errorf("exclusion %s/%s states no usable reason (%q)", g, cmd, why)
			}
		}
	}
}

func TestBakedOnlySubcommandsNameRealSubcommands(t *testing.T) {
	// harvest's dispatch is `case flagIs(p, "<name>")` in Execute.
	src, err := os.ReadFile(filepath.Join("..", "..", "command", "harvest.go"))
	if err != nil {
		t.Fatal(err)
	}
	for g, p := range capmodplan.Manifest() {
		for _, sub := range p.BakedOnlySubcommands {
			if g != "creds" {
				t.Errorf("group %q lists baked-only subcommand %q but only creds/harvest dispatch is checked here", g, sub)
				continue
			}
			if !bytes.Contains(src, []byte(`flagIs(p, "`+sub+`")`)) {
				t.Errorf("baked-only subcommand %q is not in harvest's dispatch — a rename left a dead entry, and the real subcommand would now be delivered into a process that cannot run it", sub)
			}
		}
	}
	creds := capmodplan.Manifest()["creds"]
	for _, must := range []string{"sam", "lsa", "dcc2", "secrets"} {
		if !contains(creds.BakedOnlySubcommands, must) {
			t.Errorf("creds does not refuse %q — it needs an impersonated token a child process does not inherit", must)
		}
	}
}

func TestManifestIsACopy(t *testing.T) {
	m := capmodplan.Manifest()
	p := m["creds"]
	p.Commands[0] = "mutated"
	p.BakedOnlySubcommands[0] = "mutated"
	delete(m, "recon")
	again := capmodplan.Manifest()
	if _, ok := again["recon"]; !ok {
		t.Error("deleting from a returned manifest changed the next one")
	}
	if again["creds"].Commands[0] == "mutated" || again["creds"].BakedOnlySubcommands[0] == "mutated" {
		t.Error("a caller mutated shared slices inside the manifest")
	}
}

func TestBakedFormCarriesNoDescriptiveStrings(t *testing.T) {
	b, err := capmodplan.BakedForm([]string{"recon", "media"})
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range capset.CapGroupNames() {
		if doc := capset.GroupDoc(g); doc != "" && bytes.Contains(b, []byte(doc)) {
			t.Errorf("baked form leaks the capset description for %q — it would sit in an implant's .rodata", g)
		}
	}
	for g, p := range capmodplan.Manifest() {
		if p.Reason != "" && bytes.Contains(b, []byte(p.Reason)) {
			t.Errorf("baked form leaks the reason for %q", g)
		}
	}
	// By key, not by value: the form may carry exactly these fields and no others,
	// so a future GroupPlan field cannot leak into it by default.
	var raw []map[string]any
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatalf("baked form is not a JSON array of objects: %v", err)
	}
	allowed := map[string]bool{"group": true, "verdict": true, "class": true, "module_id": true, "signer_kid": true}
	for _, e := range raw {
		for k := range e {
			if !allowed[k] {
				t.Errorf("baked form carries field %q — only group, verdict, class, module id and signer KID may reach an implant", k)
			}
		}
	}
}

func TestBakedFormRoundTrips(t *testing.T) {
	groups := []string{"recon", "media", "bof", "creds"}
	b, err := capmodplan.BakedForm(groups)
	if err != nil {
		t.Fatal(err)
	}
	got, err := capmod.ParseBakedForm(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(groups) {
		t.Fatalf("round trip returned %d groups, want %d", len(got), len(groups))
	}
	full := capmodplan.Manifest()
	for _, g := range groups {
		w, p := full[g], got[g]
		if p.Group != w.Group || p.Verdict != w.Verdict || p.Class != w.Class || p.ModuleID != w.ModuleID {
			t.Errorf("group %q did not survive the round trip:\n got  %+v\n want %+v", g, p, w)
		}
		if p.Reason != "" || len(p.Commands) != 0 || len(p.BakedOnlySubcommands) != 0 {
			t.Errorf("group %q came back with descriptive fields populated: %+v", g, p)
		}
	}
}

func TestBakedFormSignerKIDRoundTrips(t *testing.T) {
	b, err := capmodplan.BakedFormSignedBy([]string{"recon", "media"}, "kid-abc123")
	if err != nil {
		t.Fatal(err)
	}
	got, err := capmod.ParseBakedForm(b)
	if err != nil {
		t.Fatal(err)
	}
	if got["recon"].SignerKID != "kid-abc123" {
		t.Errorf("deliverable group lost its expected signer: %+v", got["recon"])
	}
	if got["media"].SignerKID != "" {
		t.Errorf("baked-only group carries a signer KID though nothing is ever fetched for it: %+v", got["media"])
	}
}

func TestBakedFormRejectsUnknownGroup(t *testing.T) {
	if _, err := capmodplan.BakedForm([]string{"recon", "nonesuch"}); err == nil {
		t.Error("an unknown group was baked silently — a typo would ship an implant that cannot say what it has")
	}
}

func TestBakedFormIsDeterministic(t *testing.T) {
	a, _ := capmodplan.BakedForm([]string{"recon", "media", "bof"})
	b, _ := capmodplan.BakedForm([]string{"bof", "media", "recon", "recon"})
	if !bytes.Equal(a, b) {
		t.Error("baked form depends on the order or repetition of the group list — two builds of one profile would differ")
	}
}

func TestParseBakedFormRefusesMalformedInput(t *testing.T) {
	for name, in := range map[string]string{
		"not json":              `nope`,
		"unknown verdict":       `[{"group":"recon","verdict":"maybe","class":2,"module_id":"m"}]`,
		"duplicate group":       `[{"group":"media","verdict":"baked-only"},{"group":"media","verdict":"baked-only"}]`,
		"empty group name":      `[{"group":"","verdict":"baked-only"}]`,
		"deliverable no module": `[{"group":"recon","verdict":"deliverable","class":2}]`,
	} {
		if _, err := capmod.ParseBakedForm([]byte(in)); err == nil {
			t.Errorf("%s: accepted — an implant would act on a table it cannot trust", name)
		}
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// The baked form carries no command names, so the implant cannot read the
// exclusions out of it: pkg/command keeps its own list of the whole commands that
// stay baked-only inside a deliverable group. The two lists are compared here, in
// both directions, because a drift fails open — a command the manifest excludes
// but the executor does not would be fetched into a process that cannot run it.
func TestExecutorExclusionsAgreeWithTheManifest(t *testing.T) {
	got := command.ModuleExcludedCommands()
	for g, excl := range wholeCommandBakedOnly {
		var want []string
		for cmd := range excl {
			want = append(want, cmd)
		}
		sort.Strings(want)
		have := append([]string(nil), got[g]...)
		sort.Strings(have)
		if !reflect.DeepEqual(have, want) {
			t.Errorf("group %q: pkg/command excludes %v from delivery, the manifest excludes %v — a command the executor would still deliver cannot run in a child process", g, have, want)
		}
	}
	for g := range got {
		if _, ok := wholeCommandBakedOnly[g]; !ok {
			t.Errorf("pkg/command excludes commands of group %q that the manifest does not; the list is stale", g)
		}
	}
}
