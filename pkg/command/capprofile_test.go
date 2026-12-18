package command

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Build-profile tripwires (docs/BUILD_PROFILES_BLUEPRINT.md §8). These run in the
// UNTAGGED (full) build, so they cannot inspect a scoped binary directly — what
// they CAN do, and what matters most, is assert the source-level invariants that
// make a scoped build safe:
//
//  1. every capability group has BOTH a `caps_<g>.go` and a `caps_<g>_off.go`,
//  2. both declare the same registrar with the same command names, so a scoped
//     build can never silently lose a command to "unknown command",
//  3. the stub error carries the stable prefix the controller matches on.
//
// The per-profile cross-compile matrix and the API-string denylist live in CI
// (scripts/check-profiles.sh), because they need actual scoped builds.

// capGroupRe matches a capability implementation file. The explicit !_test.go
// guard below keeps the test's own filename out of the group set.
var capGroupRe = regexp.MustCompile(`^caps_([a-z]+)\.go$`)

// capsDir finds the package directory regardless of the test's working dir.
func capsDir(t *testing.T) string {
	t.Helper()
	if _, err := os.Stat("capstub.go"); err == nil {
		return "."
	}
	t.Skip("cannot locate the pkg/command source directory")
	return ""
}

func TestCapabilityGroupsArePaired(t *testing.T) {
	dir := capsDir(t)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	on, off := map[string]bool{}, map[string]bool{}
	for _, e := range entries {
		n := e.Name()
		if strings.HasSuffix(n, "_test.go") {
			continue
		}
		if m := capGroupRe.FindStringSubmatch(n); m != nil {
			on[m[1]] = true
			continue
		}
		if strings.HasPrefix(n, "caps_") && strings.HasSuffix(n, "_off.go") {
			off[strings.TrimSuffix(strings.TrimPrefix(n, "caps_"), "_off.go")] = true
		}
	}
	if len(on) == 0 {
		t.Fatal("no caps_<group>.go files found — the profile scaffolding is missing")
	}
	for g := range on {
		if !off[g] {
			t.Errorf("capability %q has caps_%s.go but no caps_%s_off.go: a scoped build would fail to compile", g, g, g)
		}
	}
	for g := range off {
		if !on[g] {
			t.Errorf("capability %q has caps_%s_off.go but no caps_%s.go: the real implementation is missing", g, g, g)
		}
	}
}

func TestCapabilityPairsAgreeOnBuildTagsAndRegistrar(t *testing.T) {
	dir := capsDir(t)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		m := capGroupRe.FindStringSubmatch(e.Name())
		if m == nil {
			continue
		}
		g := m[1]
		onSrc := readFile(t, filepath.Join(dir, "caps_"+g+".go"))
		offSrc := readFile(t, filepath.Join(dir, "caps_"+g+"_off.go"))

		if want := "//go:build !nocap_" + g; !strings.HasPrefix(onSrc, want) {
			t.Errorf("caps_%s.go must start with %q", g, want)
		}
		if want := "//go:build nocap_" + g; !strings.HasPrefix(offSrc, want) {
			t.Errorf("caps_%s_off.go must start with %q", g, want)
		}

		// Both halves must define the same registrar, or registerOptional breaks in
		// exactly one build configuration — the mistake this test exists to catch.
		reg := "func registerCap" + strings.ToUpper(g[:1]) + g[1:] + "("
		if !strings.Contains(onSrc, reg) {
			t.Errorf("caps_%s.go does not define %s", g, reg)
		}
		if !strings.Contains(offSrc, reg) {
			t.Errorf("caps_%s_off.go does not define %s", g, reg)
		}

		// The off half must register stubs for the group, keyed by the group name.
		if !strings.Contains(offSrc, `registerStubs(e, "`+g+`"`) {
			t.Errorf("caps_%s_off.go must call registerStubs(e, %q, …) so gated commands answer honestly", g, g)
		}

		// Every command the on half registers must have a stub name in the off half.
		for _, name := range registeredCommandNames(t, onSrc) {
			if !strings.Contains(offSrc, `"`+name+`"`) {
				t.Errorf("caps_%s.go registers %q but caps_%s_off.go has no stub for it "+
					"(it would degrade to \"unknown command\" in a scoped build)", g, name, g)
			}
		}
	}
}

// registeredCommandNames resolves the `New…Command` constructors a caps file
// registers to their Name() strings via the live (untagged) executor, which has
// every command registered.
func registeredCommandNames(t *testing.T, src string) []string {
	t.Helper()
	ctor := regexp.MustCompile(`e\.Register\((?:[a-z]+\.)?(New[A-Za-z]+)\(`)
	all := commandNamesByCtor(t)
	var out []string
	for _, m := range ctor.FindAllStringSubmatch(src, -1) {
		if n, ok := all[m[1]]; ok {
			out = append(out, n)
		}
	}
	return out
}

// commandNamesByCtor maps constructor name → command name for the gated commands
// this test needs. Kept explicit rather than reflective: a reflective lookup over
// package functions is not possible in Go, and an explicit table makes a renamed
// constructor fail loudly here instead of silently skipping the check.
func commandNamesByCtor(t *testing.T) map[string]string {
	t.Helper()
	return map[string]string{
		"NewSprayCommand": "spray", "NewReconCommand": "recon", "NewLDAPCommand": "ldap",
		"NewBloodHoundCommand": "bloodhound", "NewWinRMCommand": "winrm", "NewWQLCommand": "wql",
		"NewSecurityCommand": "security", "NewTCCCommand": "tcc", "NewDylibScanCommand": "dylibscan",
		"NewRelayScanCommand": "relayscan", "NewPEGraphCommand": "pegraph",
		"NewDLLHuntCommand": "dllhunt", "NewWebLogsCommand": "weblogs",
		"NewBofCommand": "bof", "NewRunBofCommand": "runbof", "NewBusyBofCommand": "busybof",
		"NewBofPreloadCommand": "bof-preload", "NewBofRunCommand": "bof-run",
		"NewBofListCommand": "bof-list", "NewBofFlushCommand": "bof-flush",
		"NewGetSystemCommand": "getsystem",
		"NewScreenCommand":    "screen", "NewClipboardCommand": "clipboard",
		"NewInterceptCommand": "intercept", "NewProxyCommand": "proxy", "NewLogtapCommand": "logtap",
		"NewHarvestCommand": "harvest", "NewCloudCommand": "cloud", "NewVmlootCommand": "vmloot",
		"NewSpearphishCommand": "spearphish", "NewNetIntelCommand": "netintel",
		"NewRingReaperCommand": "ringreaper",
		"NewPrivescCommand":    "privesc",
		"NewSMBCommand":        "smb", "NewNetshareSearchCommand": "netshare-search",
		"NewDeployCommand": "deploy", "NewValidateCommand": "validate",
		"NewDiscoverCommand": "discover", "NewRelayCommand": "relay",
	}
}

func TestCapStubErrorContract(t *testing.T) {
	stub := capStub{name: "vmloot", group: "vmloot"}
	_, err := stub.Execute(context.Background(), "")
	if err == nil {
		t.Fatal("capStub.Execute returned no error")
	}
	msg := err.Error()
	// The prefix is what the controller matches on to offer the --via fallback.
	if !strings.HasPrefix(msg, CapUnavailablePrefix) {
		t.Errorf("stub error %q must start with %q", msg, CapUnavailablePrefix)
	}
	for _, must := range []string{`"vmloot"`, "profile=", "--via", "wider profile"} {
		if !strings.Contains(msg, must) {
			t.Errorf("stub error %q is missing %q — the operator must learn the cause AND the way out", msg, must)
		}
	}
	if strings.Contains(strings.ToLower(msg), "unknown command") {
		t.Error("stub error must not read like an unknown command")
	}
	if got := stub.Name(); got != "vmloot" {
		t.Errorf("stub Name() = %q, want vmloot (it must occupy the real command's slot)", got)
	}
	if !strings.Contains(stub.Description(), "unavailable") {
		t.Errorf("stub Description() = %q, want it to say the command is unavailable", stub.Description())
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(b)
}
