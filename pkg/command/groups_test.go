package command

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/capmod/plan"
)

// ungroupedCore is the set of non-Tier-A commands that belong to NO capability
// group, and the reason that is not a gap in the table: they are core commands
// (handler.go), registered ungated, so no caps_<group>_off.go ever stubs them
// and the Go side can never refuse one. Only a core that does not carry them
// (the Rust core) has to, and what it says there is the second implementation's
// decision, not something this file can pin from Go's behaviour.
//
// WHAT PINS IT, exactly, is TestTheUngroupedCoreSetIsEveryTierCCommandWithNoGroup
// below — which derives the set from the tier table and GroupOf and compares.
// TestEveryNonTierACommandHasAGroup was named here as the pin (review D-M9) and
// is not one: it catches a name REMOVED from this list (the name then lands in
// `missing`) and a listed name that GAINED a group, but a genuinely ungrouped
// Tier C name ADDED here passes it untouched. One direction read as two.
var ungroupedCore = []string{"bootstage", "exfil", "forward", "info", "runrefl", "socks", "tunnel"}

// stubRegistrations reads what the real executor stubs, per group, straight from
// the caps_<group>_off.go files. It is deliberately a second parse, separate
// from gen/groups.go: a test that shared the generator's code would agree with
// it by construction.
func stubRegistrations(t *testing.T) map[string]string {
	t.Helper()
	files, err := filepath.Glob("caps_*_off.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no caps_*_off.go files found (err=%v): the group table has no source to be checked against", err)
	}
	out := map[string]string{}
	for _, f := range files {
		af, err := parser.ParseFile(token.NewFileSet(), f, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", f, err)
		}
		ast.Inspect(af, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if id, ok := call.Fun.(*ast.Ident); !ok || id.Name != "registerStubs" || len(call.Args) < 3 {
				return true
			}
			str := func(e ast.Expr) string {
				lit, ok := e.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					t.Fatalf("%s: registerStubs argument is not a string literal", f)
				}
				s, _ := strconv.Unquote(lit.Value)
				return s
			}
			group := str(call.Args[1])
			for _, a := range call.Args[2:] {
				out[str(a)] = group
			}
			return true
		})
	}
	return out
}

func TestEveryNonTierACommandHasAGroup(t *testing.T) {
	exempt := map[string]bool{}
	for _, n := range ungroupedCore {
		exempt[n] = true
	}
	var missing, wrongExempt []string
	for name, tier := range tierTable {
		_, ok := GroupOf(name)
		switch {
		case tier == TierA && ok:
			t.Errorf("Tier A command %q has a group: Tier A commands are carried by the core and never refused, so a group here is a claim the vectors would then have to defend", name)
		case tier == TierA:
		case exempt[name] && ok:
			wrongExempt = append(wrongExempt, name)
		case exempt[name]:
			if tier != TierC {
				t.Errorf("%q is exempt from needing a group but is Tier %s: a Tier B command is deliverable as a module and always belongs to a group", name, tier)
			}
		case !ok:
			missing = append(missing, name)
		}
	}
	sort.Strings(missing)
	sort.Strings(wrongExempt)
	if len(missing) > 0 {
		t.Errorf("Tier B/C commands with no group: %v — the second core would refuse them with `capability \"\"`, which tells the operator nothing", missing)
	}
	if len(wrongExempt) > 0 {
		t.Errorf("%v are listed as ungrouped core commands but now have a group: drop them from ungroupedCore, or the vectors will omit commands that can be refused", wrongExempt)
	}
}

// THE SET, DERIVED AND COMPARED, which is what the comment above used to
// credit TestEveryNonTierACommandHasAGroup with (review D-M9).
//
// `ungroupedCore` is emitted into refusal-vectors.json as
// `ungrouped_core_commands`, and the second core's refusal for these names is a
// DIFFERENT sentence from the capability one — it names the TIER, because there
// is no group to name. So a name missing from this list reaches the Rust core
// as a capability refusal with `capability ""`, and a name here that should
// have a group makes the vectors omit a refusal that can really happen.
//
// DERIVED FROM THE TWO TABLES rather than listed twice: every Tier C command
// that GroupOf does not classify, and nothing else.
func TestTheUngroupedCoreSetIsEveryTierCCommandWithNoGroup(t *testing.T) {
	var want []string
	for name, tier := range tierTable {
		if tier != TierC {
			continue
		}
		if _, ok := GroupOf(name); !ok {
			want = append(want, name)
		}
	}
	sort.Strings(want)
	have := append([]string(nil), ungroupedCore...)
	sort.Strings(have)
	if len(want) == 0 {
		t.Fatal("the derivation found no ungrouped Tier C commands at all, so this comparison " +
			"would pass against an empty hand-written list too")
	}
	if strings.Join(have, ",") != strings.Join(want, ",") {
		t.Errorf("ungroupedCore is %v and the tables say %v. A name missing from the list "+
			"reaches the second core as a capability refusal naming `capability \"\"`; a name "+
			"in it that has a group makes the vectors omit a refusal that can really happen",
			have, want)
	}
}

func TestEveryGroupedCommandIsInTheTierTable(t *testing.T) {
	for name := range groupTable {
		if _, ok := TierOf(name); !ok {
			t.Errorf("%q has a group but no tier: the vectors cannot say what the Rust core should do with it", name)
		}
	}
}

func TestGroupOfIsDerivedFromTheManifestAndNotADuplicate(t *testing.T) {
	manifest := capmodplan.Manifest()
	if len(manifest) == 0 {
		t.Fatal("the manifest is empty: this test would pass having checked nothing")
	}
	n := 0
	for group, p := range manifest {
		for _, cmd := range p.Commands {
			n++
			got, ok := GroupOf(cmd)
			if !ok || got != group {
				t.Errorf("manifest puts %q in group %q but GroupOf says (%q, %v): the generated table is stale — run `go generate ./pkg/command/`, or a command is refused under the wrong capability name", cmd, group, got, ok)
			}
		}
	}
	if n == 0 {
		t.Fatal("the manifest lists no commands: this test checked nothing")
	}
}

// The manifest omits three commands on purpose (they are baked-only inside a
// deliverable group) but the executor still stubs them, so they ARE refused and
// need a group. This pins the table to the stub files in both directions, which
// is what catches a new command the manifest does not name.
func TestGroupTableAgreesWithWhatTheExecutorStubs(t *testing.T) {
	want := stubRegistrations(t)
	for name, group := range want {
		if got, ok := GroupOf(name); !ok || got != group {
			t.Errorf("caps_%s_off.go stubs %q but GroupOf says (%q, %v): the table is stale — run `go generate ./pkg/command/`", group, name, got, ok)
		}
	}
	for name, group := range groupTable {
		if want[name] != group {
			t.Errorf("GroupOf knows %q in %q but no caps_%s_off.go stubs it: the table names a command the executor does not have", name, group, group)
		}
	}
}

func TestGroupOfRefusesAnUnknownName(t *testing.T) {
	for _, n := range []string{"", "no-such-command", "Spray", "pwd"} {
		if g, ok := GroupOf(n); ok {
			t.Errorf("GroupOf(%q) = %q, true: a name no group claims must report false, or an unknown command is refused as a capability gap it is not", n, g)
		}
	}
}
