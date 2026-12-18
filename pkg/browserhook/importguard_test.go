package browserhook_test

// Some packages are operator-side by nature: they talk to Microsoft Graph, drive a
// victim's browser, or hold loot. If one of them is ever imported by the rascal it
// travels onto every target host — growing the implant, adding third-party
// endpoints to its binary, and putting operator-only strings where a defender can
// find them. Nothing enforced that until now; the comments in pkg/teamsphish and
// pkg/browserhook said "never imported by the rascal" and were taken on trust.
//
// This asks the toolchain instead (see pkg/importguard for how, and for why the
// query also reads the graph's source files: a cached PASS would otherwise hide a
// newly added forbidden import).

import (
	"testing"

	"internal/sync-mesh/pkg/importguard"
)

// operatorOnly are packages that must never end up in the rascal's dependency
// graph, each with the reason, so a future failure explains itself.
var operatorOnly = map[string]string{
	"internal/sync-mesh/pkg/browserhook":  "man-in-the-browser channel: victim-facing listener, loot store, hook payload",
	"internal/sync-mesh/pkg/teamsphish":   "authenticates to Microsoft Graph as the operator and drives external Teams messaging",
	"internal/sync-mesh/pkg/attackgroups": "embeds a ~5 MB MITRE ATT&CK STIX bundle for the console",
	"internal/sync-mesh/pkg/reportdoc":    "the client report: embeds the LaTeX template and builds a document naming the client, its findings and its screenshots — an implant that linked it would carry the deliverable to the target it describes",
	"internal/sync-mesh/pkg/webweapon":    "initial-access artefact builders (lures, BITB, ClickFix) — generated on the operator host",
	"internal/sync-mesh/pkg/osint":        "direct-egress OSINT providers, keyed with operator API keys",
	"internal/sync-mesh/pkg/bandit":       "Bandit shellcode generator: holds chain SEEDS (the tasking authority for every Bandit built from them) and the implant's whole wire contract — a rascal that linked it would carry the key to its own siblings",
}

func TestRascalDoesNotImportOperatorOnlyPackages(t *testing.T) {
	deps := importguard.Deps(t, "../../rascal/")

	for pkg, why := range operatorOnly {
		if deps[pkg] {
			t.Errorf("the rascal imports %s\n  it is operator-only because: %s\n"+
				"  this puts it on every target host — move the call behind the controller/IPC boundary", pkg, why)
		}
	}

	// Sanity: the guard has to be able to see a package that IS imported, or a
	// typo in a path above would make this test vacuously green.
	if !deps["internal/sync-mesh/pkg/command"] {
		t.Error("pkg/command is not in the rascal's dependency graph — the query is not resolving what it should")
	}
}
