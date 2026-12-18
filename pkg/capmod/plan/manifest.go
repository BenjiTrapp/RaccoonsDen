// Package capmodplan derives, from pkg/capset, which capability group is
// deliverable as a module, which must stay compiled in, and which IS the module
// plane (design §3a, "Three verdicts, not two").
//
// CONTROLLER/BUILD-HOST ONLY — like pkg/capset it imports, this package is NEVER
// imported by rascal/. Its Reason strings are operator prose for the Builder and
// must not sit in an implant's .rodata. It is a package of its own, rather than
// a build-host file in pkg/capmod, because Go resolves imports per package: a
// file here would drag capset into everything that imports the shared contract.
//
// The manifest is derived, not authored: capset owns the list of groups and a
// test fails the build when a group has no verdict, so a new capability cannot
// ship unclassified. The verdicts themselves ARE written down here, once —
// "baked-only" is a property of the capability that no tool can infer — and are
// pinned to the spec's table by a test.
package capmodplan

import (
	"encoding/json"
	"fmt"
	"sort"

	"internal/sync-mesh/pkg/capmod"
	"internal/sync-mesh/pkg/capset"
)

// manifest is the verdict table. Commands are the names the group's
// caps_<group>_off.go registers as stubs — a test reads those files, so the two
// cannot disagree.
var manifest = map[string]capmod.GroupPlan{
	"recon": {
		// One command is deliberately absent and stays baked-only while the rest
		// of the group is deliverable:
		//   bloodhound  streams its collection to the operator through the core's
		//               FileHandler rather than making discrete calls, and a
		//               collection does not fit a result frame. spray, recon,
		//               ldap and winrm, which also take --via, ARE delivered:
		//               mesh.dial carries the whole hop chain.
		Verdict: capmod.VerdictDeliverable, Class: capmod.ClassII, ModuleID: "capmod-recon",
		Commands: []string{"spray", "recon", "ldap", "winrm", "wql", "security",
			"tcc", "dylibscan", "relayscan", "pegraph", "weblogs", "dllhunt"},
	},
	"lateral": {
		// Two commands are deliberately absent and stay baked-only while the rest
		// of the group is deliverable:
		//   smb  a stateful smbclient session; a session does not survive a
		//        process boundary.
		//   rly  configures a long-lived relay transport on the core's own libp2p
		//        host. A sidecar has no libp2p host, and the host services
		//        (scope.check, loot.write, mesh.dial, progress) do not cover
		//        transport setup. Same shape as `relay`: an active listener, not
		//        an invocation.
		Verdict: capmod.VerdictDeliverable, Class: capmod.ClassII, ModuleID: "capmod-lateral",
		Commands: []string{"netshare-search", "deploy", "validate", "discover"},
	},
	"creds": {
		Verdict: capmod.VerdictDeliverable, Class: capmod.ClassII, ModuleID: "capmod-creds",
		Commands: []string{"harvest"},
		// One command name, so the executor cannot exclude these; the module must
		// refuse them itself. `secrets` is shorthand for sam+lsa+dcc2.
		BakedOnlySubcommands: []string{"sam", "lsa", "dcc2", "secrets"},
	},
	"cloud": {
		Verdict: capmod.VerdictDeliverable, Class: capmod.ClassII, ModuleID: "capmod-cloud",
		Commands: []string{"cloud"},
	},
	"vmloot": {
		Verdict: capmod.VerdictDeliverable, Class: capmod.ClassII, ModuleID: "capmod-vmloot",
		Commands: []string{"vmloot"},
	},
	"mail": {
		Verdict: capmod.VerdictDeliverable, Class: capmod.ClassII, ModuleID: "capmod-mail",
		Commands: []string{"spearphish"},
	},
	"bof": {
		Verdict: capmod.VerdictPlane, Class: capmod.ClassI,
		Commands: []string{"bof", "runbof", "busybof", "bof-preload", "bof-run", "bof-list",
			"bof-flush", "getsystem"},
		Reason: "the Class I loader is the module plane itself; it is what delivery runs on",
	},
	"media": {
		Verdict: capmod.VerdictBakedOnly, Commands: []string{"screen", "clipboard"},
		Reason: "a separate process is in the wrong session for screen and clipboard capture (BUILD_PROFILES_BLUEPRINT.md §9.5)",
	},
	"tap": {
		Verdict: capmod.VerdictBakedOnly, Commands: []string{"intercept", "proxy", "logtap"},
		Reason: "intercept, logtap and proxy are the TLS1 relay plane and need the core's handles and stream (BUILD_PROFILES_BLUEPRINT.md §9.7)",
	},
	"relay": {
		Verdict: capmod.VerdictBakedOnly, Commands: []string{"relay"},
		Reason: "an active listener, not an invocation: it has to outlive the call that started it",
	},
	"netintel": {
		Verdict: capmod.VerdictBakedOnly, Commands: []string{"netintel"},
		Reason: "continuous passive sniffing, not an invocation",
	},
	"ioring": {
		Verdict: capmod.VerdictBakedOnly, Commands: []string{"ringreaper"},
		Reason: "about 0.3 MB; delivering it costs more than carrying it saves",
	},
	"privesc": {
		Verdict: capmod.VerdictBakedOnly, Commands: []string{"privesc"},
		Reason: "about 0.3 MB; delivering it costs more than carrying it saves",
	},
}

func init() {
	// Group is the map key; fill it in once so the two cannot drift.
	for g, p := range manifest {
		p.Group = g
		manifest[g] = p
	}
}

// Manifest returns the verdict for every capset group. The result is a deep copy:
// callers may modify it freely.
func Manifest() map[string]capmod.GroupPlan {
	out := make(map[string]capmod.GroupPlan, len(manifest))
	for g, p := range manifest {
		p.Commands = append([]string(nil), p.Commands...)
		p.BakedOnlySubcommands = append([]string(nil), p.BakedOnlySubcommands...)
		out[g] = p
	}
	return out
}

// BakedForm is the short table an implant carries for the given groups, with no
// expected signer (an implant that fetches nothing needs none). See
// BakedFormSignedBy.
func BakedForm(groups []string) ([]byte, error) { return BakedFormSignedBy(groups, "") }

// BakedFormSignedBy is BakedForm with the operator KID a delivered module must
// verify against stamped onto every deliverable group. Baked-only groups never
// fetch anything, so they carry none.
//
// It emits group, verdict, class, module id and signer KID only — never a Reason
// and never a capset description — and the type it marshals (capmod.BakedEntry)
// has no field that could hold either. Output is sorted and de-duplicated so two
// builds of one profile bake identical bytes.
func BakedFormSignedBy(groups []string, signerKID string) ([]byte, error) {
	seen := make(map[string]bool, len(groups))
	var names []string
	for _, g := range groups {
		if _, ok := manifest[g]; !ok {
			return nil, fmt.Errorf("capmodplan: unknown capability group %q (have: %v)", g, capset.CapGroupNames())
		}
		if !seen[g] {
			seen[g] = true
			names = append(names, g)
		}
	}
	sort.Strings(names)
	entries := make([]capmod.BakedEntry, 0, len(names))
	for _, g := range names {
		p := manifest[g]
		e := capmod.BakedEntry{Group: g, Verdict: p.Verdict, Class: p.Class, ModuleID: p.ModuleID}
		if p.Verdict == capmod.VerdictDeliverable {
			e.SignerKID = signerKID
		}
		entries = append(entries, e)
	}
	return json.Marshal(entries)
}
