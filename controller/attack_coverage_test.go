package main

import (
	"testing"

	"internal/sync-mesh/pkg/attack"
	"internal/sync-mesh/pkg/persist"
)

// unmappedPeerCommands is the curated allowlist of peer commands that are
// deliberately NOT tagged with a MITRE ATT&CK technique, each with the reason.
//
// This is the honesty contract from pkg/attack: a TTP tag means "this command
// CAN perform this technique". Navigation, session/self control, operator-local
// UX, feasibility probes, generic shell utilities, and multi-purpose external
// runners have no single honest technique, so they are left untagged rather
// than force-fit. Every entry here is a conscious decision, not an omission.
var unmappedPeerCommands = map[string]string{
	// Filesystem navigation — not a technique on their own.
	"cd":    "navigation",
	"mkdir": "filesystem navigation",

	// Feasibility / posture probes — checking whether something is possible is
	// not itself the technique (mirrors `persist list`).
	"validate":  "deploy feasibility probe",
	"tcc":       "macOS TCC posture probe",
	"dylibscan": "recon for dylib hijack (T1574.004) candidates — scans, does not hijack",
	"persist":   "bare form is a feasibility probe; install/remove/reconfigure/discover/adopt/verify-callback are tagged console-side from the persist catalogue's Technique.MITRE (attack.TagPersistInstall), never by scanning this command string",

	// Multi-purpose external tool runners — the technique depends entirely on
	// the module/flags the operator invokes, so a fixed tag would misreport.
	// Their second word is only a PROTOCOL (`nxc smb`); the technique comes from
	// the module flag that follows (`--sam`, `-M spider_plus`). Contrast
	// `gopacket`, whose second word IS the tool — it is resolved per subtool in
	// attack.dispatcherSubs and held to the stricter check below.
	"nxc":          "generic NetExec runner (technique depends on module)",
	"netexec":      "generic NetExec runner (technique depends on module)",
	"crackmapexec": "generic CME runner (technique depends on module)",
	"cme":          "generic CME runner (technique depends on module)",

	// Subtool dispatchers: the BARE runner prints usage and performs nothing, so it
	// has no technique of its own. They are NOT waved through — every subtool they
	// offer must resolve, which TestDispatcherSubtoolsAreAllMapped enforces.
	"gopacket": "runner for the impacket-go tools; technique resolved per subtool",
	"gp":       "runner for the impacket-go tools; technique resolved per subtool",
	// Same treatment, reversed roles: `rly`'s second word is a SUBCOMMAND, and
	// only one of the four is a technique. `rly deliver` is mapped in
	// attack.dispatcherSubs (T1105/T1620/T1572/T1090); `rly status` and
	// `rly close` read and stop what it started, which is housekeeping, and
	// `rly step` is the guided surface — four recorded operator decisions that
	// transfer nothing, tunnel nothing, and dispatch one read-only `info` at
	// step 1 and nothing else. A base mapping would have claimed `rly close`
	// transfers a tool and tunnels a protocol, and would now claim the same of
	// a wizard. Held to the stricter check below.
	"rly": "deliver|status|close|step; the delivery technique is resolved per subcommand, the two housekeeping verbs claim nothing, and `step` only records decisions — its one dispatch is a read-only `info` at step 1",

	// Implant/file integrity + IOC correlation — computing a hash is defensive
	// posture awareness ("what will a defender/VT see"), not an ATT&CK technique.
	"hash": "implant/file hash for IOC/VT correlation (not a technique)",

	// Operator-side tooling / BOF cache plumbing.
	"armory":      "BOF armory management (operator-side)",
	"morph":       "operator-side polymorphic build tooling",
	"bof-preload": "BOF cache plumbing",
	"bof-run":     "BOF cache plumbing",
	"bof-list":    "BOF cache plumbing",
	"bof-flush":   "BOF cache plumbing",

	// Browser web-bundle tunnel — specialized deploy primitive.
	"tunnel": "browser web-bundle tunnel deploy (specialized; technique depends on use)",

	// Session / self control — act on the rascal/operator session, not a target.
	"kill":       "session teardown",
	"purge":      "self-cleanup / session control",
	"background": "session control",
	"back":       "session control",

	// Operator-local UX / local state.
	"notes":          "operator journal (local)",
	"stealth-status": "operator-local status readout",
	"queue":          "operator-local command queue",
	"help":           "UI",
	"clear":          "UI",
	"cls":            "UI",

	// Generic busybox-BOF shell utilities with no single honest TTP. (The bf-*
	// tools that DO mirror a discovery/transfer/persistence tool — ps, id, ls,
	// netstat, curl, crontab, … — are tagged in attack.baseMap.)
	"bf-cat":        "generic file utility",
	"bf-mount":      "generic system utility",
	"bf-df":         "generic system utility",
	"bf-grep":       "generic text utility",
	"bf-head":       "generic text utility",
	"bf-tail":       "generic text utility",
	"bf-wc":         "generic text utility",
	"bf-chmod":      "generic file utility",
	"bf-chown":      "generic file utility",
	"bf-cp":         "generic file utility",
	"bf-mv":         "generic file utility",
	"bf-rm":         "generic file utility",
	"bf-mkdir":      "generic file utility",
	"bf-rmdir":      "generic file utility",
	"bf-ln":         "generic file utility",
	"bf-touch":      "generic file utility",
	"bf-stat":       "generic file utility",
	"bf-kill":       "generic process utility",
	"bf-nc":         "generic netcat utility",
	"bf-ssh-keygen": "generic key utility",
	"bf-uptime":     "generic system utility",
	"bf-dmesg":      "generic system utility",
	"bf-lsmod":      "generic system utility",
	"bf-lsof":       "generic system utility",
	"bf-strings":    "generic text utility",
	"bf-xxd":        "generic text utility",
	"bf-base64":     "generic text utility",
	"bf-md5sum":     "generic hash utility",
	"bf-sha256sum":  "generic hash utility",
	"bf-tee":        "generic text utility",
	"bf-sort":       "generic text utility",
	"bf-uniq":       "generic text utility",
	"bf-cut":        "generic text utility",
	"bf-tr":         "generic text utility",
	"bf-sed":        "generic text utility",
	"bf-awk":        "generic text utility",
	"bf-tar":        "generic archive utility",
	"bf-gzip":       "generic archive utility",
}

// TestDispatcherSubtoolsAreAllMapped holds a subtool dispatcher to a stricter standard than
// the allowlist. A runner on that list is excused from carrying a technique on its BARE
// name, which is correct — the bare form only prints usage — but it must not become a hole
// where real techniques go untagged. So every subtool it offers has to resolve to at least
// one catalogued technique.
//
// This exists because `gopacket` had the opposite treatment: a single base mapping to T1040
// "Network Sniffing", which NO subtool performs. It read the name (gopacket, the packet
// library) instead of the command (a runner for `gopacket-secretsdump`, `gopacket-wmiexec`,
// …), and the unit test encoded the same misreading by passing `en0` as the argument. An
// `armory`-style audit badge therefore claimed the operator had sniffed the wire when they
// had actually run DCSync.
func TestDispatcherSubtoolsAreAllMapped(t *testing.T) {
	for _, cmd := range []string{"gopacket", "gp", "rly"} {
		subs := attack.SubtoolIDs(cmd)
		if len(subs) == 0 {
			t.Fatalf("%q has no subtool table; its techniques would go untagged", cmd)
		}
		for sub := range subs {
			ids := attack.IDs(cmd + " " + sub)
			if len(ids) == 0 {
				t.Errorf("%q resolves to no technique", cmd+" "+sub)
				continue
			}
			// IDs() drops anything missing from the catalog, so a non-empty result
			// already proves every ID is catalogued — assert the shape too, because a
			// typo'd ID would silently shrink the list rather than fail.
			if len(ids) != len(subs[sub]) {
				t.Errorf("%q yields %v but the table lists %v — an ID is missing from the catalog",
					cmd+" "+sub, ids, subs[sub])
			}
		}
	}

	// The alias must resolve to the same table, not a second copy that can drift.
	if len(attack.SubtoolIDs("gp")) != len(attack.SubtoolIDs("gopacket")) {
		t.Error("the gp alias and gopacket have different subtool tables")
	}

	// The bare runner carries nothing: a fixed tag would be wrong for every subtool but
	// one, which is the bug this replaced.
	for _, cmd := range []string{"gopacket", "gp", "rly"} {
		if ids := attack.IDs(cmd); len(ids) > 0 {
			t.Errorf("the bare %q claims %v; it only prints usage", cmd, ids)
		}
	}

	// `rly`'s housekeeping and planning subcommands must stay untagged, and the
	// table cannot say so by itself — an absent entry is indistinguishable from
	// a forgotten one, so the decision is asserted here. `step` is on this list
	// for a different reason from the other two: it is the GUIDED surface, four
	// recorded operator decisions that dispatch one read-only `info` and
	// nothing else, so even T1572 — which `rly deliver` rightly carries — would
	// be a claim that a wizard tunnelled a protocol.
	for _, sub := range []string{"status", "close", "step"} {
		if ids := attack.IDs("rly " + sub); len(ids) > 0 {
			t.Errorf("%q claims %v; reading, stopping or planning a sibling is not a technique", "rly "+sub, ids)
		}
	}
	// And the one that IS a technique must still be there, or the check above is
	// satisfied by an empty table.
	if ids := attack.IDs("rly deliver"); len(ids) == 0 {
		t.Error("\"rly deliver\" resolves to no technique; delivering and running a relay kit is one")
	}

	// T1040 must not come back: no impacket-go subtool captures packets.
	for sub := range attack.SubtoolIDs("gopacket") {
		for _, id := range attack.IDs("gopacket " + sub) {
			if id == "T1040" {
				t.Errorf("%q claims T1040 Network Sniffing again", "gopacket "+sub)
			}
		}
	}
}

// TestPeerCommandTTPCoverage is the tripwire the operator asked for: every peer
// command must be a conscious TTP decision — either it maps to at least one
// MITRE ATT&CK technique via pkg/attack, or it is on the documented
// intentionally-unmapped allowlist above. A newly added peer command that is
// neither fails this test until it is classified.
func TestPeerCommandTTPCoverage(t *testing.T) {
	for _, cmd := range peerCommands {
		ids := attack.IDs(cmd)
		_, allowed := unmappedPeerCommands[cmd]
		switch {
		case len(ids) > 0 && allowed:
			t.Errorf("%q is both TTP-mapped (%v) and on the unmapped allowlist — pick one", cmd, ids)
		case len(ids) == 0 && !allowed:
			t.Errorf("%q has no TTP mapping and is not on the intentionally-unmapped allowlist — classify it in attack.baseMap or unmappedPeerCommands", cmd)
		}
	}
}

// TestUnmappedAllowlistHasNoStaleEntries keeps the allowlist honest in the
// other direction: an entry that is no longer a peer command, or that has since
// gained a real TTP mapping, must be removed so the allowlist can't hide a
// mapping regression.
func TestUnmappedAllowlistHasNoStaleEntries(t *testing.T) {
	inPeer := make(map[string]bool, len(peerCommands))
	for _, c := range peerCommands {
		inPeer[c] = true
	}
	for cmd := range unmappedPeerCommands {
		if !inPeer[cmd] {
			t.Errorf("allowlist entry %q is not (any longer) a peer command — remove it", cmd)
		}
		if ids := attack.IDs(cmd); len(ids) > 0 {
			t.Errorf("allowlist entry %q now maps to %v — remove it from the allowlist", cmd, ids)
		}
	}
}

// TestPersistCatalogueMITREResolvesInAttackCatalog is Task 15's own
// tripwire (R65): tagging moved off a keyword scan and onto
// pkg/persist's Technique.MITRE, resolved through attack.TagPersistInstall.
// TagPersistInstall's whole job is to refuse an id attack's catalog cannot
// name — but it does that by DROPPING it silently, and LogTechniques
// records whatever it is handed with no checking of its own. So a persist
// technique that cites an id missing from attack's catalog would not fail
// anything: its install/discover audit events would simply come back with
// fewer tags than the technique actually claims, or none at all — the
// exact silently-losing-ATT&CK-coverage failure mode this plan exists to
// close, now moved one layer down instead of removed. This is the test
// that catches it: every MITRE id every catalogue technique cites must
// resolve in attack.Lookup, or TagPersistInstall will drop it without a
// trace. (T1546.004 — bashrc/zshrc's only MITRE id — was exactly this gap
// until this task added it to the catalog; this test is what should have
// caught that on its own, and now does.)
func TestPersistCatalogueMITREResolvesInAttackCatalog(t *testing.T) {
	for _, tq := range persist.Catalogue() {
		for _, id := range tq.MITRE {
			if _, ok := attack.Lookup(id); !ok {
				t.Errorf("persist technique %q cites MITRE id %q, which attack.Lookup does not know — "+
					"TagPersistInstall will silently drop it from every install/remove/reconfigure/discover/adopt/"+
					"verify-callback audit event for this technique; add it to pkg/attack's catalog", tq.ID, id)
			}
		}
	}
}
