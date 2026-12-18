package scripts

// The browser-hook demo is a script, which means nothing in the Go build breaks when it
// drifts away from the code it drives. These tests are that missing link: they read the
// script and fail if it calls an endpoint, a module or a chain that no longer exists.
//
// It lives in scripts/ as its own package so `go test ./...` covers it without pulling the
// demo's shell into any binary.

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

func demoScript(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("browser-hook-demo.sh")
	if err != nil {
		t.Fatalf("the demo script is gone: %v", err)
	}
	return string(b)
}

func repoFile(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile("../" + rel)
	if err != nil {
		t.Fatalf("cannot read %s: %v", rel, err)
	}
	return string(b)
}

func TestDemoOnlyCallsEndpointsThatExist(t *testing.T) {
	script := demoScript(t)
	api := repoFile(t, "controller/hookapi.go") + repoFile(t, "controller/mirrorapi.go")

	paths := regexp.MustCompile(`\$API/([a-z/]+)`).FindAllStringSubmatch(script, -1)
	if len(paths) == 0 {
		t.Fatal("the demo calls no API at all, so this check passes vacuously")
	}
	seen := map[string]bool{}
	for _, m := range paths {
		p := "/api/" + strings.TrimSuffix(m[1], "/")
		if seen[p] {
			continue
		}
		seen[p] = true
		if !strings.Contains(api, `"`+p+`"`) {
			t.Errorf("the demo calls %s, which no handler registers — the script would fail "+
				"at that step and nothing in the Go build would have said so", p)
		}
	}
}

func TestDemoOnlyTasksModulesThatExist(t *testing.T) {
	script := demoScript(t)
	mods := repoFile(t, "pkg/browserhook/modules.go")

	// Both shapes the script uses: `task <module>` and an inline JSON "module":"x".
	var used []string
	for _, m := range regexp.MustCompile(`(?m)^\s*(?:if )?task ([a-z-]+)`).FindAllStringSubmatch(script, -1) {
		used = append(used, m[1])
	}
	for _, m := range regexp.MustCompile(`\\"module\\":\\"([a-z-]+)\\"`).FindAllStringSubmatch(script, -1) {
		used = append(used, m[1])
	}
	if len(used) == 0 {
		t.Fatal("the demo tasks no module, so this check passes vacuously")
	}
	for _, name := range used {
		if !strings.Contains(mods, `Name: "`+name+`"`) {
			t.Errorf("the demo tasks module %q, which is not in the catalogue", name)
		}
	}
}

func TestDemoNamesChainsThatExist(t *testing.T) {
	script := demoScript(t)
	chains := repoFile(t, "pkg/browserhook/chains.go")
	// The closing hint lists the chains to try; a renamed chain would leave the operator
	// typing something that does not resolve.
	line := regexp.MustCompile(`Chains to try in the card:\s*([a-z ·]+)`).FindStringSubmatch(script)
	if line == nil {
		t.Skip("the demo no longer suggests chains")
	}
	for _, name := range strings.Fields(strings.ReplaceAll(line[1], "·", " ")) {
		if !strings.Contains(chains, `Key:     "`+name+`"`) {
			t.Errorf("the demo suggests chain %q, which does not exist", name)
		}
	}
}

func TestDemoStatesWhatIsSimulated(t *testing.T) {
	script := demoScript(t)
	// Three honesty claims the demo must make at RUN time, not only in its header: the
	// compromise is faked, the victim browser is unthrottled, and the lab collapses two
	// origins into one — the last being the biggest difference from a real watering hole.
	for _, want := range []string{
		"THE COMPROMISE IS SIMULATED",
		"THE LAB SIMPLIFIES THIS",
		"disable-background-timer-throttling",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("the demo no longer states %q — a demo that hides its own simulation "+
				"teaches the wrong lesson", want)
		}
	}
}

func TestDemoDiscoversTheConsolePortRatherThanAssumingIt(t *testing.T) {
	script := demoScript(t)
	if strings.Contains(script, "127.0.0.1:8676") {
		t.Error("the demo hardcodes a console port. full-live-demo.sh picks a FREE port, so a " +
			"hardcoded one breaks on any machine where something else holds it — which is " +
			"exactly what happened during development")
	}
	// The command is invoked through $DOCKER, so match on the subcommand rather than on
	// the literal binary name.
	if !strings.Contains(script, `port "$OPC"`) {
		t.Error("the demo does not discover the console's published port")
	}
}

func TestVictimAppServesBothSitesTheDemoNeeds(t *testing.T) {
	app := repoFile(t, "scripts/victim-app/main.go")
	for route, why := range map[string]string{
		"/news":        "the watering hole — a site the target VISITS, not the app they log into",
		"/implant":     "the simulated compromise the demo uses to place the hook tag",
		"/queue":       "the stored-XSS sink",
		"/admin/vault": "the session-gated page the mirror reaches",
		"/login":       "where the HttpOnly session cookie is issued",
	} {
		if !strings.Contains(app, `"`+route+`"`) {
			t.Errorf("the lab app no longer serves %s (%s)", route, why)
		}
	}
	// The news page must NOT look like the support desk: a watering hole that looks like
	// the target's own app teaches the wrong lesson about where the hook is running.
	if !strings.Contains(app, "Branchenpost") {
		t.Error("the watering-hole page lost its own identity")
	}
}

func TestDemoReportsFailuresInItsExitStatus(t *testing.T) {
	script := demoScript(t)
	// A demo that prints ✗ and exits 0 cannot be run next to the other E2E suites, and this
	// one has already caught three real bugs — so the exit status has to mean something.
	if !strings.Contains(script, "FAILED=$((FAILED+1))") {
		t.Error("failures are not counted, so the script cannot report them")
	}
	if !regexp.MustCompile(`(?s)if \[ "\$FAILED" -gt 0 \];.*exit 1`).MatchString(script) {
		t.Error("the script does not exit non-zero when a check fails — it would report success " +
			"while printing ✗, which is the one thing a test must never do")
	}
	// warn() must NOT count as a failure: a few steps legitimately depend on where the
	// victim's tab happens to be, and turning those into hard failures would make the
	// suite flaky instead of honest.
	warnLine := regexp.MustCompile(`(?m)^warn\(\).*$`).FindString(script)
	if warnLine == "" {
		t.Fatal("warn() is gone")
	}
	if strings.Contains(warnLine, "FAILED") {
		t.Error("warn() counts as a failure; it is used for conditions that are not errors")
	}
}

// ── the full-live demo's two added stages ──────────────────────────────────
//
// Both were added because a demo that leaves its newest features switched off
// demonstrates the features nobody asks about. These tests pin the parts that
// are easy to lose in a later edit: that the stages are actually CALLED, that
// the one which touches the internet says so first and can be turned off, and
// that `stop` takes the hook victim with it.

func fullLiveDemo(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("full-live-demo.sh")
	if err != nil {
		t.Fatalf("reading full-live-demo.sh: %v", err)
	}
	return string(b)
}

func TestFullLiveDemoRunsTheIntelAndHookStages(t *testing.T) {
	s := fullLiveDemo(t)

	for _, fn := range []string{"intel_stage()", "hooks_stage()"} {
		if !strings.Contains(s, fn) {
			t.Errorf("%s is gone", fn)
		}
	}
	// Defined but never called is the failure mode worth guarding: the demo
	// would still print its summary and look complete.
	start := s[strings.Index(s, "do_start() {"):]
	start = start[:strings.Index(start, "\ndo_stop()")]
	for _, call := range []string{"intel_stage", "hooks_stage"} {
		if !strings.Contains(start, "\n    "+call+"\n") {
			t.Errorf("do_start never calls %s", call)
		}
	}

	// The hook scenario must be INVOKED, not reimplemented — two copies of a
	// sixteen-check scenario drift within a week.
	if !strings.Contains(s, "scripts/browser-hook-demo.sh") {
		t.Error("the hook stage does not invoke scripts/browser-hook-demo.sh")
	}
	for _, copied := range []string{"hook start --listen", "docker run -d --name hook-demo-victim"} {
		if strings.Contains(s, copied) {
			t.Errorf("full-live-demo.sh reimplements the hook scenario (%q) instead of "+
				"calling the script that owns it", copied)
		}
	}
	// Its failure must not take the mesh down with it.
	hooks := s[strings.Index(s, "hooks_stage() {"):]
	hooks = hooks[:strings.Index(hooks, "\nprint_vnc_recipe")]
	if !strings.Contains(hooks, "unaffected") {
		t.Error("the hook stage does not say that its failure leaves the mesh intact — a demo " +
			"that aborts on one scenario hides everything that did work")
	}
}

func TestTheOnlyInternetFacingStageAnnouncesItselfAndCanBeSkipped(t *testing.T) {
	s := fullLiveDemo(t)
	intel := s[strings.Index(s, "intel_stage() {"):]
	intel = intel[:strings.Index(intel, "\n# hooks_stage")]

	// This is the one stage that leaves the machine. It has to say so BEFORE it
	// does it, and it has to be switchable.
	if !strings.Contains(intel, `INTEL" != "1"`) {
		t.Error("intel_stage cannot be skipped; INTEL=0 must be honoured")
	}
	for _, want := range []string{"direct egress", "attributable", "INTEL=0"} {
		if !strings.Contains(strings.ToLower(intel), strings.ToLower(want)) {
			t.Errorf("the intel stage does not warn about %q before fetching", want)
		}
	}
	// Per-source failures are the useful half of a refresh summary.
	if !strings.Contains(intel, "FAIL") {
		t.Error("the intel stage does not surface per-source failures")
	}
	// And it must not reach for a host-published port, which may not be mapped.
	if strings.Contains(intel, "127.0.0.1:$PORT_A") || strings.Contains(intel, "/api/intel") {
		t.Error("the intel stage goes through the host-published console port; it should use " +
			"the controller's own REPL inside the container so it works without a port map")
	}
}

func TestStopRemovesTheHookVictimToo(t *testing.T) {
	s := fullLiveDemo(t)
	stop := s[strings.Index(s, "do_stop() {"):]
	stop = stop[:strings.Index(stop, "\ndo_status()")]
	if !strings.Contains(stop, "hook-demo-victim") {
		t.Error("`stop` leaves the hook victim running: it is not an fld-* container, so the " +
			"generic teardown misses it — and a browser left hooked after a stop is exactly " +
			"the kind of leftover this framework complains about elsewhere")
	}
}

// The demo runs under `set -euo pipefail`, which turns a grep that matches
// nothing into a script-ending error. The first version of the intel stage died
// exactly when EVERY feed succeeded, because the "which sources failed" grep
// found none — a failure mode that only appears on success. Every grep/tail
// inside the two new stages must therefore tolerate no match.
func TestTheNewStagesCannotAbortTheDemoUnderSetE(t *testing.T) {
	s := fullLiveDemo(t)
	if !strings.Contains(s, "set -euo pipefail") {
		t.Skip("the script no longer uses set -e; this guard is about that interaction")
	}
	for _, name := range []string{
		"intel_stage() {", "hooks_stage() {", "bof_stage() {", "builder_stage() {",
	} {
		body := s[strings.Index(s, name):]
		// A stage ends at its closing brace in column 0. This used to look for the
		// next "\n# " comment instead, which swallowed everything after the last
		// stage — including do_start — and then blamed the stage for lines that are
		// not in it.
		if end := strings.Index(body, "\n}\n"); end > 0 {
			body = body[:end]
		}
		inHeredoc := false
		for _, line := range strings.Split(body, "\n") {
			l := strings.TrimSpace(line)
			// Lines inside a heredoc are DATA — controller commands piped into a
			// rascal — not shell. `busybof bf-ls /etc | bf-grep hostname` is a BOF
			// pipe chain the controller interprets; this script never runs it.
			if inHeredoc {
				if l == "EOF" {
					inHeredoc = false
				}
				continue
			}
			if strings.Contains(l, "<<EOF") || strings.Contains(l, "<<'EOF'") {
				inHeredoc = true
				continue
			}
			if strings.HasPrefix(l, "#") || l == "" {
				continue
			}
			// An echo or printf cannot fail because of a word inside its argument.
			// Without this the guard fired on summary TEXT that merely mentions
			// `busybof bf-ls / | bf-grep etc` — a command for the reader to copy,
			// not a pipeline this script runs.
			if strings.HasPrefix(l, "echo ") || strings.HasPrefix(l, "echo -e ") ||
				strings.HasPrefix(l, "printf ") {
				continue
			}
			// A grep or tail whose result may be empty has to be guarded, either
			// with `|| true` or by being a condition rather than a statement.
			risky := strings.Contains(l, "grep ") || strings.HasPrefix(l, "tail ") ||
				strings.Contains(l, "| tail ")
			if !risky {
				continue
			}
			guarded := strings.Contains(l, "|| true") || strings.HasPrefix(l, "if ") ||
				strings.Contains(l, "&&") || strings.Contains(l, "2>/dev/null ||")
			if !guarded {
				t.Errorf("%s has an unguarded line that can exit non-zero under set -e:\n    %s\n"+
					"Add `|| true` — the success path is what breaks otherwise.",
					strings.TrimSuffix(name, " {"), l)
			}
		}
	}
}

// The VNC target's entrypoint must survive `docker restart`. It did not: it
// waited for /tmp/.X11-unix/X0 to EXIST, which a dead X server leaves behind, so
// it marched on while Xvfb died with "Server is already active for display 0".
// All four X processes became zombies (the rascal is PID 1 and does not reap),
// and the only symptom was the in-memory VNC BOF reporting "XOpenDisplay(NULL)
// failed — no accessible X display" — which points at the BOF, not at the
// container that broke.
func TestVNCTargetEntrypointSurvivesARestart(t *testing.T) {
	s := fullLiveDemo(t)

	start := strings.Index(s, `cat > "$outdir/target-entrypoint.sh"`)
	if start < 0 {
		t.Fatal("the VNC target entrypoint is gone from the demo script")
	}
	end := strings.Index(s[start:], "\nENTRY")
	if end < 0 {
		t.Fatal("could not find the end of the entrypoint heredoc")
	}
	entry := s[start : start+end]

	if !strings.Contains(entry, "rm -f /tmp/.X11-unix/X0 /tmp/.X0-lock") {
		t.Error("the entrypoint does not clear the previous X server's socket and lock, " +
			"so a restarted container starts Xvfb into \"Server is already active for display 0\"")
	}
	if !strings.Contains(entry, "xset -display :0 q") {
		t.Error("the entrypoint does not check that X ANSWERS. Waiting for the socket " +
			"FILE is what made the restart bug invisible — the stale file is there instantly")
	}
	if strings.Contains(entry, "[ ! -e /tmp/.X11-unix/X0 ]") {
		t.Error("the entrypoint is back to waiting for the socket file to appear")
	}
	if !strings.Contains(entry, "WARNING: X display :0 never answered") {
		t.Error("a display that never comes up must say so in the container log; " +
			"otherwise the failure surfaces much later as a confusing BOF error")
	}
}

// The two stages added for the in-memory BOF loader and the Evasion Profile
// Builder. Both exist because the features looked alive while doing nothing:
// `busybof list` enumerated 64 tools that all produced no output, and the
// builder's Execute ended at "kitgen not on PATH". A stage that only asserted
// the command was ACCEPTED would have passed throughout both defects.
func TestFullLiveDemoRunsTheBofAndBuilderStages(t *testing.T) {
	s := fullLiveDemo(t)

	for _, fn := range []string{"bof_stage()", "builder_stage()"} {
		if !strings.Contains(s, fn) {
			t.Errorf("%s is gone from the demo", fn)
		}
	}
	// Defined is not called.
	flow := s[strings.Index(s, "do_start()"):]
	for _, call := range []string{"\n    bof_stage\n", "\n    builder_stage\n"} {
		if !strings.Contains(flow, call) {
			t.Errorf("do_start never calls%s— the stage would be dead code", call)
		}
	}
	for _, tog := range []string{`BOFS="${BOFS:-1}"`, `KITGEN="${KITGEN:-1}"`} {
		if !strings.Contains(s, tog) {
			t.Errorf("missing toggle %s; every stage must be skippable", tog)
		}
	}

	// The BOF stage must assert OUTPUT, not acceptance. These two checks are the
	// regressions themselves: bf-cat produced nothing at all, and a bind-mode VNC
	// BOF parked the implant's only execution slot forever.
	if !strings.Contains(s, "bf-cat returns the target's real hostname") {
		t.Error("the BOF stage no longer checks that a BusyBOF tool produces real output, " +
			"which is exactly what was broken while `busybof list` looked fine")
	}
	if !strings.Contains(s, "no viewer connected within") {
		t.Error("the BOF stage no longer checks that a long-lived BOF gives its slot back")
	}
	if !strings.Contains(s, "a BOF still runs after the long-lived one ended") {
		t.Error("nothing proves the slot was actually released — the give-up MESSAGE " +
			"appearing is not the same as the next BOF being able to run")
	}
	if !strings.Contains(s, "RFB 003") {
		t.Error("the BOF stage no longer captures the VNC BOF's RFB banner; a dispatched " +
			"BOF and a working screen server are different claims")
	}

	// The builder stage must end at a running peer, not at a downloaded file.
	if !strings.Contains(s, "it accepts alice's signed commands") {
		t.Error("the builder stage stops short of proving the built rascal is usable")
	}
	if !strings.Contains(s, "fld-a-built") {
		t.Error("the built rascal's container is gone from the builder stage")
	}
	if !strings.Contains(s, `"pubKey":\"${OPA_PUB}\"`) && !strings.Contains(s, `pubKey\":\"${OPA_PUB}`) {
		t.Error("the build request no longer passes alice's pubkey, so the result would " +
			"be a rascal nobody in this engagement can command")
	}
}

// Anything the demo starts, `stop` must remove. The builder stage runs a rascal
// built at runtime; leaving it behind is precisely the kind of leftover this
// framework complains about elsewhere.
func TestStopRemovesTheRascalTheBuilderStageBuilt(t *testing.T) {
	s := fullLiveDemo(t)
	all := s[strings.Index(s, "all_containers()"):]
	end := strings.Index(all, "\n}")
	if end > 0 {
		all = all[:end]
	}
	if !strings.Contains(all, "fld-a-built") {
		t.Error("all_containers() does not list fld-a-built, so `stop` leaves the rascal " +
			"the Evasion Builder stage built running on the mesh network")
	}
}

// The multi-operator plane and the SMB segment. Both are easy to reduce to
// something that looks right and proves nothing: a console showing its OWN chat
// message back, or a Samba container that happens to be reachable from
// everywhere. These guards pin the parts that make the stages mean something.
func TestFullLiveDemoRunsTheMultiOperatorAndSmbStages(t *testing.T) {
	s := fullLiveDemo(t)

	for _, fn := range []string{"multiop_stage()", "smb_stage()", "start_coop_operator()", "start_smb_segment()"} {
		if !strings.Contains(s, fn) {
			t.Errorf("%s is gone from the demo", fn)
		}
	}
	flow := s[strings.Index(s, "do_start()"):]
	for _, call := range []string{"\n    multiop_stage\n", "\n    smb_stage\n"} {
		if !strings.Contains(flow, call) {
			t.Errorf("do_start never calls%s— the stage would be dead code", call)
		}
	}

	// THREE operator keys must be baked in, or carol cannot command mesh A's
	// rascals and "multi-operator" is two consoles that cannot do anything
	// together.
	if !strings.Contains(s, "publicKeyB64=${OPA_PUB},${OPB_PUB},${OPC_PUB}") {
		t.Error("the rascal builds no longer bake all three operator pubkeys; carol's " +
			"signed commands would be rejected by every peer")
	}
	if !strings.Contains(s, "${OPC_KID}:carol") {
		t.Error("carol has no verified label, so the roster and chat cannot attribute her")
	}

	// The chat checks must be CROSS-console. A console that shows its own message
	// back proves only that the console has a text box.
	for _, want := range []string{
		"carol receives alice's message",
		"alice receives carol's message",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("the multi-operator stage no longer checks %q — a same-console check "+
				"would pass without any mesh involved", want)
		}
	}
	// And the boundary has to be measured in the same breath.
	if !strings.Contains(s, "the PSK boundary holds") {
		t.Error("nothing checks that bob (mesh B, different PSK) receives NOTHING; " +
			"without it the demo no longer distinguishes collaboration from a shared bus")
	}

	// The SMB segment's CIDR must be PINNED. Docker's auto-assigned /16s are
	// indistinguishable from the mesh networks, and `route probe` then has
	// nothing definite to report about the segment.
	if !strings.Contains(s, "network create --subnet") {
		t.Error("the SMB segment no longer pins its subnet, so its address space is " +
			"whatever Docker felt like handing out")
	}
	if !strings.Contains(s, `SEG_CIDR="${SEG_CIDR:-10.77.42.0/24}"`) {
		t.Error("the segment CIDR default is gone or changed shape")
	}
	// The first SMB check must be the NEGATIVE one: a share that the console can
	// reach directly demonstrates no segment boundary at all.
	if !strings.Contains(s, "canNOT reach") {
		t.Error("the SMB stage no longer checks that the console CANNOT reach the " +
			"fileserver directly — that negative is the whole point of a segment")
	}
	if !strings.Contains(s, "it reads the share's seeded contents") {
		t.Error("the SMB stage stops at listing shares; a reply that parses but carries " +
			"nothing would pass")
	}
}

// Everything the two new stages start must come back down, including the pinned
// network — a leftover network keeps 10.77.42.0/24 and the next `start` then
// falls back to "another network already owns it".
func TestStopRemovesTheCoOperatorAndTheSmbSegment(t *testing.T) {
	s := fullLiveDemo(t)

	all := s[strings.Index(s, "all_containers()"):]
	if end := strings.Index(all, "\n}"); end > 0 {
		all = all[:end]
	}
	for _, c := range []string{"fld-a-op2", "fld-smb-target", "fld-a-smbpivot"} {
		if !strings.Contains(all, c) {
			t.Errorf("all_containers() does not list %s, so `stop` leaves it running", c)
		}
	}
	stop := s[strings.Index(s, "do_stop()"):]
	if !strings.Contains(stop, `network rm "$NET_SEG"`) {
		t.Error("`stop` does not remove the SMB segment network; the pinned CIDR stays " +
			"allocated and the next start cannot create it")
	}
}

// The Samba target recipe must live in ONE place. Two copies of a lab fileserver
// drift silently, and the SMB Browser's checks assert the CONTENTS of that
// share — a README.txt that moved in one copy would fail for a reason that has
// nothing to do with SMB.
func TestTheSambaTargetRecipeIsSharedNotCopied(t *testing.T) {
	lib, err := os.ReadFile("lib/samba-target.sh")
	if err != nil {
		t.Fatalf("reading the shared Samba recipe: %v", err)
	}
	if !strings.Contains(string(lib), "samba_target_files()") {
		t.Fatal("the shared recipe no longer defines samba_target_files()")
	}

	for _, f := range []string{"full-live-demo.sh", "../demos/smb-browser/smb-demo.sh"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("reading %s: %v", f, err)
		}
		src := string(b)
		if !strings.Contains(src, "samba_target_files") {
			t.Errorf("%s does not use the shared recipe", f)
		}
		// An inline Dockerfile for Samba means a second copy came back.
		if strings.Contains(src, "install -y --no-install-recommends samba") {
			t.Errorf("%s carries its own inline Samba Dockerfile again — that is the "+
				"drift the shared recipe exists to prevent", f)
		}
	}
}

// ── THE OVERLAY STAGE, AND THE TWO GROUPS IT EXISTS TO CONTRAST ───────────
//
// Mesh A carries overlay victims in two places on purpose:
//
//	fld-a-ovl*     on the mesh network   — reached over the overlay, but an IP
//	                                       path to the operator also exists
//	fld-a-ovlseg*  in a segment of its own — no IP route to the mesh at all
//
// The console draws BOTH as world trees, and that is correct rather than a
// shortcoming: the renderer reports the address of the connection it actually
// holds, and in both cases that is an overlay address. So the difference is not
// drawable and the stage measures it instead. These tests pin the parts of that
// arrangement a later edit would quietly undo.
func TestTheOverlayStageKeepsItsTwoContrastingGroups(t *testing.T) {
	s := fullLiveDemo(t)

	for _, want := range []string{
		`OVL_NODES="${OVL_NODES:-`,         // group one, on the mesh network
		`OVL_SEG_NODES="${OVL_SEG_NODES:-`, // group two, segregated
		`OVL_SEG_NET="${OVL_SEG_NET:-`,
		`OVL_SEG_CIDR="${OVL_SEG_CIDR:-`, // pinned, like SEG_CIDR
	} {
		if !strings.Contains(s, want) {
			t.Errorf("the overlay stage lost %s", want)
		}
	}

	// The segment network must be PINNED, not auto-assigned. Docker hands out
	// /16s that are indistinguishable from the mesh networks, which is the same
	// reason the SMB segment pins its own.
	seg := s[strings.Index(s, "start_ovl_segment()"):]
	if end := strings.Index(seg, "\novl_segment_proof()"); end > 0 {
		seg = seg[:end]
	}
	if !strings.Contains(seg, `network create --subnet "$OVL_SEG_CIDR"`) {
		t.Error("the overlay segment is created without its pinned subnet")
	}
	// The anchor's second leg is the single crossing point. Without it the
	// segment victims have nothing to dial and the group silently never peers.
	if !strings.Contains(seg, `network connect "$OVL_SEG_NET" fld-a-op`) {
		t.Error("the anchor gets no leg on the overlay segment, so its link listener " +
			"is unreachable from there and group two can never peer")
	}
	// And it must dial an ADDRESS. A container name cannot be resolved by the
	// agent: it installs a DoH-only resolver with no fallback, and Docker
	// publishes container names through the embedded DNS rather than
	// /etc/hosts. That cost an evening once already.
	if !strings.Contains(seg, `tls://${hub_seg}:${OVL_PORT}?key=${OVL_KEY}`) {
		t.Error("the segment peering URI is not built from the anchor's segment ADDRESS")
	}
	if strings.Contains(seg, "tls://fld-a-op") {
		t.Error("the segment peering dials a container NAME, which the agent's " +
			"DoH-only resolver cannot resolve")
	}
}

// BOTH groups must be confirmed IN THE MESH, not merely started. "Node started"
// is printed before a rascal has talked to anybody, so waiting for it reported
// two victims that never peered with a green tick while the console showed no
// trees at all.
func TestTheOverlayVictimsAreConfirmedPeeredAndNotMerelyStarted(t *testing.T) {
	s := fullLiveDemo(t)

	fn := s[strings.Index(s, "start_ovl_victim()"):]
	if end := strings.Index(fn, "\n}"); end > 0 {
		fn = fn[:end]
	}
	// THE MATCHER IS DELIBERATELY NOT PINNED, only the waiting. This used to
	// require the literal `grep -q "Peer connected"`, and the 2026-11-26 sweep
	// that replaced every pipeline-ending `grep -q` with `pmatch` broke this test
	// without changing anything it is about. (`grep -q` under `set -o pipefail`
	// exits on the first match and closes the pipe, the upstream gets EPIPE, and
	// the pipeline returns 141 — a FOUND match read as a failure.) What this test
	// exists to catch is a function that starts a victim and does not wait for it
	// to peer, so it asks for the peering line and for something matching it.
	if !strings.Contains(fn, `"Peer connected"`) {
		t.Error("start_ovl_victim does not wait for the peering; a started process is " +
			"not a mesh member and the difference is invisible from the console")
	} else if !strings.Contains(fn, `pmatch "Peer connected"`) &&
		!strings.Contains(fn, `grep -q "Peer connected"`) {
		t.Error(`start_ovl_victim names "Peer connected" but does not match on it in a ` +
			"pipeline, so the string is present and nothing waits for it")
	}
	// One helper, used by both groups — the waiting logic is exactly what must
	// not drift between them.
	if n := strings.Count(s, "start_ovl_victim \""); n < 2 {
		t.Errorf("start_ovl_victim is called %d times; both overlay groups should "+
			"share it", n)
	}
}

// THE PROOF MUST PROBE A PORT THAT IS ACTUALLY OPEN. It first targeted
// fld-a-r1, which is started with `--port 0` and therefore listens on a random
// port — so group one "could not reach" it and the stage printed a confident
// warning about a difference that was not there. The anchor is the one node
// with a fixed --port 4001.
func TestTheOverlayProofProbesTheAnchorAndNotARandomPortRelay(t *testing.T) {
	s := fullLiveDemo(t)

	proof := s[strings.Index(s, "ovl_segment_proof()"):]
	if end := strings.Index(proof, "\n}"); end > 0 {
		proof = proof[:end]
	}
	if strings.Contains(proof, "inspect fld-a-r1") {
		t.Error("the reachability proof probes a relay, which listens on a RANDOM " +
			"port (--port 0); the probe fails for a reason unrelated to segregation")
	}
	if !strings.Contains(proof, "inspect fld-a-op") {
		t.Error("the reachability proof does not target the anchor, the only node " +
			"started with a fixed --port")
	}
	// Both sides of the comparison, from the same target.
	if !strings.Contains(proof, "exec fld-a-ovl1") || !strings.Contains(proof, "exec fld-a-ovlseg1") {
		t.Error("the proof does not try the same address from BOTH groups, which is " +
			"the whole point of having two")
	}
	// Group two's check is INVERTED: reaching the mesh would be the bug, so a
	// success there has to be reported as a failure.
	if !strings.Contains(proof, "REACHED") {
		t.Error("the proof does not treat a reachable segment as a failure; an " +
			"un-segregated segment would pass silently")
	}
	// And it must still show the node IS in the mesh, or the stage proves only
	// that something is unreachable.
	if !strings.Contains(proof, "is nevertheless a mesh peer") {
		t.Error("the proof never shows the cut-off victim is a mesh member anyway, " +
			"which is the claim being demonstrated")
	}
}

func TestStopRemovesTheOverlayVictimsAndTheirSegment(t *testing.T) {
	s := fullLiveDemo(t)

	all := s[strings.Index(s, "all_containers()"):]
	if end := strings.Index(all, "\n}"); end > 0 {
		all = all[:end]
	}
	for _, c := range []string{"fld-a-ovl${j}", "fld-a-ovlseg${j}"} {
		if !strings.Contains(all, c) {
			t.Errorf("all_containers() does not list %s, so `stop` leaves it running", c)
		}
	}
	stop := s[strings.Index(s, "do_stop()"):]
	if !strings.Contains(stop, `network rm "$OVL_SEG_NET"`) {
		t.Error("`stop` does not remove the overlay segment network; the pinned CIDR " +
			"stays allocated and the next start cannot create it")
	}
}
