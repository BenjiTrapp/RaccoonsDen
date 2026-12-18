//go:build windows

package dllhunt

// The Windows enumeration.
//
// ORDER OF OPERATIONS, and why it is this order: the registry sources are cheap
// and give the TRIGGER and the ACCOUNT, which is what decides whether a hijack
// is an escalation or merely code execution. The PE sweep is expensive and
// gives the DLL names. So triggers are collected first and the import parsing
// is done only for the binaries a trigger actually points at — which is also
// why this finds far fewer, far better candidates than a System32 sweep would.
//
// KnownDLLs IS READ FROM THE HIVE, not assumed. pkg/pegraph has to hardcode a
// standard list and says so honestly; on a host we can measure it, and the
// delta is reported, because every search-order claim depends on it.

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"internal/sync-mesh/pkg/pegraph"
)

func hunt(ctx context.Context, opts Options) *Report {
	rep := &Report{}
	rep.Hostname, _ = os.Hostname()
	rep.User = currentUser()
	rep.Elevated = isElevated()

	deadline := time.Now().Add(opts.Timeout)
	expired := func() bool {
		return time.Now().After(deadline) || ctx.Err() != nil
	}

	h := &hunter{rep: rep, opts: opts, seen: map[string]bool{}, writeCache: map[string]writeVerdict{}}

	// 0. The search-order trail's directory list depends on %WINDIR%
	//    being set in THIS process's environment — not guaranteed, for an
	//    implant launched with a stripped environment block (remote exec,
	//    a scheduler that clears the child's env). Surfaced ONCE, here,
	//    rather than silently, because an unmeasured triad must never
	//    read like a measured absence (Review, follow-up round): every
	//    later call to dllSearchDirs (resolveInSearchOrder,
	//    analyzeBinary) recomputes the same list and gets the same note,
	//    which this is the one place that actually reports.
	if _, note := dllSearchDirs(); note != "" {
		rep.Gaps = append(rep.Gaps, note)
	}

	// 1. KnownDLLs, first, because every later search-order verdict depends on
	//    this set and we would rather measure it than inherit an assumption.
	h.readKnownDLLs()

	// 2. Registry-resident DLL load mechanisms. Each of these loads into
	//    processes the operator did not choose, which is what makes them worth
	//    more than a side-load: AppInit lands in every user32-linking process,
	//    AppCert in every CreateProcess caller.
	h.checkAppInit()
	h.checkAppCert()
	h.checkIFEO()
	h.checkDotLocalPolicy()

	// 3. Writable directories on the system PATH (T1574.007). Cheap and
	//    frequently the only real finding on a well-managed host.
	h.checkEnvPath()

	// 4. The triggers, which carry the account and the auto-start flag.
	targets := h.collectTriggers(expired)

	// 5. Import parsing for the binaries those triggers point at.
	h.analyzeTargets(ctx, targets, expired)

	if expired() {
		rep.Gaps = append(rep.Gaps,
			"the hunt hit its time budget and stopped early — the counts above are a LOWER bound; "+
				"raise --timeout or narrow with --target")
	}
	rep.Gaps = append(rep.Gaps, staticGaps()...)
	return rep
}

// TriggerDirectories returns the deduplicated parent directories of every
// binary a trigger (a service with Start==2, a scheduled task, or a
// Run/RunOnce key) points at — collectTriggers' own targets, reduced to
// directories, with NO PE/import parsing performed. It is a thin
// wrapper: every byte of registry and task-XML reading stays exactly
// where it already was, in collectTriggers/servicesTargets/taskTargets/
// runKeyTargets; this adds only the exported entry point and the
// path -> directory reduction on top of it.
//
// WHY THIS IS EXPORTED WHEN THE REST OF THE ENUMERATION IS NOT: it exists
// for exactly one caller outside this package — persist's dll-proxy
// scan (pkg/command/persist_apply_dllproxy_windows.go, spec §8.5) —
// which needs a bounded, trigger-derived POSITION set, not a hijack
// CLASSIFICATION. Hunt's own Findings are conditioned on an import
// actually being classified phantom/search-order/sideload, so a trigger
// target whose binary imports only known DLLs produces no Finding and is
// invisible in a Report — a narrower, different set than "every
// directory a trigger reaches", which is what dll-proxy's scan was
// specified against. Re-deriving the registry/task-XML enumeration a
// second time inside pkg/command, rather than exporting this one seam
// over the existing private methods, would have repeated a mistake this
// project is already carrying forward from an earlier plan (a guard
// parser byte-copied into a second package, whose extraction is still
// open) — ruled on explicitly rather than guessed at; see the dll-proxy
// Task 8 report (.superpowers/sdd/2026-11-05-proxy-library-persistence/
// task-8-report.md) for the full reasoning and the alternative it
// rejected.
//
// gaps carries every enumeration problem the underlying sources DO
// surface as one (an unreadable services hive — servicesTargets — and
// unreadable or unparsable task XML — taskTargets) — the same strings a
// Hunt() caller would find in Report.Gaps, surfaced here because a
// caller of THIS function never sees a Report at all, and a partially
// failed enumeration must not look like a complete one to it either.
//
// It is NOT every enumeration problem that can happen, which this
// comment should not claim even implicitly: two silent paths already
// exist in the methods this wraps, pre-existing in this package and not
// something this task introduced or is fixing. runKeyTargets (below)
// `continue`s with no gap when a Run/RunOnce hive cannot be opened
// (registry.OpenKey failing). taskTargets' own file walk truncates at
// opts.MaxFiles (filepath.SkipAll) with NO gap recorded for it at all —
// unlike analyzeTargets' separate MaxFiles cutoff during the PE-parsing
// phase (which hunt() does turn into a gap), this one is entirely
// silent. A caller of THIS function sees neither silent path reflected
// in gaps; dirs can be a lower bound without gaps saying so.
//
// WHAT THIS DOES NOT PROMISE, STATED HERE SO IT IS NOT LOST ONE LAYER UP:
// it is the set of directories a TRIGGER reaches, not a complete set of
// hijack positions. A COM server activation, a scheduled task created
// AFTER this call returns, or a user-launched application are reached by
// none of services/tasks/run-keys, and so are not in this set either —
// the caller's own doc comment states this again, because that is where
// an operator reading dll-proxy's scan output will actually look.
func TriggerDirectories(opts Options) (dirs []string, gaps []string) {
	opts.applyDefaults()
	h := &hunter{rep: &Report{}, opts: opts, seen: map[string]bool{}, writeCache: map[string]writeVerdict{}}

	deadline := time.Now().Add(opts.Timeout)
	expired := func() bool { return time.Now().After(deadline) }

	targets := h.collectTriggers(expired)
	if expired() {
		h.rep.Gaps = append(h.rep.Gaps,
			"trigger enumeration hit its time budget and stopped early — the directories "+
				"returned are a LOWER bound; raise Timeout to enumerate the rest")
	}

	seenDir := map[string]bool{}
	for _, tg := range targets {
		dir := filepath.Dir(tg.Path)
		if dir == "" || dir == "." {
			continue
		}
		key := strings.ToLower(dir)
		if seenDir[key] {
			continue
		}
		seenDir[key] = true
		dirs = append(dirs, dir)
	}
	sort.Strings(dirs)
	return dirs, h.rep.Gaps
}

// writeVerdict caches one directory's attacker-relative verdict. Service and
// task binaries cluster in a handful of directories, and GetNamedSecurityInfo
// on each of several thousand paths is the dominant cost of a naive run.
type writeVerdict struct {
	w   Writability
	who []string
	ev  []string
}

type hunter struct {
	scopeWarned bool
	rep         *Report
	opts        Options
	seen        map[string]bool
	writeCache  map[string]writeVerdict
	known       map[string]bool
}

func (h *hunter) add(f Finding) {
	if f.ID == "" {
		f.ID = makeID(f)
	}
	if h.seen[f.ID] {
		return
	}
	h.seen[f.ID] = true
	h.rep.Findings = append(h.rep.Findings, f)
}

func (h *hunter) check() { h.rep.ChecksRun++ }

func (h *hunter) source(name string, n int, note string) {
	h.rep.Sources = append(h.rep.Sources, SourceStat{Source: name, Scanned: n, Note: note})
}

// writable is the cached, attacker-relative directory verdict. Goes through
// writableProbe (presence.go's Task 6 seam) rather than calling
// DirWritableByUnprivileged inline — on Windows writableProbe IS that
// function (presence_writable_windows.go), so this is the same call with
// nothing in between that could drift from what it measures, and the
// difference is that a test in this package can now substitute it (see
// TestHuntWindowsTrailCallsTheSeamNotTheRawChecks, presence_test.go).
func (h *hunter) writable(dir string) (Writability, []string, []string) {
	key := strings.ToLower(filepath.Clean(dir))
	if v, ok := h.writeCache[key]; ok {
		return v.w, v.who, v.ev
	}
	w, who, ev := writableProbe(dir)
	h.writeCache[key] = writeVerdict{w, who, ev}
	return w, who, ev
}

// ─────────────────────────────────────────────────────────────────────────────
//  KnownDLLs — measured, not assumed
// ─────────────────────────────────────────────────────────────────────────────

func (h *hunter) readKnownDLLs() {
	h.check()
	h.known = map[string]bool{}
	k, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs`, registry.READ)
	if err != nil {
		h.rep.Gaps = append(h.rep.Gaps,
			"the KnownDLLs hive could not be read ("+err.Error()+"), so search-order findings fall "+
				"back to pkg/pegraph's standard-set ASSUMPTION rather than this host's actual list")
		return
	}
	defer k.Close()
	names, err := k.ReadValueNames(-1)
	if err != nil {
		return
	}
	for _, n := range names {
		if strings.EqualFold(n, "DllDirectory") || strings.EqualFold(n, "DllDirectory32") {
			continue
		}
		v, _, err := k.GetStringValue(n)
		if err != nil || v == "" {
			continue
		}
		h.known[strings.ToLower(v)] = true
		h.rep.KnownDLLs = append(h.rep.KnownDLLs, strings.ToLower(v))
	}

	// The drift between this host and the assumed set. Reported because it is
	// the difference between a real search-order finding and a dead one: a DLL
	// this host resolves through KnownDLLs can never be redirected by a file in
	// an application directory, however writable that directory is.
	var extra, missing []string
	for n := range h.known {
		if !pegraph.IsKnownDLL(n) {
			extra = append(extra, n)
		}
	}
	for _, n := range pegraph.KnownDLLNames() {
		if !h.known[n] {
			missing = append(missing, n)
		}
	}
	if len(extra) == 0 && len(missing) == 0 {
		return
	}
	ev := []string{fmt.Sprintf("%d entries in this host's KnownDLLs section", len(h.known))}
	if len(extra) > 0 {
		ev = append(ev, "protected HERE but not in the assumed set (search-order hijacks against "+
			"these are DEAD on this host): "+joinCapped(extra, 12))
	}
	if len(missing) > 0 {
		ev = append(ev, "in the assumed set but NOT listed in this host's hive: "+
			joinCapped(missing, 12)+". This does NOT make them redirectable — the hive lists the "+
			"ROOTS of the mechanism, not its closure, and the assumed set deliberately also "+
			"covers the dependencies the loader pulls from the KnownDLLs section transitively "+
			"(kernelbase via kernel32) plus ntdll, which is mapped before the section is "+
			"consulted at all. Both sets are therefore honoured, and a name in EITHER is "+
			"excluded from every search-order finding below")
	}
	h.add(Finding{
		Kind: KindKnownDLLDrift, Severity: SevInfo,
		Title:    "this host's KnownDLLs hive differs from the standard assumption",
		Evidence: ev,
		Requires: []string{"nothing — this is a measurement, and it refines every other " +
			"search-order finding in this report"},
	})
}

// ─────────────────────────────────────────────────────────────────────────────
//  Registry DLL load mechanisms
// ─────────────────────────────────────────────────────────────────────────────

func (h *hunter) checkAppInit() {
	for _, root := range []string{
		`SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows`,
		`SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Windows`,
	} {
		h.check()
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, root, registry.READ)
		if err != nil {
			continue
		}
		cur, _, _ := k.GetStringValue("AppInit_DLLs")
		load, _, _ := k.GetIntegerValue("LoadAppInit_DLLs")
		signed, _, _ := k.GetIntegerValue("RequireSignedAppInit_DLLs")
		k.Close()

		evid := []string{
			root + `\AppInit_DLLs = ` + nonEmpty(cur, "(empty)"),
			fmt.Sprintf(`LoadAppInit_DLLs = %d (0 = the mechanism is OFF)`, load),
			fmt.Sprintf(`RequireSignedAppInit_DLLs = %d (1 = only Microsoft-signed DLLs load)`, signed),
		}
		sev := SevLow
		req := []string{
			"write access to " + root + ", which is an administrative key — so this is a " +
				"PERSISTENCE and injection mechanism for an attacker who is already elevated, " +
				"not a privilege escalation",
		}
		switch {
		case load == 0:
			evid = append(evid, "the mechanism is disabled, so a value here loads nothing today")
		case signed == 1:
			sev = SevMedium
			evid = append(evid, "enabled, but signature-enforced: an unsigned DLL will not load")
			req = append(req, "a Microsoft-signed DLL, or the ability to clear "+
				"RequireSignedAppInit_DLLs (also administrative)")
		default:
			sev = SevHigh
			evid = append(evid, "ENABLED and NOT signature-enforced: a DLL listed here is loaded "+
				"into every process that links user32.dll")
		}
		if strings.TrimSpace(cur) != "" {
			evid = append(evid, "a value is already present — on a modern host that is itself "+
				"worth investigating, because almost nothing legitimate uses AppInit any more")
		}
		h.add(Finding{
			Kind: KindAppInit, Severity: sev,
			Title:      "AppInit_DLLs (" + archLabel(root) + ")",
			HijackPath: root + `\AppInit_DLLs`,
			Writable:   WriteNo, // the key is admin-only; stated rather than measured per-ACE
			Trigger:    "process-create (any user32-linking process)",
			Evidence:   evid, Requires: req,
			ATTACK: []string{"T1546.010"},
		})
	}
}

func (h *hunter) checkAppCert() {
	h.check()
	const root = `SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls`
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, root, registry.READ)
	if err != nil {
		// Absent is the normal, healthy state. Reported as info so the operator
		// knows it was checked rather than missed.
		h.add(Finding{
			Kind: KindAppCert, Severity: SevInfo,
			Title:      "AppCertDlls is absent (the healthy state)",
			HijackPath: `HKLM\` + root,
			Writable:   WriteNo,
			Evidence: []string{"the key does not exist, so nothing is loaded through this " +
				"mechanism today"},
			Requires: []string{"administrative write to create the key — a persistence and " +
				"injection primitive for an already-elevated attacker, not an escalation"},
			ATTACK: []string{"T1546.009"},
		})
		return
	}
	defer k.Close()
	names, _ := k.ReadValueNames(-1)
	var vals []string
	for _, n := range names {
		v, _, _ := k.GetStringValue(n)
		vals = append(vals, n+" = "+v)
	}
	sev := SevInfo
	if len(vals) > 0 {
		sev = SevHigh
	}
	h.add(Finding{
		Kind: KindAppCert, Severity: sev,
		Title:      "AppCertDlls is present",
		HijackPath: `HKLM\` + root,
		Writable:   WriteNo,
		Trigger:    "process-create (every CreateProcess/WinExec caller)",
		Evidence: append([]string{
			"a DLL listed here loads into EVERY process created through CreateProcess, " +
				"CreateProcessAsUser, WinExec or ShellExecute — a far broader reach than AppInit",
		}, vals...),
		Requires: []string{"administrative write to this key"},
		ATTACK:   []string{"T1546.009"},
	})
}

func (h *hunter) checkIFEO() {
	h.check()
	const root = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options`
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, root, registry.READ|registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return
	}
	defer k.Close()
	subs, err := k.ReadSubKeyNames(-1)
	if err != nil {
		return
	}
	var hits []string
	for _, s := range subs {
		sk, err := registry.OpenKey(k, s, registry.READ)
		if err != nil {
			continue
		}
		dbg, _, dbgErr := sk.GetStringValue("Debugger")
		gf, _, gfErr := sk.GetIntegerValue("GlobalFlag")
		sk.Close()
		if dbgErr == nil && strings.TrimSpace(dbg) != "" {
			hits = append(hits, s+` → Debugger = `+dbg)
		}
		// GlobalFlag 0x200 (FLG_MONITOR_SILENT_PROCESS_EXIT) is the silent
		// process-exit monitor path, a quieter IFEO variant.
		if gfErr == nil && gf&0x200 != 0 {
			hits = append(hits, fmt.Sprintf("%s → GlobalFlag = 0x%x (silent process exit monitoring)", s, gf))
		}
	}
	h.source("ifeo", len(subs), "image-file-execution-options subkeys")
	if len(hits) == 0 {
		return
	}
	h.add(Finding{
		Kind: KindIFEO, Severity: SevMedium,
		Title:      "Image File Execution Options entries are configured",
		HijackPath: `HKLM\` + root,
		Writable:   WriteNo,
		Trigger:    "process-create (the named image)",
		Evidence: append([]string{
			"an IFEO Debugger value replaces the process that actually starts when the named " +
				"image is launched; it is a redirection, not a DLL load, and is included here " +
				"because it competes for the same auto-start surface",
		}, hits...),
		Requires: []string{"administrative write to this key",
			"an existing entry may be a legitimate debugging or application-compatibility " +
				"configuration — each hit needs reading before it is reported as malicious"},
		ATTACK: []string{"T1546.012"},
	})
}

// checkDotLocalPolicy reports whether .local redirection is even available on
// this host. DevOverrideEnable is the gate, and without it a .local directory
// does nothing — so a tool that reports ".local hijack" without checking it is
// reporting a dead vector.
func (h *hunter) checkDotLocalPolicy() {
	h.check()
	k, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options`, registry.READ)
	if err != nil {
		return
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue("DevOverrideEnable")
	enabled := err == nil && v != 0
	sev := SevInfo
	ev := []string{
		"DevOverrideEnable gates .local (DotLocal) redirection for SxS-resolved assemblies",
	}
	if enabled {
		sev = SevMedium
		ev = append(ev, fmt.Sprintf("DevOverrideEnable = %d — redirection is AVAILABLE on this host", v))
	} else {
		ev = append(ev, "DevOverrideEnable is unset or 0 — a .local directory will NOT redirect "+
			"a SxS-resolved assembly here, so that whole vector is dead on this host")
	}
	h.add(Finding{
		Kind: KindDotLocal, Severity: sev,
		Title:      ".local (DotLocal) redirection availability",
		HijackPath: `HKLM\…\Image File Execution Options\DevOverrideEnable`,
		Writable:   WriteNo,
		Evidence:   ev,
		Requires: []string{
			"a writable directory next to the target executable, to create <exe>.local",
			"the DLL must be SxS-resolved for .local to intervene — for a plain import the " +
				"ordinary search order applies and .local is irrelevant",
		},
		ATTACK: []string{"T1574.001"},
	})
}

// ─────────────────────────────────────────────────────────────────────────────
//  Writable PATH directories (T1574.007)
// ─────────────────────────────────────────────────────────────────────────────

func (h *hunter) checkEnvPath() {
	h.check()
	sysPath := machinePath()
	dirs := splitPath(sysPath)
	h.source("env-path", len(dirs), "directories on the machine PATH")
	for _, d := range dirs {
		if d == "" {
			continue
		}
		w, who, ev := h.writable(d)
		if w != WriteYes {
			continue
		}
		sev := SevHigh
		if onlyWeak(who) {
			sev = SevMedium
		}
		h.add(Finding{
			Kind: KindEnvPath, Severity: sev,
			Title:      "writable directory on the machine PATH: " + d,
			HijackPath: d,
			Writable:   w, WritableBy: who,
			Trigger: "process-create (any process that resolves a missing DLL or command by PATH)",
			Evidence: append(ev,
				"the machine PATH is inherited by services and scheduled tasks, so a DLL or "+
					"executable name resolved through it can be satisfied from here",
				"this is the ENV-variable interception class, not a per-application side-load — "+
					"it needs no specific host binary"),
			Requires: []string{
				"a name that is actually resolved through PATH rather than by full path — most " +
					"well-written software does not, which is why this needs pairing with a " +
					"specific missing-DLL observation to become an attack rather than a weakness",
				"the writable directory must come BEFORE the directory holding the real file",
			},
			ATTACK: []string{"T1574.007"},
		})
	}
}

// ─────────────────────────────────────────────────────────────────────────────
//  Triggers: services, tasks, run keys
// ─────────────────────────────────────────────────────────────────────────────

// target is a binary a trigger points at, with the context that decides how
// much a hijack of it is worth.
type target struct {
	Path      string
	Trigger   string
	RunsAs    string
	AutoStart bool
	Origin    string
}

func (h *hunter) collectTriggers(expired func() bool) []target {
	var out []target
	out = append(out, h.servicesTargets()...)
	if expired() {
		return out
	}
	out = append(out, h.taskTargets()...)
	if expired() {
		return out
	}
	out = append(out, h.runKeyTargets()...)

	// Scope to --target if one was given.
	if t := strings.ToLower(strings.TrimSpace(h.opts.Target)); t != "" {
		var keep []target
		for _, tg := range out {
			lp := strings.ToLower(tg.Path)
			if strings.Contains(lp, t) || strings.EqualFold(filepath.Base(tg.Path), t) {
				keep = append(keep, tg)
			}
		}
		// A --target that matches no trigger is still analysed directly, so
		// `dllhunt --target C:\App\app.exe` works on a binary nothing starts.
		if len(keep) == 0 {
			if st, err := os.Stat(h.opts.Target); err == nil && !st.IsDir() {
				keep = append(keep, target{
					Path: h.opts.Target, Trigger: "manual", RunsAs: "(whoever runs it)",
					Origin: "--target",
				})
			}
		}
		out = keep
	}
	return out
}

func (h *hunter) servicesTargets() []target {
	h.check()
	var out []target
	k, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SYSTEM\CurrentControlSet\Services`, registry.READ|registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		h.rep.Gaps = append(h.rep.Gaps, "the services hive could not be enumerated: "+err.Error())
		return nil
	}
	defer k.Close()
	names, err := k.ReadSubKeyNames(-1)
	if err != nil {
		return nil
	}
	for _, n := range names {
		sk, err := registry.OpenKey(k, n, registry.READ)
		if err != nil {
			continue
		}
		img, _, imgErr := sk.GetStringValue("ImagePath")
		obj, _, _ := sk.GetStringValue("ObjectName")
		start, _, startErr := sk.GetIntegerValue("Start")
		sk.Close()
		if imgErr != nil || strings.TrimSpace(img) == "" {
			continue
		}
		exe := serviceImagePath(img)
		if exe == "" {
			continue
		}
		out = append(out, target{
			Path:      exe,
			Trigger:   "service " + n,
			RunsAs:    wellKnownAccount(nonEmpty(obj, "LocalSystem")),
			AutoStart: startErr == nil && start == 2, // SERVICE_AUTO_START
			Origin:    "services",
		})
	}
	h.source("services", len(names), fmt.Sprintf("%d with a resolvable ImagePath", len(out)))
	return out
}

// taskTargets reads the scheduled-task XML from disk rather than going through
// the Task Scheduler COM API. Reading files needs no COM apartment, no
// elevation for most of the tree, and leaves no ETW trace of a task
// enumeration — the trade is that tasks whose XML is unreadable are missed, and
// that is reported.
func (h *hunter) taskTargets() []target {
	h.check()
	root := filepath.Join(os.Getenv("WINDIR"), "System32", "Tasks")
	var out []target
	var scanned, unreadable, malformed int
	_ = filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			unreadable++
			return nil
		}
		if info.IsDir() {
			return nil
		}
		scanned++
		if scanned > h.opts.MaxFiles {
			return filepath.SkipAll
		}
		b, err := os.ReadFile(p)
		if err != nil {
			unreadable++
			return nil
		}
		var t taskXML
		if err := unmarshalTaskXML(b, &t); err != nil {
			malformed++
			return nil
		}
		runAs := t.Principals.Principal.UserID
		if runAs == "" {
			runAs = t.Principals.Principal.GroupID
		}
		for _, a := range t.Actions.Exec {
			cmd := expandEnv(strings.Trim(strings.TrimSpace(a.Command), `"`))
			if cmd == "" {
				continue
			}
			out = append(out, target{
				Path:      cmd,
				Trigger:   "scheduled task " + strings.TrimPrefix(p, root),
				RunsAs:    wellKnownAccount(nonEmpty(runAs, "(unspecified)")),
				AutoStart: len(t.Triggers.Raw) > 0,
				Origin:    "tasks",
			})
		}
		return nil
	})
	note := fmt.Sprintf("%d exec actions", len(out))
	if unreadable > 0 {
		note += fmt.Sprintf(", %d unreadable", unreadable)
		h.rep.Gaps = append(h.rep.Gaps, fmt.Sprintf(
			"%d scheduled-task definitions could not be read (usually an ACL on the task file) — "+
				"those tasks are NOT in this report", unreadable))
	}
	if malformed > 0 {
		note += fmt.Sprintf(", %d unparsable", malformed)
		h.rep.Gaps = append(h.rep.Gaps, fmt.Sprintf(
			"%d scheduled-task definitions parsed as neither UTF-16 nor UTF-8 XML — those tasks "+
				"are NOT in this report", malformed))
	}
	h.source("tasks", scanned, note)
	return out
}

func (h *hunter) runKeyTargets() []target {
	h.check()
	var out []target
	type rk struct {
		root registry.Key
		path string
		who  string
	}
	keys := []rk{
		{registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`, "(each logon, any user)"},
		{registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`, "(next logon, any user)"},
		{registry.CURRENT_USER, `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`, "(this user at logon)"},
		{registry.CURRENT_USER, `SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`, "(this user, next logon)"},
	}
	var n int
	for _, key := range keys {
		k, err := registry.OpenKey(key.root, key.path, registry.READ)
		if err != nil {
			continue
		}
		names, _ := k.ReadValueNames(-1)
		for _, vn := range names {
			v, _, err := k.GetStringValue(vn)
			if err != nil {
				continue
			}
			n++
			exe := serviceImagePath(v)
			if exe == "" {
				continue
			}
			out = append(out, target{
				Path: exe, Trigger: "run key " + vn, RunsAs: key.who,
				AutoStart: true, Origin: "run-keys",
			})
		}
		k.Close()
	}
	h.source("run-keys", n, fmt.Sprintf("%d with a resolvable image", len(out)))
	return out
}

// ─────────────────────────────────────────────────────────────────────────────
//  Import analysis of the triggered binaries
// ─────────────────────────────────────────────────────────────────────────────

func (h *hunter) analyzeTargets(ctx context.Context, targets []target, expired func() bool) {
	parsed := map[string]bool{}
	var files, failed, drivers int
	for _, tg := range targets {
		if expired() {
			return
		}
		key := strings.ToLower(tg.Path)
		if parsed[key] {
			continue
		}
		parsed[key] = true
		files++
		if files > h.opts.MaxFiles {
			h.rep.Gaps = append(h.rep.Gaps, fmt.Sprintf(
				"stopped parsing after %d binaries (--max-files)", h.opts.MaxFiles))
			return
		}
		// KERNEL-MODE DRIVERS ARE NOT USER-MODE DLL HIJACKS, and treating them
		// as such produced two confident false positives on the TDC:
		// mimidrv.sys importing fltmgr.sys and ntoskrnl.exe, reported as
		// search-order candidates in a user-writable directory. The kernel
		// loads a driver and resolves its imports from the kernel's own loaded
		// module list — it does not search the driver's directory, so the
		// user-mode search order this tool models does not apply at all. (And
		// on x64 Windows a replacement driver would need a valid signature.)
		//
		// Skipped rather than reported at a lower severity: a finding whose
		// MECHANISM does not exist is not a weak finding, it is a wrong one.
		if isDriver(tg.Path) {
			drivers++
			continue
		}
		bin, err := pegraph.Parse(tg.Path)
		if err != nil {
			failed++
			continue
		}
		h.analyzeBinary(ctx, tg, bin)
	}
	var parts []string
	if failed > 0 {
		parts = append(parts, fmt.Sprintf("%d could not be parsed (missing, locked or not a PE)", failed))
	}
	if drivers > 0 {
		parts = append(parts, fmt.Sprintf("%d kernel drivers skipped", drivers))
		h.rep.Gaps = append(h.rep.Gaps, fmt.Sprintf(
			"%d kernel-mode drivers (.sys) were SKIPPED: the kernel resolves a driver's imports "+
				"from its own loaded-module list rather than by searching the driver's "+
				"directory, so the user-mode search order this tool models does not apply to "+
				"them. A writable directory holding a driver is still worth looking at — but as "+
				"service-binary replacement, which is `privesc` territory, not DLL hijacking", drivers))
	}
	h.source("pe-imports", files, strings.Join(parts, ", "))
}

func (h *hunter) analyzeBinary(ctx context.Context, tg target, bin *pegraph.Binary) {
	dir := filepath.Dir(tg.Path)
	w, who, wev := h.writable(dir)

	for _, im := range allImports(bin) {
		dll := strings.ToLower(im.DLL)
		// KnownDLLs: this host's MEASURED set first, falling back to the
		// package assumption only when the hive was unreadable.
		if h.isKnown(dll) || pegraph.IsAPISet(dll) {
			continue
		}
		h.check()

		sideBySide := filepath.Join(dir, im.DLL)
		// ROW 0 OF THE LADDER, THROUGH THE SAME COLLISION-AWARE PROBE
		// EVERY OTHER ROW USES (Task 8, closing what Task 7's review put
		// in this task's own inbox — progress.md: "the same
		// adversary-reachable collision survives at row 0"). Before this
		// task this called statProbe(sideBySide) directly, with NO
		// dirProbe check at all: a directory named im.DLL sitting beside
		// the trigger binary — needing only FILE_ADD_SUBDIRECTORY to
		// create, which acl_windows.go already counts as
		// attacker-writable — read as PresencePresent here and was
		// reported as "the real library IS already in <dir>"
		// (KindSideload/SevMedium), suppressing the writable,
		// genuinely-open phantom/search-order finding this tool exists
		// to surface at exactly the position dll-proxy can install into
		// (spec §7.3). probeSearchStep (dllhunt.go) is the portable,
		// SHARED collision-aware logic searchTrail's own rows already
		// use, not a second, parallel implementation of it — passing
		// h.writable, not the bare writableProbe seam, so this one
		// directory's DACL verdict shares analyzeBinary's own cache
		// (it was already measured once above, so this is a cache hit,
		// not a second DACL walk).
		side := probeSearchStep(dir, im.DLL, h.writable)

		// The full ladder for this DLL: every directory the loader
		// consults, in order, with what is there and whether it is
		// writable (Finding.SearchTrail, dllhunt.go) — gathered
		// unconditionally, per that field's own doc comment. ONE
		// MEASUREMENT, NOT THREE (Review Critical 2): the first draft
		// called this trail's own walk AND resolveInSearchOrder (itself
		// another full walk) TWICE more — once for the Kind decision
		// below, once again for the evidence text — so a single
		// non-present import paid for three directory walks and, because
		// writableProbe was called directly rather than through
		// h.writable, three UNCACHED DACL checks per directory instead of
		// one cached lookup. `h.writable` — not the bare writableProbe
		// seam — is what the trail asks for writability, so it shares
		// analyzeBinary's own cache instead of bypassing it
		// (TestAnalyzeBinaryPassesItsCachedWritableNotTheBareSeam,
		// presence_test.go, watches this call site specifically, because
		// the parameterisation alone — searchTrail taking `writable` as
		// an argument — does not by itself guarantee the RIGHT argument
		// is passed here).
		//
		// dllSearchDirs' own note (the %WINDIR%-unset case) is discarded
		// here with `_`: hunt() already put it in Report.Gaps once, at
		// the top of the hunt, and every import repeating the identical
		// sentence would not add information.
		//
		// resolvedPath is NOT captured from searchTrail's return here —
		// Task 8's own fix: classifyHijack (dllhunt.go) derives whatever
		// it needs about the loader's resolution from `trail` itself,
		// never from a bare string-or-empty. That string-or-empty shape
		// is the SECOND two-state collapse Task 7's review carried
		// forward into this task's inbox: an entirely-Unknown trail also
		// resolves to "", and reading that identically to "walked in
		// full, found nothing everywhere" is §8.1's defect restated from
		// the search-order side rather than the side-by-side one.
		dirs, _ := dllSearchDirs()
		trail, _ := searchTrail(im.DLL, dirs, h.writable)

		verdict := classifyHijack(side, trail, im.DLL, dir)

		ev := []string{
			bin.Kind + " " + bin.Name + " imports " + im.DLL + " (" + fmt.Sprint(im.Bound()) + " functions)",
			"trigger: " + tg.Trigger + " · runs as " + tg.RunsAs,
			verdict.Evidence,
		}
		ev = append(ev, wev...)

		req := []string{
			"the planted DLL must export every function listed in the import directory, or the " +
				"process fails to start and the attempt is loud",
			"no application manifest, SxS redirect or LoadLibraryEx search flag that pins the path",
		}
		if w != WriteYes {
			req = append(req, "write access to "+dir+", which an unprivileged principal does NOT "+
				"have here — so this is not a privilege escalation as it stands")
		}
		if side.Presence == PresencePresent {
			req = append(req, "the planted copy must be found BEFORE the real one")
		}
		if verdict.Requires != "" {
			req = append(req, verdict.Requires)
		}

		// Severity follows the ACCOUNT, because that is what the finding is
		// worth: a hijack of a SYSTEM service from a user-writable directory is
		// an escalation; the same hijack of a per-user task is not.
		sev := verdict.Severity
		if w == WriteYes {
			if isSystemAccount(tg.RunsAs) {
				sev = raise(sev)
			}
			if onlyWeak(who) {
				sev = sevCap(sev, SevMedium)
			}
		} else {
			sev = sevCap(sev, SevLow)
		}
		// THE INDETERMINACY CAP IS verdict.MaxSeverity, APPLIED LAST,
		// UNCONDITIONALLY — not keyed on side.Presence == PresenceUnknown
		// the way the pre-round-2 code had it (Review Critical 2 AND
		// Important 1): classifyHijack already knows which of ITS OWN
		// branches is indeterminate — an Unknown side (look-failed or a
		// directory collision) OR an Absent side whose trail has an
		// Unknown step blocking confident resolution — and returns the
		// right cap for both from the one place that makes the decision,
		// rather than this call site re-deriving "is this indeterminate"
		// from a single field and missing the trail-side half of it.
		// Applied AFTER the escalation above so a SYSTEM-owned trigger in
		// a writable directory cannot push an admittedly-unmeasured
		// classification past THIS cap
		// (TestAnalyzeBinaryAppliesTheIndeterminacyCapAfterTheAccountEscalation,
		// dllhunt_test.go, watches this ordering specifically).
		//
		// THIS IS NOT THE ONLY PLACE THE CEILING BINDS (corrected, round
		// 3 — the previous version of this comment overclaimed
		// "cannot reach the one severity this package reserves for a
		// CONFIRMED finding", which review measured FALSE through the
		// real correlate+finalize pipeline): correlate's own citation
		// raise (dllhunt.go) runs AFTER this cap, in a later stage this
		// function has already returned from, and can push an
		// indeterminate finding's Severity back up past SevMedium —
		// finalize's own cap (dllhunt.go, beside the pre-existing
		// StaticOnly() one) is what catches THAT route. This cap's own
		// job is narrower and still real: it stops the ACCOUNT escalation
		// three lines above, within THIS function, from doing it first.
		sev = sevCap(sev, verdict.MaxSeverity)

		f := Finding{
			Kind: verdict.Kind, Severity: sev,
			Title:        bin.Name + " → " + im.DLL + ": " + verdict.Why,
			Binary:       bin.Name,
			BinaryPath:   tg.Path,
			DLL:          im.DLL,
			HijackPath:   sideBySide,
			SidePresence: side.Presence,
			SearchTrail:  trail,
			Writable:     w, WritableBy: who,
			Trigger: tg.Trigger, RunsAs: tg.RunsAs, AutoStart: tg.AutoStart,
			Evidence: ev, Requires: req,
			Confidence: confidenceOf(verdict.Confident),
			ATTACK:     attackFor(verdict.Kind),
		}
		if h.opts.VerifyLoad {
			h.probe(ctx, &f, dir)
		}
		h.add(f)
	}
}

// isKnown defers to the portable set logic in paths.go, which is where the
// union of hive and assumption is pinned by a test.
func (h *hunter) isKnown(dll string) bool { return knownDLLSet(h.known, dll) }

func attackFor(k Kind) []string {
	switch k {
	case KindPhantom, KindSearchOrder:
		return []string{"T1574.001"}
	case KindSideload:
		return []string{"T1574.002"}
	case KindEnvPath:
		return []string{"T1574.007"}
	}
	return []string{"T1574.001"}
}

// ─────────────────────────────────────────────────────────────────────────────
//  Helpers
// ─────────────────────────────────────────────────────────────────────────────

func allImports(b *pegraph.Binary) []pegraph.Import {
	out := append([]pegraph.Import{}, b.Imports...)
	return append(out, b.DelayImports...)
}

func makeID(f Finding) string {
	base := string(f.Kind) + ":" + strings.ToLower(f.Binary) + ":" + strings.ToLower(f.DLL)
	if f.Binary == "" && f.DLL == "" {
		base = string(f.Kind) + ":" + strings.ToLower(f.HijackPath)
	}
	return base
}

func onlyWeak(who []string) bool {
	if len(who) == 0 {
		return false
	}
	for _, w := range who {
		if w != "LOCAL SERVICE" && w != "NETWORK SERVICE" {
			return false
		}
	}
	return true
}

func archLabel(root string) string {
	if strings.Contains(strings.ToLower(root), "wow6432node") {
		return "32-bit view"
	}
	return "native"
}

// The real %VAR% expansion, installed over the portable identity in paths.go.
func init() {
	expandEnv = func(p string) string {
		if !strings.Contains(p, "%") {
			return p
		}
		out, err := registry.ExpandString(p)
		if err != nil {
			return p
		}
		return out
	}
}

// dllSearchDirs returns System32, System, %WINDIR%, and the machine PATH
// directories, in loader order (SafeDllSearchMode, the default for twenty
// years) — the ordered list both resolveInSearchOrder and analyzeBinary
// hand to the portable searchTrail (dllhunt.go), so there is exactly one
// place in this project that builds that order rather than two that could
// drift apart. The pure part of this — the actual ordering, and the
// refusal of the triad (not the whole list — see orderedSearchDirs' own
// doc comment for why a second review round corrected a first fix that
// over-refused) when %WINDIR% is unset — lives in orderedSearchDirs
// (paths.go, portable, no build tag) precisely so it is testable from a
// darwin console (Review Important 5); this function's own job is just
// reading the two inputs that only exist on Windows (the environment
// variable and the registry-resident machine PATH).
//
// note is non-empty exactly when %WINDIR% was unset and the triad could
// not be included — hunt() (above) is the one place that actually puts
// it in Report.Gaps, once, rather than every caller of this function
// reporting the identical sentence again.
func dllSearchDirs() (dirs []string, note string) {
	return orderedSearchDirs(os.Getenv("WINDIR"), splitPath(machinePath()))
}

// resolveInSearchOrder reports where the loader would find a DLL today, or ""
// when it would find it nowhere.
//
// PRE-FLIGHT RULING F1: this keeps its existing signature — a single
// string — for its existing callers. The WALK itself no longer lives here
// and no longer discards anything: it is searchTrail (dllhunt.go,
// portable, no build tag), which this just delegates to and then throws
// away everything but the one hit this function has always promised.
// searchTrail's own trail — every directory in order, including every
// miss and every unknown, through the Task 6/this-task probe seam — is
// what Finding.SearchTrail now carries.
//
// analyzeBinary no longer calls this (Review Critical 2): it used to call
// it TWICE per non-present import, in addition to the trail's own walk —
// three full directory walks, three uncached DACL checks per directory,
// for one Finding — so analyzeBinary now computes its own trail once and
// reuses the SAME `resolved` value this function would have returned —
// identical IN VALUE (same dll, same dirs, same deterministic walk), and
// no longer three separate samples taken at three different instants
// that could in principle disagree with each other on the one Finding
// they all feed, not merely "behaviour-identical" (corrected phrasing,
// review: the first draft's report overstated this as inspection-only
// equivalence when the value itself cannot differ). This function is
// kept, still correct and still exercising searchTrail through the
// seam, both because the spec's own text is explicit that it "keeps
// returning the first hit for its existing callers" as a standing
// contract rather than an implementation detail of whoever happens to
// call it today, and because it is what a future caller wanting only
// the resolved path (without a hunter's cache to offer) should use — it
// passes the uncached, package-level writableProbe seam for exactly
// that reason, and dllSearchDirs' own note (the %WINDIR%-unset case) is
// discarded here because hunt() is the one place that reports it.
func resolveInSearchOrder(dll string) string {
	dirs, _ := dllSearchDirs()
	_, resolved := searchTrail(dll, dirs, writableProbe)
	return resolved
}

func machinePath() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SYSTEM\CurrentControlSet\Control\Session Manager\Environment`, registry.READ)
	if err != nil {
		return os.Getenv("PATH")
	}
	defer k.Close()
	v, _, err := k.GetStringValue("Path")
	if err != nil {
		return os.Getenv("PATH")
	}
	return expandEnv(v)
}

func splitPath(p string) []string {
	var out []string
	for _, d := range strings.Split(p, ";") {
		d = strings.Trim(strings.TrimSpace(d), `"`)
		if d != "" {
			out = append(out, filepath.Clean(d))
		}
	}
	return out
}

func joinCapped(in []string, max int) string {
	if len(in) <= max {
		return strings.Join(in, ", ")
	}
	return strings.Join(in[:max], ", ") + fmt.Sprintf(" … (+%d more)", len(in)-max)
}

// currentUser and isElevated both query THE CURRENT PROCESS TOKEN, which has to
// be named explicitly.
//
// THE BUG THESE TWO COMMENTS EXIST FOR. The first version used
// `windows.Token(0)`. Zero is a NULL handle, not a pseudo-handle for the
// current token, so GetTokenInformation failed — and both call sites swallow
// the error and fall back: isElevated() returned FALSE and currentUser() fell
// back to $USERNAME. Measured on the TDC over an elevated SSH session, where
// `whoami /priv` shows SeDebugPrivilege and SeLoadDriverPrivilege ENABLED, the
// report said "token: standard user — the most trustworthy configuration for
// LPE triage". That is not a cosmetic error: it is the header line telling the
// operator the opposite of the truth about the token the whole writability
// model is being contrasted against.
//
// GetCurrentProcessToken() is the documented pseudo-handle and needs no close.
func currentUser() string {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return os.Getenv("USERNAME")
	}
	acct, domain, _, err := u.User.Sid.LookupAccount("")
	if err != nil {
		return os.Getenv("USERNAME")
	}
	if domain != "" {
		return domain + `\` + acct
	}
	return acct
}

func isElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}
