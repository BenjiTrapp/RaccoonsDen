package pegraph

import (
	"sort"
	"strings"
)

// Attack-surface queries over the dependency graph.
//
// WHAT MAKES THESE DIFFERENT FROM THE DEPENDENCY QUERIES. Those describe how
// the binaries are wired. These answer "what can I do with that", and the
// answer is only useful if it is NARROW: a sideload query that returns every
// binary in Windows because everything imports kernel32 is worse than no query,
// because an operator then checks twenty wrong candidates before finding out
// the query was meaningless.
//
// So every finding here is gated on the Windows loader's actual behaviour:
//
//	KnownDLLs     resolved from a section object populated at boot. A file
//	              dropped next to the image is NEVER consulted. Non-negotiable
//	              exclusion — and it removes almost everything, which is the
//	              point.
//	API sets      resolved through the schema in the PEB, not by searching a
//	              directory. Also excluded. Measured: all 11 imports of a real
//	              System32 DLL were API sets.
//	SafeDllSearch the default search order puts System32 BEFORE the current
//	              directory, so "current directory" planting is not the attack.
//	              The application's OWN directory, however, is searched FIRST —
//	              which is why the candidate has to be an image in a writable
//	              or operator-controlled directory, and why that condition is
//	              reported rather than assumed.
//
// NOTHING HERE IS A CONFIRMED HIJACK. Every finding is a candidate whose
// preconditions are stated, because the deciding facts — can I write to that
// directory, does the process run elevated, is there an application manifest
// or a SxS redirect, is the import even reached at runtime — are properties of
// the host and the moment, not of the PE. A tool that printed "hijackable"
// would be lying in a way the operator only discovers on target.

// Severity ranks a surface finding. Deliberately coarse: four levels an
// operator can act on rather than a score nobody can calibrate.
type Severity string

const (
	SevHigh   Severity = "high"
	SevMedium Severity = "medium"
	SevLow    Severity = "low"
	SevInfo   Severity = "info"
)

// SurfaceFinding is one opportunity, with its preconditions.
type SurfaceFinding struct {
	Kind     string   `json:"kind"`
	Severity Severity `json:"severity"`
	// Binary is the image the finding is about.
	Binary string `json:"binary"`
	Path   string `json:"path,omitempty"`
	// Target is the DLL or API involved, when there is one.
	Target  string `json:"target,omitempty"`
	Summary string `json:"summary"`
	// Evidence is checkable by hand against the PE.
	Evidence []string `json:"evidence,omitempty"`
	// Requires lists what must ALSO be true for this to work. Never empty for
	// an actionable finding: these are the facts the PE cannot establish.
	Requires []string `json:"requires,omitempty"`
	// ATTACK are MITRE technique ids for the action this enables.
	ATTACK []string `json:"attack,omitempty"`
}

// Surface is the whole attack-surface answer.
type Surface struct {
	Findings []SurfaceFinding `json:"findings"`
	// Honesty is what this analysis does not establish. Always populated.
	Honesty []string         `json:"honesty"`
	Counts  map[Severity]int `json:"counts,omitempty"`
}

// AnalyzeSurface runs every surface query.
func (g *Graph) AnalyzeSurface() *Surface {
	s := &Surface{Counts: map[Severity]int{}}
	s.Findings = append(s.Findings, g.sideloadCandidates()...)
	s.Findings = append(s.Findings, g.phantomDLLs()...)
	s.Findings = append(s.Findings, g.sensitiveAPIImporters()...)
	s.Findings = append(s.Findings, g.proxyExecutionTargets()...)
	s.Findings = append(s.Findings, g.weakMitigations()...)
	s.Findings = append(s.Findings, g.forwarderFacades()...)

	sort.Slice(s.Findings, func(i, j int) bool {
		a, b := s.Findings[i], s.Findings[j]
		if sevRank(a.Severity) != sevRank(b.Severity) {
			return sevRank(a.Severity) > sevRank(b.Severity)
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.Binary != b.Binary {
			return a.Binary < b.Binary
		}
		return a.Target < b.Target
	})
	for _, f := range s.Findings {
		s.Counts[f.Severity]++
	}

	s.Honesty = []string{
		"Nothing here is a confirmed hijack. Every finding is a CANDIDATE, and each one lists what " +
			"must also be true — whether the directory is writable, whether the process runs " +
			"elevated, whether an application manifest or a SxS redirect intervenes, and whether " +
			"the import is ever reached at runtime. Those are properties of the host and the " +
			"moment, not of the PE.",
		"This is a BINDING graph, not a call graph. An import directory says the loader must " +
			"resolve these names before the entry point runs; it does not say the code is called. " +
			"And anything loaded later with LoadLibrary is invisible here — which is where a great " +
			"deal of the interesting behaviour lives.",
		"KnownDLLs and API sets are excluded from every sideload finding because the loader does " +
			"not search a directory for them. That exclusion is based on the standard KnownDLLs " +
			"contents and removes most of what a naive query would return; it varies slightly by " +
			"Windows version, so treat it as a well-founded assumption rather than a guarantee.",
	}
	if g.Source != "" {
		s.Honesty = append(s.Honesty, "Collection source: "+g.Source+
			". Every count below is bounded by what was collected — a DLL that is not in this set "+
			"is 'not seen', never 'not present'.")
	}
	return s
}

func sevRank(s Severity) int {
	switch s {
	case SevHigh:
		return 3
	case SevMedium:
		return 2
	case SevLow:
		return 1
	}
	return 0
}

// ─────────────────────────────────────────────────────────────────────────────
//  1. Sideload candidates
// ─────────────────────────────────────────────────────────────────────────────

// sideloadCandidates finds images importing a DLL that the loader would look
// for in the image's own directory FIRST.
//
// The gate is Redirectable(): not a KnownDLL, not an API set. Everything else
// is a refinement that raises or lowers the severity. A signed image raises it
// — the whole value of a sideload is that the process that ends up running the
// attacker's code is trusted.
func (g *Graph) sideloadCandidates() []SurfaceFinding {
	var out []SurfaceFinding
	for name, b := range g.Binaries {
		for _, im := range allImports(b) {
			if !Redirectable(im.DLL) {
				continue
			}
			// A dependency that is present in the SAME collection is a weaker
			// candidate: the real file is sitting right there and would be
			// found first unless the attacker replaces or shadows it.
			_, present := g.Binaries[im.DLL]
			delayed := isDelayImport(b, im.DLL)

			sev := SevMedium
			why := "the loader searches the image's own directory before System32 for this name"
			switch {
			case !present && delayed:
				// The strongest shape: bound by NAME at FIRST CALL, long after
				// the loader has finished, and nothing in the collection
				// provides it.
				sev = SevHigh
				why = "a DELAY import that is absent from this collection — it is resolved by name " +
					"at first call, long after the loader has finished, so the search happens at " +
					"runtime in whatever directory the process was started from"
			case !present:
				sev = SevHigh
				why = "imported but ABSENT from this collection: the name is resolved through the " +
					"search order, and the image's own directory comes first"
			case delayed:
				sev = SevMedium
				why = "a delay import, resolved by name at first call rather than at load time"
			}
			if b.SignedDirPresent {
				why += ". The image is Authenticode-signed, which is the point of a sideload: the " +
					"code runs inside a trusted process"
			}

			ev := []string{
				b.Kind + " " + name + " imports " + im.DLL,
				"functions bound: " + boundSummary(im),
				"class: " + classOf(im.DLL) + " (redirectable by a file in the image's directory)",
			}
			if present {
				ev = append(ev, "the real "+im.DLL+" IS in this collection"+pathNote(g, im.DLL))
			} else {
				ev = append(ev, im.DLL+" was NOT found in this collection")
			}
			if b.SignedDirPresent {
				ev = append(ev, "the importing image has a certificate table (signature present; "+
					"validity not checked here)")
			}

			req := []string{
				"write access to the directory containing " + name + ", or the ability to place " +
					"a copy of it somewhere writable",
			}
			if present {
				req = append(req, "the planted DLL must be found BEFORE the real one — so either "+
					"the image is relocated to a directory you control, or the real file is "+
					"shadowed")
			}
			req = append(req,
				"the planted DLL must export every name listed above, or the process fails to "+
					"start and the attempt is loud",
				"no application manifest, SxS redirect or LoadLibrary flag that pins the path")
			if delayed {
				req = append(req, "the delay-imported function must actually be CALLED — until it "+
					"is, nothing loads")
			}

			out = append(out, SurfaceFinding{
				Kind: "sideload-candidate", Severity: sev, Binary: name, Path: b.Path,
				Target: im.DLL, Summary: name + " → " + im.DLL + ": " + why,
				Evidence: ev, Requires: req,
				ATTACK: []string{"T1574.001", "T1574.002"},
			})
		}
	}
	return out
}

// ─────────────────────────────────────────────────────────────────────────────
//  2. Phantom DLLs
// ─────────────────────────────────────────────────────────────────────────────

// phantomDLLs reports names that MANY images import and that are present
// nowhere — the classic phantom-DLL shape, where a name is expected by the
// system and simply does not exist, so the first file to claim it wins.
//
// Reported separately from the per-image candidates because the interesting
// property is the OPPOSITE: not "this image is attackable" but "this NAME is
// unclaimed", and one plant then affects everything that imports it.
func (g *Graph) phantomDLLs() []SurfaceFinding {
	var out []SurfaceFinding
	for dll, importers := range g.Missing {
		if !Redirectable(dll) {
			continue
		}
		sev := SevMedium
		if len(importers) >= 3 {
			// A name several images expect and nothing provides is worth more
			// than one image's missing dependency.
			sev = SevHigh
		}
		out = append(out, SurfaceFinding{
			Kind: "phantom-dll", Severity: sev, Target: dll,
			Binary: importers[0],
			Summary: dll + " is imported by " + itoa(len(importers)) +
				" image(s) and is present nowhere in this collection — the first file to claim " +
				"the name satisfies all of them",
			Evidence: []string{
				"importers: " + joinN(importers, 10),
				"class: " + classOf(dll) + " — resolved by searching directories, not through " +
					"KnownDLLs or the API-set schema",
			},
			Requires: []string{
				"the name must be genuinely absent on the TARGET, not merely absent from this " +
					"collection — a System32 sweep that skipped a directory produces this finding " +
					"falsely, and that is the most likely way this one is wrong",
				"write access to a directory that is searched before the name would otherwise " +
					"resolve",
				"the planted DLL must export what the importers bind, for each importer",
			},
			ATTACK: []string{"T1574.001"},
		})
	}
	return out
}

// ─────────────────────────────────────────────────────────────────────────────
//  3. Sensitive API importers
// ─────────────────────────────────────────────────────────────────────────────

// sensitiveAPIs groups imports by what holding them lets a binary do. The value
// is not "this API is dangerous" — it is "this SIGNED, already-present binary
// does X, so I may not need to bring my own tool".
var sensitiveAPIs = []struct {
	group    string
	severity Severity
	attack   []string
	why      string
	fns      []string
}{
	{
		group: "process injection", severity: SevHigh,
		attack: []string{"T1055"},
		why: "the classic remote-write primitive set. A signed binary holding these is a " +
			"living-off-the-land injector if its behaviour can be steered",
		fns: []string{
			"WriteProcessMemory", "VirtualAllocEx", "VirtualProtectEx", "CreateRemoteThread",
			"CreateRemoteThreadEx", "NtWriteVirtualMemory", "NtAllocateVirtualMemory",
			"NtProtectVirtualMemory", "NtCreateThreadEx", "RtlCreateUserThread",
			"QueueUserAPC", "NtQueueApcThread", "SetThreadContext", "NtSetContextThread",
			"NtMapViewOfSection", "MapViewOfFile2",
		},
	},
	{
		group: "credential access", severity: SevHigh,
		attack: []string{"T1003", "T1555"},
		why: "secret material handling. A binary with these is worth watching and, if it can be " +
			"driven, worth using",
		fns: []string{
			"LsaOpenPolicy", "LsaRetrievePrivateData", "CredReadW", "CredEnumerateW",
			"CryptUnprotectData", "CryptProtectData", "SamConnect", "SamIConnect",
			"MiniDumpWriteDump", "BCryptExportKey", "NCryptExportKey",
		},
	},
	{
		group: "token manipulation", severity: SevHigh,
		attack: []string{"T1134"},
		why:    "impersonation and privilege primitives",
		fns: []string{
			"ImpersonateLoggedOnUser", "DuplicateTokenEx", "SetThreadToken",
			"CreateProcessWithTokenW", "CreateProcessAsUserW", "AdjustTokenPrivileges",
			"NtSetInformationToken", "LogonUserW", "ImpersonateNamedPipeClient",
		},
	},
	{
		group: "arbitrary code loading", severity: SevMedium,
		attack: []string{"T1620", "T1574.002"},
		why: "the ability to bring in and run code that is not in this image — which is what makes " +
			"a signed binary a proxy",
		fns: []string{
			"LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW",
			"LdrLoadDll", "GetProcAddress", "NtCreateSection", "CoCreateInstance",
			"CLRCreateInstance", "CorBindToRuntimeEx",
		},
	},
	{
		group: "persistence surfaces", severity: SevMedium,
		attack: []string{"T1547.001", "T1053.005", "T1543.003"},
		why:    "the APIs behind autostart, scheduled tasks and services",
		fns: []string{
			"RegSetValueExW", "RegCreateKeyExW", "CreateServiceW", "ChangeServiceConfigW",
			"OpenSCManagerW", "ITaskService", "NetScheduleJobAdd", "RegSaveKeyExW",
		},
	},
	{
		group: "defence interference", severity: SevHigh,
		attack: []string{"T1562.001"},
		why:    "the primitives that turn telemetry off, which almost nothing legitimate needs",
		fns: []string{
			"AmsiScanBuffer", "AmsiInitialize", "EtwEventWrite", "EtwEventRegister",
			"NtTraceEvent", "NtTraceControl", "DeviceIoControl",
		},
	},
	{
		group: "raw disk and memory", severity: SevMedium,
		attack: []string{"T1006", "T1003.003"},
		why:    "volume-level access bypasses file locks and ACLs",
		fns: []string{
			"NtOpenFile", "NtReadFile", "NtFsControlFile", "BackupRead",
			"NtOpenSection", "NtMapViewOfSection", "ZwOpenProcess",
		},
	},
}

// sensitiveAPIImporters reports which binaries hold which capability groups.
func (g *Graph) sensitiveAPIImporters() []SurfaceFinding {
	index := map[string]int{} // function → group index
	for i, grp := range sensitiveAPIs {
		for _, fn := range grp.fns {
			index[strings.ToLower(fn)] = i
		}
	}

	var out []SurfaceFinding
	for name, b := range g.Binaries {
		hits := map[int][]string{}
		for _, im := range allImports(b) {
			for _, fn := range im.Functions {
				if gi, ok := index[strings.ToLower(fn)]; ok {
					hits[gi] = append(hits[gi], im.DLL+"!"+fn)
				}
			}
		}
		for gi, fns := range hits {
			grp := sensitiveAPIs[gi]
			sort.Strings(fns)
			sev := grp.severity
			// A SIGNED binary holding a dangerous capability is the
			// living-off-the-land case and ranks above an unsigned one, which
			// is just a program doing its job.
			summary := name + " imports " + itoa(len(fns)) + " " + grp.group + " API(s)"
			if b.SignedDirPresent {
				summary += " and is signed"
			} else if sev == SevHigh {
				sev = SevMedium
			}
			ev := append([]string{grp.why}, fns...)
			if b.SignedDirPresent {
				ev = append(ev, "certificate table present (signature not validated here)")
			}
			out = append(out, SurfaceFinding{
				Kind: "sensitive-api", Severity: sev, Binary: name, Path: b.Path,
				Target: grp.group, Summary: summary, Evidence: ev,
				Requires: []string{
					"the import must be REACHABLE — a bound name is not a called one, and this is " +
						"a binding graph",
					"the behaviour must be steerable from outside: a command line, a config file, " +
						"a COM interface or a file the binary reads",
				},
				ATTACK: grp.attack,
			})
		}
	}
	return out
}

// ─────────────────────────────────────────────────────────────────────────────
//  4. Proxy-execution targets
// ─────────────────────────────────────────────────────────────────────────────

// proxyExecutionTargets finds signed executables that can load external code —
// the LOLBin shape, derived from the PE rather than from a name list.
//
// Deriving it rather than matching names is the point: a list of known LOLBins
// is already public and goes stale, while this finds the shape on whatever is
// actually on the host, including third-party software nobody has catalogued.
func (g *Graph) proxyExecutionTargets() []SurfaceFinding {
	loaders := map[string]string{
		"loadlibrarya": "LoadLibrary", "loadlibraryw": "LoadLibrary",
		"loadlibraryexa": "LoadLibraryEx", "loadlibraryexw": "LoadLibraryEx",
		"ldrloaddll": "LdrLoadDll", "cocreateinstance": "COM activation",
		"clrcreateinstance": "the CLR", "corbindtoruntimeex": "the CLR",
		"createprocessw": "process creation", "createprocessa": "process creation",
		"shellexecutew": "ShellExecute", "shellexecutea": "ShellExecute",
		"wscript": "a script host", "iactivescript": "a script engine",
	}
	var out []SurfaceFinding
	for name, b := range g.Binaries {
		if b.Kind == "dll" {
			continue // a DLL is not independently executable
		}
		var how []string
		for _, im := range allImports(b) {
			for _, fn := range im.Functions {
				if h, ok := loaders[strings.ToLower(fn)]; ok {
					how = append(how, im.DLL+"!"+fn+" ("+h+")")
				}
			}
		}
		if len(how) == 0 {
			continue
		}
		sort.Strings(how)
		sev := SevMedium
		summary := name + " is an executable that can load external code"
		if b.SignedDirPresent {
			sev = SevHigh
			summary += ", and it is signed — so the code runs inside a trusted process"
		}
		if b.Subsystem == "gui" {
			summary += ". Its subsystem is GUI, so launching it from a console shows no window"
		}
		out = append(out, SurfaceFinding{
			Kind: "proxy-execution", Severity: sev, Binary: name, Path: b.Path,
			Summary: summary,
			Evidence: append([]string{
				"derived from the import table rather than matched against a LOLBin name list, so " +
					"it also covers third-party software nobody has catalogued",
				"subsystem: " + b.Subsystem,
			}, dedupStrings(how)...),
			Requires: []string{
				"an input that steers WHAT it loads: a command-line argument, a config file, a " +
					"registry value, a DLL it looks for by name, or a COM CLSID it instantiates",
				"the loading path must be reachable without the binary's normal prerequisites",
			},
			ATTACK: []string{"T1218", "T1574.002"},
		})
	}
	return out
}

// ─────────────────────────────────────────────────────────────────────────────
//  5. Weak mitigations
// ─────────────────────────────────────────────────────────────────────────────

// weakMitigations reports images built without the flags that make memory-
// corruption and injection harder. Low severity by design: on its own this is
// not a route, it is what makes other routes cheaper.
func (g *Graph) weakMitigations() []SurfaceFinding {
	var out []SurfaceFinding
	for name, b := range g.Binaries {
		var missing, why []string
		if !b.ASLR {
			missing = append(missing, "DYNAMIC_BASE (ASLR)")
			why = append(why, "the image loads at a fixed address, so an exploit needs no leak and "+
				"a ROP chain built once keeps working")
		}
		if !b.NXCompat {
			missing = append(missing, "NX_COMPAT")
			why = append(why, "data pages stay executable, which removes the need for ROP entirely")
		}
		if !b.CFGuard {
			missing = append(missing, "GUARD_CF")
			why = append(why, "indirect calls are unchecked, so a corrupted function pointer is "+
				"enough")
		}
		if b.Machine == "amd64" && !b.HighEntropyVA && b.ASLR {
			missing = append(missing, "HIGH_ENTROPY_VA")
			why = append(why, "64-bit ASLR falls back to the low 32 bits of entropy, which is "+
				"brute-forceable")
		}
		if len(missing) == 0 {
			continue
		}
		sev := SevLow
		if !b.ASLR && !b.NXCompat {
			sev = SevMedium // both of the two that matter most
		}
		out = append(out, SurfaceFinding{
			Kind: "weak-mitigations", Severity: sev, Binary: name, Path: b.Path,
			Summary:  name + " was built without " + joinN(missing, 4),
			Evidence: why,
			Requires: []string{
				"a memory-corruption bug to exploit, or an injection primitive — on its own this " +
					"is not a route, it is what makes other routes cheaper",
			},
			ATTACK: []string{"T1055"},
		})
	}
	return out
}

// ─────────────────────────────────────────────────────────────────────────────
//  6. Forwarder façades
// ─────────────────────────────────────────────────────────────────────────────

// forwarderFacades reports DLLs that are mostly forwarders.
//
// Worth its own query for two reasons an operator cares about. First, it is why
// an import graph is not a call graph: a name imported from the façade executes
// in the target DLL, so a hook on the façade's export never fires. Second, a
// façade is a small file whose exports are all one-liners, which makes it the
// easiest kind of DLL to replace convincingly — a proxy DLL that forwards
// everything it does not care about is exactly this shape.
func (g *Graph) forwarderFacades() []SurfaceFinding {
	var out []SurfaceFinding
	for name, b := range g.Binaries {
		if b.Exported() == 0 || len(b.ForwardedExports) == 0 {
			continue
		}
		// Against Exported(), not len(Exports): a trimmed collection carries
		// the forwarders but not the full export list, and dividing by a
		// truncated list would call every façade a façade and then some.
		ratio := float64(len(b.ForwardedExports)) / float64(b.Exported())
		if ratio < 0.5 {
			continue
		}
		targets := map[string]int{}
		for _, f := range b.ForwardedExports {
			if i := strings.Index(f.Target, "."); i > 0 {
				targets[strings.ToLower(f.Target[:i])]++
			}
		}
		var tlist []string
		for t, n := range targets {
			tlist = append(tlist, t+" ("+itoa(n)+")")
		}
		sort.Strings(tlist)
		out = append(out, SurfaceFinding{
			Kind: "forwarder-facade", Severity: SevInfo, Binary: name, Path: b.Path,
			Summary: name + " forwards " + itoa(len(b.ForwardedExports)) + " of its " +
				itoa(b.Exported()) + " exports elsewhere",
			Evidence: []string{
				"forward targets: " + joinN(tlist, 6),
				"a name imported from this DLL EXECUTES in the target, so a hook on this DLL's " +
					"export never fires — this is why an import graph is not a call graph",
				"and a façade is the easiest DLL to replace convincingly: every export is a " +
					"one-liner, which is exactly the shape of a proxy DLL",
			},
			Requires: []string{
				"for the proxy case: the same preconditions as any sideload, plus re-exporting " +
					"every forward so the host keeps working",
			},
			ATTACK: []string{"T1574.002"},
		})
	}
	return out
}

func joinN(in []string, n int) string {
	if len(in) <= n {
		return strings.Join(in, ", ")
	}
	return strings.Join(in[:n], ", ") + ", … (" + itoa(len(in)-n) + " more)"
}

func pathNote(g *Graph, dll string) string {
	p := g.Paths[dll]
	switch len(p) {
	case 0:
		return ""
	case 1:
		return " at " + p[0]
	}
	return " in " + itoa(len(p)) + " places: " + joinN(p, 3)
}

// boundSummary renders an import's functions, saying so when the collection
// tier carried only some of them. "3 of 212 carried" and "binds 3" are very
// different facts about a dependency.
func boundSummary(im Import) string {
	switch {
	case len(im.Functions) == 0 && im.FunctionCount > 0:
		return itoa(im.FunctionCount) + " name(s), none carried at this collection tier"
	case im.FunctionCount > len(im.Functions):
		return joinN(im.Functions, 8) + "  (" + itoa(len(im.Functions)) + " of " +
			itoa(im.FunctionCount) + " carried at this collection tier)"
	}
	return joinN(im.Functions, 8)
}
