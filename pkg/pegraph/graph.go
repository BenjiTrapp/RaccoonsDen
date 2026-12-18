package pegraph

import (
	"sort"
	"strings"
)

// The dependency graph over a set of parsed binaries, and the queries over it.
//
// WHAT A PE IMPORT GRAPH IS AND IS NOT, because every query below inherits the
// distinction. An import directory says "the loader must bind these names
// before my entry point runs". It does NOT say the code is ever called, it does
// not include anything loaded later with LoadLibrary, and a name imported from
// one DLL may execute in another because of export forwarding (ntdll forwards
// hundreds). So this is a BINDING graph. Treating it as a call graph
// over-claims, and treating it as a complete dependency list under-claims:
// runtime loads are invisible here and they are where plenty of the interesting
// behaviour lives.

// Graph is a set of binaries and the import relations between them.
type Graph struct {
	// Binaries by lower-cased file name. One entry per NAME, because that is
	// how an import directory refers to a dependency — two copies of the same
	// DLL in different directories are the same node here, and the Paths field
	// records that there was more than one.
	Binaries map[string]*Binary `json:"binaries"`
	// Paths records every location a name was found at, so "this DLL exists
	// twice" is visible rather than collapsed.
	Paths map[string][]string `json:"paths,omitempty"`

	// Missing are DLL names that something imports but which are not in the
	// collection. Kept as first-class data: for a System32 sweep a missing
	// name is usually an API set or a DLL from another directory, while for a
	// single application's folder it is the loader search order being exercised
	// — and that is where sideloading lives.
	Missing map[string][]string `json:"missing,omitempty"`

	// Source says where the binaries came from, because every query's meaning
	// depends on it: a target sweep, an operator's folder, or builds fetched
	// per-hash from Microsoft.
	Source string `json:"source,omitempty"`
	// Notes are honest caveats about THIS collection.
	Notes []string `json:"notes,omitempty"`
}

// NewGraph builds a graph from parsed binaries.
func NewGraph(bins []*Binary, source string) *Graph {
	g := &Graph{
		Binaries: make(map[string]*Binary, len(bins)),
		Paths:    map[string][]string{},
		Missing:  map[string][]string{},
		Source:   source,
	}
	for _, b := range bins {
		if b == nil || b.Name == "" {
			continue
		}
		name := strings.ToLower(b.Name)
		if b.Path != "" {
			g.Paths[name] = append(g.Paths[name], b.Path)
		}
		if ex, ok := g.Binaries[name]; ok {
			// Same name, second file. Keep the one with more exports — for a
			// dependency graph the richer image is the more useful node — and
			// record that there were two, because a duplicated DLL name on a
			// host is itself worth seeing.
			if b.Exported() > ex.Exported() {
				g.Binaries[name] = b
			}
			continue
		}
		g.Binaries[name] = b
	}

	for name, b := range g.Binaries {
		for _, im := range allImports(b) {
			if _, ok := g.Binaries[im.DLL]; !ok {
				g.Missing[im.DLL] = append(g.Missing[im.DLL], name)
			}
		}
	}
	for k := range g.Missing {
		sort.Strings(g.Missing[k])
	}
	for k := range g.Paths {
		sort.Strings(g.Paths[k])
	}
	return g
}

// allImports returns static and delay imports together, with delay entries
// marked. Both bind by NAME through the loader search order, which is what
// matters for every query here — but a delay import binds at first call, long
// after the loader has finished, so the two are distinguished where it counts.
func allImports(b *Binary) []Import {
	out := make([]Import, 0, len(b.Imports)+len(b.DelayImports))
	out = append(out, b.Imports...)
	out = append(out, b.DelayImports...)
	return out
}

func isDelayImport(b *Binary, dll string) bool {
	for _, d := range b.DelayImports {
		if d.DLL == dll {
			return true
		}
	}
	return false
}

// ─────────────────────────────────────────────────────────────────────────────
//  Loader facts that decide whether a dependency is replaceable at all
// ─────────────────────────────────────────────────────────────────────────────

// knownDLLs are the names Windows resolves through the KnownDLLs section
// object, which is populated from System32 at boot. A binary importing one of
// these CANNOT be redirected by dropping a file next to it: the loader maps the
// already-open section and never searches the application directory.
//
// This list is the single most important fact in this file. Without it a
// "sideload candidate" query returns every binary in Windows, because almost
// everything imports kernel32 — and a list of 4,000 candidates that are all
// wrong is worse than no query.
//
// Taken from the standard contents of
// HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs plus the
// dependencies the loader pulls in transitively. It varies slightly by Windows
// version, which is why the query reports it as an ASSUMPTION rather than a
// guarantee.
var knownDLLs = map[string]bool{
	"advapi32.dll": true, "clbcatq.dll": true, "combase.dll": true,
	"comdlg32.dll": true, "coml2.dll": true, "difxapi.dll": true,
	"gdi32.dll": true, "gdiplus.dll": true, "imagehlp.dll": true,
	"imm32.dll": true, "kernel32.dll": true, "kernelbase.dll": true,
	"msctf.dll": true, "msvcp_win.dll": true, "msvcrt.dll": true,
	"normaliz.dll": true, "nsi.dll": true, "ntdll.dll": true,
	"ole32.dll": true, "oleaut32.dll": true, "psapi.dll": true,
	"rpcrt4.dll": true, "sechost.dll": true, "setupapi.dll": true,
	"shcore.dll": true, "shell32.dll": true, "shlwapi.dll": true,
	"user32.dll": true, "wldap32.dll": true, "wow64.dll": true,
	"wow64base.dll": true, "wow64con.dll": true, "wow64cpu.dll": true,
	"wow64win.dll": true, "ws2_32.dll": true,
	"ucrtbase.dll": true, "bcryptprimitives.dll": true,
	"win32u.dll": true, "powrprof.dll": true, "profapi.dll": true,
	"cryptbase.dll": true, "cfgmgr32.dll": true, "windows.storage.dll": true,
	"rtworkq.dll": true, "sspicli.dll": true,
}

// IsKnownDLL reports whether a name is resolved through KnownDLLs, i.e. is NOT
// redirectable by a file dropped in the application directory.
func IsKnownDLL(name string) bool { return knownDLLs[strings.ToLower(name)] }

// IsAPISet reports whether a name is an API-set contract rather than a real
// file. These are resolved through the API set schema in the process's PEB —
// not by searching any directory — so they are not sideloadable either, and a
// query that treats them as missing files produces thousands of phantom hits.
// Measured on a real System32 DLL: all 11 of wldp.dll's imports were API sets.
func IsAPISet(name string) bool {
	n := strings.ToLower(name)
	return strings.HasPrefix(n, "api-ms-win-") || strings.HasPrefix(n, "ext-ms-win-")
}

// Redirectable reports whether an import of this name could be satisfied by a
// file placed next to the importing image — the precondition for every
// sideload. Everything else about a candidate is a refinement of this.
func Redirectable(name string) bool {
	return !IsKnownDLL(name) && !IsAPISet(name)
}

// ─────────────────────────────────────────────────────────────────────────────
//  Queries
// ─────────────────────────────────────────────────────────────────────────────

// Importers returns the binaries that import a given DLL name.
func (g *Graph) Importers(dll string) []string {
	dll = strings.ToLower(dll)
	var out []string
	for name, b := range g.Binaries {
		for _, im := range allImports(b) {
			if im.DLL == dll {
				out = append(out, name)
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

// DLLStat is one row of the "most imported" answer.
type DLLStat struct {
	DLL string `json:"dll"`
	// Importers is how many binaries in the collection import it.
	Importers int `json:"importers"`
	// Functions is how many DISTINCT names are imported from it across the
	// collection — a different question from the importer count, and often a
	// more interesting one: a DLL imported by 400 binaries for one function is
	// a narrower dependency than one imported by 40 for two hundred.
	Functions int `json:"functions"`
	// Present says whether the DLL itself is in the collection.
	Present bool `json:"present"`
	// Class is why it resolves the way it does: "knowndll", "apiset" or
	// "file". Carried on every row because it decides whether the dependency
	// is replaceable at all.
	Class string `json:"class"`
	// Exports is how many names it offers, when it is present.
	Exports int `json:"exports,omitempty"`
}

func classOf(dll string) string {
	switch {
	case IsAPISet(dll):
		return "apiset"
	case IsKnownDLL(dll):
		return "knowndll"
	}
	return "file"
}

// MostImportedDLLs ranks dependencies by how many binaries bind to them.
func (g *Graph) MostImportedDLLs() []DLLStat {
	type acc struct {
		importers int
		fns       map[string]bool
	}
	m := map[string]*acc{}
	for _, b := range g.Binaries {
		for _, im := range allImports(b) {
			a := m[im.DLL]
			if a == nil {
				a = &acc{fns: map[string]bool{}}
				m[im.DLL] = a
			}
			a.importers++
			for _, f := range im.Functions {
				a.fns[f] = true
			}
		}
	}
	out := make([]DLLStat, 0, len(m))
	for dll, a := range m {
		s := DLLStat{DLL: dll, Importers: a.importers, Functions: len(a.fns), Class: classOf(dll)}
		if b, ok := g.Binaries[dll]; ok {
			s.Present = true
			s.Exports = b.Exported()
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Importers != out[j].Importers {
			return out[i].Importers > out[j].Importers
		}
		return out[i].DLL < out[j].DLL
	})
	return out
}

// ExportStat is one row of the "most exports" answer.
type ExportStat struct {
	Name string `json:"name"`
	// Exports counts every export slot, named or ordinal-only.
	Exports int `json:"exports"`
	// Named and Forwarded break that down, because the mix is informative: a
	// DLL that is mostly forwarders is a façade over another one, and a DLL
	// with many ordinal-only exports is private or legacy.
	Named     int    `json:"named"`
	Nameless  int    `json:"nameless,omitempty"`
	Forwarded int    `json:"forwarded,omitempty"`
	Kind      string `json:"kind,omitempty"`
	Importers int    `json:"importers"`
}

// MostExports ranks binaries by how much API surface they offer.
func (g *Graph) MostExports() []ExportStat {
	importerCount := map[string]int{}
	for _, b := range g.Binaries {
		for _, im := range allImports(b) {
			importerCount[im.DLL]++
		}
	}
	out := make([]ExportStat, 0, len(g.Binaries))
	for name, b := range g.Binaries {
		s := ExportStat{
			Name: name, Exports: b.Exported(), Forwarded: len(b.ForwardedExports),
			Kind: b.Kind, Importers: importerCount[name],
		}
		for _, e := range b.Exports {
			if e.Nameless {
				s.Nameless++
			} else {
				s.Named++
			}
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Exports != out[j].Exports {
			return out[i].Exports > out[j].Exports
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// Chain is one executable and the dependencies reachable from it.
type Chain struct {
	Root string `json:"root"`
	// Direct is what its own import directory names.
	Direct []string `json:"direct,omitempty"`
	// Transitive is everything reachable, excluding Direct.
	Transitive []string `json:"transitive,omitempty"`
	// Unresolved are names on the path that are not in the collection, which
	// bounds how far the chain could be followed.
	Unresolved []string `json:"unresolved,omitempty"`
	// Depth is the longest resolved chain length from this root.
	Depth int `json:"depth"`
}

// ImportChains walks the dependency closure of every executable.
//
// The walk is breadth-first with a visited set, which also makes it immune to
// the cycles that genuinely exist in Windows (kernel32 ⇄ kernelbase and
// friends) — a naive recursive walk hangs on the first one.
func (g *Graph) ImportChains() []Chain {
	var out []Chain
	for name, b := range g.Binaries {
		if b.Kind == "dll" {
			continue
		}
		out = append(out, g.chainFrom(name))
	}
	sort.Slice(out, func(i, j int) bool {
		if len(out[i].Transitive) != len(out[j].Transitive) {
			return len(out[i].Transitive) > len(out[j].Transitive)
		}
		return out[i].Root < out[j].Root
	})
	return out
}

// ChainFor walks the closure of one named binary, EXE or DLL.
func (g *Graph) ChainFor(name string) Chain { return g.chainFrom(strings.ToLower(name)) }

func (g *Graph) chainFrom(root string) Chain {
	c := Chain{Root: root}
	b, ok := g.Binaries[root]
	if !ok {
		return c
	}
	direct := map[string]bool{}
	for _, im := range allImports(b) {
		direct[im.DLL] = true
		c.Direct = append(c.Direct, im.DLL)
	}
	sort.Strings(c.Direct)

	type qi struct {
		name  string
		depth int
	}
	seen := map[string]bool{root: true}
	unresolved := map[string]bool{}
	queue := make([]qi, 0, len(c.Direct))
	for _, d := range c.Direct {
		queue = append(queue, qi{d, 1})
	}
	var transitive []string
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if seen[cur.name] {
			continue
		}
		seen[cur.name] = true
		if cur.depth > c.Depth {
			c.Depth = cur.depth
		}
		if !direct[cur.name] {
			transitive = append(transitive, cur.name)
		}
		dep, ok := g.Binaries[cur.name]
		if !ok {
			unresolved[cur.name] = true
			continue
		}
		for _, im := range allImports(dep) {
			if !seen[im.DLL] {
				queue = append(queue, qi{im.DLL, cur.depth + 1})
			}
		}
	}
	sort.Strings(transitive)
	c.Transitive = transitive
	for u := range unresolved {
		c.Unresolved = append(c.Unresolved, u)
	}
	sort.Strings(c.Unresolved)
	return c
}

// SharedDependency is a DLL more than one binary binds to.
type SharedDependency struct {
	DLL       string   `json:"dll"`
	Class     string   `json:"class"`
	Importers []string `json:"importers"`
	Present   bool     `json:"present"`
}

// SharedDependencies lists the DLLs imported by more than `min` binaries.
func (g *Graph) SharedDependencies(min int) []SharedDependency {
	if min < 2 {
		min = 2
	}
	byDLL := map[string][]string{}
	for name, b := range g.Binaries {
		for _, im := range allImports(b) {
			byDLL[im.DLL] = append(byDLL[im.DLL], name)
		}
	}
	var out []SharedDependency
	for dll, imps := range byDLL {
		if len(imps) < min {
			continue
		}
		sort.Strings(imps)
		_, present := g.Binaries[dll]
		out = append(out, SharedDependency{
			DLL: dll, Class: classOf(dll), Importers: dedupStrings(imps), Present: present,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if len(out[i].Importers) != len(out[j].Importers) {
			return len(out[i].Importers) > len(out[j].Importers)
		}
		return out[i].DLL < out[j].DLL
	})
	return out
}

// Isolated is a binary nothing else in the collection imports.
type Isolated struct {
	Name string `json:"name"`
	Kind string `json:"kind,omitempty"`
	// Exports matters here: a DLL with exports that nobody imports is either
	// loaded at runtime (LoadLibrary, COM, a service host) or dead weight, and
	// the two are very different. An EXE being isolated is unremarkable — an
	// executable is not normally imported at all.
	Exports int `json:"exports"`
	// Why states which of those cases this is, so the row is a finding rather
	// than a row.
	Why string `json:"why"`
}

// IsolatedBinaries lists what nothing imports.
func (g *Graph) IsolatedBinaries() []Isolated {
	imported := map[string]bool{}
	for _, b := range g.Binaries {
		for _, im := range allImports(b) {
			imported[im.DLL] = true
		}
	}
	var out []Isolated
	for name, b := range g.Binaries {
		if imported[name] {
			continue
		}
		i := Isolated{Name: name, Kind: b.Kind, Exports: b.Exported()}
		switch {
		case b.Kind != "dll":
			i.Why = "an executable: nothing imports an EXE, so this is expected and not a finding"
		case b.Exported() == 0:
			i.Why = "a DLL with NO exports that nothing imports — a resource-only DLL, or one " +
				"loaded purely for its side effects (an AppInit/IFEO/shim target shape)"
		default:
			i.Why = "a DLL exporting " + itoa(b.Exported()) + " name(s) that nothing in this " +
				"collection imports: it is loaded at runtime (LoadLibrary, COM registration, a " +
				"service host, a plugin directory) rather than bound by the loader — and runtime " +
				"loads are exactly what an import graph cannot see"
		}
		out = append(out, i)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Exports != out[j].Exports {
			return out[i].Exports > out[j].Exports
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// Cycle is a circular import chain.
type Cycle struct {
	// Members is the cycle in order, with the first name repeated at the end so
	// the loop reads as a loop.
	Members []string `json:"members"`
	Length  int      `json:"length"`
	// Expected marks the cycles that are simply how Windows is built, so the
	// handful that are not stand out. kernel32 ⇄ kernelbase is not a finding.
	Expected bool `json:"expected,omitempty"`
}

// CircularDependencies finds cycles in the import graph.
//
// Iterative Tarjan rather than recursion: a System32 sweep is thousands of
// nodes with cycles everywhere, and a recursive implementation is both a stack
// risk and far harder to bound. Strongly connected components give every cycle
// group in one pass, which is what is actually wanted — the individual cycles
// inside a component are exponential and nobody can read them.
func (g *Graph) CircularDependencies() []Cycle {
	names := make([]string, 0, len(g.Binaries))
	for n := range g.Binaries {
		names = append(names, n)
	}
	sort.Strings(names)
	idx := make(map[string]int, len(names))
	for i, n := range names {
		idx[n] = i
	}
	adj := make([][]int, len(names))
	for i, n := range names {
		for _, im := range allImports(g.Binaries[n]) {
			if j, ok := idx[im.DLL]; ok && j != i {
				adj[i] = append(adj[i], j)
			}
		}
	}

	const unvisited = -1
	low := make([]int, len(names))
	num := make([]int, len(names))
	onStack := make([]bool, len(names))
	for i := range num {
		num[i] = unvisited
	}
	var stack []int
	counter := 0
	var comps [][]int

	type frame struct{ v, childIdx int }
	for s := range names {
		if num[s] != unvisited {
			continue
		}
		work := []frame{{s, 0}}
		num[s], low[s] = counter, counter
		counter++
		stack = append(stack, s)
		onStack[s] = true

		for len(work) > 0 {
			f := &work[len(work)-1]
			if f.childIdx < len(adj[f.v]) {
				w := adj[f.v][f.childIdx]
				f.childIdx++
				if num[w] == unvisited {
					num[w], low[w] = counter, counter
					counter++
					stack = append(stack, w)
					onStack[w] = true
					work = append(work, frame{w, 0})
				} else if onStack[w] && num[w] < low[f.v] {
					low[f.v] = num[w]
				}
				continue
			}
			v := f.v
			work = work[:len(work)-1]
			if len(work) > 0 {
				p := work[len(work)-1].v
				if low[v] < low[p] {
					low[p] = low[v]
				}
			}
			if low[v] == num[v] {
				var comp []int
				for {
					w := stack[len(stack)-1]
					stack = stack[:len(stack)-1]
					onStack[w] = false
					comp = append(comp, w)
					if w == v {
						break
					}
				}
				if len(comp) > 1 {
					comps = append(comps, comp)
				} else if len(comp) == 1 {
					// A self-loop is a cycle of one: a DLL importing itself,
					// which happens with forwarders and is worth reporting.
					for _, w := range adj[comp[0]] {
						if w == comp[0] {
							comps = append(comps, comp)
							break
						}
					}
				}
			}
		}
	}

	var out []Cycle
	for _, comp := range comps {
		members := make([]string, 0, len(comp)+1)
		for i := len(comp) - 1; i >= 0; i-- {
			members = append(members, names[comp[i]])
		}
		members = append(members, members[0])
		out = append(out, Cycle{
			Members: members, Length: len(comp), Expected: isExpectedCycle(members),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Length != out[j].Length {
			return out[i].Length > out[j].Length
		}
		return strings.Join(out[i].Members, ",") < strings.Join(out[j].Members, ",")
	})
	return out
}

// expectedCycleMembers are the names whose mutual dependency is simply how
// Windows is built. A cycle made only of these is not a finding, and saying so
// is what keeps the handful that ARE interesting visible.
var expectedCycleMembers = map[string]bool{
	"ntdll.dll": true, "kernel32.dll": true, "kernelbase.dll": true,
	"advapi32.dll": true, "sechost.dll": true, "rpcrt4.dll": true,
	"msvcrt.dll": true, "ucrtbase.dll": true, "combase.dll": true,
	"ole32.dll": true, "oleaut32.dll": true, "user32.dll": true,
	"gdi32.dll": true, "win32u.dll": true, "shlwapi.dll": true,
	"shcore.dll": true, "cryptbase.dll": true, "bcryptprimitives.dll": true,
}

func isExpectedCycle(members []string) bool {
	for _, m := range members {
		if !expectedCycleMembers[m] {
			return false
		}
	}
	return true
}

// Overview is the "all binaries" answer plus the numbers that frame every other
// query, so a reader knows what the collection is before trusting a ranking.
type Overview struct {
	Source     string `json:"source,omitempty"`
	Binaries   int    `json:"binaries"`
	EXEs       int    `json:"exes"`
	DLLs       int    `json:"dlls"`
	Drivers    int    `json:"drivers"`
	Edges      int    `json:"edges"`
	MissingDLL int    `json:"missing_dlls"`
	// MissingAPISets and MissingKnownDLLs split that figure, because for a
	// System32 sweep almost every "missing" name is an API set and reporting
	// one number invites the wrong conclusion.
	MissingAPISets   int      `json:"missing_api_sets"`
	MissingKnownDLLs int      `json:"missing_known_dlls"`
	MissingFiles     int      `json:"missing_files"`
	Duplicated       []string `json:"duplicated_names,omitempty"`
	Unparsed         int      `json:"unparsed,omitempty"`
	Notes            []string `json:"notes,omitempty"`
}

// Overview summarises the collection.
func (g *Graph) Overview() Overview {
	o := Overview{Source: g.Source, Binaries: len(g.Binaries), Notes: g.Notes}
	for name, b := range g.Binaries {
		switch b.Kind {
		case "dll":
			o.DLLs++
		case "sys":
			o.Drivers++
		default:
			o.EXEs++
		}
		o.Edges += len(allImports(b))
		if len(g.Paths[name]) > 1 {
			o.Duplicated = append(o.Duplicated, name+" ("+itoa(len(g.Paths[name]))+" copies)")
		}
		if len(b.ParseNotes) > 0 {
			o.Unparsed++
		}
	}
	for dll := range g.Missing {
		o.MissingDLL++
		switch {
		case IsAPISet(dll):
			o.MissingAPISets++
		case IsKnownDLL(dll):
			o.MissingKnownDLLs++
		default:
			o.MissingFiles++
		}
	}
	sort.Strings(o.Duplicated)
	return o
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	neg := i < 0
	if neg {
		i = -i
	}
	var b [12]byte
	p := len(b)
	for i > 0 {
		p--
		b[p] = byte('0' + i%10)
		i /= 10
	}
	if neg {
		p--
		b[p] = '-'
	}
	return string(b[p:])
}

// KnownDLLNames returns the assumed KnownDLLs set, so a caller that can read
// the REAL hive on a host (pkg/dllhunt does) can report the delta rather than
// silently inheriting this assumption. Sorted, lower-cased.
func KnownDLLNames() []string {
	out := make([]string, 0, len(knownDLLs))
	for n := range knownDLLs {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}
