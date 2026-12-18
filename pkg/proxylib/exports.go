package proxylib

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"internal/sync-mesh/pkg/pegraph"
)

// WantedExport is one export a built library must satisfy. ExportsToSatisfy
// returns this instead of []string or []pegraph.Export: a plain string
// would throw away the ordinal and the Nameless flag an ordinal-only
// export carries — ModeForward reads it straight off pegraph.Export, and
// ModeStub recovers it from pegraph's own "#<ordinal>" rendering of an
// ordinal-only import — and returning pegraph.Export directly would put a
// PE type in a signature the darwin path also calls.
type WantedExport struct {
	Name     string
	Ordinal  uint16
	Nameless bool
}

// ExportsToSatisfy derives what a proxy library must export, for whichever
// mode req asks for. It is the "derive" half only: req.Exports, the
// operator's own override, is never consulted here — see Request.Exports.
func ExportsToSatisfy(req Request) ([]WantedExport, error) {
	switch req.Mode {
	case ModeForward:
		return exportsFromGenuine(req.Genuine)
	case ModeStub:
		return exportsFromHostImports(req.HostBinary, req.ProxyName)
	default:
		return nil, fmt.Errorf("proxylib: unknown mode %q", req.Mode)
	}
}

// exportsFromGenuine reads every export the genuine library offers: in
// ModeForward every one of them becomes a forwarder, so all of them are
// wanted. Zero exports is a named failure rather than an empty result,
// because it is the exact shape the rejected #pragma-comment route
// produces silently (see docs/superpowers/specs/2026-11-05-proxy-library-
// persistence-design.md §5.1) — a proxy with nothing to forward is not a
// proxy, and that must be caught here rather than discovered after a
// compile exits zero.
//
// pegraph.Parse does NOT error on a corrupt export directory — it notes
// the failure in bin.ParseNotes and leaves bin.Exports empty, so an empty
// list alone cannot tell "genuinely has no exports" apart from "the
// directory could not be read." Both would otherwise collapse into the
// same confident "exports nothing" claim, which sends the operator
// looking at the wrong thing — so ParseNotes is checked first.
func exportsFromGenuine(genuine string) ([]WantedExport, error) {
	bin, err := pegraph.Parse(genuine)
	if err != nil {
		return nil, fmt.Errorf("proxylib: reading exports from the genuine library %q: %w", genuine, err)
	}
	if len(bin.Exports) == 0 {
		if detail, unreadable := parseNoteFor(bin.ParseNotes, "export table: "); unreadable {
			return nil, fmt.Errorf("proxylib: could not read %q's export table: %s", genuine, detail)
		}
		return nil, fmt.Errorf("proxylib: %q exports nothing — ModeForward has no forwarder to "+
			"write for it", genuine)
	}
	out := make([]WantedExport, len(bin.Exports))
	for i, e := range bin.Exports {
		out[i] = WantedExport{Name: e.Name, Ordinal: e.Ordinal, Nameless: e.Nameless}
	}
	return out, nil
}

// exportsFromHostImports reads the host binary's own import table — static
// imports and delay imports both, UNIONED rather than one falling back to
// the other, because /DELAYLOAD is per-DLL: a host can link two libraries
// that both pull in the same DLL, one of them statically and the other
// delay-loaded, and each then asks for a different subset of its
// functions. Treating DelayImports as a fallback that is only consulted
// when the static table has no entry for proxyName would silently drop
// every delay-imported name in that case — a stub missing an export the
// host resolves at first call, which is this feature's stated anti-goal.
//
// A host that does not import proxyName at all has nothing for ModeStub to
// satisfy, which is a different failure from ModeForward's "exports
// nothing" and must read as one — and, per the same ParseNotes reasoning
// as exportsFromGenuine, a different failure again from "the import table
// could not be read."
func exportsFromHostImports(hostBinary, proxyName string) ([]WantedExport, error) {
	bin, err := pegraph.Parse(hostBinary)
	if err != nil {
		return nil, fmt.Errorf("proxylib: reading the host binary's import table %q: %w", hostBinary, err)
	}
	functions, found := unionImportFunctions(bin.Imports, bin.DelayImports, proxyName)
	if !found {
		if detail, unreadable := parseNoteFor(bin.ParseNotes, "import table: "); unreadable {
			return nil, fmt.Errorf("proxylib: could not read %q's import table: %s", hostBinary, detail)
		}
		if detail, unreadable := parseNoteFor(bin.ParseNotes, "delay-import table: "); unreadable {
			return nil, fmt.Errorf("proxylib: could not read %q's delay-import table: %s", hostBinary, detail)
		}
		return nil, fmt.Errorf("proxylib: %q does not import %q at all — ModeStub has nothing to "+
			"satisfy for a name the host never asks for", hostBinary, proxyName)
	}
	out := make([]WantedExport, 0, len(functions))
	for _, name := range functions {
		out = append(out, wantedExportFromImportName(name))
	}
	return out, nil
}

// unionImportFunctions merges the Functions of every entry named dll
// across both import tables, case-insensitively, deduping by name. found
// is true the moment any entry matches — even one with zero Functions —
// because "this DLL is imported but asks nothing of it" and "this DLL is
// not imported at all" are different facts, however little either one
// hands back.
func unionImportFunctions(imports, delayImports []pegraph.Import, dll string) ([]string, bool) {
	var found bool
	seen := map[string]bool{}
	var out []string
	collect := func(list []pegraph.Import) {
		for _, imp := range list {
			if !strings.EqualFold(imp.DLL, dll) {
				continue
			}
			found = true
			for _, fn := range imp.Functions {
				if seen[fn] {
					continue
				}
				seen[fn] = true
				out = append(out, fn)
			}
		}
	}
	collect(imports)
	collect(delayImports)
	sort.Strings(out)
	return out, found
}

// parseNoteFor returns the detail pegraph recorded for one table kind
// ("export table: ", "import table: ", "delay-import table: "), if any —
// the difference between "pegraph read this and found nothing" and
// "pegraph could not read this at all," which an empty list alone cannot
// distinguish (pkg/pegraph/pe.go's own parseExports doc comment makes the
// same point: "unreadable" and "none" are different facts).
func parseNoteFor(notes []string, prefix string) (detail string, ok bool) {
	for _, n := range notes {
		if strings.HasPrefix(n, prefix) {
			return strings.TrimPrefix(n, prefix), true
		}
	}
	return "", false
}

// wantedExportFromImportName undoes pegraph's "#<ordinal>" rendering of an
// ordinal-only import, so the ordinal reaches the .def writer rather than
// the literal string "#5".
func wantedExportFromImportName(name string) WantedExport {
	if rest, ok := strings.CutPrefix(name, "#"); ok {
		if ord, err := strconv.ParseUint(rest, 10, 16); err == nil {
			return WantedExport{Ordinal: uint16(ord), Nameless: true}
		}
	}
	return WantedExport{Name: name}
}
