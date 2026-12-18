package dllhunt

// The HijackLibs correlation set: ~618 publicly documented hijackable DLLs.
//
// WHAT A MATCH MEANS AND WHAT IT DOES NOT. A match says "somebody has written
// this one up before", which raises confidence and gives the finding a citation
// an operator can put in a report. A NON-match means nothing at all — the
// dataset covers what has been published, and the interesting side-load in an
// engagement is usually in software nobody has published about. So a match
// RAISES severity and never lowers it, and the absence of one is never reported
// as evidence of safety.
//
// WHY IT IS EMBEDDED AND COMPRESSED. Embedded because a hunt that needs a
// download is a hunt that fails on an isolated host, and because fetching it at
// runtime would be an attributable request from the target. Compressed because
// 618 DLL names and 747 executable names in cleartext would be exactly the kind
// of static string surface `scripts/check-profiles.sh` has a tripwire for — a
// gzip blob has no readable strings. It costs 15 KB in the binary and decodes
// lazily, once, on the first lookup.
//
// LICENCE. The dataset is the HijackLibs project (https://hijacklibs.net,
// github.com/wietze/HijackLibs), © Wietze Beukema and contributors, licensed
// GPL-3.0 — the same licence as this repository, which is what makes shipping a
// snapshot clean rather than a question. It is a SNAPSHOT: regenerate it with
// `go run ./cmd/hijacklibsgen` (see that file's header) rather than editing the
// .tsv.gz by hand, and the refresh needs no code change.

import (
	"bufio"
	"bytes"
	"compress/gzip"
	_ "embed"
	"io"
	"strings"
	"sync"
)

//go:embed hijacklibs.tsv.gz
var hijackLibsGz []byte

// HLEntry is one documented hijackable DLL.
type HLEntry struct {
	// DLL is the library name, lower-cased.
	DLL string `json:"dll"`
	// Types are the hijack classes documented for it: "sideload",
	// "search-order", "phantom", "env-var".
	Types []string `json:"types"`
	// Vendor is whose software ships it. Useful because it tells the operator
	// whether the finding is third-party software or a Microsoft component.
	Vendor string `json:"vendor,omitempty"`
	// Executables are the base names of the binaries documented as loading it.
	Executables []string `json:"executables,omitempty"`
	// URL is the HijackLibs entry page, for the report citation.
	URL string `json:"url,omitempty"`
}

var (
	hlOnce  sync.Once
	hlByDLL map[string]*HLEntry
	// hlByEXE maps an executable base name to every entry that documents it.
	// A host binary that appears here is interesting even before its imports
	// are parsed.
	hlByEXE map[string][]*HLEntry
	hlErr   error
)

var hlTypeNames = map[byte]string{
	's': "sideload",
	'o': "search-order",
	'p': "phantom",
	'e': "env-var",
}

func hlLoad() {
	hlByDLL = make(map[string]*HLEntry, 700)
	hlByEXE = make(map[string][]*HLEntry, 800)

	zr, err := gzip.NewReader(bytes.NewReader(hijackLibsGz))
	if err != nil {
		hlErr = err
		return
	}
	defer zr.Close()
	raw, err := io.ReadAll(zr)
	if err != nil {
		hlErr = err
		return
	}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64*1024), 256*1024)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) < 5 {
			continue
		}
		e := &HLEntry{DLL: f[0], Vendor: f[2]}
		for i := 0; i < len(f[1]); i++ {
			if n, ok := hlTypeNames[f[1][i]]; ok {
				e.Types = append(e.Types, n)
			}
		}
		if f[3] != "" {
			e.Executables = strings.Split(f[3], ",")
		}
		if f[4] != "" {
			e.URL = "https://hijacklibs.net/entries/" + f[4]
		}
		hlByDLL[e.DLL] = e
		for _, x := range e.Executables {
			hlByEXE[x] = append(hlByEXE[x], e)
		}
	}
	hlErr = sc.Err()
}

// HijackLibsLookup returns the documented entry for a DLL name, if there is
// one. The name is matched on its base name, lower-cased, because an import
// directory writes whatever the linker put there.
func HijackLibsLookup(dll string) (*HLEntry, bool) {
	hlOnce.Do(hlLoad)
	e, ok := hlByDLL[baseLower(dll)]
	return e, ok
}

// HijackLibsForExecutable returns the entries that document a given executable
// base name as a vulnerable host.
func HijackLibsForExecutable(exe string) []*HLEntry {
	hlOnce.Do(hlLoad)
	return hlByEXE[baseLower(exe)]
}

// HijackLibsCount reports how many entries the embedded snapshot holds, so the
// report can state the size of the set it correlated against rather than
// implying the set is complete.
func HijackLibsCount() int {
	hlOnce.Do(hlLoad)
	return len(hlByDLL)
}

// HijackLibsErr reports a failure to decode the embedded snapshot. Correlation
// is then skipped and the report says so — a broken dataset must degrade to
// "not correlated", never to "no matches".
func HijackLibsErr() error {
	hlOnce.Do(hlLoad)
	return hlErr
}

func baseLower(p string) string {
	p = strings.ToLower(strings.TrimSpace(p))
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		p = p[i+1:]
	}
	return p
}
