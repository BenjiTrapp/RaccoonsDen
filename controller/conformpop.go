package main

// Population-distance axis for the Evasion Builder's Detection Challenge
// scorecard. See docs/OBFUSCATION_PIPELINE_BLUEPRINT.md §3 for the design: a
// built-in score alone cannot distinguish "ordinary binary that happens to
// trip a heuristic" from "stands out from everything else on this system",
// which is exactly the question pkg/conform exists to answer. This file is
// the controller-side wiring: pkg/conform itself consults no model and
// persists nothing — it measures distance from a population the OPERATOR's
// own host supplies, never a corpus this tree ships.
//
// WHY A HOST-NATIVE DEFAULT, AND WHY IT IS HONEST ABOUT ITS LIMIT. A PE
// population needs real Windows binaries; an ELF population needs real Linux
// binaries; a Mach-O population needs real macOS binaries — the format must
// match, or a section count means a different thing in a different
// container (pkg/conform's own Population.Compare refuses a mismatched
// format rather than guess). The controller usually builds a WINDOWS rascal
// from a macOS or Linux host, so the common case has NO local PE population
// at all, and this reports that plainly rather than silently omitting the
// axis or comparing against the wrong container. $RD_CONFORM_POPULATION
// (comma-separated directories) overrides the host-native default for an
// operator who has mounted or copied a reference set for the TARGET
// platform — the documented rest-gap in
// docs/OBFUSCATION_PIPELINE_BLUEPRINT.md §6.

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"

	"internal/sync-mesh/pkg/conform"
	"internal/sync-mesh/pkg/mutate"
)

// conformAxis is the population-distance axis of one scorecard point. Exactly
// one of (Unavailable) or (PopulationSource set) is populated: an axis that
// cannot be measured says so instead of reporting zero findings, which would
// read as "matches everything" rather than "was not measured".
type conformAxis struct {
	PopulationSource string   `json:"populationSource,omitempty"`
	PopulationSize   int      `json:"populationSize,omitempty"`
	AloneCount       int      `json:"aloneCount,omitempty"`
	Alone            []string `json:"alone,omitempty"` // feature names NO population member shares
	Unavailable      string   `json:"unavailable,omitempty"`
}

var (
	conformPopMu    sync.Mutex
	conformPopCache = map[mutate.Format]*conform.Population{}
	conformPopErr   = map[mutate.Format]string{}
)

// nativePopulationDirs are the directories this CONTROLLER's own OS keeps its
// ordinary binaries in — the same shape pkg/conform's own package doc and
// cmd/conform's examples use (/bin, /usr/bin, /usr/sbin). They produce a
// population whose format matches whatever the controller's native OS links:
// ELF on Linux, Mach-O on macOS. They say nothing about Windows, which is why
// this is a DEFAULT and not the only path (see $RD_CONFORM_POPULATION above).
func nativePopulationDirs() (dirs []string, format mutate.Format) {
	switch runtime.GOOS {
	case "linux":
		return []string{"/bin", "/usr/bin", "/usr/sbin"}, mutate.FormatELF
	case "darwin":
		return []string{"/bin", "/usr/bin", "/usr/sbin"}, mutate.FormatMachO
	case "windows":
		return []string{`C:\Windows\System32`}, mutate.FormatPE
	default:
		return nil, mutate.FormatUnsupported
	}
}

// operatorPopulationDirs reads $RD_CONFORM_POPULATION, comma-separated. When
// set, it is used for EVERY format the operator asks about — the operator is
// asserting these directories hold reference binaries for whichever target
// they are building, which only makes sense if they pointed it at the right
// platform's binaries themselves.
func operatorPopulationDirs() []string {
	v := strings.TrimSpace(os.Getenv("RD_CONFORM_POPULATION"))
	if v == "" {
		return nil
	}
	var out []string
	for _, d := range strings.Split(v, ",") {
		if d = strings.TrimSpace(d); d != "" {
			out = append(out, d)
		}
	}
	return out
}

// conformPopulationFor returns a cached Population for format, building it on
// first use (one filesystem walk + one parse pass per binary, capped — a
// build's scorecard must not hang the controller on a directory with
// thousands of entries). The population is built ONCE per controller process
// lifetime per format: it answers "what is ordinary on this host", which does
// not change build to build.
func conformPopulationFor(format mutate.Format) (*conform.Population, string) {
	conformPopMu.Lock()
	defer conformPopMu.Unlock()
	if p, ok := conformPopCache[format]; ok {
		return p, ""
	}
	if reason, ok := conformPopErr[format]; ok {
		return nil, reason
	}

	dirs := operatorPopulationDirs()
	source := "$RD_CONFORM_POPULATION"
	if len(dirs) == 0 {
		var nativeFormat mutate.Format
		dirs, nativeFormat = nativePopulationDirs()
		source = strings.Join(dirs, ",")
		if nativeFormat != format {
			reason := "no local " + string(format) + " population on this " + runtime.GOOS +
				" host (it natively produces " + string(nativeFormat) + " binaries); " +
				"set $RD_CONFORM_POPULATION to a directory of real " + string(format) + " binaries"
			conformPopErr[format] = reason
			return nil, reason
		}
	}
	if len(dirs) == 0 {
		reason := "no population directories configured for " + runtime.GOOS
		conformPopErr[format] = reason
		return nil, reason
	}

	const walkLimit = 3000 // generous; /usr/bin + /bin + /usr/sbin is a few thousand on a typical system
	var paths []string
	for _, root := range dirs {
		filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
			if err != nil || fi == nil || fi.IsDir() || len(paths) >= walkLimit {
				return nil
			}
			if fi.Mode()&0o111 == 0 { // not executable; cheap pre-filter before the real parse
				return nil
			}
			paths = append(paths, p)
			return nil
		})
	}
	if len(paths) == 0 {
		reason := "no readable executables found under " + source
		conformPopErr[format] = reason
		return nil, reason
	}
	pop, err := conform.BuildPopulation(source, paths)
	if err != nil {
		reason := "building population from " + source + ": " + err.Error()
		conformPopErr[format] = reason
		return nil, reason
	}
	if pop.Format != format || pop.N == 0 {
		reason := source + " produced " + string(pop.Format) + " (" + strconv.Itoa(pop.N) +
			" usable), not " + string(format)
		conformPopErr[format] = reason
		return nil, reason
	}
	conformPopCache[format] = pop
	return pop, ""
}

// computeConformAxis extracts data's structural features and compares them
// against the matching population, if one is available. It never errors to
// the caller: an unsupported container, an extraction failure, or a missing
// population all become a stated Unavailable reason, because a scorecard axis
// that silently disappears reads as "nothing to report" rather than "this
// could not be measured".
func computeConformAxis(data []byte) conformAxis {
	fs, format, err := conform.Extract(data)
	if err != nil {
		return conformAxis{Unavailable: "feature extraction failed: " + err.Error()}
	}
	pop, reason := conformPopulationFor(format)
	if pop == nil {
		return conformAxis{Unavailable: reason}
	}
	deltas := pop.Compare(fs)
	axis := conformAxis{PopulationSource: pop.Source, PopulationSize: pop.N}
	for _, d := range deltas {
		if d.Alone {
			axis.AloneCount++
			axis.Alone = append(axis.Alone, d.Name)
		}
	}
	return axis
}
