package teamsc2

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
)

// ErrTeamsNotFound is returned when no Teams log files can be located. The
// caller (rascal) treats this as "silently disable the reader" — no crash, no
// log noise: a host without Teams simply has no Teams command channel.
var ErrTeamsNotFound = errors.New("teamsc2: no Teams log files found")

// winLogGlobs are the candidate glob patterns for Teams message logs on
// Windows. They cover both New Teams (2.x, MSIX/Electron) and Classic Teams
// (1.x). %VAR% placeholders are expanded at resolve time. These are the
// receive-side cache files that hold the full inbound message HTML — including
// the invisible command span.
var winLogGlobs = []string{
	// New Teams (Teams 2.x)
	`%LOCALAPPDATA%\Packages\MSTeams_8wekyb3d8bbwe\LocalCache\Microsoft\MSTeams\Logs\MSTeams_*.log`,
	`%APPDATA%\Microsoft\Teams\logs\MSTeams_*.log`,
	// Classic Teams (Teams 1.x, legacy)
	`%APPDATA%\Microsoft\Teams\IndexedDB\https_teams.microsoft.com_0.indexeddb.leveldb\*.log`,
}

// darwinLogGlobs cover Teams on macOS (mac-7). Classic Teams (1.x) mirrors the
// Windows %APPDATA%\Microsoft\Teams layout under ~/Library/Application Support
// and is well-established. New Teams (2.x) on macOS stores under a Group
// Container (UBF8T346G9.com.microsoft.teams2); the exact cached-HTML log
// filename inside that container is NOT verified against a live New-Teams-macOS
// host, so those two entries are best-effort broad globs and a documented
// rest-gap — if the real layout differs they simply match nothing (fail-quiet),
// never a false "channel enabled". %HOME% is expanded via os.Getenv like any
// other placeholder.
var darwinLogGlobs = []string{
	// Classic Teams (1.x) — direct analogue of the Windows %APPDATA% paths.
	`%HOME%/Library/Application Support/Microsoft/Teams/logs/MSTeams_*.log`,
	`%HOME%/Library/Application Support/Microsoft/Teams/IndexedDB/https_teams.microsoft.com_0.indexeddb.leveldb/*.log`,
	// New Teams (2.x) — Group Container (best-effort; exact filename is a rest-gap).
	`%HOME%/Library/Group Containers/UBF8T346G9.com.microsoft.teams2/*/Microsoft/MSTeams/Logs/MSTeams_*.log`,
	`%HOME%/Library/Group Containers/UBF8T346G9.com.microsoft.teams2/*/IndexedDB/https_teams.microsoft.com_0.indexeddb.leveldb/*.log`,
}

// linuxLogGlobs cover the (deprecated) official Linux client and the community
// teams-for-linux Electron app. Microsoft dropped the native Linux client, so
// this is best-effort and a documented rest-gap; on a host without either it
// fails quiet.
var linuxLogGlobs = []string{
	`%HOME%/.config/Microsoft/Microsoft Teams/IndexedDB/https_teams.microsoft.com_0.indexeddb.leveldb/*.log`,
	`%HOME%/.config/teams-for-linux/IndexedDB/*.indexeddb.leveldb/*.log`,
}

// platformLogGlobs selects the candidate glob set for the current OS. mac-7
// promoted the reader from Windows-only to cross-platform; the reader code
// itself was always portable — only the path set was Windows-specific.
func platformLogGlobs() []string {
	switch runtime.GOOS {
	case "windows":
		return winLogGlobs
	case "darwin":
		return darwinLogGlobs
	default:
		return linuxLogGlobs
	}
}

// envRef matches a %VAR% environment placeholder. The %VAR% syntax is not
// truly Windows-specific here — it is just a portable placeholder token that
// resolveLogPathsFrom expands via getenv, so the same mechanism serves the
// POSIX %HOME% globs above.
var envRef = regexp.MustCompile(`%([A-Za-z_][A-Za-z0-9_]*)%`)

// expandEnv expands %VAR% placeholders using the given lookup (os.Getenv in
// production). An unset variable yields an empty expansion, which makes the
// resulting glob match nothing — the desired fail-quiet behaviour.
func expandEnv(pattern string, getenv func(string) string) string {
	return envRef.ReplaceAllStringFunc(pattern, func(m string) string {
		name := m[1 : len(m)-1]
		return getenv(name)
	})
}

// resolveLogPaths returns the concrete Teams log files present on this host.
// It expands the current platform's globs against the real environment and
// globs the filesystem. Returns ErrTeamsNotFound if nothing matches (Teams not
// installed or no messages cached yet).
func resolveLogPaths() ([]string, error) {
	return resolveLogPathsFrom(platformLogGlobs(), os.Getenv)
}

// resolveLogPathsFrom is the testable core: it expands each pattern with the
// supplied getenv and globs it, returning the sorted, de-duplicated set of
// existing files. A pattern that expands to a bare/empty path is skipped.
func resolveLogPathsFrom(patterns []string, getenv func(string) string) ([]string, error) {
	seen := make(map[string]struct{})
	var out []string
	for _, p := range patterns {
		expanded := expandEnv(p, getenv)
		if expanded == "" || envRef.MatchString(expanded) {
			// Still contains an unexpanded %VAR% (variable unset) — skip.
			continue
		}
		matches, err := filepath.Glob(expanded)
		if err != nil {
			// Malformed pattern — skip it rather than failing the whole set.
			continue
		}
		for _, m := range matches {
			if _, dup := seen[m]; dup {
				continue
			}
			seen[m] = struct{}{}
			out = append(out, m)
		}
	}
	if len(out) == 0 {
		return nil, ErrTeamsNotFound
	}
	sort.Strings(out)
	return out, nil
}
