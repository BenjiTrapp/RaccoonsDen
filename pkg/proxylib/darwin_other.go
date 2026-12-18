//go:build !darwin

package proxylib

// ErrDarwinConsoleRequired is declared in proxylib.go rather than here,
// even though only this file's BuildDarwin ever returns it. The reason is
// a build-tag mechanic, not a style choice: darwin_refusal_test.go carries
// no build tag — it must run on every platform, darwin included — so on a
// darwin build THIS file (//go:build !darwin) is excluded and anything
// declared only here would leave that test unable to compile at all on
// the one platform it is also required to run on (where it skips at
// runtime, but still needs the symbol to exist at compile time).

// BuildDarwin on a non-darwin console refuses outright, before touching
// outDir or the filesystem at all, so there is never a partially built
// artefact to clean up — the refusal happens before anything is created,
// not discovered after.
func BuildDarwin(req Request, outDir string) (Built, error) {
	return Built{}, ErrDarwinConsoleRequired
}
