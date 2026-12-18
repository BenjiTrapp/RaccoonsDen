package capmod_test

// pkg/capset's doc comment says the rascal must never import it: its
// descriptive capability-group strings would ship inside the agent binary to
// every target host, where a defender can read them. That rule was held on a
// comment. pkg/capmod/plan makes it easy to break by accident — it sits next to
// pkg/capmod (which the agent legitimately uses) and imports pkg/capset — so
// both are guarded here.
//
// This asks the toolchain instead, in the shape of pkg/browserhook's guard.

import (
	"fmt"
	"sort"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/importguard"
)

// buildHostOnly are packages that must never end up in the rascal's dependency
// graph, each with the reason, so a future failure explains itself.
var buildHostOnly = map[string]string{
	"internal/sync-mesh/pkg/capset":      "descriptive capability-group strings — linking it ships operator-readable capability descriptions inside the agent to every target host",
	"internal/sync-mesh/pkg/capmod/plan": "build-host manifest and baking logic; it imports pkg/capset, so an agent that linked it breaks the same rule one hop further out — pkg/capmod is the implant-safe package next to it",
}

func TestRascalDoesNotImportBuildHostOnlyPackages(t *testing.T) {
	deps := importguard.Deps(t, "../../rascal/")

	// Exact match on the deps set, not a substring search: a substring would
	// also trip on a sibling package that merely shares the prefix.
	for pkg, why := range buildHostOnly {
		if deps[pkg] {
			t.Errorf("the rascal imports %s\n  it is build-host-only because: %s\n"+
				"  this puts it on every target host — keep it out of the agent's import graph", pkg, why)
		}
	}

	// Sanity: the guard has to be able to see a package that IS imported, or a
	// wrong query would make this test vacuously green.
	if !deps["internal/sync-mesh/pkg/command"] {
		t.Error("pkg/command is not in the rascal's dependency graph — the query is not resolving what it should")
	}
}

// R22. The guard above keeps build-host packages out of the AGENT. This one
// keeps the mesh stack out of every MODULE.
//
// A module imports pkg/capmod for Task, Result, the frame codec and CallHost.
// The point of the capability-module plane is that a plugin carries its own
// heavy dependency and nothing else. When delivery put libp2p and pkg/node into
// pkg/capmod, a trivial stand-in module went from 140 to 599 transitive
// packages — as large as the agent it was carved out of, so the size win would
// have vanished at the module boundary. The delivery client therefore lives in
// the leaf pkg/capmod/stream, which the agent's wiring imports and nothing here
// may.
//
// Forbidden are matched on the import path: an exact package, or a prefix that
// ends in "/" so a sibling sharing the first letters cannot trip it.
var modulePlaneForbidden = []struct {
	pkg    string
	prefix bool
	why    string
}{
	{"github.com/libp2p/", true, "libp2p — the mesh transport stack, hundreds of packages a plugin has no use for"},
	{"internal/sync-mesh/pkg/node", false, "pkg/node — pulls in libp2p, the mesh, and every transport"},
	{"internal/sync-mesh/pkg/capmod/stream", false, "the delivery client — agent wiring only, and it imports libp2p"},
}

func checkNoMeshStack(t *testing.T, target string, deps map[string]bool) {
	t.Helper()
	for _, f := range modulePlaneForbidden {
		var hits []string
		for dep := range deps {
			if dep == f.pkg || (f.prefix && strings.HasPrefix(dep, f.pkg)) {
				hits = append(hits, dep)
			}
		}
		if len(hits) == 0 {
			continue
		}
		sort.Strings(hits)
		more := ""
		if len(hits) > 3 {
			more = fmt.Sprintf(" (and %d more)", len(hits)-3)
			hits = hits[:3]
		}
		t.Errorf("%s depends on %s%s\n  forbidden because: %s\n"+
			"  every module links pkg/capmod, so this lands in every plugin binary — put the code in a leaf package the agent imports instead",
			target, strings.Join(hits, ", "), more, f.why)
	}
}

func TestCapmodHasNoMeshStackInItsDependencyGraph(t *testing.T) {
	deps := importguard.Deps(t, ".")
	checkNoMeshStack(t, "pkg/capmod", deps)

	// Sanity: it must see packages that ARE there, or an empty result would pass.
	if !deps["internal/sync-mesh/pkg/signing"] {
		t.Error("pkg/signing is not in pkg/capmod's graph — the query is not resolving what it should")
	}
}

// moduleDepsBound and moduleThirdPartyBound pin the stand-in module's size. They
// are a BACKSTOP: the forbidden list above is what names libp2p and pkg/node.
// The counts exist to notice a plugin quietly acquiring some other stack, so
// they have to be sharp enough to do that.
//
// Measured with `go list -deps ./pkg/capmod/testdata/testmodule` on go1.27.1
// darwin/arm64: 140 packages, 5 of them third-party (golang.org/x/crypto x3,
// filippo.io/edwards25519 x2); the rest are stdlib and this module's own.
// With pkg/capmod linking libp2p it was 599.
//
// What ONE extra import adds to that 140 (measured by adding it to the module,
// total / third-party):
//
//	net                                       +0    140 / 5   (already linked)
//	net/url, encoding/xml, regexp            +1..3  141-143 / 5
//	database/sql, log/slog                    +5    145 / 5
//	mime/multipart                            +6    146 / 5
//	html/template                             +9    149 / 5
//	crypto/x509                              +27    167 / 5
//	crypto/tls                               +41    181 / 5
//	net/http                                 +66    206 / 5
//	golang.org/x/sys/unix                     +2    142 / 6
//	golang.org/x/crypto/chacha20poly1305      +4    144 / 9
//	golang.org/x/crypto/ssh                  +43    183 / 14
//
// A bound of 200 (the first cut) let crypto/tls through at 181 and caught
// net/http only by 6 — a TLS stack in a plugin is exactly the quiet re-inflation
// R22 exists to stop.
//
//   - Total <= 155: 15 above the 140 measured. That is wide enough for stdlib
//     drift on a fixed import set between Go releases, which I could not measure
//     here (one toolchain) and which is believed to be single digits — widen it
//     with a measurement from the new toolchain, not on a guess. It catches
//     crypto/x509 (167), crypto/tls and anything bigger; html/template (+9)
//     passes, which is the price of not failing on a toolchain bump.
//   - Third-party <= 8: one above the 7 measured on the WORST platform, which is
//     not the one the figures above were taken on. See the matrix below.
//     (Stdlib's own vendor/golang.org/x/... copies are counted as stdlib: their
//     first path element has no dot, and they are part of the total.)
//
// THE THIRD-PARTY COUNT IS A FUNCTION OF GOOS *AND* GOARCH, and the bound used
// to encode one corner of that. Everything above was measured on darwin/arm64 —
// the leanest of the five combinations below — and the bound of 6 was "one above
// the 5 measured", with the slack explicitly earmarked for golang.org/x/sys/unix.
// On the platform CI actually runs, both of the platform packages are linked and
// the slack was already spent, so TestStandInModuleStaysLean failed there for a
// reason that has nothing to do with a plugin acquiring a stack:
//
//	MEASURED, `go list -deps ./pkg/capmod/testdata/testmodule` per platform,
//	with this test's own filter (first path element contains a dot):
//
//	  darwin/arm64     140 / 5     —                     <- the figures above
//	  darwin/amd64     141 / 6     x/sys/cpu
//	  linux/arm64      143 / 6     x/sys/unix
//	  windows/amd64    144 / 6     x/sys/cpu
//	  linux/amd64      144 / 7     x/sys/unix, x/sys/cpu <- CI
//
// golang.org/x/sys/cpu rides along on every amd64 and golang.org/x/sys/unix on
// every linux; both are pulled in by the x/crypto packages that were already
// counted, not by anything this module chose. So the worst case is 7, and 8
// keeps the author's single unit of slack for an actual new dependency.
//
// RAISING A COUNT ALONE WOULD HAVE MADE THIS GUARD WEAKER, which is why the set
// is now checked as well. The comment above calls the counts a BACKSTOP and says
// the forbidden list is what names libp2p and pkg/node — but there was no
// positive statement of what third-party code this module may carry, so a SWAP
// (x/crypto/hkdf out, some other stack's package in) kept the count identical
// and passed. thirdPartyAllowed below is that statement, and it is immune to the
// platform variation that broke the count: every platform's extra package is
// under a prefix already allowed, so a new module fails everywhere rather than
// only where the arithmetic happens to notice.
const (
	moduleDepsBound       = 155
	moduleThirdPartyBound = 8
)

// And the claim that the allowlist is immune to the platform variation has to be
// checkable from any host, not asserted in a comment. TestStandInModuleStaysLean
// runs `go list` with the host's own GOOS/GOARCH, so on a Mac it never sees the
// set that broke it on CI — which is exactly how the old bound shipped looking
// fine. These are the five sets measured above, as fixtures: the predicate the
// live test applies is evaluated against each one here, so a host that cannot
// run linux/amd64 still proves the guard would accept it.
//
// A fixture goes stale, and that is a known cost rather than an oversight: this
// test says what WAS measured, while TestStandInModuleStaysLean says what IS
// linked here. If the real platform ever leaves this table, the live test on
// that platform is what notices, and the table is what you then re-measure with
// `go list -deps ./pkg/capmod/testdata/testmodule` per GOOS/GOARCH.
func TestTheThirdPartyAllowlistCoversEveryMeasuredPlatform(t *testing.T) {
	base := []string{
		"filippo.io/edwards25519",
		"filippo.io/edwards25519/field",
		"golang.org/x/crypto/argon2",
		"golang.org/x/crypto/blake2b",
		"golang.org/x/crypto/hkdf",
	}
	measured := map[string][]string{
		"darwin/arm64":  base,
		"darwin/amd64":  append(append([]string{}, base...), "golang.org/x/sys/cpu"),
		"linux/arm64":   append(append([]string{}, base...), "golang.org/x/sys/unix"),
		"windows/amd64": append(append([]string{}, base...), "golang.org/x/sys/cpu"),
		"linux/amd64":   append(append([]string{}, base...), "golang.org/x/sys/unix", "golang.org/x/sys/cpu"),
	}
	for platform, set := range measured {
		if len(set) > moduleThirdPartyBound {
			t.Errorf("%s was measured with %d third-party packages, over the bound of %d — "+
				"the bound no longer covers a platform this repo builds for", platform,
				len(set), moduleThirdPartyBound)
		}
		for _, dep := range set {
			if !thirdPartyIsAllowed(dep) {
				t.Errorf("%s links %q, which no prefix in %v allows — the allowlist does not "+
					"cover a platform this repo builds for, so the live guard would fail there "+
					"for a platform reason rather than a dependency decision", platform, dep,
					thirdPartyAllowed)
			}
		}
	}
	// The allowlist must still REFUSE something, or it is decoration.
	for _, nope := range []string{"golang.org/x/net/http2", "github.com/libp2p/go-libp2p", "filippo.io.evil/x"} {
		if thirdPartyIsAllowed(nope) {
			t.Errorf("thirdPartyIsAllowed(%q) = true, so the allowlist accepts a module nobody "+
				"argued for", nope)
		}
	}
}

// thirdPartyIsAllowed reports whether dep sits under one of thirdPartyAllowed's
// module prefixes. Shared by the live guard and the fixture test above so the
// two cannot drift into applying different rules.
func thirdPartyIsAllowed(dep string) bool {
	for _, prefix := range thirdPartyAllowed {
		if dep == prefix || strings.HasPrefix(dep, prefix) {
			return true
		}
	}
	return false
}

// thirdPartyAllowed is the third-party code the stand-in module may reach, by
// module path prefix. A package outside these fails no matter what the counts
// say — that is the point, since the counts cannot tell a swap from a wash.
//
// Each entry is here because something already counted pulls it in:
//   - filippo.io/edwards25519: the signing primitives (x2 packages).
//   - golang.org/x/crypto: argon2, blake2b, hkdf (x3).
//   - golang.org/x/sys: cpu on amd64, unix on linux — platform plumbing of the
//     two above, never chosen here, which is the whole reason the count moved.
//
// Adding a prefix is the decision the old comment asked someone to argue for.
var thirdPartyAllowed = []string{
	"filippo.io/edwards25519",
	"golang.org/x/crypto/",
	"golang.org/x/sys/",
}

func TestStandInModuleStaysLean(t *testing.T) {
	deps := importguard.Deps(t, "./testdata/testmodule")
	checkNoMeshStack(t, "the stand-in module", deps)

	var thirdParty []string
	for dep := range deps {
		first, _, _ := strings.Cut(dep, "/")
		// Third-party paths start with a dotted host; stdlib (including its
		// vendor/ copies) and this module's "internal/sync-mesh/..." do not.
		if strings.Contains(first, ".") {
			thirdParty = append(thirdParty, dep)
		}
	}
	t.Logf("stand-in module: %d transitive packages (bound %d), %d third-party (bound %d)",
		len(deps), moduleDepsBound, len(thirdParty), moduleThirdPartyBound)

	if len(deps) > moduleDepsBound {
		t.Errorf("the stand-in module links %d packages, bound %d (measured lean: 140) — a plugin is carrying something it should not; "+
			"the last time this happened libp2p was reachable from pkg/capmod and the count was 599", len(deps), moduleDepsBound)
	}
	if len(thirdParty) > moduleThirdPartyBound {
		sort.Strings(thirdParty)
		shown := thirdParty
		if len(shown) > 10 {
			shown = shown[:10]
		}
		t.Errorf("the stand-in module links %d third-party packages, bound %d (measured: 5 on "+
			"darwin/arm64 up to 7 on linux/amd64, see the matrix above); first %d: %v",
			len(thirdParty), moduleThirdPartyBound, len(shown), shown)
	}
	// And WHICH third-party code, not just how much: a swap keeps the count
	// identical, so the count alone cannot see it. Same predicate the fixture
	// test applies, so the two cannot drift.
	for _, dep := range thirdParty {
		if !thirdPartyIsAllowed(dep) {
			t.Errorf("the stand-in module reaches third-party package %q, which is not under "+
				"any allowed module prefix %v — a plugin's third-party surface is meant to be "+
				"the signing primitives and their platform plumbing and nothing else. If this "+
				"belongs here, add its prefix to thirdPartyAllowed with the reason; the counts "+
				"cannot catch this on their own, because swapping one package for another "+
				"leaves them unchanged", dep, thirdPartyAllowed)
		}
	}
	// Sanity: the module must see its own contract package.
	if !deps["internal/sync-mesh/pkg/capmod"] {
		t.Error("the stand-in module does not import pkg/capmod — the test measures nothing about the contract package")
	}
}
