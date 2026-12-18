package main

import (
	"os"
	"strings"
	"testing"
)

// THE LEARN PATH: where a peer's language comes from, and the one map it must
// never write.

// a realistic Rust-core `info` reply. The column layout is Go's — the Rust core
// copies it deliberately (core-rs/src/commands.rs) because an operator reads two
// peers' answers one under the other.
const rustCoreInfoReply = `OS/Arch:   linux/amd64
Hostname:  fld-web-01
Username:  root
Elevated:  true
PID:       412
CWD:       /tmp
BOFLoader: false
Profile:   full
Caps:      core
SelfMD5:    0123456789abcdef0123456789abcdef
SelfSHA1:   0123456789abcdef0123456789abcdef01234567
SelfSHA256: ` + testHashA + `
`

func TestNodeDetailsCarriesTheSelfHashesTheOperatorWouldCompareByHand(t *testing.T) {
	got := nodeDetailsFromInfo("12D3KooWLearnPeer", rustCoreInfoReply)

	if got["selfsha256"] != testHashA {
		t.Errorf("selfsha256 = %q, want %q", got["selfsha256"], testHashA)
	}
	if got["selfsha1"] != "0123456789abcdef0123456789abcdef01234567" {
		t.Errorf("selfsha1 = %q", got["selfsha1"])
	}
	if got["selfmd5"] != "0123456789abcdef0123456789abcdef" {
		t.Errorf("selfmd5 = %q", got["selfmd5"])
	}
	// The fields the panel already showed must still be there: this function is
	// the node-details panel's whole input.
	if got["hostname"] != "fld-web-01" || got["caps"] != "core" || got["bofloader"] != "false" {
		t.Errorf("an existing field was lost: %#v", got)
	}
}

func TestAnInfoReplyWithoutASelfHashLeavesThePreviouslyLearnedOneAlone(t *testing.T) {
	const peer = "12D3KooWNoHashPeer"
	resetLangState(t)

	recordPeerSelfHash(peer, testHashA)
	if got := observedHashes()[peer]; got != testHashA {
		t.Fatalf("precondition: observed %q, want %q", got, testHashA)
	}

	// An older rascal predates the SelfSHA256 line entirely, and on a target
	// where selfExePath() cannot resolve — memfd on a non-Linux host — both
	// cores omit the three Self* lines rather than guessing. Neither case may
	// erase what the console already saw: that would turn a learned chip off on
	// the next poll for no reason the operator can see.
	recordPeerSelfHash(peer, "")
	recordPeerSelfHash(peer, "   ")
	recordPeerSelfHash(peer, "not-a-sha256")
	recordPeerSelfHash(peer, strings.Repeat("z", 64))

	if got := observedHashes()[peer]; got != testHashA {
		t.Errorf("observed = %q, want the first hash %q kept", got, testHashA)
	}
}

func TestObservedHashesPrefersWhatThisSessionSawOverTheInventory(t *testing.T) {
	const seen = "12D3KooWSeenThisSession"
	const invOnly = "12D3KooWInventoryOnly"
	resetLangState(t)

	// BlueCheck's map is an input, not the store of record: an operator who ran
	// `bluecheck inventory` must get chips too, or the feature would depend on
	// which surface they happened to use.
	peerHashMu.Lock()
	peerBinaryHashes[seen] = testHashB
	peerBinaryHashes[invOnly] = testHashB
	peerHashMu.Unlock()

	recordPeerSelfHash(seen, testHashA)

	obs := observedHashes()
	if obs[seen] != testHashA {
		t.Errorf("observed[%s] = %q, want this session's %q", seen, obs[seen], testHashA)
	}
	if obs[invOnly] != testHashB {
		t.Errorf("observed[%s] = %q, want the inventory's %q", invOnly, obs[invOnly], testHashB)
	}
}

func TestTheLearnPathNeverWritesBlueChecksMorphTargetingSet(t *testing.T) {
	// peerBinaryHashes is the targeting set for the most aggressive automation in
	// this tree: runAutoRepair picks peers with findPeersWithHash
	// (bluecheck.go:246) and pushes a binary plus `morph` to every match (:258).
	// It is filled from exactly ONE place today — refreshBlueCheckInventory,
	// reached only by the explicit `bluecheck inventory` verb — and its
	// "inventory empty/stale" message exists because that opt-in is deliberate.
	//
	// The console at / sends `info` to every non-operator peer on every page
	// load. If the learn path wrote this map, merely LOOKING at the graph would
	// enroll every reachable peer as an unconsented auto-morph push target. A
	// cosmetic chip would have widened the blast radius of a fail-closed OPSEC
	// loop, invisibly.
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	callSites := map[string]int{}
	var inventorySpan struct {
		file       string
		start, end int
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		src := string(b)
		for _, line := range strings.Split(src, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "//") || !strings.Contains(trimmed, "recordPeerHash(") {
				continue
			}
			if strings.HasPrefix(trimmed, "func recordPeerHash(") {
				continue // the declaration, not a call
			}
			callSites[name]++
		}
		if i := strings.Index(src, "func refreshBlueCheckInventory("); i >= 0 {
			end := strings.Index(src[i+1:], "\nfunc ")
			if end < 0 {
				end = len(src) - i - 1
			}
			inventorySpan.file, inventorySpan.start, inventorySpan.end = name, i, i+1+end
		}
	}

	total := 0
	for _, n := range callSites {
		total += n
	}
	if total != 1 {
		t.Fatalf("recordPeerHash has %d call sites, want exactly 1: %v", total, callSites)
	}
	if callSites[inventorySpan.file] != 1 {
		t.Fatalf("the one call site is in %v, not in %s where refreshBlueCheckInventory lives",
			callSites, inventorySpan.file)
	}

	b, err := os.ReadFile(inventorySpan.file)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b)[inventorySpan.start:inventorySpan.end], "recordPeerHash(") {
		t.Error("the one recordPeerHash call is outside refreshBlueCheckInventory's body")
	}
}

func TestTheNodeDetailsHandlerIsWhereTheHashIsLearned(t *testing.T) {
	// The side effect belongs to the HANDLER, not to nodeDetailsFromInfo: that
	// function is also reached from tests and from the panel's own formatting,
	// and recording from there would make a unit test mutate controller state.
	// noteADSightings is already nodeDetailsFromInfo's one side effect and is
	// RAM-only; this one must not join it there.
	src, err := os.ReadFile("graph.go")
	if err != nil {
		t.Fatal(err)
	}
	norm := strings.Join(strings.Fields(string(src)), " ")
	if !strings.Contains(norm, "recordPeerSelfHash(") {
		t.Fatal("graph.go never learns a peer's self-hash")
	}

	fnStart := strings.Index(string(src), "func nodeDetailsFromInfo(")
	if fnStart < 0 {
		t.Fatal("nodeDetailsFromInfo not found")
	}
	rest := string(src)[fnStart+1:]
	fnEnd := strings.Index(rest, "\nfunc ")
	if fnEnd < 0 {
		t.Fatal("could not bound nodeDetailsFromInfo")
	}
	if strings.Contains(rest[:fnEnd], "recordPeerSelfHash(") {
		t.Error("nodeDetailsFromInfo records the hash itself; it belongs in the handler")
	}
}

// resetLangState clears this feature's RAM maps and BlueCheck's inventory, so
// one test's peers cannot leak into another's. Package state, so no t.Parallel.
func resetLangState(t *testing.T) {
	t.Helper()
	langMu.Lock()
	peerSelfHash = map[string]string{}
	operatorLang = map[string]string{}
	langMu.Unlock()
	peerHashMu.Lock()
	peerBinaryHashes = map[string]string{}
	peerHashMu.Unlock()
	t.Cleanup(func() {
		langMu.Lock()
		peerSelfHash = map[string]string{}
		operatorLang = map[string]string{}
		langMu.Unlock()
		peerHashMu.Lock()
		peerBinaryHashes = map[string]string{}
		peerHashMu.Unlock()
	})

}

func TestTheInventoryVerbAlsoRefreshesWhatTheChipReads(t *testing.T) {
	// The spec names three re-observation paths for a learned mark: a page load
	// of /, a "Fetch Remote Details" press, and `bluecheck inventory` — which it
	// calls the BULK path to chips. The third did not work. observedHashes
	// overlays peerSelfHash on top of BlueCheck's map unconditionally and there
	// is no timestamp to arbitrate, so for any peer the console had already
	// probed, a later inventory could not correct a stale chip — and the
	// tooltip's "re-checked whenever this peer is probed again" was not true for
	// it.
	//
	// The fix is one call, in the direction that is safe. The inventory writing
	// peerSelfHash is harmless: that map feeds the chip and nothing else. The
	// REVERSE — the learn path writing peerBinaryHashes — is the
	// unconsented-auto-morph-target defect the test above forbids, and that one
	// counts recordPeerHash's call sites, so it stays green for the right reason
	// rather than by luck.
	src, err := os.ReadFile("bluecheck.go")
	if err != nil {
		t.Fatal(err)
	}
	body := goFuncBody(t, string(src), "refreshBlueCheckInventory")
	if !strings.Contains(body, "recordPeerSelfHash(") {
		t.Error("refreshBlueCheckInventory does not refresh what the chip reads, " +
			"so the bulk path cannot correct a stale mark")
	}

	// Exactly two call sites, and both are a path the operator already caused:
	// the node-details handler and the inventory verb. A third would mean
	// something else is teaching the chip, which is worth noticing.
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	sites := map[string]int{}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(b), "\n") {
			tr := strings.TrimSpace(line)
			if strings.HasPrefix(tr, "//") || !strings.Contains(tr, "recordPeerSelfHash(") {
				continue
			}
			if strings.HasPrefix(tr, "func recordPeerSelfHash(") {
				continue
			}
			sites[name]++
		}
	}
	total := 0
	for _, n := range sites {
		total += n
	}
	if total != 2 {
		t.Errorf("recordPeerSelfHash has %d call sites, want 2 (node-details handler, bluecheck inventory): %v", total, sites)
	}
}

// goFuncBody returns a Go function's source by brace counting from its
// signature. Used to bound a source assertion to one function, so a match
// somewhere else in the file cannot satisfy it.
func goFuncBody(t *testing.T, src, name string) string {
	t.Helper()
	i := strings.Index(src, "func "+name+"(")
	if i < 0 {
		t.Fatalf("func %s( not found", name)
	}
	open := strings.Index(src[i:], "{")
	if open < 0 {
		t.Fatalf("func %s has no body", name)
	}
	depth := 0
	for j := i + open; j < len(src); j++ {
		switch src[j] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return src[i : j+1]
			}
		}
	}
	t.Fatalf("func %s body is unterminated", name)
	return ""
}
