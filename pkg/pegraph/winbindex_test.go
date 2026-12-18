package pegraph

// Tests for the Winbindex client.
//
// Against a LOCAL stub, not the live index: a test that needs the network is a
// test that fails on a train, and one that hammers a volunteer's GitHub Pages
// host on every `go test` is rude. The live behaviour was measured separately
// and the numbers are recorded in the assertions below, so a change upstream
// shows up as a documented expectation rather than a mystery.
//
// What was measured live, 2026-10-10:
//
//	version.dll   334 distinct hashes across 20 Windows builds. "A file name is
//	              not one file" is the whole reason the matching ladder exists.
//	timestamps    only 88 of 333 (26%) fall in a plausible 2000..2030 window.
//	              The rest render as 1970, 1971, 2104, 2105 — reproducible
//	              builds put a deterministic hash in TimeDateStamp.
//	downloads     7 of 10 fetches matched the index entry's sha256; 3 returned
//	              a DIFFERENT revision sharing the same (timestamp,
//	              virtualSize) symbol-server key.

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// stubIndex serves a gzipped index in the published shape.
func stubIndex(t *testing.T, entries map[string]map[string]any) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/")
		name = strings.TrimSuffix(name, ".json.gz")
		body, ok := entries[name]
		if !ok {
			http.NotFound(w, r)
			return
		}
		zw := gzip.NewWriter(w)
		defer zw.Close()
		_ = json.NewEncoder(zw).Encode(body)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func idxEntry(sha, version string, ts, vsize uint32, size int64, machine int, signed string, builds map[string][]string) map[string]any {
	wv := map[string]any{}
	for b, kbs := range builds {
		m := map[string]any{}
		for _, kb := range kbs {
			m[kb] = map[string]any{}
		}
		wv[b] = m
	}
	return map[string]any{
		"fileInfo": map[string]any{
			"sha256": sha, "version": version, "timestamp": ts, "virtualSize": vsize,
			"size": size, "machineType": machine, "signingStatus": signed,
		},
		"windowsVersions": wv,
	}
}

// THE measured correction: the PE TimeDateStamp is not a date on modern
// binaries, so sorting by it produces an arbitrary "newest". Ordering is by
// file VERSION.
func TestEntriesAreOrderedByVersionNotByTimestamp(t *testing.T) {
	srv := stubIndex(t, map[string]map[string]any{
		"thing.dll": {
			// A huge timestamp (renders as 2105) on an OLD version — exactly
			// the shape that broke the first implementation.
			"h1": idxEntry("aa", "10.0.9.1", 0xFFB242C7, 0x8000, 100, 0x8664, "Signed",
				map[string][]string{"1507": {"KB1"}}),
			"h2": idxEntry("bb", "10.0.28000.1251", 0x0049995A, 0x9000, 200, 0x8664, "Signed",
				map[string][]string{"11-24H2": {"KB2"}}),
			"h3": idxEntry("cc", "", 0xFDB2B236, 0xa000, 300, 0x8664, "Unsigned", nil),
		},
	})
	c := NewWinbindexClient()
	c.IndexBase = srv.URL

	res, err := c.Lookup(context.Background(), "thing.dll")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Entries) != 3 {
		t.Fatalf("%d entries, want 3", len(res.Entries))
	}
	if res.Entries[0].Version != "10.0.28000.1251" {
		t.Errorf("first entry is %q with timestamp 0x%08X; ordering must be by file version, "+
			"because only 26%% of this index's timestamps are plausible dates — the rest are "+
			"reproducible-build hashes in the TimeDateStamp field",
			res.Entries[0].Version, res.Entries[0].Timestamp)
	}
	// An entry with no readable version sorts last: a missing version is
	// common in this index and says nothing.
	if res.Entries[len(res.Entries)-1].Version != "" {
		t.Errorf("an entry without a version did not sort last: %+v", res.Entries)
	}
}

// Version comparison must be numeric per component, or 10.0.9 outranks
// 10.0.17134 on a string sort.
func TestFileVersionsCompareNumerically(t *testing.T) {
	for _, tc := range []struct{ lower, higher string }{
		{"10.0.9.1", "10.0.17134.1"},
		{"10.0.17134.1", "10.0.28000.1251"},
		{"6.3.9600.1", "10.0.10240.1"},
		{"1.0.0.0", "1.0.0.1"},
	} {
		lo, lok := parseFileVersion(tc.lower)
		hi, hok := parseFileVersion(tc.higher)
		if !lok || !hok {
			t.Fatalf("one of %q/%q did not parse", tc.lower, tc.higher)
		}
		if !(lo < hi) {
			t.Errorf("%q (%d) is not ranked below %q (%d) — a string sort would get this wrong",
				tc.lower, lo, tc.higher, hi)
		}
	}
	// The parenthesised build tag is not part of the version.
	a, _ := parseFileVersion("10.0.17134.1 (WinBuild.160101.0800)")
	b, _ := parseFileVersion("10.0.17134.1")
	if a != b {
		t.Errorf("the build tag changed the comparison: %d vs %d", a, b)
	}
	for _, bad := range []string{"", "not.a.version", "10.0.x.1", "   "} {
		if _, ok := parseFileVersion(bad); ok {
			t.Errorf("%q parsed as a version", bad)
		}
	}
}

// A timestamp that cannot be a date must never be rendered as one.
func TestImplausibleTimestampsAreNotRenderedAsDates(t *testing.T) {
	for _, ts := range []uint32{0xFFB242C7, 0xFDB2B236, 0x0049995A, 0x02008351} {
		if TimestampIsPlausibleDate(ts) {
			t.Errorf("0x%08X was accepted as a plausible date", ts)
		}
		got := BuildTime(ts)
		if !strings.Contains(got, "not a date") {
			t.Errorf("BuildTime(0x%08X) = %q; it must say why it is not a date rather than "+
				"printing the year 2105", ts, got)
		}
	}
	// A real one must still render.
	const realTS = 1600000000 // 2020-09-13
	if !TimestampIsPlausibleDate(realTS) {
		t.Error("a 2020 timestamp was rejected")
	}
	if got := BuildTime(realTS); !strings.HasPrefix(got, "2020-") {
		t.Errorf("BuildTime(%d) = %q", realTS, got)
	}
	if got := BuildTime(0); !strings.Contains(got, "no timestamp") {
		t.Errorf("BuildTime(0) = %q", got)
	}
}

// The matching ladder's rungs are not equally trustworthy, and the result has
// to say which one was used.
func TestEnrichmentReportsHowItIdentifiedTheFile(t *testing.T) {
	const wantSHA = "1111111111111111111111111111111111111111111111111111111111111111"
	srv := stubIndex(t, map[string]map[string]any{
		"probe.dll": {
			"h1": idxEntry(wantSHA, "10.0.1.1", 0xAABBCCDD, 0x1000, 4096, 0x8664, "Signed",
				map[string][]string{"1809": {"KB123"}}),
			"h2": idxEntry("2222222222222222222222222222222222222222222222222222222222222222",
				"10.0.2.2", 0x11223344, 0x2000, 8192, 0x8664, "Signed",
				map[string][]string{"1903": {"KB456"}, "1909": {"KB789"}}),
		},
	})
	c := NewWinbindexClient()
	c.IndexBase = srv.URL
	ctx := context.Background()

	// Rung 1: the hash. The only answer that identifies a FILE.
	exact, err := c.Enrich(ctx, &Binary{Name: "probe.dll", SHA256: strings.ToUpper(wantSHA)})
	if err != nil {
		t.Fatal(err)
	}
	if exact.MatchedBy != "sha256" {
		t.Errorf("matched by %q, want sha256 (the lookup must be case-insensitive)", exact.MatchedBy)
	}
	if len(exact.Builds) != 1 || exact.Builds[0] != "1809" {
		t.Errorf("builds = %v, want [1809]", exact.Builds)
	}
	if exact.KnownRevisions != 2 {
		t.Errorf("known revisions = %d, want 2 — the context that stops one match reading as "+
			"'this is the file'", exact.KnownRevisions)
	}

	// Rung 2: timestamp + size. Strong, and measurably not unique.
	strong, err := c.Enrich(ctx, &Binary{Name: "probe.dll", Timestamp: 0x11223344, Size: 8192})
	if err != nil {
		t.Fatal(err)
	}
	if strong.MatchedBy != "timestamp+size" {
		t.Errorf("matched by %q, want timestamp+size", strong.MatchedBy)
	}
	var warned bool
	for _, n := range strong.Notes {
		if strings.Contains(n, "not") && strings.Contains(n, "unique") {
			warned = true
		}
	}
	if !warned {
		t.Errorf("the timestamp match does not warn that the key is not unique: %v", strong.Notes)
	}

	// Rung 3: the name alone — and it must claim NO builds, because a name
	// spans hundreds of revisions.
	weak, err := c.Enrich(ctx, &Binary{Name: "probe.dll"})
	if err != nil {
		t.Fatal(err)
	}
	if weak.MatchedBy != "name" {
		t.Errorf("matched by %q, want name", weak.MatchedBy)
	}
	if len(weak.Builds) != 0 {
		t.Errorf("a name-only match claimed builds %v — a file name is not a file", weak.Builds)
	}

	// Not indexed at all is the NORMAL answer for third-party software and
	// must say so rather than looking like a failure.
	none, err := c.Enrich(ctx, &Binary{Name: "vendor-thing.dll"})
	if err == nil {
		t.Fatalf("expected a lookup error for an unindexed name, got %+v", none)
	}
	if !strings.Contains(err.Error(), "never shipped in a Windows update") {
		t.Errorf("the error does not explain the normal reason for a miss: %v", err)
	}
}

// Downloading is a separate decision from looking a name up: a different third
// party and a different volume.
func TestDownloadingIsRefusedUntilExplicitlyEnabled(t *testing.T) {
	c := NewWinbindexClient()
	e := IndexEntry{SHA256: "ab", Timestamp: 1, VirtualSize: 2}
	_, err := c.Fetch(context.Background(), "x.dll", e)
	if err == nil {
		t.Fatal("a download was performed without AllowDownload")
	}
	for _, want := range []string{"not enabled", "separate decision"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal does not explain itself (missing %q): %v", want, err)
		}
	}
	// And an entry with no symbol-server key must be refused with its own
	// reason rather than producing a broken URL.
	c.AllowDownload = true
	if _, err := c.Fetch(context.Background(), "x.dll", IndexEntry{SHA256: "ab"}); err == nil {
		t.Error("an entry with no timestamp/virtualSize produced a download attempt")
	}
}

// THE measured finding: (timestamp, virtualSize) is not a unique key, so a
// download must be verified against the hash that was asked for — and a
// mismatch reported as a different revision, not as corruption.
func TestADownloadIsVerifiedAgainstTheHashThatWasRequested(t *testing.T) {
	payload := []byte("this is not really a PE, but it hashes")
	sum := sha256.Sum256(payload)
	actual := hex.EncodeToString(sum[:])

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { w.Write(payload) })
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := NewWinbindexClient()
	c.SymbolBase = srv.URL
	c.AllowDownload = true
	ctx := context.Background()

	// Matching case.
	ok, err := c.Fetch(ctx, "x.dll", IndexEntry{SHA256: actual, Timestamp: 1, VirtualSize: 2})
	if err != nil {
		t.Fatal(err)
	}
	if !ok.HashMatched {
		t.Errorf("a matching hash was not recognised: want %s got %s", ok.WantSHA256, ok.GotSHA256)
	}

	// The measured case: a different revision shares the key.
	bad, err := c.Fetch(ctx, "x.dll", IndexEntry{
		SHA256: "dead" + strings.Repeat("0", 60), Timestamp: 1, VirtualSize: 2})
	if err != nil {
		t.Fatalf("a hash mismatch must not be an error — the file is genuine, just a different "+
			"revision: %v", err)
	}
	if bad.HashMatched {
		t.Error("a mismatching hash was reported as matched")
	}
	joined := strings.Join(bad.Notes, " ")
	for _, want := range []string{"not unique", "DIFFERENT revision", "not a corrupt download"} {
		if !strings.Contains(joined, want) {
			t.Errorf("the mismatch note does not explain itself (missing %q): %v", want, bad.Notes)
		}
	}
	if !strings.Contains(joined, bad.GotSHA256) || !strings.Contains(joined, bad.WantSHA256) {
		t.Error("the note does not state both hashes, so the operator cannot tell which revision " +
			"they now hold")
	}
}

// The question an operator actually has about a sideload candidate cannot be
// answered from this index, and the answer has to say so rather than inventing
// a build list.
func TestImportCoverageAcrossBuildsIsReportedAsUnanswerable(t *testing.T) {
	const sha = "3333333333333333333333333333333333333333333333333333333333333333"
	srv := stubIndex(t, map[string]map[string]any{
		"host.dll": {
			"h1": idxEntry(sha, "10.0.1.1", 0xAABBCCDD, 0x1000, 4096, 0x8664, "Signed",
				map[string][]string{"1809": {"KB1"}}),
		},
	})
	c := NewWinbindexClient()
	c.IndexBase = srv.URL
	ctx := context.Background()
	b := &Binary{Name: "host.dll", SHA256: sha}

	// About the FILE: answerable, because the index knows which builds carried
	// this hash.
	fileQ, err := c.BuildCoverage(ctx, b, "")
	if err != nil {
		t.Fatal(err)
	}
	if !fileQ.Answerable {
		t.Errorf("a question about the file itself should be answerable from an exact hash match")
	}
	if len(fileQ.BuildsWithThisHash) != 1 {
		t.Errorf("builds = %v", fileQ.BuildsWithThisHash)
	}

	// About an IMPORT: NOT answerable, and that is a property of the data.
	impQ, err := c.BuildCoverage(ctx, b, "helper.dll")
	if err != nil {
		t.Fatal(err)
	}
	if impQ.Answerable {
		t.Error("an import question was reported as answerable; Winbindex contains no import data " +
			"at all, so any build list for an import would be invented")
	}
	if len(impQ.HowToAnswer) == 0 {
		t.Error("the unanswerable case offers no way forward, which makes it a dead end rather " +
			"than a limitation")
	}
	joined := strings.Join(impQ.Notes, " ")
	if !strings.Contains(joined, "no import or export data") {
		t.Errorf("the note does not say WHY it cannot be answered: %v", impQ.Notes)
	}
	// One of the ways forward must be the one that costs no third-party
	// request at all.
	var saidCollect bool
	for _, h := range impQ.HowToAnswer {
		if strings.Contains(h, "collect the file from a host") {
			saidCollect = true
		}
	}
	if !saidCollect {
		t.Error("the alternatives do not mention collecting from a host on that build, which is " +
			"the option with no third-party request")
	}
}

// A file name goes into a URL path, so anything path-shaped is refused rather
// than escaped.
func TestPathShapedNamesAreRefused(t *testing.T) {
	c := NewWinbindexClient()
	for _, bad := range []string{
		"../../etc/passwd", "a/b.dll", `a\b.dll`, "x.dll?y", "x.dll#z", "", "   ",
	} {
		if _, err := c.Lookup(context.Background(), bad); err == nil {
			t.Errorf("%q was accepted as a file name", bad)
		}
	}
}

// Every lookup tells the operator that a third party now knows what they asked
// about. An enrichment that hid its own egress would be the wrong kind of
// convenient.
func TestEveryLookupRecordsThatItWasARequestToAThirdParty(t *testing.T) {
	srv := stubIndex(t, map[string]map[string]any{
		"quiet.dll": {"h": idxEntry("ff", "1.0.0.0", 1, 2, 3, 0x8664, "Signed", nil)},
	})
	c := NewWinbindexClient()
	c.IndexBase = srv.URL
	res, err := c.Lookup(context.Background(), "quiet.dll")
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.ToLower(strings.Join(res.Notes, " "))
	for _, want := range []string{"request to", "interested in quiet.dll", "metadata only"} {
		if !strings.Contains(joined, want) {
			t.Errorf("the lookup notes do not mention %q: %v", want, res.Notes)
		}
	}
}
