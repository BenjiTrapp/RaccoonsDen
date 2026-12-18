package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"internal/sync-mesh/pkg/adsight"
)

func withFreshADSightings(t *testing.T) {
	t.Helper()
	prev := adSightings
	adSightings = adsight.NewStore()
	t.Cleanup(func() { adSightings = prev })
}

const joinedInfoReply = "Hostname:  WS01\n" +
	"OS/Arch:   windows/amd64\n" +
	"Username:  north\\jon.snow\n" +
	"Domain:    sevenkingdoms.local (netapi32)\n" +
	"PID:       4242\n"

func TestNodeDetailsFilesADomainSightingFromTheReplyItAlreadyHas(t *testing.T) {
	withFreshADSightings(t)

	got := nodeDetailsFromInfo("peer-ws01", joinedInfoReply)

	if got["domain"] != "sevenkingdoms.local (netapi32)" {
		t.Errorf("the domain is not passed through to the UI: %q", got["domain"])
	}
	if got["hostname"] != "WS01" {
		t.Errorf("the existing fields were disturbed: hostname=%q", got["hostname"])
	}
	ds := adSightings.Domains()
	if len(ds) != 1 || ds[0].Domain != "sevenkingdoms.local" {
		t.Fatalf("want one sighting of sevenkingdoms.local, got %+v", ds)
	}
	if len(ds[0].Observers) != 1 || ds[0].Observers[0] != "peer-ws01" {
		t.Errorf("the observer is not the peer that replied: %v", ds[0].Observers)
	}
}

func TestNodeDetailsWithoutADomainLineFilesNothing(t *testing.T) {
	withFreshADSightings(t)

	got := nodeDetailsFromInfo("peer-mac", "Hostname:  Hackepeter-2.local\nOS/Arch:   darwin/arm64\n")

	if _, ok := got["domain"]; ok {
		t.Errorf("a reply with no Domain line produced a domain: %q", got["domain"])
	}
	if n := len(adSightings.Domains()); n != 0 {
		t.Errorf("a hostname became %d domain(s)", n)
	}
}

func TestTheSightingsEndpointReturnsNodesEdgesAndHonesty(t *testing.T) {
	withFreshADSightings(t)
	nodeDetailsFromInfo("peer-ws01", joinedInfoReply)

	mux := http.NewServeMux()
	registerADSightingHandlers(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/ad/sightings", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("Content-Type %q", ct)
	}
	var body struct {
		Domains []adsight.Domain `json:"domains"`
		Nodes   []adsight.Node   `json:"nodes"`
		Edges   []adsight.Edge   `json:"edges"`
		Honesty []string         `json:"honesty"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, rec.Body.String())
	}
	if len(body.Domains) != 1 {
		t.Errorf("want one domain, got %d", len(body.Domains))
	}
	if len(body.Nodes) != 1 || body.Nodes[0].ID != "ad:sevenkingdoms.local" || body.Nodes[0].Kind != "ad" {
		t.Fatalf("nodes: %+v", body.Nodes)
	}
	if len(body.Edges) != 1 || body.Edges[0].From != "peer-ws01" || body.Edges[0].To != "ad:sevenkingdoms.local" {
		t.Errorf("edges: %+v", body.Edges)
	}
	if len(body.Honesty) == 0 {
		t.Error("the endpoint carries no honesty text")
	}
}

func TestTheSightingsEndpointOnAnEmptyStoreIsEmptyListsNotNull(t *testing.T) {
	withFreshADSightings(t)

	mux := http.NewServeMux()
	registerADSightingHandlers(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/ad/sightings", nil))

	for _, k := range []string{`"domains":[]`, `"nodes":[]`, `"edges":[]`} {
		if !strings.Contains(rec.Body.String(), k) {
			t.Errorf("want %s in %s", k, rec.Body.String())
		}
	}
}

func TestTheSightingsEndpointIsReadOnly(t *testing.T) {
	withFreshADSightings(t)

	mux := http.NewServeMux()
	registerADSightingHandlers(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/ad/sightings", nil))

	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST answered %d", rec.Code)
	}
}

func TestANewDomainIsAuditedOnceAndNoSecretIsEverLogged(t *testing.T) {
	withFreshADSightings(t)
	withAuditFile(t)

	// Evidence is where a credential would hide if one ever reached a sighting.
	// It must not reach the audit line whatever it holds.
	mk := func(peer string) adsight.Sighting {
		return adsight.Sighting{
			Domain:   "sevenkingdoms.local",
			Tier:     adsight.TierJoined,
			Source:   "info:netapi32",
			Peer:     peer,
			Seen:     time.Now().UTC(),
			Evidence: "password=hunter2 secret=s3cr3t",
		}
	}
	noteADSightings([]adsight.Sighting{mk("peer-ws01")})
	noteADSightings([]adsight.Sighting{mk("peer-ws02"), mk("peer-ws01")})

	entries := auditLog.Recent(0)
	if len(entries) != 1 {
		t.Fatalf("want exactly one audit entry for one new domain, got %d: %+v", len(entries), entries)
	}
	raw, _ := json.Marshal(entries[0])
	line := strings.ToLower(string(raw))
	for _, want := range []string{"sevenkingdoms.local", "peer-ws01", "joined", "info:netapi32"} {
		if !strings.Contains(line, want) {
			t.Errorf("audit line lacks %q: %s", want, raw)
		}
	}
	for _, bad := range []string{"password", "secret", "hunter2", "s3cr3t", "peer-ws02"} {
		if strings.Contains(line, bad) {
			t.Errorf("audit line contains %q: %s", bad, raw)
		}
	}
}

func TestEachDistinctNewDomainGetsItsOwnAuditLine(t *testing.T) {
	withFreshADSightings(t)
	withAuditFile(t)

	now := time.Now().UTC()
	noteADSightings([]adsight.Sighting{
		{Domain: "sevenkingdoms.local", Tier: adsight.TierJoined, Source: "info:netapi32", Peer: "p1", Seen: now},
		{Domain: "north.sevenkingdoms.local", Tier: adsight.TierArtifact, Source: "info:krb5", Peer: "p2", Seen: now},
		{Domain: "WORKGROUP", Tier: adsight.TierJoined, Source: "info:netapi32", Peer: "p3", Seen: now},
	})

	if n := len(auditLog.Recent(0)); n != 2 {
		t.Errorf("want 2 audit entries (WORKGROUP is not a domain), got %d", n)
	}
}

func TestNotingSightingsWithNoAuditLogDoesNotPanic(t *testing.T) {
	withFreshADSightings(t)
	prev := auditLog
	auditLog = nil
	t.Cleanup(func() { auditLog = prev })

	noteADSightings([]adsight.Sighting{
		{Domain: "sevenkingdoms.local", Tier: adsight.TierJoined, Source: "info:netapi32", Peer: "p1", Seen: time.Now()},
	})

	if len(adSightings.Domains()) != 1 {
		t.Error("the sighting was dropped because there was no audit log")
	}
}

// netintelTextFor is the bare text report a rascal sends, with an _ldap._tcp
// SRV observation for the given domain — the one source that names a real DC.
func netintelTextFor(domain, dc string) string {
	return "Passive network intel (iface=eth0, 35s, 4812 frames):\n\n" +
		"DNS observations:\n" +
		"  - [SRV] _ldap._tcp." + domain + " -> " + dc + "." + domain + ":389\n" +
		"  - [A] wpad\n"
}

func withFreshADSightRateLimit(t *testing.T) {
	t.Helper()
	adSightState.mu.Lock()
	adSightState.lastRun = map[string]time.Time{}
	adSightState.mu.Unlock()
}

func TestANetintelResultIsTurnedIntoSightingsWithItsPeerAsObserver(t *testing.T) {
	withFreshADSightings(t)
	withFreshADSightRateLimit(t)

	autoFileADSighting("netintel dns arp", "12D3KooWPeer", netintelTextFor("sevenkingdoms.local", "kingslanding"))

	ds := adSightings.Domains()
	if len(ds) != 1 || ds[0].Domain != "sevenkingdoms.local" {
		t.Fatalf("want one sighting of sevenkingdoms.local, got %+v", ds)
	}
	if len(ds[0].Observers) != 1 || ds[0].Observers[0] != "12D3KooWPeer" {
		t.Errorf("the observer is not the peer that ran netintel: %v", ds[0].Observers)
	}
}

func TestOnlyNetintelOutputIsScannedAndOnlyOnSuccess(t *testing.T) {
	withFreshADSightings(t)
	withFreshADSightRateLimit(t)
	srv := netintelTextFor("sevenkingdoms.local", "kingslanding")

	// Another command that happens to print the same line files nothing.
	autoFileADSighting("scan 10.0.0.0/24", "peer-a", srv)
	// A word that merely starts with netintel is not netintel.
	autoFileADSighting("netintelligence dns", "peer-a", srv)
	// No peer, no observer, no sighting.
	autoFileADSighting("netintel dns", "", srv)
	if n := len(adSightings.Domains()); n != 0 {
		t.Fatalf("non-netintel, or peerless, output filed %d domain(s)", n)
	}

	// An error result is prose and is never scanned — even if it quotes a
	// report. A success through the same funnel is, which proves the hook is
	// wired and the error case is not merely a dead path.
	q := newCmdQueue(10)
	q.register("cmd-err", "netintel dns", "peer-err", "repl")
	q.complete("cmd-err", srv, cmdError)
	time.Sleep(200 * time.Millisecond) // the hook runs in a goroutine
	if n := len(adSightings.Domains()); n != 0 {
		t.Fatalf("a cmdError result filed %d domain(s)", n)
	}

	q.register("cmd-ok", "netintel dns", "peer-ok", "repl")
	q.complete("cmd-ok", srv, cmdDone)
	deadline := time.Now().Add(3 * time.Second)
	for len(adSightings.Domains()) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	ds := adSightings.Domains()
	if len(ds) != 1 || len(ds[0].Observers) != 1 || ds[0].Observers[0] != "peer-ok" {
		t.Fatalf("a successful netintel result did not reach the store through complete(): %+v", ds)
	}
}

// A REPL dispatch that is not registered arrives at complete() with no peer,
// so there is no observer to name. This reads the source because dispatching
// for real needs a live mesh.
func TestTheREPLNetintelDispatchIsRegisteredSoItsResultCanBeAttributed(t *testing.T) {
	b, err := os.ReadFile("repl.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	i := strings.Index(src, `case "netintel":`)
	if i < 0 {
		t.Fatal(`the "netintel" case is gone from repl.go`)
	}
	body := src[i+len(`case "netintel":`):]
	if j := strings.Index(body, "\n\tcase "); j > 0 {
		body = body[:j]
	}
	regAt := strings.Index(body, "commandQueue.register(")
	waitAt := strings.Index(body, "client.WaitAsync(")
	if regAt < 0 {
		t.Fatal("the netintel dispatch is not registered: its result reaches complete() " +
			"with no peer and no command, so no observer can be named")
	}
	if waitAt < 0 || regAt > waitAt {
		t.Error("the dispatch is registered after WaitAsync, by which time the result may already be in")
	}
	reg := body[regAt:]
	if j := strings.Index(reg, ")"); j > 0 {
		reg = reg[:j]
	}
	for _, want := range []string{"peer", "netCmd"} {
		if !strings.Contains(reg, want) {
			t.Errorf("the registration does not carry %q: %s", want, reg)
		}
	}
	// WaitAsync hands the response to its waiter and never to the async
	// channel, so registering alone leaves a phantom running entry and the
	// result never reaches the funnel. The REPL must settle it itself.
	settleAt := strings.Index(body, "commandQueue.settle(")
	if settleAt < 0 || settleAt < waitAt {
		t.Error("the REPL never settles the registered command after WaitAsync returns")
	}
}

func waitForADDomains(t *testing.T, n int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for len(adSightings.Domains()) < n && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
}

// The REPL sequence, against the queue directly (WaitAsync needs a live mesh):
// register, then settle with what WaitAsync returned.
func TestAnInlineREPLNetintelResultIsTerminalAndFilesTheSighting(t *testing.T) {
	withFreshADSightings(t)
	withFreshADSightRateLimit(t)
	q := newCmdQueue(10)

	q.register("cmd-repl", "netintel dns", "peer-repl", "repl")
	q.settle("cmd-repl", netintelTextFor("sevenkingdoms.local", "kingslanding"), nil)

	it, ok := q.get("cmd-repl")
	if !ok || it.Status != cmdDone {
		t.Fatalf("the entry is not terminal (a phantom running command): %+v ok=%v", it, ok)
	}
	waitForADDomains(t, 1)
	ds := adSightings.Domains()
	if len(ds) != 1 || len(ds[0].Observers) != 1 || ds[0].Observers[0] != "peer-repl" {
		t.Fatalf("the inline result did not reach the store with its peer: %+v", ds)
	}
}

func TestAFailedREPLNetintelIsMarkedErrorAndAnOutstandingOneStaysRunning(t *testing.T) {
	withFreshADSightings(t)
	withFreshADSightRateLimit(t)
	q := newCmdQueue(10)

	q.register("cmd-fail", "netintel dns", "peer-x", "repl")
	q.settle("cmd-fail", "", errors.New("boom"))
	if it, _ := q.get("cmd-fail"); it.Status != cmdError {
		t.Errorf("a failed dispatch is %q, want error", it.Status)
	}

	// A timeout means the result is genuinely still outstanding: the late
	// async path completes it, so it must not be marked done here.
	q.register("cmd-slow", "netintel dns", "peer-x", "repl")
	q.settle("cmd-slow", "", errors.New("timeout"))
	if it, _ := q.get("cmd-slow"); it.Status != cmdRunning {
		t.Errorf("a timed-out dispatch is %q, want running", it.Status)
	}
	if n := len(adSightings.Domains()); n != 0 {
		t.Errorf("a failed or outstanding dispatch filed %d domain(s)", n)
	}
}

func TestAnEmptyReportDoesNotSpendThePeersWindow(t *testing.T) {
	withFreshADSightings(t)
	withFreshADSightRateLimit(t)

	autoFileADSighting("netintel dns", "peer-a", "Passive network intel (iface=eth0, 1s, 3 frames):\n")
	autoFileADSighting("netintel dns", "peer-a", netintelTextFor("sevenkingdoms.local", "kingslanding"))

	if n := len(adSightings.Domains()); n != 1 {
		t.Errorf("an empty report blocked a richer one from the same peer: %d domain(s)", n)
	}
}

func TestAChattyPeerCannotTurnTheStoreIntoItsLog(t *testing.T) {
	withFreshADSightings(t)
	withFreshADSightRateLimit(t)

	autoFileADSighting("netintel dns", "chatty", netintelTextFor("sevenkingdoms.local", "kingslanding"))
	autoFileADSighting("netintel dns", "chatty", netintelTextFor("essos.local", "meereen"))

	ds := adSightings.Domains()
	if len(ds) != 1 || ds[0].Domain != "sevenkingdoms.local" {
		t.Fatalf("the second result inside the window was not skipped: %+v", ds)
	}

	// The window is per peer: another peer is not throttled by this one.
	autoFileADSighting("netintel dns", "quiet", netintelTextFor("essos.local", "meereen"))
	if n := len(adSightings.Domains()); n != 2 {
		t.Errorf("a second peer was throttled by the first: %d domain(s)", n)
	}
}
