package main

// THE VENDOR-ENGINE AXIS AND WHERE THE REQUEST CAME FROM.
//
// `/api/evasion/build/scan?engine=<path>` hands a filesystem path to
// scanengine.Open, which on Windows LOADS it as a library. The console is
// loopback-only and a job id is 64 random bits, but an id is an identifier and
// not a secret, so the parameter that loads code is fenced off from a page that
// is not the console's own.
//
// WHY NOT "POST ONLY", which was the first guard written here: a cross-origin
// POST preflights because of its Content-Type, and a plain `<form method="POST">`
// to this URL carries no Content-Type that triggers one — while the path rides in
// the query string under either method. The method is not what a foreign page
// lacks. Sec-Fetch-Site is: the browser sets it, script cannot override it, and a
// non-browser caller sends none at all.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// scanJobFixture registers a finished job with a real artifact on disk and
// returns its id. Mirrors the setup in buildscan_test.go.
func scanJobFixture(t *testing.T, id string) string {
	t.Helper()
	dir := t.TempDir()
	art := filepath.Join(dir, "rascal.exe")
	if err := os.WriteFile(art, []byte("plain text"), 0o644); err != nil {
		t.Fatal(err)
	}
	j := &buildJob{id: id, workDir: dir, createdAt: time.Now()}
	buildJobs.add(j)
	t.Cleanup(func() {
		buildJobs.mu.Lock()
		delete(buildJobs.jobs, j.id)
		buildJobs.mu.Unlock()
	})
	j.emit(buildEvent{Type: "done", Stage: stagePackage, State: "done", Path: art, Artifact: filepath.Base(art)})
	return id
}

// A FOREIGN PAGE IS REFUSED. `cross-site` is what the browser puts on a request
// from any origin that is not the console's.
func TestTheVendorEngineAxisIsRefusedToAForeignPage(t *testing.T) {
	id := scanJobFixture(t, "scanorigin-x")

	for _, site := range []string{"cross-site", "same-site"} {
		req := httptest.NewRequest(http.MethodGet,
			"/api/evasion/build/scan?job="+id+"&engine=/tmp/whatever.dll", nil)
		req.Header.Set("Sec-Fetch-Site", site)
		rec := httptest.NewRecorder()
		handleBuildScan(rec, req)

		if rec.Code != http.StatusForbidden {
			t.Errorf("Sec-Fetch-Site: %s got HTTP %d, want 403 — a page that is not the console's "+
				"could name a library for the controller to load", site, rec.Code)
		}
		if strings.Contains(rec.Body.String(), "\"vendor\"") {
			t.Errorf("Sec-Fetch-Site: %s still produced a vendor result", site)
		}
	}

	// AND THE SAME REQUEST UNDER POST IS REFUSED TOO. This is the assertion that
	// pins the reasoning rather than the first guard's conclusion: if the fence
	// were the method, this case would pass through, and a cross-origin form POST
	// is exactly the request that does not preflight.
	req := httptest.NewRequest(http.MethodPost,
		"/api/evasion/build/scan?job="+id+"&engine=/tmp/whatever.dll", nil)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec := httptest.NewRecorder()
	handleBuildScan(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("a cross-site POST got HTTP %d, want 403 — a method guard would have let this "+
			"through, which is why the fence is the origin and not the method", rec.Code)
	}
}

// THE CONSOLE'S OWN PAGE AND A NON-BROWSER CALLER BOTH STILL WORK. Without this,
// the guard above could be satisfied by refusing the axis to everybody.
func TestTheVendorEngineAxisStillWorksForTheConsoleAndForCurl(t *testing.T) {
	id := scanJobFixture(t, "scanorigin-ok")

	for _, h := range []struct{ name, site string }{
		{"the console's own page", "same-origin"},
		{"a typed URL / bookmark", "none"},
		{"curl (no Sec-Fetch-* at all)", ""},
	} {
		req := httptest.NewRequest(http.MethodGet,
			"/api/evasion/build/scan?job="+id+"&engine=/tmp/no-such.dll", nil)
		if h.site != "" {
			req.Header.Set("Sec-Fetch-Site", h.site)
		}
		rec := httptest.NewRecorder()
		handleBuildScan(rec, req)

		if rec.Code == http.StatusForbidden {
			t.Errorf("%s was refused the vendor-engine axis (HTTP 403); the guard is meant to "+
				"exclude a foreign page, not the operator", h.name)
			continue
		}
		var got map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Errorf("%s: response is not JSON: %v", h.name, err)
			continue
		}
		// The engine path does not exist, so the honest answer is a vendor
		// object carrying an error — not a missing key.
		vendor, ok := got["vendor"].(map[string]any)
		if !ok {
			t.Errorf("%s: no \"vendor\" object, so the axis the caller asked for silently did "+
				"not run: %+v", h.name, got)
			continue
		}
		if _, hasErr := vendor["error"]; !hasErr {
			t.Errorf("%s: vendor result has no error for an unopenable path: %+v", h.name, vendor)
		}
	}
}

// A SCAN WITHOUT THE PARAMETER IS NEVER ORIGIN-CHECKED. The fence exists for the
// one parameter that loads code; the scan itself is the operator's own artifact
// and a foreign page cannot read the response anyway.
func TestAPlainScanIsNotOriginFenced(t *testing.T) {
	id := scanJobFixture(t, "scanorigin-plain")
	req := httptest.NewRequest(http.MethodGet, "/api/evasion/build/scan?job="+id, nil)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec := httptest.NewRecorder()
	handleBuildScan(rec, req)
	if rec.Code == http.StatusForbidden {
		t.Error("a plain scan with no ?engine= was refused as cross-origin; the guard has " +
			"widened past the parameter it was written for")
	}
}
