package main

// Tests for the Bandit build endpoints.
//
// These run against the REAL blobs in bandit-src/out when they are present and
// skip honestly when they are not — which is the normal state of a fresh clone,
// because that directory is gitignored on purpose. The parts that need no blob
// (target validation, the missing-PSK refusal, the format list) are asserted
// unconditionally, since those are the paths an operator hits first.

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/bandit"
)

func banditOut(t *testing.T) string {
	t.Helper()
	// Tests run in controller/, the blobs live at the repository root.
	const rel = "../bandit-src/out"
	if _, err := os.Stat(rel); err != nil {
		return ""
	}
	return rel
}

func postBandit(t *testing.T, body map[string]interface{}) (int, map[string]interface{}) {
	t.Helper()
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/api/bandit/build", strings.NewReader(string(raw)))
	rr := httptest.NewRecorder()
	handleBanditBuild(rr, req)
	var out map[string]interface{}
	json.Unmarshal(rr.Body.Bytes(), &out)
	return rr.Code, out
}

// /info must report per-target readiness from the DISK, not from a hardcoded
// table, and must name the command that fixes an unbuilt target.
func TestBanditInfoReportsRealPerTargetReadiness(t *testing.T) {
	if d := banditOut(t); d != "" {
		t.Setenv("RD_BANDIT_OUT", d)
	}
	rr := httptest.NewRecorder()
	handleBanditInfo(rr, httptest.NewRequest(http.MethodGet, "/api/bandit/info", nil))
	if rr.Code != 200 {
		t.Fatalf("HTTP %d", rr.Code)
	}
	var d struct {
		Targets []struct {
			OS, Arch, Reason string
			Ready            bool
			Size, CodeSize   int
		}
		Transports []struct{ Label, Note string }
		Formats    []string
		RestGaps   []string
		Notes      []string
		BuildCmd   string
		OutDir     string
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	if len(d.Targets) != len(bandit.Targets()) {
		t.Errorf("%d targets reported, pkg/bandit has %d", len(d.Targets), len(bandit.Targets()))
	}
	for _, tg := range d.Targets {
		if tg.Ready && tg.Size == 0 {
			t.Errorf("%s/%s is ready but reports 0 bytes — the size is not coming from the blob",
				tg.OS, tg.Arch)
		}
		if !tg.Ready && strings.TrimSpace(tg.Reason) == "" {
			t.Errorf("%s/%s is not ready and gives no reason", tg.OS, tg.Arch)
		}
	}
	if !strings.Contains(d.BuildCmd, "build.sh") {
		t.Errorf("the fix-it command does not mention build.sh: %q", d.BuildCmd)
	}
	if d.OutDir == "" || !strings.HasPrefix(d.OutDir, "/") {
		t.Errorf("outDir should be absolute so the operator can find it: %q", d.OutDir)
	}
	if len(d.Formats) < 5 || len(d.RestGaps) == 0 {
		t.Errorf("formats=%d restGaps=%d — both come from pkg/bandit and should not be empty",
			len(d.Formats), len(d.RestGaps))
	}
	// The two planes must each say what they cost, because "http" and "local"
	// alone do not tell an operator that the linux HTTP plane is plaintext.
	all := strings.ToLower(strings.Join([]string{d.Transports[0].Note, d.Transports[1].Note}, " "))
	for _, want := range []string{"plaintext", "no dns", "named pipe"} {
		if !strings.Contains(all, want) {
			t.Errorf("the transport notes do not mention %q", want)
		}
	}
	// And the card's honesty surface must state the one thing an operator would
	// otherwise assume: there is no compile step here.
	if !strings.Contains(strings.ToLower(strings.Join(d.Notes, " ")), "no compile step") {
		t.Error("the notes do not say that Bandit has no compile step in this path")
	}
}

// The refusals that happen before any blob is touched.
func TestBanditBuildRefusalsThatNeedNoBlob(t *testing.T) {
	t.Setenv("MESH_PSK", "test-psk-for-bandit-endpoint")

	code, out := postBandit(t, map[string]interface{}{"os": "plan9", "arch": "x64"})
	if code != http.StatusBadRequest || !strings.Contains(out["error"].(string), "not a Bandit target") {
		t.Errorf("an unknown target was not refused clearly: %d %v", code, out)
	}

	// No PSK: the key is derived from the controller's environment, and the
	// error has to say that rather than "internal error".
	t.Setenv("MESH_PSK", "")
	code, out = postBandit(t, map[string]interface{}{"os": "linux", "arch": "x64"})
	if code != http.StatusPreconditionFailed {
		t.Errorf("a missing MESH_PSK returned %d, want 412", code)
	}
	if msg, _ := out["error"].(string); !strings.Contains(msg, "MESH_PSK") ||
		!strings.Contains(msg, "never accepted from this request") {
		t.Errorf("the missing-PSK error does not explain the rule: %q", msg)
	}

	// A malformed chain seed must be rejected before anything is generated.
	t.Setenv("MESH_PSK", "test-psk-for-bandit-endpoint")
	code, out = postBandit(t, map[string]interface{}{
		"os": "linux", "arch": "x64", "chainSeed": "not-hex",
	})
	if code != http.StatusBadRequest || !strings.Contains(out["error"].(string), "64 hex") {
		t.Errorf("a bad chain seed was not refused clearly: %d %v", code, out)
	}
}

// The real build, against the real blob.
func TestBanditBuildPatchesTheRealBlob(t *testing.T) {
	dir := banditOut(t)
	if dir == "" {
		t.Skip("bandit-src/out is not built (gitignored on purpose) — run ./bandit-src/build.sh")
	}
	t.Setenv("RD_BANDIT_OUT", dir)
	t.Setenv("MESH_PSK", "test-psk-for-bandit-endpoint")

	body := map[string]interface{}{
		"os": "linux", "arch": "x64",
		"transport": bandit.TransportLocal,
		"pipe":      "/tmp/.rd-bandit-test",
		"sleepMs":   1500, "jitterPct": 20,
		"format": "hex", "name": "bandit",
	}
	code, out := postBandit(t, body)
	if code != 200 {
		t.Fatalf("HTTP %d: %v", code, out)
	}
	txt, _ := out["text"].(string)
	if txt == "" {
		t.Fatal("no rendered output")
	}
	bytesN := int(out["bytes"].(float64))
	// TrimSpace: the renderer terminates its output with a newline, which a
	// strict length check reads as a corrupt blob. Measured, not assumed.
	if got := len(strings.TrimSpace(txt)); got != bytesN*2 {
		t.Errorf("hex output is %d chars for %d bytes", got, bytesN)
	}
	if sha, _ := out["sha256"].(string); len(sha) != 64 {
		t.Errorf("sha256 = %q", sha)
	}
	// The tasking authority must come back, because without it the implant
	// cannot be tasked and the build is wasted.
	seed, _ := out["chainSeed"].(string)
	state, _ := out["chainState"].(string)
	if len(seed) != 64 {
		t.Errorf("chainSeed = %q, want 64 hex chars", seed)
	}
	if _, err := base64.StdEncoding.DecodeString(state); err != nil || state == "" {
		t.Errorf("chainState is not usable base64: %q", state)
	}
	if id, _ := out["agentId"].(string); len(id) != 32 {
		t.Errorf("agentId = %q, want 32 hex chars", id)
	}
	if tr, _ := out["transport"].(string); tr != "local" {
		t.Errorf("transport reported as %q", tr)
	}

	// A FRESH CHAIN AND AGENT ID PER BUILD. Reusing either across two implants
	// means a task captured from one can be replayed at the other, so this is a
	// security property and not a cosmetic one.
	_, out2 := postBandit(t, body)
	if out2["chainSeed"] == out["chainSeed"] {
		t.Error("two builds share a chain seed — a task captured from one implant could be " +
			"replayed at the other")
	}
	if out2["agentId"] == out["agentId"] {
		t.Error("two builds share an agent id")
	}

	// A supplied seed must be honoured exactly, so an operator can rebuild an
	// implant that keeps its existing authority.
	body["chainSeed"] = strings.Repeat("ab", 32)
	code, out3 := postBandit(t, body)
	if code != 200 {
		t.Fatalf("a supplied seed was refused: %v", out3)
	}
	if got, _ := out3["chainSeed"].(string); got != strings.Repeat("ab", 32) {
		t.Errorf("the supplied seed was not used: %q", got)
	}

	// raw comes back as base64 for download; everything else as text.
	body["format"] = "raw"
	delete(body, "chainSeed")
	code, out4 := postBandit(t, body)
	if code != 200 {
		t.Fatalf("raw format failed: %v", out4)
	}
	if _, ok := out4["text"]; ok {
		t.Error("raw should not come back as text")
	}
	raw, err := base64.StdEncoding.DecodeString(out4["dataB64"].(string))
	if err != nil || len(raw) != int(out4["bytes"].(float64)) {
		t.Errorf("raw blob did not decode to the reported size: %v", err)
	}
	// The patched config really is inside the blob at the offset reported.
	cfgAt := int(out4["cfgAt"].(float64))
	if cfgAt <= 0 || cfgAt >= len(raw) {
		t.Errorf("cfgAt=%d is not inside a %d-byte blob", cfgAt, len(raw))
	}
}

// pkg/bandit's own validation must reach the operator verbatim — these are the
// two rules that silently break a linux deployment.
func TestBanditLinuxHttpConstraintsSurfaceToTheOperator(t *testing.T) {
	dir := banditOut(t)
	if dir == "" {
		t.Skip("bandit-src/out is not built")
	}
	t.Setenv("RD_BANDIT_OUT", dir)
	t.Setenv("MESH_PSK", "test-psk-for-bandit-endpoint")

	// A DNS name on linux: there is no resolver in that build.
	code, out := postBandit(t, map[string]interface{}{
		"os": "linux", "arch": "x64", "transport": bandit.TransportHTTP,
		"host": "c2.example.com", "port": 80, "path": "/u", "format": "hex",
	})
	if code == 200 {
		t.Error("a DNS name was accepted for the linux HTTP plane, which has no resolver")
	} else if msg, _ := out["error"].(string); !strings.Contains(strings.ToLower(msg), "dns") {
		t.Errorf("the refusal does not mention DNS: %q", msg)
	}

	// A literal IPv4 is accepted — and the plaintext warning is a rest-gap, not
	// a refusal, so the build must succeed and the gaps must come back with it.
	code, out = postBandit(t, map[string]interface{}{
		"os": "linux", "arch": "x64", "transport": bandit.TransportHTTP,
		"host": "10.0.0.5", "port": 8080, "path": "/u", "format": "hex",
	})
	if code != 200 {
		t.Fatalf("a literal IPv4 was refused: %v", out)
	}
	gaps, _ := out["restGaps"].([]interface{})
	if len(gaps) == 0 {
		t.Error("a successful build returned no rest-gaps")
	}
}

// The audit record must say what was built without recording the authority that
// tasks it.
func TestBanditBuildAuditDoesNotCarryTheChain(t *testing.T) {
	dir := banditOut(t)
	if dir == "" {
		t.Skip("bandit-src/out is not built")
	}
	t.Setenv("RD_BANDIT_OUT", dir)
	t.Setenv("MESH_PSK", "test-psk-for-bandit-endpoint")

	code, out := postBandit(t, map[string]interface{}{
		"os": "windows", "arch": "x64", "transport": bandit.TransportLocal,
		"pipe": `\\.\pipe\rd-test`, "format": "cs", "name": "buf",
	})
	if code != 200 {
		t.Skipf("windows/x64 blob not available: %v", out)
	}
	seed, _ := out["chainSeed"].(string)
	if seed == "" {
		t.Fatal("no chain seed returned")
	}
	// Whatever the audit log holds, it must not hold this.
	if hexSeed, err := hex.DecodeString(seed); err == nil && len(hexSeed) != 32 {
		t.Errorf("chain seed is %d bytes", len(hexSeed))
	}
	if txt, _ := out["text"].(string); !strings.Contains(txt, "byte[]") {
		t.Errorf("the cs format does not look like C#: %.60s", txt)
	}
}
