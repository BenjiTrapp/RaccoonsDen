package tdc

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// fakeTDC serves canned responses matching the real TDC web API contract.
func fakeTDC(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()

	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{
			"detonator_agent": {"online": true, "data": {"in_use": false}},
			"detonator": {"online": false},
			"litterbox": {"online": true},
			"fibratus": {"online": true},
			"rustinel": {"online": true, "alerts_count": 4},
			"sysmon": {"online": false}
		}`))
	})

	mux.HandleFunc("/api/submit", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		if _, _, err := r.FormFile("file"); err != nil {
			http.Error(w, "no file", 400)
			return
		}
		if r.FormValue("target") != "both" {
			http.Error(w, "bad target", 400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{
			"ioc_feed": {"status": "added"},
			"agent": {"status": 200, "data": {"pid": 4321}},
			"litterbox": {"status": 200, "data": {"file_info": {"sha256": "abc123"}}},
			"litterbox_static": {"status": 200, "triggered": true},
			"litterbox_dynamic": {"status": 200, "triggered": true, "target": "pid:4321"},
			"beacon_scan": {"triggered": true, "tools": ["Hunt-Sleeping-Beacons"]},
			"file_info": {"name": "payload.exe", "size": 2048, "sha256": "abc123", "litterbox_hash": "abc123", "agent_pid": 4321}
		}`))
	})

	mux.HandleFunc("/api/detonation/results", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{
			"sha256": "abc123", "pid": "4321",
			"litterbox_online": true,
			"ready": {"static": true, "dynamic": true, "fibratus": true},
			"verdict": {"label": "MALICIOUS", "score": 6, "reasons": ["2 critical EDR alert(s)", "PE-Sieve flagged injected/replaced code"]},
			"edr_status": {"fibratus_online": true, "rustinel_online": true},
			"fibratus_alert_count": 2,
			"fibratus_alerts": [
				{"rule": "Suspicious Process Spawn", "severity": "critical", "pid": 4321, "process_image": "C:\\payload.exe", "command_line": "payload.exe -x"},
				{"rule": "LSASS Access", "severity": "high", "pid": 4321, "process_name": "payload.exe"}
			],
			"litterbox_static": {"pe": {"imports": 12}},
			"litterbox_dynamic": {"pe_sieve": {"suspicious": 1}},
			"litterbox_info": {"score": 8},
			"hunt_sleeping_beacons": {"suspicious_count": 1},
			"agent": {"online": true, "execution": {"pid": 4321, "stdout": "hello", "stderr": ""}}
		}`))
	})

	return httptest.NewServer(mux)
}

func TestStatusDecode(t *testing.T) {
	srv := fakeTDC(t)
	defer srv.Close()
	c := NewClient(srv.URL)
	st, err := c.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !st.DetonatorAgent.Online || !st.LitterBox.Online || !st.Fibratus.Online {
		t.Errorf("expected agent/litterbox/fibratus online, got %+v", st)
	}
	if st.Detonator.Online {
		t.Error("detonator should be offline")
	}
	if st.Rustinel.AlertsCount != 4 {
		t.Errorf("rustinel alerts = %d, want 4", st.Rustinel.AlertsCount)
	}
}

func TestSubmitDecode(t *testing.T) {
	srv := fakeTDC(t)
	defer srv.Close()

	// Need a real file to upload.
	f := t.TempDir() + "/payload.exe"
	if err := os.WriteFile(f, []byte("MZfake-payload"), 0o600); err != nil {
		t.Fatal(err)
	}

	c := NewClient(srv.URL)
	sr, err := c.Submit(context.Background(), f, "both")
	if err != nil {
		t.Fatal(err)
	}
	if sr.FileInfo.SHA256 != "abc123" {
		t.Errorf("sha256 = %q", sr.FileInfo.SHA256)
	}
	if sr.FileInfo.PID() != "4321" {
		t.Errorf("pid = %q, want 4321", sr.FileInfo.PID())
	}
	if !sr.LitterBoxStatic.Triggered || !sr.LitterBoxDynamic.Triggered {
		t.Error("expected static+dynamic triggered")
	}

	if err := c.rejectBadTarget(); err != nil {
		t.Fatal(err)
	}
}

// rejectBadTarget confirms Submit validates the target before any I/O.
func (c *Client) rejectBadTarget() error {
	_, err := c.Submit(context.Background(), "/nonexistent", "bogus")
	if err == nil || !strings.Contains(err.Error(), "invalid target") {
		return errUnexpected
	}
	return nil
}

var errUnexpected = &strErr{"expected invalid-target error"}

type strErr struct{ s string }

func (e *strErr) Error() string { return e.s }

func TestPollAndHelpers(t *testing.T) {
	srv := fakeTDC(t)
	defer srv.Close()
	c := NewClient(srv.URL)

	sr := &SubmitResult{}
	sr.FileInfo = FileInfo{SHA256: "abc123", LitterboxHash: "abc123", Name: "payload.exe"}

	var ticks int
	res, err := c.PollUntilReady(context.Background(), sr, 10*time.Millisecond, time.Second, func(*Results) { ticks++ })
	if err != nil {
		t.Fatal(err)
	}
	if !res.Ready.Done() {
		t.Error("ready should be done")
	}
	if res.Verdict.Label != "MALICIOUS" || res.Verdict.Score != 6 {
		t.Errorf("verdict = %+v", res.Verdict)
	}
	if res.AlertCount != 2 || len(res.Alerts) != 2 {
		t.Errorf("alerts = %d/%d", res.AlertCount, len(res.Alerts))
	}
	if res.Alerts[0].Name() != "Suspicious Process Spawn" {
		t.Errorf("alert name = %q", res.Alerts[0].Name())
	}
	if score, ok := res.LitterBoxScore(); !ok || score != 8 {
		t.Errorf("litterbox score = %v/%v", score, ok)
	}
	if !res.HasDynamic() || !res.HasStatic() || !res.HasBeaconHits() {
		t.Error("expected dynamic+static+beacon data present")
	}
	if ticks == 0 {
		t.Error("onTick was never called")
	}
}

func TestReadyDone(t *testing.T) {
	if (Ready{Static: true, Dynamic: true}).Done() {
		t.Error("missing fibratus should not be done")
	}
	if !(Ready{true, true, true}).Done() {
		t.Error("all-true should be done")
	}
}

func TestNonEmptyJSON(t *testing.T) {
	cases := map[string]bool{
		`null`: false, `{}`: false, `[]`: false, `""`: false, ``: false,
		`{"a":1}`: true, `[1]`: true,
	}
	for in, want := range cases {
		if got := nonEmptyJSON([]byte(in)); got != want {
			t.Errorf("nonEmptyJSON(%q) = %v, want %v", in, got, want)
		}
	}
}
