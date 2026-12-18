package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/buildreq"
	"runtime"
)

// THE PREFLIGHT'S OPTIONS HAVE TO REACH IT.
//
// Found 2026-11-19: the handler built buildreq.Options from three query
// parameters — garble, goos, shellcode — and nothing else. Every other field
// that changes a verdict was therefore unreachable from the operator's screen:
// the whole Rust path (Language, RustTarget) and every CORE requirement
// (Gatekeeper, Obfs, and now TLSMimic). pkg/buildreq's Rust rows, its
// gatekeeper and obfs blocks and their careful wording were all dead code as
// far as an operator was concerned.
//
// That is the defect class this tree keeps shipping — a guard that cannot
// fire — so it gets a test that fails when a field is added to Options and not
// wired here, rather than a comment asking the next person to remember.

// wiredField is one Options field an operator can set: the query parameter that
// sets it, a value to send, and what the field must then hold.
//
// THE VALUE AND THE WANT ARE THE POINT. This table used to be
// `map[string]string` from field name to parameter name, and the parameter names
// WERE NEVER USED — the test only checked that each field of Options appeared as
// a key. So the natural response to a red test, adding the field to the map,
// turned it green with the handler untouched: a guard that cannot fire, which is
// the exact defect class the comment above says this file exists to prevent.
type wiredField struct {
	param string
	// send is the query value, and want is what Options must carry after the
	// handler has parsed it. They differ for a bool, where the wire is "1".
	send string
	want any
	why  string
}

// fieldsThatMustBeWired are the Options fields an operator can set and that
// change an answer. HostOS is excluded deliberately: it is the controller's own
// runtime.GOOS, not the operator's choice.
var fieldsThatMustBeWired = map[string]wiredField{
	"Garble": {param: "garble", send: "1", want: true,
		why: "the one that was already wired; kept so the table is the whole surface"},
	"GOOS": {param: "goos", send: "windows", want: "windows",
		why: "a STRING, and sent as something other than the linux every other case uses, " +
			"so a handler hard-coding it would be caught"},
	"HasShellcode": {param: "shellcode", send: "1", want: true},
	"Language": {param: "language", send: "rust", want: "rust",
		why: "without it every Rust row in pkg/buildreq is unreachable from the screen"},
	"RustTarget": {param: "rust_target", send: buildreq.TargetLinuxArm64,
		want: buildreq.TargetLinuxArm64},
	"Gatekeeper": {param: "gatekeeper", send: "1", want: true,
		why: "a requirement on the CORE: dropped, the operator sees a green verdict for a " +
			"build whose connections will not complete"},
	"Obfs":     {param: "obfs", send: "1", want: true},
	"TLSMimic": {param: "tls_mimic", send: "1", want: true},
}

func TestEveryOperatorSettableOptionIsWiredIntoThePreflight(t *testing.T) {
	// The list has to stay complete. A new field in Options that an operator can
	// set is a new query parameter, and without this check it arrives as a zero
	// value that silently reads as "off".
	typ := reflect.TypeOf(buildreq.Options{})
	for i := 0; i < typ.NumField(); i++ {
		name := typ.Field(i).Name
		if name == "HostOS" {
			continue
		}
		if _, ok := fieldsThatMustBeWired[name]; !ok {
			t.Errorf("buildreq.Options has a field %q that this test does not know about. If an "+
				"operator can set it, wire it into the preflight handler and add it here; if they "+
				"cannot, say so beside HostOS", name)
		}
	}

	// AND EVERY ENTRY DRIVES THE HANDLER, one parameter at a time, so the field
	// is reached through the HTTP surface an operator actually uses. One at a
	// time rather than all together, because a handler that assigns the same
	// query value to two fields passes a combined request and fails this.
	for name, f := range fieldsThatMustBeWired {
		t.Run(name, func(t *testing.T) {
			// goos is always sent: the preflight needs a target to answer at
			// all, and for the GOOS case the parameter under test IS it.
			query := "?goos=linux&" + f.param + "=" + f.send
			if name == "GOOS" {
				query = "?" + f.param + "=" + f.send
			}
			opt := preflightOptions(t, query)

			got := reflect.ValueOf(opt).FieldByName(name)
			if !got.IsValid() {
				t.Fatalf("buildreq.Options has no field %q any more", name)
			}
			if !reflect.DeepEqual(got.Interface(), f.want) {
				t.Errorf("sending %s=%s left Options.%s as %#v, want %#v. The field is "+
					"unreachable from the operator's screen, so every rule in pkg/buildreq "+
					"that reads it is dead code as far as they are concerned. %s",
					f.param, f.send, name, got.Interface(), f.want, f.why)
			}
		})
	}
}

// AND NO TWO FIELDS MAY SHARE A QUERY PARAMETER, which would make the loop above
// pass while one of them was never settable on its own.
func TestNoTwoOptionsShareAQueryParameter(t *testing.T) {
	seen := map[string]string{}
	for name, f := range fieldsThatMustBeWired {
		if prev, dup := seen[f.param]; dup {
			t.Errorf("%s and %s both claim the query parameter %q", prev, name, f.param)
		}
		seen[f.param] = name
	}
}

func preflightOptions(t *testing.T, query string) buildreq.Options {
	t.Helper()
	mux := http.NewServeMux()
	registerBuildPreflight(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/api/evasion/preflight"+query, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("the preflight answered %d", rec.Code)
	}
	var body struct {
		Options buildreq.Options `json:"options"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decoding the answer: %v", err)
	}
	return body.Options
}

func TestThePreflightHonoursTheRustLanguageAndItsTarget(t *testing.T) {
	opt := preflightOptions(t, "?goos=linux&language=rust&rust_target="+buildreq.TargetLinuxArm64)
	if opt.Language != "rust" {
		t.Errorf("language came through as %q; the Rust rows are unreachable without it", opt.Language)
	}
	if opt.RustTarget != buildreq.TargetLinuxArm64 {
		t.Errorf("rust_target came through as %q", opt.RustTarget)
	}
}

func TestThePreflightHonoursTheCoreRequirements(t *testing.T) {
	// Gatekeeper, Obfs and TLSMimic are requirements on the CORE, and each has
	// a carefully worded block in pkg/buildreq explaining a failure that is
	// otherwise silent. A handler that drops them shows the operator a green
	// verdict for a build whose connections will not complete.
	opt := preflightOptions(t, "?goos=linux&gatekeeper=1&obfs=1&tls_mimic=1")
	if !opt.Gatekeeper || !opt.Obfs || !opt.TLSMimic {
		t.Errorf("the core requirements came through as %+v", opt)
	}
}

func TestARustCoreWithTlsMimicIsReportedUnworkableThroughTheApi(t *testing.T) {
	// End to end through the handler, because that is where it was broken: the
	// rule existed in pkg/buildreq and no screen could reach it.
	mux := http.NewServeMux()
	registerBuildPreflight(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET",
		"/api/evasion/preflight?goos=linux&language=rust&rust_target="+
			buildreq.TargetLinuxArm64+"&tls_mimic=1", nil))

	var body struct {
		Verdicts []buildreq.Verdict `json:"verdicts"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decoding: %v", err)
	}
	if len(body.Verdicts) == 0 {
		t.Fatal("the preflight returned no verdicts at all")
	}
	for _, v := range body.Verdicts {
		if v.Workable {
			t.Errorf("strategy %q/%q is workable for a Rust core with --tls-mimic, which the core "+
				"cannot produce", v.Strategy, v.Mode)
		}
		if v.Blocked != "" && !strings.Contains(v.Blocked, "tls-mimic") &&
			!strings.Contains(v.Blocked, "Go-path mode") {
			t.Errorf("strategy %q is blocked without naming why: %s", v.Strategy, v.Blocked)
		}
	}
}

// TestTheBuilderSendsTheCoreRequirementsToThePreflight closes the other half of
// the same gap: the handler now reads gatekeeper, obfs and tls_mimic, and the
// screen has to send them or the wiring is still one-ended.
//
// It reads the template rather than driving a browser, because what is being
// checked is that the query string carries the parameters at all — the kind of
// omission that makes a verdict quietly wrong rather than visibly broken.
func TestTheBuilderSendsTheCoreRequirementsToThePreflight(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "static", "evasion.gohtml"))
	if err != nil {
		t.Fatalf("reading the builder template: %v", err)
	}
	src := string(raw)

	i := strings.Index(src, "async function pfLoad(")
	if i < 0 {
		t.Fatal("pfLoad is gone from the template; this test needs rewriting against whatever " +
			"replaced it")
	}
	// The query is built in the first lines of the function.
	// `min` IS A BUILTIN since Go 1.21. This file used to define its own at the
	// bottom, which compiled and shadowed it — harmless here and a trap in
	// general, since the local one takes two ints where the builtin is variadic
	// and generic.
	window := src[i:min(i+1600, len(src))]
	for _, param := range []string{"gatekeeper=", "obfs=", "tls_mimic="} {
		if !strings.Contains(window, param) {
			t.Errorf("pfLoad does not send %q, so pkg/buildreq's block for it can never reach an "+
				"operator: the rule exists, is tested, and the screen shows a green verdict for a "+
				"build whose connections will not complete", param)
		}
	}
}

// THE PREFLIGHT HANDS BACK THE RUST TARGETS, so the console does not keep a
// second copy of the list.
//
// THE DRIFT THIS PREVENTS: the Rust requirements are per-TARGET, so the target
// is a choice an operator makes — and a picker filled from a hard-coded list in
// the page would offer a triple `pkg/buildreq` has no requirements row for. That
// is a buildable-looking option with no verdict behind it, which is the same
// "preflight promises a plan the build cannot keep" failure the whole screen
// exists to prevent, one field along.
func TestThePreflightHandsBackTheRustTargets(t *testing.T) {
	mux := http.NewServeMux()
	registerBuildPreflight(mux)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/api/evasion/preflight?goos=linux&language=rust", nil))

	var body struct {
		RustTargets []string `json:"rust_targets"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decoding the preflight: %v", err)
	}
	if len(body.RustTargets) != len(buildreq.RustTargets) {
		t.Fatalf("the preflight returns %d rust targets and buildreq knows %d; a target with "+
			"no entry cannot be chosen and an entry with no target has no verdict",
			len(body.RustTargets), len(buildreq.RustTargets))
	}
	want := buildreq.RustTargetTriples()
	for i, got := range body.RustTargets {
		if got != want[i] {
			t.Errorf("target %d is %q, buildreq says %q", i, got, want[i])
		}
	}
}

// THE PREFLIGHT KNOWS WHICH HOST IT IS RUNNING ON.
//
// THE DEFECT THIS PINS: `registerBuildPreflight` never set `Options.HostOS`, and
// `rustNeeds` only applies its Apple-host block when `hostOS != ""`. So on a
// Linux or Windows controller BOTH `*-apple-darwin` triples reported WORKABLE —
// cargo is all they need — and the build then failed. That is the exact shape of
// "a target the host cannot build, offered and then failed in the build" the
// preflight exists to prevent, and `goHostOSArch()` was one line away.
//
// The earlier wiring test excused HostOS as "the controller's own runtime.GOOS,
// not the operator's choice", which is the argument for the HANDLER filling it
// in — not for leaving it zero.
func TestThePreflightTellsBuildreqWhichHostItIsOn(t *testing.T) {
	mux := http.NewServeMux()
	registerBuildPreflight(mux)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET",
		"/api/evasion/preflight?goos=linux&language=rust&rust_target=aarch64-apple-darwin", nil))

	var body struct {
		Options struct {
			HostOS string `json:"host_os"`
		} `json:"options"`
		Verdicts []struct {
			Strategy string `json:"strategy"`
			Mode     string `json:"mode"`
			Workable bool   `json:"workable"`
			Blocked  string `json:"blocked"`
		} `json:"verdicts"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decoding the preflight: %v", err)
	}
	if body.Options.HostOS == "" {
		t.Error("the preflight does not tell pkg/buildreq which host it is on, so every " +
			"host-dependent block in the Rust table is skipped and an unbuildable target " +
			"reports workable")
	}
	if body.Options.HostOS != runtime.GOOS {
		t.Errorf("HostOS is %q and this host is %q", body.Options.HostOS, runtime.GOOS)
	}

	// On a host that is not darwin, an Apple target must not come back workable.
	if runtime.GOOS != "darwin" {
		for _, v := range body.Verdicts {
			if v.Mode == "stageless" && v.Workable {
				t.Errorf("%s/%s reports workable for aarch64-apple-darwin on %s; the SDK is "+
					"not here and the build would fail", v.Strategy, v.Mode, runtime.GOOS)
			}
		}
	}
}
