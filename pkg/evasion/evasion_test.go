package evasion

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestProfile_EncodeDecodeRoundTrip(t *testing.T) {
	p, err := Get("stealth")
	if err != nil {
		t.Fatal(err)
	}
	enc, err := p.Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeProfile(enc)
	if err != nil {
		t.Fatalf("decode round-trip failed: %v", err)
	}
	if got.Name != p.Name || got.Keying.MinCPUs != p.Keying.MinCPUs {
		t.Errorf("round-trip mismatch: %+v vs %+v", got, p)
	}
}

func TestProfile_YAMLRoundTrip(t *testing.T) {
	p, err := Get("stealth")
	if err != nil {
		t.Fatal(err)
	}
	// Exercise the full malleable surface including the HTTP-identity knobs.
	p.Network.UserAgent = "Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0"
	p.Network.TLSHello = "firefox"
	p.Network.Headers = map[string]string{"X-Api-Key": "abc", "Accept-Language": "de-DE"}

	enc, err := p.EncodeYAML()
	if err != nil {
		t.Fatalf("EncodeYAML: %v", err)
	}
	// YAML keys must be the snake_case DSL names (yaml tags), not Go field names.
	for _, want := range []string{"user_agent:", "tls_hello:", "headers:", "poll_min_ms:"} {
		if !strings.Contains(string(enc), want) {
			t.Errorf("YAML missing snake_case key %q; got:\n%s", want, enc)
		}
	}
	if strings.Contains(string(enc), "useragent:") || strings.Contains(string(enc), "UserAgent:") {
		t.Errorf("YAML used Go field name instead of yaml tag; got:\n%s", enc)
	}

	got, err := DecodeProfileYAML(enc)
	if err != nil {
		t.Fatalf("DecodeProfileYAML: %v", err)
	}
	if got.Name != p.Name ||
		got.Network.UserAgent != p.Network.UserAgent ||
		got.Network.TLSHello != p.Network.TLSHello ||
		got.Network.Headers["X-Api-Key"] != "abc" ||
		got.Keying.MinCPUs != p.Keying.MinCPUs {
		t.Errorf("YAML round-trip mismatch:\n got %+v\nwant %+v", got.Network, p.Network)
	}
}

func TestExampleProfileYAML_Decodes(t *testing.T) {
	// Guard the shipped -profile example so it can never rot into an invalid form.
	raw, err := os.ReadFile(filepath.Join("..", "..", "examples", "profiles", "firefox-cdn.yaml"))
	if err != nil {
		t.Fatalf("read example profile: %v", err)
	}
	p, err := DecodeProfileYAML(raw)
	if err != nil {
		t.Fatalf("example profile does not decode: %v", err)
	}
	if p.Network.TLSHello != "firefox" || p.Network.UserAgent == "" {
		t.Errorf("example profile did not populate the identity knobs: %+v", p.Network)
	}
	// The example pairs a Firefox UA with a firefox hello — coherent, no mismatch.
	for _, f := range p.Network.Lint() {
		if f.Severity == LintError {
			t.Errorf("example profile has a lint error: %s: %s", f.Field, f.Message)
		}
	}
}

func TestDecodeProfileYAML_InvalidRejected(t *testing.T) {
	// Missing name => Validate() must reject (mirrors the JSON decoder).
	if _, err := DecodeProfileYAML([]byte("desc: no name here\n")); err == nil {
		t.Error("expected validation error for a profile without a name")
	}
	if _, err := DecodeProfileYAML([]byte(":\n  not valid yaml: [")); err == nil {
		t.Error("expected a YAML parse error")
	}
}

func TestProfile_ValidateCatchesInconsistency(t *testing.T) {
	p := &Profile{Name: "x", Launch: LaunchConfig{PPIDSpoof: true}}
	if err := p.Validate(); err == nil {
		t.Error("expected error for ppid_spoof without target")
	}
	p2 := &Profile{Name: "y", Disguise: DisguiseConfig{Timestomp: true}}
	if err := p2.Validate(); err == nil {
		t.Error("expected error for timestomp without ref")
	}
	if err := (&Profile{}).Validate(); err == nil {
		t.Error("expected error for empty name")
	}
}

func TestGet_UnknownProfile(t *testing.T) {
	if _, err := Get("does-not-exist"); err == nil {
		t.Error("expected error for unknown profile")
	}
	// Returned profile must be a copy: mutating it must not affect the template.
	a, _ := Get("standard")
	a.Disguise.ProcessName = "mutated"
	b, _ := Get("standard")
	if b.Disguise.ProcessName == "mutated" {
		t.Error("Get returned a shared reference, not a copy")
	}
}

// TestBuiltins_ValidateAndLintClean guards every built-in profile: it must pass
// Validate() and produce no LintError from Network.Lint() — kitgen aborts a build
// on a LintError, so a shipped preset that fails linting would be unusable.
func TestBuiltins_ValidateAndLintClean(t *testing.T) {
	for _, name := range Names() {
		p, err := Get(name)
		if err != nil {
			t.Fatalf("Get(%q): %v", name, err)
		}
		if err := p.Validate(); err != nil {
			t.Errorf("builtin %q fails Validate: %v", name, err)
		}
		for _, f := range p.Network.Lint() {
			if f.Severity == LintError {
				t.Errorf("builtin %q has a LintError (%s): %s", name, f.Field, f.Message)
			}
		}
	}
}

func TestNames_SortedAndComplete(t *testing.T) {
	names := Names()
	want := map[string]bool{
		"minimal": true, "standard": true, "stealth": true, "stealth-max": true,
		"teams-stealth": true,
		// Cover-identity siblings of "stealth" (see profiles.go).
		"onedrive-stealth": true, "edge-stealth": true, "slack-stealth": true, "zoom-stealth": true,
		// Mesh-transport presets (see profiles.go).
		"ratatoskr": true, "ratatoskr-hub": true,
		// Relay-transport presets (see profiles.go). These two are the ONLY
		// profiles that carry that transport, and TestNoExistingPresetGainsRly
		// holds every other entry in this list to that.
		"gjallarhorn-burst": true, "gjallarhorn-hub": true,
	}
	if len(names) != len(want) {
		t.Fatalf("got %d profiles, want %d: %v", len(names), len(want), names)
	}
	for _, n := range names {
		if !want[n] {
			t.Errorf("unexpected profile %q", n)
		}
	}
	for i := 1; i < len(names); i++ {
		if names[i-1] >= names[i] {
			t.Error("Names() not sorted")
		}
	}
}

func TestRestGaps_ReportsWindowsAndBOFGaps(t *testing.T) {
	p, _ := Get("stealth-max")
	gaps := p.RestGaps("linux")
	joined := strings.Join(gaps, "\n")
	// stealth-max enables ghosting/ppid/sideload/amsi/etw/threadless — all gaps.
	for _, want := range []string{"process_ghosting", "ppid_spoof", "patch_amsi", "blind_etw", "threadless_inject", "sleep_obfuscation"} {
		if !strings.Contains(joined, want) {
			t.Errorf("RestGaps missing expected gap %q; got:\n%s", want, joined)
		}
	}
	// minimal profile has no gaps.
	min, _ := Get("minimal")
	if g := min.RestGaps(runtime.GOOS); len(g) != 0 {
		t.Errorf("minimal profile should have no rest-gaps, got %v", g)
	}
}

func TestRestGaps_DisguiseGapOffLinux(t *testing.T) {
	p, _ := Get("standard") // ScrubArgv=true
	linGaps := strings.Join(p.RestGaps("linux"), "\n")
	if strings.Contains(linGaps, "scrub_argv") {
		t.Error("scrub_argv should NOT be a rest-gap on linux")
	}
	winGaps := strings.Join(p.RestGaps("windows"), "\n")
	if !strings.Contains(winGaps, "scrub_argv") {
		t.Error("scrub_argv SHOULD be a rest-gap on windows")
	}
	// mac-3: process disguise is now implemented natively on macOS (argv rewrite).
	darwinGaps := strings.Join(p.RestGaps("darwin"), "\n")
	if strings.Contains(darwinGaps, "scrub_argv") {
		t.Error("scrub_argv should NOT be a rest-gap on darwin after mac-3")
	}
}

// TestRestGaps_TelemetryPlatformAware locks the honesty contract for the
// Windows-only telemetry sensors: on Windows they read as deliverable BOFs, but
// on Linux/macOS they must be reported as N/A (no-op) and name the platform's
// native audit surface — never as a cross-platform "Armory BOF".
func TestRestGaps_TelemetryPlatformAware(t *testing.T) {
	p, _ := Get("stealth") // PatchAMSI + BlindETW + UnhookNtdll all set

	win := strings.Join(p.RestGaps("windows"), "\n")
	if !strings.Contains(win, "telemetry.patch_amsi: Armory BOF") ||
		!strings.Contains(win, "telemetry.blind_etw: Armory BOF") {
		t.Errorf("windows telemetry gaps should read as Armory BOFs; got:\n%s", win)
	}

	lin := strings.Join(p.RestGaps("linux"), "\n")
	for _, want := range []string{
		"telemetry.patch_amsi: N/A on linux",
		"telemetry.blind_etw: N/A on linux",
		"auditd", // names the Linux-native audit surface
		"telemetry.unhook_ntdll: N/A on linux",
	} {
		if !strings.Contains(lin, want) {
			t.Errorf("linux telemetry gap missing %q; got:\n%s", want, lin)
		}
	}
	if strings.Contains(lin, "Armory BOF") {
		t.Errorf("linux target must NOT advertise telemetry as an Armory BOF; got:\n%s", lin)
	}

	mac := strings.Join(p.RestGaps("darwin"), "\n")
	for _, want := range []string{"telemetry.blind_etw: N/A on macOS", "Unified Logging", "telemetry.patch_amsi: N/A on darwin"} {
		if !strings.Contains(mac, want) {
			t.Errorf("darwin telemetry gap missing %q; got:\n%s", want, mac)
		}
	}
}

func TestKeying_MinCPUsAndPassthrough(t *testing.T) {
	// A satisfiable constraint passes.
	ok := KeyingConfig{MinCPUs: 1}.Evaluate()
	if !ok.OK {
		t.Errorf("MinCPUs:1 should pass on any host, got %q", ok.Reason)
	}
	// An impossible CPU requirement fails.
	bad := KeyingConfig{MinCPUs: 1 << 20}.Evaluate()
	if bad.OK {
		t.Error("absurd MinCPUs should fail keying")
	}
	if bad.Reason == "" {
		t.Error("failed keying should carry a reason")
	}
	// Empty config = always proceed.
	if !(KeyingConfig{}).Evaluate().OK {
		t.Error("empty keying config should always pass")
	}
}

func TestKeying_HostnameAndUsername(t *testing.T) {
	host, _ := os.Hostname()
	if host != "" {
		if r := (KeyingConfig{RequireHostname: host}).Evaluate(); !r.OK {
			t.Errorf("matching hostname should pass: %q", r.Reason)
		}
		if r := (KeyingConfig{RequireHostname: "definitely-not-this-host"}).Evaluate(); r.OK {
			t.Error("mismatched hostname should fail")
		}
	}
	if u := currentUser(); u != "" {
		if r := (KeyingConfig{RequireUsername: u}).Evaluate(); !r.OK {
			t.Errorf("matching username should pass: %q", r.Reason)
		}
	}
}

func TestKeying_RequireIPCIDR(t *testing.T) {
	// A range that covers the entire address space must match any live host.
	if r := (KeyingConfig{RequireIPCIDR: "0.0.0.0/0"}).Evaluate(); !r.OK {
		t.Errorf("0.0.0.0/0 should match any host: %q", r.Reason)
	}
	// A documentation-only range (TEST-NET-1) should not be bound anywhere.
	if r := (KeyingConfig{RequireIPCIDR: "192.0.2.0/24"}).Evaluate(); r.OK {
		t.Error("a host IP inside TEST-NET-1 should be exceedingly unlikely; expected keying to fail")
	}
	// A garbage-only field can't be evaluated -> skipped, not a hard fail.
	skip := (KeyingConfig{RequireIPCIDR: "not-a-cidr"}).Evaluate()
	if !skip.OK {
		t.Errorf("unparseable CIDR should be skipped, not fail closed: %q", skip.Reason)
	}
	found := false
	for _, c := range skip.Checked {
		if c == "skipped:ip_cidr" {
			found = true
		}
	}
	if !found {
		t.Errorf("unparseable CIDR should be recorded as skipped:ip_cidr, got %v", skip.Checked)
	}
	// Multi-value: a bogus range OR a match-all range -> passes on the match-all.
	if r := (KeyingConfig{RequireIPCIDR: "192.0.2.0/24, 0.0.0.0/0"}).Evaluate(); !r.OK {
		t.Errorf("any-match across the list should pass when one range is 0.0.0.0/0: %q", r.Reason)
	}
}

func TestKeying_RequireDomainJoined(t *testing.T) {
	// Empty config never adds the check.
	if r := (KeyingConfig{}).Evaluate(); !r.OK {
		t.Fatalf("empty keying should pass: %q", r.Reason)
	}

	r := (KeyingConfig{RequireDomainJoined: true}).Evaluate()

	// The check must be recorded either as a real verdict or as skipped — it is
	// never silently ignored.
	recorded := false
	for _, c := range r.Checked {
		if c == "domain_joined" || c == "skipped:domain_joined" {
			recorded = true
		}
	}
	if !recorded {
		t.Fatalf("require_domain_joined must appear in Checked, got %v", r.Checked)
	}

	// Off Windows the check is positive-only/best-effort and MUST NOT fail
	// closed: a host we can't confirm as joined is skipped, not blocked. (A dev
	// box that genuinely is joined lands on the real "joined" path — still OK.)
	// Windows is authoritative and may legitimately report "not joined", so we
	// don't assert OK there.
	if runtime.GOOS != "windows" && !r.OK {
		t.Fatalf("non-windows must never fail closed on require_domain_joined, got Reason=%q Checked=%v", r.Reason, r.Checked)
	}
}

func TestRestGaps_DomainJoinedPlatformAware(t *testing.T) {
	p := &Profile{Name: "dj", Keying: KeyingConfig{RequireDomainJoined: true}}
	cases := map[string]string{
		"windows": "AUTHORITATIVE",
		"linux":   "POSITIVE-ONLY",
		"darwin":  "N/A on darwin",
	}
	for goos, want := range cases {
		gaps := p.RestGaps(goos)
		found := false
		for _, g := range gaps {
			if strings.Contains(g, "require_domain_joined") && strings.Contains(g, want) {
				found = true
			}
		}
		if !found {
			t.Errorf("RestGaps(%s): expected a require_domain_joined note containing %q, got %v", goos, want, gaps)
		}
	}
}

func TestDisguise_TimestompClonesModTime(t *testing.T) {
	dir := t.TempDir()
	ref := filepath.Join(dir, "ref")
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(ref, []byte("ref"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("target"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Backdate the reference well into the past.
	old := time.Date(2009, time.July, 14, 1, 0, 0, 0, time.UTC)
	if err := os.Chtimes(ref, old, old); err != nil {
		t.Fatal(err)
	}
	if err := timestomp(target, ref); err != nil {
		t.Fatal(err)
	}
	rf, _ := os.Stat(ref)
	tf, _ := os.Stat(target)
	if !tf.ModTime().Equal(rf.ModTime()) {
		t.Errorf("timestomp did not clone mtime: target=%v ref=%v", tf.ModTime(), rf.ModTime())
	}
}

func TestDisguise_ApplyReportsSkips(t *testing.T) {
	// Timestomp with no ref must be reported as skipped, not applied.
	res := DisguiseConfig{Timestomp: true}.Apply()
	found := false
	for _, s := range res.Skipped {
		if strings.HasPrefix(s, "timestomp:") {
			found = true
		}
	}
	if !found {
		t.Errorf("expected timestomp skip, got applied=%v skipped=%v", res.Applied, res.Skipped)
	}
}
