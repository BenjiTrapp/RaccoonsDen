package evasion

// Does the behaviour configured in the builder actually reach the built implant?
//
// WHY THIS TEST EXISTS. The Evasion Builder lets an operator draw a jitter fence
// and an activity schedule, and the console then shows two different things: a
// `rascal …` launch-flag line, and a `profile.json`. Those are not the same
// delivery mechanism, and the difference decides whether the configured
// behaviour is BUILT or merely suggested:
//
//   - kitgen bakes the whole profile into the binary as base64 YAML
//     (-X main.profileDefaultB64), and rascal reads it at startup with no
//     on-target flag;
//   - a profile value is then used as the DEFAULT for any knob the operator did
//     not set explicitly on the command line.
//
// So a field that exists in NetworkConfig, is written by the form, serialised
// into profile.json and baked into the binary — and then never read by the
// rascal — would look completely wired from the console and change nothing at
// all on the target. That is the failure this test makes impossible.
//
// It enumerates NetworkConfig BY REFLECTION rather than from a list, so a field
// added later is a new requirement automatically.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// consumers are the files allowed to be where a profile field is read. Two
// places, for two reasons:
//
//   - rascal/main.go fills unset flags from the profile (the cadence knobs),
//     and rascal/transport_flags.go does the same for the transport flags;
//   - pkg/polling receives the whole NetworkConfig and applies the HTTP-identity
//     knobs, which have no standalone flag at all.
func profileConsumerSources(t *testing.T) string {
	t.Helper()
	var sb strings.Builder
	for _, p := range []string{
		filepath.Join("..", "..", "rascal", "main.go"),
		filepath.Join("..", "..", "rascal", "transport_flags.go"),
		filepath.Join("..", "polling", "polling.go"),
		filepath.Join("..", "polling", "mimicry.go"),
	} {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("cannot read %s: %v — this test is the only thing connecting the builder's "+
				"knobs to the implant that must honour them", p, err)
		}
		sb.Write(b)
		sb.WriteString("\n")
	}
	return sb.String()
}

func TestEveryProfileNetworkKnobIsReadByTheImplant(t *testing.T) {
	src := profileConsumerSources(t)
	rt := reflect.TypeOf(NetworkConfig{})

	var unread []string
	for i := 0; i < rt.NumField(); i++ {
		f := rt.Field(i)
		if f.PkgPath != "" {
			continue // unexported
		}
		// A field is "read" when its NAME appears as a selector anywhere in the
		// consuming sources. Deliberately a text check and not a call graph:
		// the thing that goes wrong is a field nobody touched, and that is
		// exactly what a missing identifier catches.
		if !strings.Contains(src, "."+f.Name) {
			unread = append(unread, f.Name)
		}
	}
	if len(unread) > 0 {
		t.Errorf("%d NetworkConfig field(s) are serialised into the baked profile but never read by "+
			"the implant: %s\n"+
			"A knob like that looks fully wired in the console — the form writes it, profile.json "+
			"carries it, kitgen bakes it — and changes NOTHING on the target.",
			len(unread), strings.Join(unread, ", "))
	}
}

// The cadence knobs specifically must be read as FLAG DEFAULTS, because that is
// the contract the UI states: a baked profile applies with no on-target flag,
// and an explicit flag overrides it. If one of these were read unconditionally
// it would silently ignore the operator's flag; if it were not read at all the
// jitter fence would be decoration.
func TestTheJitterFenceAndActivityScheduleAreFlagDefaultsFromTheProfile(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "rascal", "main.go"))
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)

	// field -> the flag whose absence must gate it.
	pairs := map[string]string{
		"PollMinMs":      "poll-min",
		"PollMaxMs":      "poll-max",
		"PollJitterPct":  "poll-jitter",
		"JitterSigma":    "jitter-sigma",
		"JitterMaxMul":   "jitter-max",
		"JitterBurst":    "jitter-burst",
		"WorkHoursStart": "work-hours",
		"SleepStart":     "sleep-hours",
		"Endpoints":      "poll-endpoints",
		"LongPoll":       "poll-long",
		"TLSMimicSNI":    "tls-mimic",
	}
	for field, flag := range pairs {
		if !strings.Contains(src, "profileNet."+field) {
			t.Errorf("profileNet.%s is never read — the builder's control for it is decoration", field)
			continue
		}
		// The guard and the read have to be in the same statement, so find the
		// line that mentions the flag and check the field is within a few lines.
		idx := strings.Index(src, `set["`+flag+`"]`)
		if idx < 0 {
			t.Errorf("no `set[%q]` guard for %s — a baked profile value would override an explicit "+
				"flag, which is the opposite of the documented contract", flag, field)
			continue
		}
		window := src[idx:min(idx+400, len(src))]
		if !strings.Contains(window, "profileNet."+field) {
			t.Errorf("the `set[%q]` guard and profileNet.%s are not in the same block; one of them "+
				"is wired to something else", flag, field)
		}
	}
}

// And the profile must survive the trip: whatever the builder serialises has to
// decode back to the same cadence, or the bake is lossy and nobody finds out
// until a beacon runs at the wrong rate.
func TestACadenceRoundTripsThroughTheBakedProfileFormat(t *testing.T) {
	p := &Profile{Name: "cadence-trip"}
	p.Network = NetworkConfig{
		PollMinMs: 15000, PollMaxMs: 90000, PollJitterPct: 7,
		JitterSigma: 0.6, JitterMaxMul: 15, JitterBurst: true,
		WorkHoursStart: 8, WorkHoursEnd: 20,
		SleepStart: 22, SleepEnd: 6,
		Endpoints: []string{"/g/collect", "/gtm.js"},
		UserAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
		TLSHello:  "chrome",
	}
	// There is no EncodeProfileYAML: the builder emits profile.json and kitgen
	// bakes it, which works because JSON IS valid YAML — the console says so and
	// this asserts it rather than trusting it.
	raw, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	back, err := DecodeProfileYAML(raw)
	if err != nil {
		t.Fatalf("the encoded profile does not decode: %v", err)
	}
	got, want := back.Network, p.Network
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the cadence changed on the round trip through the baked format:\n got  %+v\n want %+v",
			got, want)
	}
	// The fence must survive as MILLISECONDS. A unit slip here turns 15 s into
	// 15 ms, which is a beacon that hammers the C2 and is the loudest possible
	// failure.
	if back.Network.PollMinMs != 15000 || back.Network.PollMaxMs != 90000 {
		t.Errorf("the fence came back as %d–%d ms", back.Network.PollMinMs, back.Network.PollMaxMs)
	}
}
