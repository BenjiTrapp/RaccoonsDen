package command

// Conformance vectors for `persist facts`: the four host fields a fingerprint
// is derived from, and the rules that make them STABLE ACROSS REBOOTS.
//
// WHY STABILITY IS THE WHOLE POINT. The console keys every install's ledger row
// on a fingerprint of these four fields. A field that changes between boots
// silently orphans the row — and worse, two hosts that share a hostname (two
// containers from one image is the common case) collide under a
// hostname-only key, so `remove` acting on the colliding fingerprint can delete
// the OTHER host's artefact. That is teardown touching something it did not
// create, reached without the operator doing anything wrong.
//
// WHAT A PORT GETS WRONG HERE, which is what these vectors are chosen to catch:
//
//   - THE PLATFORM NAMES ARE GO'S. `boot-platform` is GOOS/GOARCH, and Rust
//     spells three of the six targets differently: `macos` for `darwin`,
//     `aarch64` for `arm64`, `x86_64` for `amd64`. A port using Rust's
//     spelling produces a DIFFERENT FINGERPRINT for the same host, so every
//     ledger row written by a Go rascal and read by this core — or the reverse
//     — points at nothing.
//   - "PRIMARY" MAC MEANS THE LOWEST INTERFACE NAME among non-loopback
//     interfaces with a hardware address, AFTER a denylist of virtual families.
//     Not the lowest Index: an index is assigned in registration order at each
//     boot and is not guaranteed to repeat for the same device.
//   - THE DENYLIST IS NOT DECORATION. It was added because real passes picked
//     the wrong interface: `anpi0` over `en0` on a Mac, and a `dummy0`
//     kernel-synthesised MAC — generated fresh at module load — on a Linux
//     host. Both are the "changes between boots" failure this field exists to
//     avoid. The match is a case-insensitive PREFIX, because the trailing
//     digits vary per instance.
//   - AN EMPTY FIELD IS A FIRST-CLASS ANSWER, never an error: a container has
//     no machine-id, and a host whose only interfaces are virtual has no
//     primary MAC. A guess would be worse than nothing.
//   - `facts` TAKES NO PARAMS and says so with the flags echoed back.
//
// Regenerate with: go test ./pkg/command/ -run TestPersistFactsVectorsFileIsCurrent -update-facts

import (
	"bytes"
	"encoding/json"
	"flag"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"internal/sync-mesh/pkg/persistwire"
	"internal/sync-mesh/pkg/vectorcount"
)

var updateFactsVectors = flag.Bool("update-facts", false,
	"rewrite pkg/command/testdata/persist-facts-vectors.json from this implementation")

const factsVectorsPath = "testdata/persist-facts-vectors.json"
const factsVectorsRustCopy = "../../core-rs/testdata/persist-facts-vectors.json"

type factsVectorFile struct {
	Note      string            `json:"note"`
	Constants map[string]any    `json:"constants"`
	Platforms []platformNameVec `json:"platform_names"`
	Virtual   []virtualNameVec  `json:"virtual_names"`
	MACs      []primaryMACVec   `json:"primary_mac"`
	Replies   []factsReplyVec   `json:"replies"`
	Params    []factsParamVec   `json:"params"`
}

// platformNameVec maps a target to the GOOS/GOARCH string `boot-platform`
// carries — and to the spelling Rust would produce if nobody translated.
type platformNameVec struct {
	GOOS    string `json:"goos"`
	GOARCH  string `json:"goarch"`
	Boot    string `json:"boot_platform"`
	RustOS  string `json:"rust_os"`
	RustCPU string `json:"rust_arch"`
	Why     string `json:"why"`
}

type virtualNameVec struct {
	Name    string `json:"name"`
	Virtual bool   `json:"virtual"`
	Why     string `json:"why"`
}

// primaryMACVec runs the selection rule over fixed interfaces, so the answer
// does not depend on whatever hardware the test host has.
type primaryMACVec struct {
	Name       string     `json:"name"`
	Interfaces []ifaceVec `json:"interfaces"`
	Want       string     `json:"want"`
	Why        string     `json:"why"`
}

type ifaceVec struct {
	Name     string `json:"name"`
	MAC      string `json:"mac"`
	Loopback bool   `json:"loopback"`
}

type factsReplyVec struct {
	MachineID    string `json:"machine_id"`
	Hostname     string `json:"hostname"`
	BootPlatform string `json:"boot_platform"`
	PrimaryMAC   string `json:"primary_mac"`
	Wire         string `json:"wire"`
	Why          string `json:"why"`
}

type factsParamVec struct {
	Args  string `json:"args"`
	Error string `json:"error"`
	Why   string `json:"why"`
}

func buildFactsVectors(t *testing.T) factsVectorFile {
	t.Helper()

	// THE SIX TARGETS THIS CORE IS BUILT FOR, with Rust's own spelling beside
	// Go's. Go cannot enumerate other platforms at runtime, so the table is
	// declared — and TestTheHostsPlatformPairIsInTheTable keeps it honest by
	// checking this host's row against runtime.
	platforms := []platformNameVec{
		{GOOS: "linux", GOARCH: "amd64", RustOS: "linux", RustCPU: "x86_64",
			Why: "Rust says x86_64 where Go says amd64"},
		{GOOS: "linux", GOARCH: "arm64", RustOS: "linux", RustCPU: "aarch64",
			Why: "and aarch64 where Go says arm64 — this is the lab's own target"},
		{GOOS: "darwin", GOARCH: "amd64", RustOS: "macos", RustCPU: "x86_64",
			Why: "BOTH halves differ here"},
		{GOOS: "darwin", GOARCH: "arm64", RustOS: "macos", RustCPU: "aarch64",
			Why: "and here — this host's own target"},
		{GOOS: "windows", GOARCH: "amd64", RustOS: "windows", RustCPU: "x86_64",
			Why: "only the architecture differs"},
		{GOOS: "windows", GOARCH: "arm64", RustOS: "windows", RustCPU: "aarch64",
			Why: "…"},
	}
	for i := range platforms {
		platforms[i].Boot = platforms[i].GOOS + "/" + platforms[i].GOARCH
	}

	virtual := []virtualNameVec{
		{Name: "en0", Virtual: false, Why: "a real Mac interface, and the one that must win"},
		{Name: "eth0", Virtual: false, Why: "a real Linux interface"},
		{Name: "enp0s1", Virtual: false, Why: "predictable Linux naming, derived from PCI topology"},
		{Name: "wlp3s0", Virtual: false, Why: "a real wireless interface"},
		{Name: "anpi0", Virtual: true,
			Why: "MEASURED on a real Mac: it sorts ahead of en0 and was picked before the " +
				"denylist existed"},
		{Name: "dummy0", Virtual: true,
			Why: "MEASURED live: a kernel-synthesised interface whose MAC is generated fresh at " +
				"module load. Task 17's own round trip elected it as a host's \"primary\" " +
				"before this prefix was added"},
		{Name: "docker0", Virtual: true, Why: "created and destroyed by a DAEMON, not by hardware"},
		{Name: "br-f00dcafef00d", Virtual: true, Why: "a container bridge; the suffix varies per instance"},
		{Name: "veth3f2a91c", Virtual: true, Why: "a container veth leg"},
		{Name: "awdl0", Virtual: true, Why: "Apple Wireless Direct Link: its address ROTATES"},
		{Name: "ap1", Virtual: true, Why: "the AirPort pseudo-interface"},
		{Name: "utun3", Virtual: true, Why: "a tunnel"},
		{Name: "tailscale0", Virtual: true, Why: "a userspace VPN interface"},
		{Name: "DOCKER0", Virtual: true,
			Why: "THE MATCH IS CASE-INSENSITIVE, which Windows adapter names need"},
		{Name: "apple-nic", Virtual: true,
			Why: "A PREFIX MATCH, NOT A WORD MATCH: \"ap\" matches this too. Recorded as a " +
				"known over-reach rather than left to be discovered — a real interface named " +
				"with an \"ap\" prefix would be skipped"},
	}
	for _, v := range virtual {
		if got := looksVirtual(v.Name); got != v.Virtual {
			t.Fatalf("looksVirtual(%q) = %v, the vector says %v", v.Name, got, v.Virtual)
		}
	}

	mk := func(name, mac string, loop bool) ifaceVec {
		return ifaceVec{Name: name, MAC: mac, Loopback: loop}
	}
	macs := []primaryMACVec{
		{
			Name: "lowest-name-wins",
			Interfaces: []ifaceVec{
				mk("eth1", "02:00:00:00:00:02", false),
				mk("eth0", "02:00:00:00:00:01", false),
			},
			Want: "02:00:00:00:00:01",
			Why:  "eth0 sorts below eth1, and ORDER OF APPEARANCE does not matter",
		},
		{
			Name: "loopback-is-skipped",
			Interfaces: []ifaceVec{
				mk("lo", "00:00:00:00:00:00", true),
				mk("eth0", "02:00:00:00:00:01", false),
			},
			Want: "02:00:00:00:00:01",
			Why:  "even though \"eth0\" sorts above \"lo\", loopback is excluded by FLAG",
		},
		{
			Name: "no-hardware-address-is-skipped",
			Interfaces: []ifaceVec{
				mk("aaa0", "", false),
				mk("eth0", "02:00:00:00:00:01", false),
			},
			Want: "02:00:00:00:00:01",
			Why:  "an interface with no MAC cannot be an identity, however low its name sorts",
		},
		{
			Name: "the-denylist-beats-name-order",
			Interfaces: []ifaceVec{
				mk("anpi0", "02:00:00:00:00:aa", false),
				mk("en0", "02:00:00:00:00:01", false),
			},
			Want: "02:00:00:00:00:01",
			Why: "THE ROW THE DENYLIST EXISTS FOR. Without it anpi0 wins on name order, which " +
				"is what a real pass on a real Mac did",
		},
		{
			Name: "dummy-is-denied",
			Interfaces: []ifaceVec{
				mk("dummy0", "02:00:00:00:00:dd", false),
				mk("enp0s1", "02:00:00:00:00:01", false),
			},
			Want: "02:00:00:00:00:01",
			Why:  "the other measured failure: a MAC generated fresh at module load",
		},
		{
			Name: "nothing-survives",
			Interfaces: []ifaceVec{
				mk("docker0", "02:42:ac:11:00:02", false),
				mk("lo", "", true),
			},
			Want: "",
			Why: "THE EMPTY ANSWER IS FIRST-CLASS. A virtual interface's unstable address would " +
				"be a worse answer than none, and a port that fell back to it would key a " +
				"ledger row on something that moves",
		},
		{
			Name:       "no-interfaces-at-all",
			Interfaces: nil,
			Want:       "",
			Why:        "and so is no answer at all",
		},
		{
			Name: "uppercase-mac-is-lowercased",
			Interfaces: []ifaceVec{
				mk("eth0", "AA:BB:CC:DD:EE:FF", false),
			},
			Want: "aa:bb:cc:dd:ee:ff",
			Why: "THE SEPARATOR AND CASE ARE FIXED HERE, at the point of collection: the " +
				"fingerprint lower-cases what it hashes but never rewrites a separator, so a " +
				"MAC collected with '-' on one call and ':' on another hashes as two hosts",
		},
	}
	for i := range macs {
		if got := primaryMACFromInterfaces(toNetInterfaces(t, macs[i].Interfaces)); got != macs[i].Want {
			t.Fatalf("primary_mac/%s = %q, the vector says %q", macs[i].Name, got, macs[i].Want)
		}
	}

	replies := []factsReplyVec{
		{
			MachineID: "7f3c2a1b9d4e4f6a8b0c1d2e3f405162", Hostname: "vm-01",
			BootPlatform: "linux/amd64", PrimaryMAC: "02:00:00:00:00:01",
			Why: "all four present: the ordinary case",
		},
		{
			MachineID: "", Hostname: "container-7a3f",
			BootPlatform: "linux/arm64", PrimaryMAC: "",
			Why: "A CONTAINER: no machine-id and no non-virtual interface. BOTH fields are " +
				"empty and the reply is still well-formed — the field names are present with " +
				"nothing after them",
		},
		{
			MachineID: "x", Hostname: "", BootPlatform: "darwin/arm64", PrimaryMAC: "aa:bb:cc:dd:ee:ff",
			Why: "an empty hostname is legal too; only the ORDER of the four keys is fixed",
		},
	}
	for i := range replies {
		replies[i].Wire = persistwire.EncodeFactsReply(
			replies[i].MachineID, replies[i].Hostname,
			replies[i].BootPlatform, replies[i].PrimaryMAC,
		)
	}

	params := []factsParamVec{
		{Args: "", Why: "no params is the only legal form"},
		{Args: "   ", Why: "and whitespace is the same thing"},
		{Args: "--locator=x", Error: "persist facts: takes no params, got map[locator:x]",
			Why: "THE FLAGS ARE ECHOED BACK, so the operator sees what was rejected. Go prints " +
				"a map, whose keys are SORTED, so the text is deterministic"},
		{Args: "--b=2 --a=1", Error: "persist facts: takes no params, got map[a:1 b:2]",
			Why: "sorted by key regardless of the order they were given in"},

		// THE SHAPES THAT PINNED A PORT'S SECOND FLAG PARSER. This verb shares
		// parseKVFlags with apply/revert/verify and only wraps its error; a
		// port that gave `facts` a parser of its own disagreed with Go on all
		// five of these, TWO of them in the decision and not merely the
		// wording. Nothing in the table above could see it, because every row
		// there is a well-formed `--k=v`.
		{Args: "--a=1 --a=2", Error: "persist facts: takes no params, got map[a:2]",
			Why: "A REPEATED KEY TAKES THE LAST VALUE, because the parser assigns into a map — " +
				"a port keeping a list of pairs echoes back `map[a:1 a:2]`, which is not a map"},
		{Args: `--name="a b"`, Error: "persist facts: takes no params, got map[name:a b]",
			Why: "THE VALUE IS SPLIT WITH QUOTE HANDLING, not on whitespace: a param value is a " +
				"PATH and a path may contain a space, which is splitArgs' own reason for existing"},
		{Args: "x", Error: `persist facts: unexpected argument "x" (want --flag=value)`,
			Why: "the shared parser's wording, and it names the want so the operator can fix it"},
		{Args: "--locator", Error: `persist facts: flag "--locator" needs a value (want --flag=value)`,
			Why: "a flag with no `=` is a DIFFERENT refusal from a non-flag argument"},
		{Args: "--=1", Error: "persist facts: takes no params, got map[:1]",
			Why: "an empty key is not malformed input: `--=1` parses, and the echo shows it, " +
				"which is how an operator sees what they actually typed"},
	}
	for _, p := range params {
		_, err := persistFactsVerb(p.Args)
		if p.Error == "" {
			if err != nil {
				t.Fatalf("facts %q: unexpected error %v", p.Args, err)
			}
			continue
		}
		if err == nil {
			t.Fatalf("facts %q: expected %q and got no error", p.Args, p.Error)
		}
		if err.Error() != p.Error {
			t.Fatalf("facts %q: %q, the vector says %q", p.Args, err, p.Error)
		}
	}

	return factsVectorFile{
		Note: "Conformance vectors for `persist facts` (pkg/command/persist_facts*.go): the four " +
			"host fields a fingerprint is derived from, and the rules that keep them STABLE " +
			"ACROSS REBOOTS. " +
			"NORMATIVE: an implementation is correct when it classifies every `virtual_names` " +
			"entry the same way, selects every `primary_mac` case's answer, encodes every " +
			"`replies` row to the same wire string, and refuses every `params` case with the " +
			"same text. " +
			"WHY STABILITY IS THE POINT: the console keys every install's ledger row on a " +
			"fingerprint of these fields. A field that moves between boots orphans the row, and " +
			"two hosts sharing a hostname collide under a hostname-only key — so `remove` acting " +
			"on the colliding fingerprint can delete the OTHER host's artefact. " +
			"THE PLATFORM NAMES ARE GO'S. `boot-platform` is GOOS/GOARCH, and Rust spells three " +
			"of the six targets differently — `macos` for `darwin`, `aarch64` for `arm64`, " +
			"`x86_64` for `amd64`. `platform_names` carries both spellings for all six targets, " +
			"because a port using Rust's would produce a DIFFERENT FINGERPRINT for the same " +
			"host and every ledger row written by a Go rascal would point at nothing. " +
			"\"PRIMARY\" MEANS THE LOWEST INTERFACE NAME among non-loopback interfaces that " +
			"carry a hardware address, after the virtual denylist — NOT the lowest Index, which " +
			"is assigned in registration order at each boot and is not guaranteed to repeat for " +
			"the same device. " +
			"THE DENYLIST IS NOT DECORATION: real passes picked `anpi0` over `en0` on a Mac and " +
			"a `dummy0` kernel-synthesised MAC on Linux, both of which move between boots. The " +
			"match is a case-insensitive PREFIX because the trailing digits vary per instance — " +
			"and `apple-nic` is in the file as a KNOWN OVER-REACH, since \"ap\" matches it. " +
			"AN EMPTY FIELD IS A FIRST-CLASS ANSWER and never an error: a container has no " +
			"machine-id, and a host whose only interfaces are virtual has no primary MAC. A " +
			"guess would be worse than nothing. " +
			"THE MAC'S CASE AND SEPARATOR ARE FIXED AT COLLECTION — lowercase hex joined by " +
			"':' — because the fingerprint lower-cases what it hashes but never rewrites a " +
			"separator, so the same MAC collected two ways hashes as two hosts. " +
			"WHAT THIS FILE DOES NOT DEFINE: machine-id's SOURCE, which is /etc/machine-id on " +
			"Linux and nothing at all elsewhere (Windows' MachineGuid and macOS's " +
			"IOPlatformUUID are deliberately not read); the fingerprint function itself " +
			"(pkg/persist); and the reply's PARSE, which is persistwire's. " +
			"Regenerate with: go test ./pkg/command/ -run TestPersistFactsVectorsFileIsCurrent -update-facts",
		Constants: map[string]any{
			"wire_format":                   "machine-id=<id> hostname=<h> boot-platform=<goos>/<goarch> primary-mac=<mac>",
			"field_order_fixed":             true,
			"empty_is_legal":                true,
			"takes_params":                  false,
			"mac_separator":                 ":",
			"mac_case":                      "lower",
			"primary_rule":                  "the lowest interface NAME among non-loopback interfaces with a hardware address, after the virtual denylist",
			"virtual_prefixes":              virtualInterfacePrefixes,
			"prefix_match":                  true,
			"prefix_match_case_insensitive": true,
			"machine_id_source_linux":       "/etc/machine-id",
			"machine_id_source_elsewhere":   "",
			// NOT `host_boot_platform: runtime.GOOS + "/" + runtime.GOARCH`,
			// WHICH MADE THIS FILE UNABLE TO BE CURRENT ON TWO PLATFORMS AT
			// ONCE. That field recorded which host generated the file, so
			// TestPersistFactsVectorsFileIsCurrent found it stale on every
			// other host — and nothing read it. The one consumer was a Rust
			// test whose use of it was `if want == got { }`: an EMPTY IF BODY,
			// a construct that reads like a check and is not one.
			//
			// This replacement is computed FROM THE ROWS, so it is identical on
			// every host, and it says what a reader of this file actually wants
			// to know: how many targets the platform_names table claims to
			// cover. Same shape as persist-registry-vectors.json's
			// `stub_rows_measured_on`, which replaced the original `host_goos`
			// for the same reason.
			"platform_names_cover": len(platforms),
		},
		Platforms: platforms,
		Virtual:   virtual,
		MACs:      macs,
		Replies:   replies,
		Params:    params,
	}
}

func toNetInterfaces(t *testing.T, in []ifaceVec) []net.Interface {
	t.Helper()
	out := make([]net.Interface, 0, len(in))
	for _, i := range in {
		ifc := net.Interface{Name: i.Name}
		if i.Loopback {
			ifc.Flags |= net.FlagLoopback
		}
		if i.MAC != "" {
			hw, err := net.ParseMAC(i.MAC)
			if err != nil {
				t.Fatalf("%s: bad MAC %q: %v", i.Name, i.MAC, err)
			}
			ifc.HardwareAddr = hw
		}
		out = append(out, ifc)
	}
	return out
}

func TestPersistFactsVectorsFileIsCurrent(t *testing.T) {
	enc, err := json.MarshalIndent(buildFactsVectors(t), "", "  ")
	if err != nil {
		t.Fatalf("encoding the facts vectors: %v", err)
	}
	enc = append(enc, '\n')

	if *updateFactsVectors {
		if err := os.MkdirAll(filepath.Dir(factsVectorsPath), 0o755); err != nil {
			t.Fatalf("mkdir testdata: %v", err)
		}
		if err := os.WriteFile(factsVectorsPath, enc, 0o644); err != nil {
			t.Fatalf("writing the facts vectors: %v", err)
		}
		t.Logf("wrote %s (%d bytes); now: cp %s %s",
			factsVectorsPath, len(enc), factsVectorsPath, factsVectorsRustCopy)
		return
	}

	have, err := os.ReadFile(factsVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v — regenerate with -update-facts", factsVectorsPath, err)
	}
	if !bytes.Equal(have, enc) {
		t.Errorf("%s is stale. Regenerate with: go test ./pkg/command/ -run TestPersistFactsVectorsFileIsCurrent -update-facts",
			factsVectorsPath)
	}
}

// TestPersistFactsVectorsAreSatisfiedByThisImplementation replays the file.
func TestPersistFactsVectorsAreSatisfiedByThisImplementation(t *testing.T) {
	raw, err := os.ReadFile(factsVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v", factsVectorsPath, err)
	}
	var vf factsVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("parsing %s: %v", factsVectorsPath, err)
	}
	// THE EXPECTATION EXISTS ONCE PER ROW, and the message is generated from
	// the rows that drifted (review A-M7): this guard used to write every
	// count twice, in the condition and in the prose, so the two could
	// disagree -- and in six of twenty-three sites they did.
	if msg := vectorcount.Mismatch(factsVectorsPath, []vectorcount.Row{
		{What: "platform_names", Got: len(vf.Platforms), Want: 6},
		{What: "virtual_names", Got: len(vf.Virtual), Want: 15},
		{What: "primary_mac", Got: len(vf.MACs), Want: 8},
		{What: "replies", Got: len(vf.Replies), Want: 3},
		{What: "params", Got: len(vf.Params), Want: 9},
	}); msg != "" {
		t.Fatal(msg)
	}

	for _, v := range vf.Virtual {
		if got := looksVirtual(v.Name); got != v.Virtual {
			t.Errorf("looksVirtual(%q) = %v, the file says %v. %s", v.Name, got, v.Virtual, v.Why)
		}
	}
	for _, m := range vf.MACs {
		if got := primaryMACFromInterfaces(toNetInterfaces(t, m.Interfaces)); got != m.Want {
			t.Errorf("primary_mac/%s = %q, the file says %q. %s", m.Name, got, m.Want, m.Why)
		}
	}
	for _, r := range vf.Replies {
		got := persistwire.EncodeFactsReply(r.MachineID, r.Hostname, r.BootPlatform, r.PrimaryMAC)
		if got != r.Wire {
			t.Errorf("replies: %q, the file says %q. %s", got, r.Wire, r.Why)
		}
	}
	for _, p := range vf.Params {
		_, err := persistFactsVerb(p.Args)
		if p.Error == "" {
			if err != nil {
				t.Errorf("params %q: %v. %s", p.Args, err, p.Why)
			}
			continue
		}
		if err == nil {
			t.Errorf("params %q: accepted, the file says %q. %s", p.Args, p.Error, p.Why)
		} else if err.Error() != p.Error {
			t.Errorf("params %q: %q, the file says %q. %s", p.Args, err, p.Error, p.Why)
		}
	}
}

// TestTheHostsPlatformPairIsInTheTable keeps the declared six-target table
// honest. Go cannot enumerate other platforms at runtime, so the table is
// written out — and this is what stops it from being written wrong: whichever
// of the six this test runs on must find its own row and agree with it.
func TestTheHostsPlatformPairIsInTheTable(t *testing.T) {
	raw, err := os.ReadFile(factsVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v", factsVectorsPath, err)
	}
	var vf factsVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("parsing %s: %v", factsVectorsPath, err)
	}
	want := runtime.GOOS + "/" + runtime.GOARCH
	if got := bootPlatformFact(); got != want {
		t.Fatalf("bootPlatformFact() = %q and runtime says %q", got, want)
	}
	for _, p := range vf.Platforms {
		if p.GOOS == runtime.GOOS && p.GOARCH == runtime.GOARCH {
			if p.Boot != want {
				t.Errorf("the table's row for this host says %q and runtime says %q", p.Boot, want)
			}
			return
		}
	}
	t.Errorf("this host is %s and the table carries no row for it: the six-target list is "+
		"incomplete, or this is a host the core is not built for", want)
}
