package command

// Conformance vectors for `scan`'s argument layer, its CIDR expansion and its
// result shape — everything about the command that is not a packet.
//
// WHY THE ARGUMENTS AND NOT THE SCAN. A scan's OUTPUT depends on the network it
// runs on and cannot be committed to a file. What can be, and what a port gets
// wrong invisibly, is everything upstream of the first packet: which ports are
// probed, which hosts, how fast, with what jitter, and in which order the
// options are composed. Those decide whether a scan is a careful probe or a
// sweep that lights up every monitor on the segment, and a port that diverged
// there would be caught by nothing — the JSON would still look right.
//
// WHAT A PORT GETS WRONG HERE, which is what these vectors are chosen to catch:
//
//   - THE COMPOSITION ORDER: defaults, then the --stealth preset, then explicit
//     flags — REGARDLESS OF POSITION. `--concurrency 64 --stealth` leaves
//     concurrency at 64, not at the preset's 8. A port that applied flags in
//     the order it read them would quietly turn a careful scan into a loud one.
//   - The first bare argument after the CIDR is a PORT SPEC, and a second bare
//     argument is an error. So `scan X 22,80 443` is refused rather than
//     silently taking one of them.
//   - --syn-drop-rst IMPLIES --syn.
//   - `fmt.Sscanf` IS LENIENT. Go parses ports and jitter with it, and it
//     accepts trailing junk: the accept set is measured here, not assumed,
//     because a stricter port refuses input the reference takes.
//   - expandCIDR DROPS THE FIRST AND LAST ADDRESS, but only when more than two
//     came out — so a /30 yields 2 hosts, a /31 yields 2 (untrimmed) and a /32
//     yields 1. Off by one here is a host never probed or a network address
//     probed.
//   - A bare IP that is not a CIDR is accepted as a single host.
//
// Regenerate with: go test ./pkg/command/ -run TestScanVectorsFileIsCurrent -update-scan

import (
	"bytes"
	"encoding/json"
	"flag"
	"internal/sync-mesh/pkg/vectorcount"
	"os"
	"path/filepath"
	"testing"
)

var updateScanVectors = flag.Bool("update-scan", false,
	"rewrite pkg/command/testdata/scan-vectors.json from this implementation")

const scanVectorsPath = "testdata/scan-vectors.json"
const scanVectorsRustCopy = "../../core-rs/testdata/scan-vectors.json"

type scanVectorFile struct {
	Note      string           `json:"note"`
	Constants map[string]any   `json:"constants"`
	Ports     []portsVec       `json:"ports"`
	Jitter    []jitterVec      `json:"jitter"`
	Args      []argsVec        `json:"args"`
	CIDR      []cidrVec        `json:"cidr"`
	Results   []resultShapeVec `json:"result_shape"`
}

// portsVec pins a port spec's expansion. A LONG LIST IS NOT WRITTEN OUT: the
// `1-65535` vector would be 65535 lines of JSON, which is not readable in a
// diff — the same reason wire-vectors.json omits a 128 KB hex string and pins
// its digest instead. Count, first and last pin it just as tightly, because the
// expansion is contiguous by construction.
type portsVec struct {
	Spec string `json:"spec"`
	// Ports is omitted when Count is over inlinePortsLimit.
	Ports []int  `json:"ports,omitempty"`
	Count int    `json:"count"`
	First int    `json:"first,omitempty"`
	Last  int    `json:"last,omitempty"`
	Error string `json:"error"`
	Why   string `json:"why"`
}

// inlinePortsLimit is how many ports are written out in full.
const inlinePortsLimit = 64

type jitterVec struct {
	Spec  string `json:"spec"`
	MinMs int64  `json:"min_ms"`
	MaxMs int64  `json:"max_ms"`
	Error string `json:"error"`
	Why   string `json:"why"`
}

// argsVec records the whole option set a command line composes to, so the
// composition order is pinned and not only the individual parsers.
type argsVec struct {
	Name string `json:"name"`
	Args string `json:"args"`

	CIDR        string `json:"cidr"`
	Ports       []int  `json:"ports"`
	TimeoutMs   int64  `json:"timeout_ms"`
	Concurrency int    `json:"concurrency"`
	JitterMinMs int64  `json:"jitter_min_ms"`
	JitterMaxMs int64  `json:"jitter_max_ms"`
	Shuffle     bool   `json:"shuffle"`
	RandSrc     bool   `json:"rand_src_port"`
	Syn         bool   `json:"syn"`
	SynDropRST  bool   `json:"syn_drop_rst"`

	Error string `json:"error"`
	Why   string `json:"why"`
}

type cidrVec struct {
	Spec  string   `json:"spec"`
	IPs   []string `json:"ips"`
	Count int      `json:"count"`
	Error bool     `json:"error"`
	Why   string   `json:"why"`
}

// resultShapeVec pins the JSON an operator's console parses.
type resultShapeVec struct {
	Name   string `json:"name"`
	Result string `json:"json"`
	Why    string `json:"why"`
}

func buildScanVectors(t *testing.T) scanVectorFile {
	t.Helper()

	ports := []portsVec{
		{Spec: "22", Why: "a single port"},
		{Spec: "22,80,443", Why: "a list, in the order given — NOT sorted, so a port that " +
			"tidied it would probe in a different order and leave a different pattern"},
		{Spec: "80-85", Why: "a range, inclusive at both ends"},
		{Spec: "22,100-103,443", Why: "a list and a range mixed; the range expands in place"},
		{Spec: " 22 , 80 ", Why: "each element is trimmed, so a spec typed with spaces works"},
		{Spec: "1-65535", Why: "the whole space is legal; the CAP is on hosts, not ports"},
		{Spec: "0", Error: "x", Why: "port 0 is refused"},
		{Spec: "65536", Error: "x", Why: "and so is one past the top"},
		{Spec: "80-22", Error: "x", Why: "a descending range"},
		{Spec: "0-80", Error: "x", Why: "a range starting below 1"},
		{Spec: "1-65536", Error: "x", Why: "a range ending above 65535"},
		{Spec: "http", Error: "x", Why: "a service NAME is not a port here"},
		{Spec: "", Error: "x", Why: "and an empty spec is not a default"},
		// THE LENIENCY, measured rather than assumed: Go parses with Sscanf.
		{Spec: "80abc", Why: "MEASURED: Sscanf stops at the first non-digit and reports success, " +
			"so this IS port 80. A stricter port refuses a spec the reference accepts"},
		{Spec: "22-80x", Why: "the same leniency at the end of a range"},
		{Spec: "22,,80", Error: "x", Why: "an empty element between commas is not skipped"},
	}
	for i := range ports {
		got, err := parsePorts(ports[i].Spec)
		if err != nil {
			if ports[i].Error == "" {
				t.Fatalf("ports %q: unexpected error %v", ports[i].Spec, err)
			}
			ports[i].Error = err.Error()
			ports[i].Ports = nil
			continue
		}
		if ports[i].Error != "" {
			t.Fatalf("ports %q: expected an error and got %v", ports[i].Spec, got)
		}
		ports[i].Count = len(got)
		if len(got) > 0 {
			ports[i].First, ports[i].Last = got[0], got[len(got)-1]
		}
		if len(got) <= inlinePortsLimit {
			ports[i].Ports = got
		}
	}

	jitters := []jitterVec{
		{Spec: "900", Why: "a single value is the MAXIMUM and the minimum stays 0"},
		{Spec: "200-900", Why: "min-max"},
		{Spec: "0-0", Why: "both zero is legal and means no jitter"},
		{Spec: "500-500", Why: "a fixed delay"},
		{Spec: "900-200", Error: "x", Why: "descending"},
		{Spec: "-5", Error: "x", Why: "MEASURED: this takes the min-max branch because it " +
			"contains a dash, and Sscanf cannot fill two numbers from it"},
		{Spec: "abc", Error: "x", Why: "not a number"},
		{Spec: "", Error: "x", Why: "empty"},
	}
	for i := range jitters {
		lo, hi, err := parseJitter(jitters[i].Spec)
		if err != nil {
			if jitters[i].Error == "" {
				t.Fatalf("jitter %q: unexpected error %v", jitters[i].Spec, err)
			}
			jitters[i].Error = err.Error()
			continue
		}
		if jitters[i].Error != "" {
			t.Fatalf("jitter %q: expected an error and got %v-%v", jitters[i].Spec, lo, hi)
		}
		jitters[i].MinMs = lo.Milliseconds()
		jitters[i].MaxMs = hi.Milliseconds()
	}

	args := []argsVec{
		{Name: "cidr-only", Args: "192.168.1.0/24",
			Why: "the defaults: eight ports, 1500 ms, 128 concurrent, no jitter, no shuffle"},
		{Name: "bare-port-spec", Args: "10.0.0.0/24 22,80",
			Why: "the first bare argument after the CIDR is a port spec"},
		{Name: "second-bare-argument", Args: "10.0.0.0/24 22,80 443",
			Why: "and a SECOND one is an error, not a silent choice between them"},
		{Name: "stealth", Args: "10.0.0.0/24 --stealth",
			Why: "the preset: 8 concurrent, 250-1200 ms jitter, shuffle, randomised source " +
				"port, and a timeout raised to at least 2 s"},
		{Name: "stealth-then-explicit", Args: "10.0.0.0/24 --stealth --concurrency 64",
			Why: "an explicit flag wins over the preset"},
		{Name: "explicit-then-stealth", Args: "10.0.0.0/24 --concurrency 64 --stealth",
			Why: "THE COMPOSITION VECTOR. The same result as above even though --stealth comes " +
				"LAST: defaults, preset, then explicit flags. A port that applied them in " +
				"reading order would quietly turn a careful scan into a loud one"},
		{Name: "stealth-then-no-shuffle", Args: "10.0.0.0/24 --stealth --no-shuffle",
			Why: "--no-shuffle exists precisely so the preset can be partly undone"},
		{Name: "no-shuffle-then-stealth", Args: "10.0.0.0/24 --no-shuffle --stealth",
			Why: "and position does not matter for it either"},
		{Name: "stealth-timeout-not-lowered", Args: "10.0.0.0/24 --stealth --timeout 500",
			Why: "an explicit timeout DOES win, even below the preset's floor: the floor " +
				"applies to the preset's own value, not to the operator's"},
		{Name: "syn-drop-rst-implies-syn", Args: "10.0.0.0/24 --syn-drop-rst",
			Why: "suppressing kernel RSTs is meaningless without a SYN scan, so it turns one on"},
		{Name: "ports-flag", Args: "10.0.0.0/24 --ports 445",
			Why: "--ports is the explicit form of the bare spec"},
		{Name: "rate-is-concurrency", Args: "10.0.0.0/24 --rate 4",
			Why: "--rate is an alias; a port that implemented only one name refuses a " +
				"command line the reference takes"},
		{Name: "jitter-single", Args: "10.0.0.0/24 --jitter 900",
			Why: "a lone value sets only the maximum"},
		{Name: "single-ip", Args: "10.0.0.5",
			Why: "a bare IP is a one-host scan; the CIDR field carries it verbatim"},
		{Name: "no-arguments", Args: "",
			Why: "the usage line, which is the one place this command describes itself"},
		{Name: "unknown-flag", Args: "10.0.0.0/24 --nope",
			Why: "unknown flags are refused rather than ignored — unlike the beacon commands, " +
				"which return a usage line. Recorded because the two differ"},
		{Name: "timeout-missing-value", Args: "10.0.0.0/24 --timeout",
			Why: "a flag that needs a value says so, naming the flag"},
		{Name: "timeout-zero", Args: "10.0.0.0/24 --timeout 0",
			Why: "a zero timeout is refused: every probe would fail and the scan would report " +
				"an empty network"},
		{Name: "concurrency-zero", Args: "10.0.0.0/24 --concurrency 0",
			Why: "and zero workers would hang forever"},
		{Name: "bad-ports", Args: "10.0.0.0/24 99999",
			Why: "the port error is wrapped with its own prefix"},
	}
	for i := range args {
		cidr, opts, err := parseScanArgs(args[i].Args)
		if err != nil {
			args[i].Error = err.Error()
			continue
		}
		args[i].CIDR = cidr
		args[i].Ports = opts.ports
		args[i].TimeoutMs = opts.timeout.Milliseconds()
		args[i].Concurrency = opts.concurrency
		args[i].JitterMinMs = opts.jitterMin.Milliseconds()
		args[i].JitterMaxMs = opts.jitterMax.Milliseconds()
		args[i].Shuffle = opts.shuffle
		args[i].RandSrc = opts.randSrc
		args[i].Syn = opts.syn
		args[i].SynDropRST = opts.synDropRST
	}

	cidrs := []cidrVec{
		{Spec: "10.0.0.0/30", Why: "four addresses, first and last dropped: two hosts"},
		{Spec: "10.0.0.0/31", Why: "TWO addresses, so NOTHING is dropped — the trim applies " +
			"only when more than two came out, and a port that always trimmed would scan " +
			"nothing here"},
		{Spec: "10.0.0.0/32", Why: "one address, kept"},
		{Spec: "10.0.0.7/29", Why: "the host bits are MASKED OFF first, so this is the same " +
			"range as 10.0.0.0/29"},
		{Spec: "10.0.0.5", Why: "a bare IP is one host and is not trimmed"},
		{Spec: "nonsense", Error: true, Why: "neither a CIDR nor an IP"},
		{Spec: "10.0.0.0/33", Error: true, Why: "an impossible prefix length"},
	}
	for i := range cidrs {
		ips, err := expandCIDR(cidrs[i].Spec)
		if err != nil {
			if !cidrs[i].Error {
				t.Fatalf("cidr %q: unexpected error %v", cidrs[i].Spec, err)
			}
			continue
		}
		if cidrs[i].Error {
			t.Fatalf("cidr %q: expected an error and got %d addresses", cidrs[i].Spec, len(ips))
		}
		cidrs[i].Count = len(ips)
		// The full list for the small ones; the count alone past that, because a
		// /16 is not readable in a diff.
		if len(ips) <= 16 {
			for _, ip := range ips {
				cidrs[i].IPs = append(cidrs[i].IPs, ip.String())
			}
		}
	}

	mk := func(r []ScanResult) string {
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatalf("marshalling a result: %v", err)
		}
		return string(b)
	}
	results := []resultShapeVec{
		{
			Name:   "empty",
			Result: mk(nil),
			Why: "A SCAN THAT FOUND NOTHING IS `null`, not `[]` — Go marshals a nil slice that " +
				"way, and an operator's parser sees a different value. Pinned because it is " +
				"the most common outcome of a careful scan",
		},
		{
			Name:   "one-host-one-port",
			Result: mk([]ScanResult{{IP: "10.0.0.5", Alive: true, OpenPorts: []int{445}, Latency: 3}}),
			Why:    "the ordinary row; `alive` is always present and the rest are omitted when empty",
		},
		{
			Name:   "no-latency-and-no-hostname",
			Result: mk([]ScanResult{{IP: "10.0.0.6", Alive: true, OpenPorts: []int{22}}}),
			Why: "omitempty means a zero latency DISAPPEARS, so a port that always emitted it " +
				"would produce JSON an operator's parser reads differently. Reverse DNS is " +
				"disabled by default, so `hostname` is normally absent",
		},
		{
			Name:   "several-ports-in-probe-order",
			Result: mk([]ScanResult{{IP: "10.0.0.7", Alive: true, OpenPorts: []int{443, 22, 80}, Latency: 12}}),
			Why: "open ports are listed in the order they were PROBED, which is the order of " +
				"the port spec — not sorted",
		},
	}

	return scanVectorFile{
		Note: "Conformance vectors for `scan`'s argument layer, CIDR expansion and result shape " +
			"(pkg/command/scan.go). " +
			"NORMATIVE: an implementation is correct when it reproduces every `ports`, `jitter`, " +
			"`args` and `cidr` outcome — including the error strings, which an operator reads — " +
			"and emits the `result_shape` JSON for the same values. " +
			"WHY NOT THE SCAN ITSELF: its output depends on the network and cannot be " +
			"committed. What CAN be is everything upstream of the first packet, which is what " +
			"decides whether a scan is a careful probe or a sweep that lights up every monitor " +
			"on the segment — and a port that diverged there would be caught by nothing, " +
			"because the JSON would still look right. " +
			"THE COMPOSITION ORDER IS: defaults, then the --stealth preset, then explicit " +
			"flags, REGARDLESS OF THEIR POSITION. `explicit-then-stealth` is the vector that " +
			"catches a port applying them in reading order. --no-shuffle exists so the preset " +
			"can be partly undone, and an explicit --timeout wins even below the preset's " +
			"floor: the floor applies to the preset's own value, not the operator's. " +
			"--syn-drop-rst IMPLIES --syn. --rate is an alias for --concurrency. " +
			"THE FIRST BARE ARGUMENT after the CIDR is a port spec and a SECOND is an error. " +
			"UNKNOWN FLAGS ARE REFUSED by name here, unlike `retime`/`reident` which answer " +
			"with a usage line: the two commands differ and both are recorded. " +
			"GO PARSES PORTS AND JITTER WITH fmt.Sscanf, WHICH IS LENIENT: `80abc` is port 80 " +
			"and `22-80x` is the range 22-80. MEASURED, not assumed — a stricter port refuses " +
			"input the reference accepts. " +
			"expandCIDR MASKS THE HOST BITS OFF FIRST, then drops the first and last address " +
			"ONLY IF MORE THAN TWO came out: a /30 yields 2 hosts, a /31 yields 2 untrimmed, a " +
			"/32 yields 1, and a bare IP is one host. A port that always trimmed would scan " +
			"nothing on a /31. " +
			"A SCAN THAT FOUND NOTHING MARSHALS AS `null`, not `[]`. " +
			"A PORT LIST LONGER THAN 64 IS NOT WRITTEN OUT: `count`, `first` and `last` pin it, " +
			"because the expansion is contiguous by construction and 65535 lines of JSON are not " +
			"readable in a diff. " +
			"WHAT THIS FILE DOES NOT DEFINE: the probing itself; the /16 host CAP, whose message " +
			"is in `constants` but whose trigger needs 65537 addresses; the SYN scan, which " +
			"needs Linux and CAP_NET_RAW and falls back to a connect scan with an out-of-band " +
			"note when it cannot run (`syn_fallback_note_prefix`); reverse DNS, which is " +
			"disabled by default because it is visible to every network monitor; and the " +
			"randomised source port and jitter TIMING, which are effects rather than replies. " +
			"Regenerate with: go test ./pkg/command/ -run TestScanVectorsFileIsCurrent -update-scan",
		Constants: map[string]any{
			"default_ports":            defaultScanOptions().ports,
			"default_timeout_ms":       defaultScanOptions().timeout.Milliseconds(),
			"default_concurrency":      defaultScanOptions().concurrency,
			"stealth_concurrency":      8,
			"stealth_jitter_min_ms":    250,
			"stealth_jitter_max_ms":    1200,
			"stealth_timeout_floor_ms": 2000,
			"max_hosts":                65536,
			"too_large_template":       "CIDR range too large (%d hosts, max 65536)",
			"syn_unsupported_error":    errSynUnsupported.Error(),
			"syn_fallback_note_prefix": "scan: ",
			"syn_fallback_note_suffix": " — falling back to TCP connect scan",
			"empty_result_json":        "null",
			"reverse_dns":              false,
		},
		Ports:   ports,
		Jitter:  jitters,
		Args:    args,
		CIDR:    cidrs,
		Results: results,
	}
}

func TestScanVectorsFileIsCurrent(t *testing.T) {
	enc, err := json.MarshalIndent(buildScanVectors(t), "", "  ")
	if err != nil {
		t.Fatalf("encoding the scan vectors: %v", err)
	}
	enc = append(enc, '\n')

	if *updateScanVectors {
		if err := os.MkdirAll(filepath.Dir(scanVectorsPath), 0o755); err != nil {
			t.Fatalf("mkdir testdata: %v", err)
		}
		if err := os.WriteFile(scanVectorsPath, enc, 0o644); err != nil {
			t.Fatalf("writing the scan vectors: %v", err)
		}
		t.Logf("wrote %s (%d bytes); now: cp %s %s",
			scanVectorsPath, len(enc), scanVectorsPath, scanVectorsRustCopy)
		return
	}

	have, err := os.ReadFile(scanVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v — regenerate with -update-scan", scanVectorsPath, err)
	}
	if !bytes.Equal(have, enc) {
		t.Errorf("%s is stale. Regenerate with: go test ./pkg/command/ -run TestScanVectorsFileIsCurrent -update-scan",
			scanVectorsPath)
	}
}

// TestScanVectorsAreSatisfiedByThisImplementation replays the committed file, so
// an emitter bug cannot become the contract.
func TestScanVectorsAreSatisfiedByThisImplementation(t *testing.T) {
	raw, err := os.ReadFile(scanVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v", scanVectorsPath, err)
	}
	var vf scanVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("parsing %s: %v", scanVectorsPath, err)
	}
	// THE EXPECTATION EXISTS ONCE PER ROW, and the message is generated from
	// the rows that drifted (review A-M7): this guard used to write every
	// count twice, in the condition and in the prose, so the two could
	// disagree -- and in six of twenty-three sites they did.
	if msg := vectorcount.Mismatch(scanVectorsPath, []vectorcount.Row{
		{What: "ports", Got: len(vf.Ports), Want: 16},
		{What: "jitter", Got: len(vf.Jitter), Want: 8},
		{What: "args", Got: len(vf.Args), Want: 20},
		{What: "cidr", Got: len(vf.CIDR), Want: 7},
		{What: "result_shape", Got: len(vf.Results), Want: 4},
	}); msg != "" {
		t.Fatal(msg)
	}

	for _, v := range vf.Ports {
		got, err := parsePorts(v.Spec)
		switch {
		case v.Error != "" && err == nil:
			t.Errorf("ports %q: accepted and gave %v, the file says %q", v.Spec, got, v.Error)
		case v.Error != "" && err.Error() != v.Error:
			t.Errorf("ports %q: %q, the file says %q", v.Spec, err, v.Error)
		case v.Error == "" && err != nil:
			t.Errorf("ports %q: refused with %v, the file accepts it. %s", v.Spec, err, v.Why)
		case v.Error == "" && len(got) != v.Count:
			t.Errorf("ports %q: %d ports, the file says %d. %s",
				v.Spec, len(got), v.Count, v.Why)
		case v.Error == "" && len(v.Ports) > 0 && !equalInts(got, v.Ports):
			t.Errorf("ports %q: %v, the file says %v. %s", v.Spec, got, v.Ports, v.Why)
		case v.Error == "" && len(v.Ports) == 0 && v.Count > 0 &&
			(got[0] != v.First || got[len(got)-1] != v.Last):
			// The long ones: count, first and last. A contiguous expansion is
			// pinned by its ends, and the ends are where an off-by-one lives.
			t.Errorf("ports %q: %d..%d, the file says %d..%d. %s",
				v.Spec, got[0], got[len(got)-1], v.First, v.Last, v.Why)
		}
	}

	for _, v := range vf.Jitter {
		lo, hi, err := parseJitter(v.Spec)
		switch {
		case v.Error != "" && err == nil:
			t.Errorf("jitter %q: accepted, the file says %q", v.Spec, v.Error)
		case v.Error != "" && err.Error() != v.Error:
			t.Errorf("jitter %q: %q, the file says %q", v.Spec, err, v.Error)
		case v.Error == "" && err != nil:
			t.Errorf("jitter %q: refused with %v. %s", v.Spec, err, v.Why)
		case v.Error == "":
			if lo.Milliseconds() != v.MinMs || hi.Milliseconds() != v.MaxMs {
				t.Errorf("jitter %q: %d-%d ms, the file says %d-%d. %s",
					v.Spec, lo.Milliseconds(), hi.Milliseconds(), v.MinMs, v.MaxMs, v.Why)
			}
		}
	}

	for _, v := range vf.Args {
		cidr, opts, err := parseScanArgs(v.Args)
		if v.Error != "" {
			if err == nil {
				t.Errorf("args/%s: accepted, the file says %q. %s", v.Name, v.Error, v.Why)
			} else if err.Error() != v.Error {
				t.Errorf("args/%s: %q, the file says %q", v.Name, err, v.Error)
			}
			continue
		}
		if err != nil {
			t.Errorf("args/%s: refused with %v. %s", v.Name, err, v.Why)
			continue
		}
		if cidr != v.CIDR {
			t.Errorf("args/%s: cidr %q, the file says %q", v.Name, cidr, v.CIDR)
		}
		if !equalInts(opts.ports, v.Ports) {
			t.Errorf("args/%s: ports %v, the file says %v", v.Name, opts.ports, v.Ports)
		}
		for _, c := range []struct {
			what string
			got  int64
			want int64
		}{
			{"timeout_ms", opts.timeout.Milliseconds(), v.TimeoutMs},
			{"concurrency", int64(opts.concurrency), int64(v.Concurrency)},
			{"jitter_min_ms", opts.jitterMin.Milliseconds(), v.JitterMinMs},
			{"jitter_max_ms", opts.jitterMax.Milliseconds(), v.JitterMaxMs},
		} {
			if c.got != c.want {
				t.Errorf("args/%s: %s is %d, the file says %d. %s",
					v.Name, c.what, c.got, c.want, v.Why)
			}
		}
		for _, c := range []struct {
			what string
			got  bool
			want bool
		}{
			{"shuffle", opts.shuffle, v.Shuffle},
			{"rand_src_port", opts.randSrc, v.RandSrc},
			{"syn", opts.syn, v.Syn},
			{"syn_drop_rst", opts.synDropRST, v.SynDropRST},
		} {
			if c.got != c.want {
				t.Errorf("args/%s: %s is %v, the file says %v. %s",
					v.Name, c.what, c.got, c.want, v.Why)
			}
		}
	}

	for _, v := range vf.CIDR {
		ips, err := expandCIDR(v.Spec)
		if v.Error {
			if err == nil {
				t.Errorf("cidr %q: accepted %d addresses, the file says it is an error",
					v.Spec, len(ips))
			}
			continue
		}
		if err != nil {
			t.Errorf("cidr %q: %v. %s", v.Spec, err, v.Why)
			continue
		}
		if len(ips) != v.Count {
			t.Errorf("cidr %q: %d addresses, the file says %d. %s",
				v.Spec, len(ips), v.Count, v.Why)
			continue
		}
		if len(v.IPs) > 0 {
			for i := range ips {
				if ips[i].String() != v.IPs[i] {
					t.Errorf("cidr %q: address %d is %s, the file says %s",
						v.Spec, i, ips[i], v.IPs[i])
				}
			}
		}
	}

	for _, v := range vf.Results {
		var want []ScanResult
		if err := json.Unmarshal([]byte(v.Result), &want); err != nil {
			t.Errorf("result_shape/%s: the file's JSON does not parse: %v", v.Name, err)
			continue
		}
		again, err := json.Marshal(want)
		if err != nil {
			t.Errorf("result_shape/%s: %v", v.Name, err)
			continue
		}
		if string(again) != v.Result {
			t.Errorf("result_shape/%s: re-marshalled to %s, the file says %s. %s",
				v.Name, again, v.Result, v.Why)
		}
	}

	// The constants an implementation reads rather than derives.
	if got := vf.Constants["default_concurrency"]; got != float64(defaultScanOptions().concurrency) {
		t.Errorf("default_concurrency in the file is %v", got)
	}
	if got := vf.Constants["syn_unsupported_error"]; got != errSynUnsupported.Error() {
		t.Errorf("syn_unsupported_error in the file is %v", got)
	}
}

// TestTheStealthPresetIsNotWeakenedByFlagOrder states the composition rule on
// its own, because it is the property whose breakage is silent: the scan still
// runs and still reports, only louder than the operator asked for.
func TestTheStealthPresetIsNotWeakenedByFlagOrder(t *testing.T) {
	for _, args := range []string{
		"10.0.0.0/24 --stealth --concurrency 64",
		"10.0.0.0/24 --concurrency 64 --stealth",
	} {
		_, opts, err := parseScanArgs(args)
		if err != nil {
			t.Fatalf("%q: %v", args, err)
		}
		if opts.concurrency != 64 {
			t.Errorf("%q: concurrency is %d, the operator asked for 64", args, opts.concurrency)
		}
		if !opts.shuffle || opts.jitterMax == 0 {
			t.Errorf("%q: the preset's other knobs were lost (shuffle=%v jitterMax=%v)",
				args, opts.shuffle, opts.jitterMax)
		}
	}
}

// TestASingleIPIsNotTrimmedAway guards the off-by-one that would make a
// one-host scan probe nothing at all.
func TestASingleIPIsNotTrimmedAway(t *testing.T) {
	for _, spec := range []string{"10.0.0.5", "10.0.0.5/32", "10.0.0.4/31"} {
		ips, err := expandCIDR(spec)
		if err != nil {
			t.Fatalf("%s: %v", spec, err)
		}
		if len(ips) == 0 {
			t.Errorf("%s expanded to no hosts at all, so the scan would report an empty "+
				"network for a target the operator named", spec)
		}
	}
}

func equalInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// The byte-identity guard for this file's Rust copy lives in ONE table now,
// docs/vectorcopies_test.go, together with the twenty-nine others and a check
// that the table names every vectors file the crate carries. Twenty-nine
// hand-written copies of this guard could not notice the thirtieth file, which
// is how persist-facts-vectors.json went unguarded.
