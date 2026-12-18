package evasion

// Mapping a parsed malleable profile onto NetworkConfig, and back.
//
// The contract of Import is that NOTHING is dropped silently. Every directive
// ends up in exactly one of three lists:
//
//	Mapped    — taken, with the translation stated (because several are lossy:
//	            CS's sleeptime+jitter is a centre and a downward percentage,
//	            this transport's fence is a min and a max)
//	Unmapped  — recognised, understood, and impossible here, with the reason
//	Ignored   — a beacon-internals directive that is not about network identity
//	            at all (spawnto, process-inject, stage …)
//
// A profile that imports "successfully" while discarding the transform blocks
// that made it convincing would be a lie with a green tick on it.

import (
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

// MalleableNote is one directive and what became of it.
type MalleableNote struct {
	Directive string `json:"directive"` // "http-get.client.metadata"
	Detail    string `json:"detail,omitempty"`
	Why       string `json:"why,omitempty"`
}

// MalleableImport is the result of translating a profile.
type MalleableImport struct {
	Name     string          `json:"name,omitempty"`
	Network  NetworkConfig   `json:"network"`
	Mapped   []MalleableNote `json:"mapped,omitempty"`
	Unmapped []MalleableNote `json:"unmapped,omitempty"`
	Ignored  []MalleableNote `json:"ignored,omitempty"`
	// Coverage is the blunt summary: how much of the profile survived.
	Coverage string `json:"coverage"`
}

// beaconInternals are directives about the implant's own behaviour rather than
// its network identity. They are not gaps in this translator — they describe a
// Cobalt Strike beacon, and this is not one.
var beaconInternals = map[string]string{
	"spawnto":            "describes a Cobalt Strike beacon's sacrificial process; this implant does not fork to one",
	"spawnto_x86":        "as spawnto",
	"spawnto_x64":        "as spawnto",
	"pipename":           "names a Beacon SMB pipe; this mesh uses libp2p, not named pipes",
	"pipename_stage":     "as pipename",
	"sample_name":        "a label for the operator's own bookkeeping",
	"host_stage":         "controls Cobalt Strike's own staging server",
	"tcp_frame_header":   "frames Beacon's TCP channel",
	"smb_frame_header":   "frames Beacon's SMB channel",
	"ssh_banner":         "Beacon's SSH pivot banner",
	"data_jitter":        "pads Beacon's own server responses; the responses here are this console's",
	"maxdns":             "bounds Beacon's DNS channel",
	"dns_idle":           "as maxdns",
	"dns_max_txt":        "as maxdns",
	"dns_sleep":          "as maxdns",
	"dns_stager_prepend": "as maxdns",
	"dns_stager_subhost": "as maxdns",
	"steal_token":        "a post-exploitation default, not a network identity",
	"amsi_disable":       "this console has its own telemetry controls (Profile ▸ Telemetry)",
	"obfuscate":          "a Beacon reflective-loader option",
	"smartinject":        "a Beacon loader option",
	"sleep_mask":         "this console has its own sleep masking (Profile ▸ Runtime)",
	"stage_size":         "Beacon staging",
	"userwx":             "a Beacon loader memory option",
	"cleanup":            "a Beacon loader option",
	"module_x86":         "a Beacon loader option",
	"module_x64":         "a Beacon loader option",
	"copy_pe_header":     "a Beacon loader option",
	"allocator":          "a Beacon loader option",
	"magic_mz_x86":       "a Beacon loader option",
	"magic_mz_x64":       "a Beacon loader option",
	"magic_pe":           "a Beacon loader option",
	"checksum":           "a Beacon loader option",
	"compile_time":       "a Beacon loader option",
	"image_size_x86":     "a Beacon loader option",
	"image_size_x64":     "a Beacon loader option",
	"entry_point":        "a Beacon loader option",
	"rich_header":        "a Beacon loader option",
	"name":               "a Beacon loader option",
	"uses_cookies":       "Beacon's own cookie handling",
	"headers_remove":     "removes headers Beacon would otherwise send",
}

var beaconInternalBlocks = map[string]string{
	"stage":          "the Beacon reflective loader's in-memory layout",
	"post-ex":        "Beacon post-exploitation defaults",
	"process-inject": "Beacon's process-injection behaviour",
	"http-stager":    "Cobalt Strike's own staging endpoints",
	"dns-beacon":     "Beacon's DNS channel",
	"transform-x86":  "Beacon shellcode transforms",
	"transform-x64":  "Beacon shellcode transforms",
}

// ImportMalleable translates profile text into a NetworkConfig and an account of
// everything it could not take.
func ImportMalleable(src string) (*MalleableImport, error) {
	p, err := ParseMalleableText(src)
	if err != nil {
		return nil, err
	}
	imp := &MalleableImport{}
	n := &imp.Network

	mapNote := func(d, detail, why string) {
		imp.Mapped = append(imp.Mapped, MalleableNote{d, detail, why})
	}
	unmapped := func(d, detail, why string) {
		imp.Unmapped = append(imp.Unmapped, MalleableNote{d, detail, why})
	}
	ignored := func(d, detail, why string) {
		imp.Ignored = append(imp.Ignored, MalleableNote{d, detail, why})
	}

	// ── global sets ──────────────────────────────────────────────────────
	var sleepMs, jitterPct int
	keys := make([]string, 0, len(p.Sets))
	for k := range p.Sets {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := p.Sets[k]
		switch k {
		case "useragent":
			n.UserAgent = v
			mapNote("set useragent", v, "→ network.user_agent")
		case "sleeptime":
			sleepMs, _ = strconv.Atoi(strings.TrimSpace(v))
		case "jitter":
			jitterPct, _ = strconv.Atoi(strings.TrimSpace(v))
		case "sample_name":
			imp.Name = v
			ignored("set sample_name", v, beaconInternals["sample_name"])
		default:
			if strings.HasPrefix(k, "__term_") {
				unmapped("(top level)", v, "not a recognised directive")
				continue
			}
			if why, ok := beaconInternals[k]; ok {
				ignored("set "+k, v, why)
				continue
			}
			unmapped("set "+k, v, "no equivalent in this transport")
		}
	}
	// CS expresses cadence as a CENTRE with a downward percentage; this
	// transport uses a min/max fence. The translation is stated because it is
	// lossy in both directions.
	if sleepMs > 0 {
		if jitterPct > 0 && jitterPct < 100 {
			n.PollMinMs = sleepMs * (100 - jitterPct) / 100
			n.PollMaxMs = sleepMs
			mapNote("set sleeptime + set jitter",
				fmt.Sprintf("%dms ±%d%%", sleepMs, jitterPct),
				fmt.Sprintf("→ poll_min_ms=%d / poll_max_ms=%d. Cobalt Strike jitters DOWNWARD "+
					"from sleeptime, so the fence is [sleeptime−jitter%%, sleeptime]",
					n.PollMinMs, n.PollMaxMs))
		} else {
			n.PollMinMs, n.PollMaxMs = sleepMs, sleepMs
			mapNote("set sleeptime", fmt.Sprintf("%dms", sleepMs),
				"→ poll_min_ms = poll_max_ms (no jitter given, so the fence is a fixed interval)")
		}
	}

	// ── https-certificate → SNI ──────────────────────────────────────────
	var certCN string
	if cert := p.find("https-certificate"); cert != nil {
		for k, v := range cert.Sets {
			switch strings.ToUpper(k) {
			case "CN":
				certCN = v
				n.TLSMimicSNI = v
				mapNote("https-certificate set CN", v,
					"→ network.tls_mimic_sni. NOT the same thing: a profile makes the team "+
						"server PRESENT this certificate, while tls_mimic_sni sets the SNI this "+
						"beacon SENDS. Same hostname, opposite side of the handshake")
			case "O", "C", "L", "OU", "ST", "VALIDITY":
				unmapped("https-certificate set "+strings.ToUpper(k), v,
					"this console does not issue the listener's certificate; only the SNI the "+
						"beacon sends is under profile control")
			default:
				unmapped("https-certificate set "+k, v, "no equivalent")
			}
		}
	}

	// ── http-get / http-post ─────────────────────────────────────────────
	hdrSeen := map[string]bool{}
	addHeaders := func(where string, b *MalleableBlock) {
		for _, h := range b.Headers {
			name := h[0]
			if hdrSeen[strings.ToLower(name)] {
				continue
			}
			hdrSeen[strings.ToLower(name)] = true
			if n.Headers == nil {
				n.Headers = map[string]string{}
			}
			n.Headers[name] = h[1]
			mapNote(where+` header "`+name+`"`, h[1], "→ network.headers")
		}
		for _, pa := range b.Params {
			unmapped(where+` parameter "`+pa[0]+`"`, pa[1],
				"this transport puts nothing in the query string; its URIs come from "+
					"network.endpoints verbatim")
		}
	}

	for _, blk := range p.Blocks {
		name := strings.ToLower(blk.Name)
		switch name {
		case "https-certificate":
			continue // handled above
		case "http-get", "http-post":
			// URIs. CS space-separates a rotation set, which is exactly what
			// network.endpoints is.
			if uri, ok := blk.Sets["uri"]; ok {
				var paths []string
				for _, u := range strings.Fields(uri) {
					if u = strings.TrimSpace(u); u != "" {
						paths = append(paths, u)
					}
				}
				if name == "http-get" {
					n.Endpoints = append(n.Endpoints, paths...)
					mapNote("http-get set uri", uri,
						fmt.Sprintf("→ network.endpoints (%d paths, rotated across polls)", len(paths)))
					if certCN != "" && len(paths) > 0 && n.PollURL == "" {
						n.PollURL = "https://" + certCN + paths[0]
						mapNote("(derived) poll_url", n.PollURL,
							"built from the certificate CN and the first http-get URI; there is no "+
								"host in a malleable profile, so this is an INFERENCE — check it")
					}
				} else {
					unmapped("http-post set uri", uri,
						"this transport does not use a separate POST endpoint set: results ride "+
							"the same polling URIs. The paths were NOT added to endpoints, because "+
							"a GET to a POST-only path is a conspicuous 405")
				}
			}
			if verb, ok := blk.Sets["verb"]; ok && !strings.EqualFold(verb, "GET") && name == "http-get" {
				unmapped("http-get set verb", verb,
					"the polling beacon chooses its own method (GET to fetch, POST to return "+
						"a result); the profile cannot override it")
			}
			for k, v := range blk.Sets {
				if k == "uri" || k == "verb" {
					continue
				}
				if why, ok := beaconInternals[k]; ok {
					ignored(name+" set "+k, v, why)
					continue
				}
				unmapped(name+" set "+k, v, "no equivalent")
			}
			// client → request identity; server → the C2's responses.
			if c := blk.find("client"); c != nil {
				if name == "http-get" {
					addHeaders("http-get.client", c)
				} else {
					// POST client headers would apply to the result upload. The
					// transport sends one header set for both, so taking them
					// would silently overwrite the GET identity.
					for _, h := range c.Headers {
						if !hdrSeen[strings.ToLower(h[0])] {
							unmapped(`http-post.client header "`+h[0]+`"`, h[1],
								"this transport uses ONE header set for polls and results; the "+
									"http-get headers were taken and these would overwrite them")
						}
					}
				}
				for _, t := range c.Children {
					tn := strings.ToLower(t.Name)
					if tn == "metadata" || tn == "id" || tn == "output" {
						unmapped(name+".client."+tn, strings.Join(t.Terms, "; "),
							"THE transform language. It says where the beacon's data lives and how "+
								"it is encoded (e.g. base64url into an Authorization header). This "+
								"transport has its own framing and no placement language, so none "+
								"of it can be applied")
						continue
					}
					unmapped(name+".client."+tn, "", "unknown client sub-block")
				}
			}
			if s := blk.find("server"); s != nil {
				detail := fmt.Sprintf("%d headers", len(s.Headers))
				if o := s.find("output"); o != nil {
					detail += ", output { " + strings.Join(o.Terms, "; ") + " }"
				}
				unmapped(name+".server", detail,
					"in Cobalt Strike the team server shapes its RESPONSES from the profile. "+
						"Here the C2 is this console and its responses are not profile-driven, so "+
						"this block is read and not applied")
			}
		default:
			if why, ok := beaconInternalBlocks[name]; ok {
				ignored(blk.Name+" { … }", fmt.Sprintf("%d directives", len(blk.Sets)+len(blk.Terms)), why)
				continue
			}
			unmapped(blk.Name+" { … }", "", "unknown block")
		}
	}

	// Deduplicate endpoints while keeping order.
	if len(n.Endpoints) > 1 {
		seen := map[string]bool{}
		out := n.Endpoints[:0]
		for _, e := range n.Endpoints {
			if !seen[e] {
				seen[e] = true
				out = append(out, e)
			}
		}
		n.Endpoints = out
	}

	// Coverage, stated bluntly. "Imported" is not the same as "equivalent".
	imp.Coverage = fmt.Sprintf("%d directives mapped, %d could not be represented, %d are Beacon internals",
		len(imp.Mapped), len(imp.Unmapped), len(imp.Ignored))
	return imp, nil
}

// ExportMalleable writes a NetworkConfig as malleable profile text.
//
// It is a USABLE profile and an INCOMPLETE one, and the generated header says
// so: this transport's gatekeeper, long-poll, obfuscation and cover-site
// behaviour have no expression in the language, and the language's transform
// blocks have no source here to generate them from. What comes out is the
// identity layer — user agent, headers, URIs, certificate CN and cadence — which
// is the part the two formats genuinely share.
func ExportMalleable(name string, n NetworkConfig) string {
	var b strings.Builder
	w := func(f string, a ...interface{}) { fmt.Fprintf(&b, f, a...) }

	label := strings.TrimSpace(name)
	if label == "" {
		label = "raccoons-den"
	}
	w("# Malleable C2 profile generated from the %q profile.\n", label)
	w("#\n")
	w("# WHAT THIS DOES NOT CARRY, so nobody assumes it is a round trip:\n")
	w("#   * the transform blocks (metadata/id/output). This transport has its own\n")
	w("#     framing and no placement language, so there is nothing to generate.\n")
	w("#     A profile WITHOUT them is not a working Cobalt Strike profile — add\n")
	w("#     them by hand if that is the target.\n")
	w("#   * gatekeeper / long-poll / obfuscation / cover-site, which are this\n")
	w("#     transport's own behaviour and have no directive in the language.\n")
	w("#   * the uTLS ClientHello family (%s): malleable profiles cannot express\n",
		orDash(n.TLSHello))
	w("#     a JA3/JA4 mimic at all.\n")
	w("#\n")
	w("set sample_name %q;\n", label)
	if n.UserAgent != "" {
		w("set useragent %q;\n", n.UserAgent)
	}
	// The fence becomes a centre plus a downward percentage, which is the
	// inverse of the import's translation and equally lossy.
	if n.PollMaxMs > 0 {
		w("set sleeptime %q;\n", strconv.Itoa(n.PollMaxMs))
		if n.PollMinMs > 0 && n.PollMinMs < n.PollMaxMs {
			j := (n.PollMaxMs - n.PollMinMs) * 100 / n.PollMaxMs
			w("set jitter %q;    # fence [%dms, %dms] expressed as a downward percentage\n",
				strconv.Itoa(j), n.PollMinMs, n.PollMaxMs)
		}
	}
	w("\n")

	if n.TLSMimicSNI != "" {
		w("https-certificate {\n")
		w("    set CN %q;\n", n.TLSMimicSNI)
		w("}\n\n")
	}

	paths := n.Endpoints
	if len(paths) == 0 {
		if n.PollURL != "" {
			if u, err := url.Parse(n.PollURL); err == nil && u.Path != "" {
				paths = []string{u.Path}
			}
		}
		if len(paths) == 0 {
			paths = []string{"/"}
		}
	}
	hdrNames := make([]string, 0, len(n.Headers))
	for k := range n.Headers {
		hdrNames = append(hdrNames, k)
	}
	sort.Strings(hdrNames)

	for _, section := range []string{"http-get", "http-post"} {
		w("%s {\n", section)
		w("    set uri %q;\n", strings.Join(paths, " "))
		w("\n    client {\n")
		for _, k := range hdrNames {
			w("        header %q %q;\n", k, n.Headers[k])
		}
		if len(hdrNames) == 0 {
			w("        # this profile set no headers\n")
		}
		w("\n        # REQUIRED by Cobalt Strike and NOT generated: a metadata (http-get)\n")
		w("        # or id+output (http-post) transform block. Nothing in the source\n")
		w("        # profile describes where the beacon's data should sit.\n")
		w("    }\n")
		w("}\n\n")
	}
	return b.String()
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "unset"
	}
	return s
}
