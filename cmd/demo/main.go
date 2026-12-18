package main

import (
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"math/rand"
	"net"
	"net/http"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"internal/sync-mesh/pkg/ipc"
	"internal/sync-mesh/pkg/rdpview"
	"internal/sync-mesh/pkg/tui"
	"internal/sync-mesh/static"
)

var (
	rascalClient *ipc.ControllerClient
	livePeers    []string
	liveMu       sync.RWMutex
)

func isDemoNode(id string) bool {
	for _, n := range demoNodes {
		if n["id"].(string) == id {
			return true
		}
	}
	return false
}

func isLivePeer(id string) bool {
	liveMu.RLock()
	defer liveMu.RUnlock()
	for _, p := range livePeers {
		if p == id {
			return true
		}
	}
	return false
}

func refreshLivePeers() {
	if rascalClient == nil {
		return
	}
	resp, err := rascalClient.Send("peerlist")
	if err != nil {
		return
	}
	var peers []string
	if json.Unmarshal([]byte(resp), &peers) == nil {
		liveMu.Lock()
		livePeers = peers
		liveMu.Unlock()
	}
}

func liveExec(peerID, command string, timeout time.Duration) (string, error) {
	if rascalClient == nil {
		return "", fmt.Errorf("no rascal connected")
	}
	cmdID, err := rascalClient.Send("send", peerID, command)
	if err != nil {
		return "", err
	}
	if cmdID == "" {
		return "", fmt.Errorf("not signed in or command rejected")
	}
	return rascalClient.WaitAsync(cmdID, timeout)
}

func main() {
	rascalFlag := flag.Bool("rascal", false, "Connect to running rascal for hybrid mode (real + demo nodes)")
	keyFlag := flag.String("key", "", "Auto-sign with operator key when using --rascal")
	flag.Parse()

	if *rascalFlag {
		c, err := ipc.NewControllerClient()
		if err != nil {
			fmt.Printf("  %s--rascal: no running rascal found, starting in pure demo mode%s\n", tui.Yellow, tui.Reset)
		} else {
			rascalClient = c
			defer rascalClient.Close()

			if *keyFlag != "" {
				resp, err := rascalClient.Send("sign", *keyFlag)
				if err != nil {
					fmt.Printf("  %sSign failed: %v%s\n", tui.Red, err, tui.Reset)
				} else if resp == "signed" {
					fmt.Printf("  %s✓ Signed in as operator%s\n", tui.Green, tui.Reset)
				}
			}

			refreshLivePeers()
			go func() {
				for range time.NewTicker(5 * time.Second).C {
					refreshLivePeers()
				}
			}()

			go func() {
				for event := range rascalClient.Events() {
					switch event.Type {
					case "peer_connected":
						refreshLivePeers()
						fmt.Printf("  %s[+]%s Peer connected: %s%s%s\n", tui.BrightGreen, tui.Reset, tui.BrightCyan, event.Data, tui.Reset)
					case "peer_disconnected":
						refreshLivePeers()
						fmt.Printf("  %s[-]%s Peer disconnected: %s%s%s\n", tui.BrightRed, tui.Reset, tui.BrightCyan, event.Data, tui.Reset)
					}
				}
			}()

			liveMu.RLock()
			n := len(livePeers)
			liveMu.RUnlock()
			fmt.Printf("  %s✓ Rascal connected (%d live peers)%s\n", tui.Green, n, tui.Reset)
		}
	}

	mux := http.NewServeMux()

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write(static.GraphHTML)
	})
	mux.HandleFunc("/files", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write(static.FileBrowserHTML)
	})
	mux.HandleFunc("/topology", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write(static.TopologyHTML)
	})

	mux.HandleFunc("/api/topology", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(hybridTopology())
	})

	mux.HandleFunc("/api/peers", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(hybridPeerIDs())
	})

	mux.HandleFunc("/api/node-details", func(w http.ResponseWriter, r *http.Request) {
		nodeID := r.URL.Query().Get("id")
		w.Header().Set("Content-Type", "application/json")

		if isLivePeer(nodeID) {
			resp, err := liveExec(nodeID, "info", 8*time.Second)
			if err != nil {
				json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
				return
			}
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
					}
				}
			}
			json.NewEncoder(w).Encode(result)
			return
		}

		json.NewEncoder(w).Encode(mockNodeDetails(nodeID))
	})

	mux.HandleFunc("/api/exec", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID      string `json:"id"`
			Command string `json:"command"`
			Timeout int    `json:"timeout"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")

		cmd := strings.Fields(req.Command)
		if len(cmd) == 0 {
			json.NewEncoder(w).Encode(map[string]string{"error": "empty command"})
			return
		}

		// Global commands
		if req.ID == "" {
			switch cmd[0] {
			case "peers":
				data, _ := json.MarshalIndent(hybridPeerIDs(), "", "  ")
				json.NewEncoder(w).Encode(map[string]interface{}{"output": string(data), "type": "json"})
			case "id":
				if rascalClient != nil {
					resp, _ := rascalClient.Send("id")
					json.NewEncoder(w).Encode(map[string]string{"output": resp})
				} else {
					json.NewEncoder(w).Encode(map[string]string{"output": "12D3KooWRaccoonControllerNode"})
				}
			case "radar":
				json.NewEncoder(w).Encode(map[string]string{"output": mockRadar()})
			case "connect":
				if len(cmd) < 2 {
					json.NewEncoder(w).Encode(map[string]string{"error": "usage: connect <multiaddr>"})
				} else if rascalClient != nil {
					resp, err := rascalClient.Send("connect", strings.Join(cmd[1:], ""))
					if err != nil {
						json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
					} else {
						refreshLivePeers()
						json.NewEncoder(w).Encode(map[string]string{"output": resp})
					}
				} else {
					json.NewEncoder(w).Encode(map[string]string{"output": "connected (demo)"})
				}
			case "addrs":
				if rascalClient != nil {
					resp, err := rascalClient.Send("addrs")
					if err != nil {
						json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
					} else {
						json.NewEncoder(w).Encode(map[string]interface{}{"output": resp, "type": "json"})
					}
				} else {
					addrs := []string{
						"/ip4/192.168.203.10/tcp/4001/p2p/12D3KooWRaccoonControllerNode",
						"/ip4/127.0.0.1/tcp/4001/p2p/12D3KooWRaccoonControllerNode",
					}
					data, _ := json.Marshal(addrs)
					json.NewEncoder(w).Encode(map[string]interface{}{"output": string(data), "type": "json"})
				}
			default:
				json.NewEncoder(w).Encode(map[string]string{"error": "unknown global command"})
			}
			return
		}

		// Peer-targeted commands: live peer → agent, demo peer → mock
		if isLivePeer(req.ID) {
			timeout := 15 * time.Second
			if req.Timeout > 0 {
				timeout = time.Duration(req.Timeout) * time.Second
			}
			resp, err := liveExec(req.ID, req.Command, timeout)
			if err != nil {
				if err.Error() == "timeout" {
					json.NewEncoder(w).Encode(map[string]string{"output": "Command sent. Output will appear asynchronously."})
				} else {
					json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
				}
				return
			}
			json.NewEncoder(w).Encode(map[string]string{"output": resp})
			return
		}

		// Demo node fallback
		switch cmd[0] {
		case "ps":
			json.NewEncoder(w).Encode(map[string]string{"output": mockPS()})
		case "info":
			json.NewEncoder(w).Encode(map[string]string{"output": mockInfo(req.ID)})
		case "ls":
			json.NewEncoder(w).Encode(map[string]string{"output": mockLS()})
		case "pwd":
			json.NewEncoder(w).Encode(map[string]string{"output": "C:\\Users\\njadmin\\Desktop"})
		case "env":
			json.NewEncoder(w).Encode(map[string]string{"output": mockEnv()})
		case "cd":
			path := "."
			if len(cmd) > 1 {
				path = cmd[1]
			}
			json.NewEncoder(w).Encode(map[string]string{"output": "Changed directory to: " + path})
		default:
			time.Sleep(500 * time.Millisecond)
			json.NewEncoder(w).Encode(map[string]string{"output": fmt.Sprintf("[demo] Command '%s' executed successfully on %s", req.Command, req.ID)})
		}
	})

	mux.HandleFunc("/api/ls", func(w http.ResponseWriter, r *http.Request) {
		peerID := r.URL.Query().Get("id")
		path := r.URL.Query().Get("path")
		w.Header().Set("Content-Type", "application/json")

		if isLivePeer(peerID) {
			if path == "" {
				path = "."
			}
			resp, err := liveExec(peerID, "lsjson "+path, 10*time.Second)
			if err != nil {
				json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
				return
			}
			w.Write([]byte(resp))
			return
		}

		json.NewEncoder(w).Encode(mockLSJson())
	})
	mux.HandleFunc("/api/pwd", func(w http.ResponseWriter, r *http.Request) {
		peerID := r.URL.Query().Get("id")
		w.Header().Set("Content-Type", "application/json")

		if isLivePeer(peerID) {
			resp, err := liveExec(peerID, "pwd", 5*time.Second)
			if err != nil {
				json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
				return
			}
			json.NewEncoder(w).Encode(map[string]string{"path": strings.TrimSpace(resp)})
			return
		}

		json.NewEncoder(w).Encode(map[string]string{"path": "C:\\Users\\njadmin\\Desktop"})
	})
	mux.HandleFunc("/api/cd", func(w http.ResponseWriter, r *http.Request) {
		peerID := r.URL.Query().Get("id")
		path := r.URL.Query().Get("path")
		w.Header().Set("Content-Type", "application/json")

		if isLivePeer(peerID) {
			resp, err := liveExec(peerID, "cd "+path, 5*time.Second)
			if err != nil {
				json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
				return
			}
			json.NewEncoder(w).Encode(map[string]string{"result": strings.TrimSpace(resp)})
			return
		}

		json.NewEncoder(w).Encode(map[string]string{"result": "Changed directory to: " + path})
	})
	mux.HandleFunc("/api/mkdir", func(w http.ResponseWriter, r *http.Request) {
		peerID := r.URL.Query().Get("id")
		path := r.URL.Query().Get("path")
		w.Header().Set("Content-Type", "application/json")

		if isLivePeer(peerID) {
			resp, err := liveExec(peerID, "mkdir "+path, 5*time.Second)
			if err != nil {
				json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
				return
			}
			json.NewEncoder(w).Encode(map[string]string{"result": strings.TrimSpace(resp)})
			return
		}

		json.NewEncoder(w).Encode(map[string]string{"result": "Created: " + path})
	})
	mux.HandleFunc("/api/copy", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"result": "copy not supported in demo mode"})
	})

	execFn := func(peerID, command string, timeout time.Duration) (string, error) {
		if isLivePeer(peerID) {
			return liveExec(peerID, command, timeout)
		}
		return "", fmt.Errorf("RDP viewer requires a live rascal (start with --rascal)")
	}

	var streamFn rdpview.StreamFunc
	if rascalClient != nil {
		streamFn = func(peerID string) (<-chan []byte, func(), error) {
			sessionID, err := rascalClient.Send("screen", peerID)
			if err != nil {
				return nil, nil, err
			}
			b64Ch, ipcCleanup := rascalClient.SubscribeStream(sessionID)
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
				rascalClient.Send("screen-stop", peerID)
			}
			return bytesCh, cleanup, nil
		}
	}

	mux.HandleFunc("/ws/rdp", rdpview.Handler(execFn, streamFn))

	listener, err := net.Listen("tcp", "127.0.0.1:8666")
	if err != nil {
		fmt.Println("Failed to start:", err)
		return
	}
	port := listener.Addr().(*net.TCPAddr).Port
	url := fmt.Sprintf("http://127.0.0.1:%d", port)

	mode := "Demo"
	modeColor := tui.Green
	if rascalClient != nil {
		mode = "Hybrid (Demo + Live Rascal)"
		modeColor = tui.BrightCyan
	}

	fmt.Printf("\n  %s🦝 Raccoon's Den%s\n", tui.Bold+tui.BrightWhite, tui.Reset)
	fmt.Printf("     %sMode:%s     %s%s%s\n", tui.Gray, tui.Reset, modeColor, mode, tui.Reset)
	fmt.Printf("     %sConsole:%s  %s%s\n", tui.Gray, tui.Reset, url, tui.Reset)
	fmt.Printf("     %sFiles:%s    %s/files\n", tui.Gray, tui.Reset, url)
	fmt.Printf("     %sTopology:%s %s/topology\n", tui.Gray, tui.Reset, url)
	fmt.Println()

	go openBrowser(url)
	http.Serve(listener, mux)
}

func openBrowser(url string) {
	time.Sleep(300 * time.Millisecond)
	switch runtime.GOOS {
	case "darwin":
		exec.Command("open", url).Start()
	case "windows":
		exec.Command("cmd", "/c", "start", url).Start()
	default:
		exec.Command("xdg-open", url).Start()
	}
}

// ════════════════════════════════════════════════════════════════
// Hybrid topology: demo nodes + live peers merged
// ════════════════════════════════════════════════════════════════

func hybridPeerIDs() []string {
	ids := mockPeerIDs()
	liveMu.RLock()
	defer liveMu.RUnlock()
	for _, p := range livePeers {
		if !isDemoNode(p) {
			ids = append(ids, p)
		}
	}
	return ids
}

func hybridTopology() map[string]interface{} {
	topo := mockTopology()
	nodes := topo["nodes"].([]map[string]interface{})
	edges := topo["edges"].([]map[string]string)

	liveMu.RLock()
	peers := livePeers
	liveMu.RUnlock()

	for _, p := range peers {
		if isDemoNode(p) {
			continue
		}
		short := p
		if len(short) > 12 {
			short = short[:12] + "..."
		}
		nodes = append(nodes, map[string]interface{}{
			"id":         p,
			"name":       short,
			"cidr_range": "live",
			"color":      "#ff4466",
		})
		if len(nodes) > 1 {
			edges = append(edges, map[string]string{
				"source": demoNodes[0]["id"].(string),
				"target": p,
			})
		}
	}

	topo["nodes"] = nodes
	topo["edges"] = edges
	return topo
}

// ════════════════════════════════════════════════════════════════
// Mock data
// ════════════════════════════════════════════════════════════════

var demoNodes = []map[string]interface{}{
	{"id": "12D3KooWNjadminApertureLocal", "name": "CA01-njadmin", "cidr_range": "192.168.203.0/24", "color": "#00bfff"},
	{"id": "12D3KooWWin11UserWorkstation", "name": "Win11-user", "cidr_range": "10.10.8.0/24", "color": "#00ff88"},
	{"id": "12D3KooWWin10R1NjadminLocal", "name": "WIN10-R1-njadmin", "cidr_range": "192.168.203.0/24", "color": "#00bfff"},
	{"id": "12D3KooWCLPrintServer05Hub", "name": "CL-PRINT-05-HB", "cidr_range": "192.168.202.0/24", "color": "#ff6600"},
	{"id": "12D3KooWCCPrintServer05Net", "name": "CC-PRINT-05-NE", "cidr_range": "10.10.13.0/24", "color": "#ff00ff"},
	{"id": "12D3KooWC2SystemsAutoRoot", "name": "c2systems-root", "cidr_range": "10.10.8.0/24", "color": "#00ff88"},
	{"id": "12D3KooW12D3Koo1234567890", "name": "12D3Koo8...", "cidr_range": "10.10.8.0/24", "color": "#00ff88"},
}

func mockPeerIDs() []string {
	ids := make([]string, len(demoNodes))
	for i, n := range demoNodes {
		ids[i] = n["id"].(string)
	}
	return ids
}

func mockTopology() map[string]interface{} {
	edges := []map[string]string{
		{"source": demoNodes[0]["id"].(string), "target": demoNodes[1]["id"].(string)},
		{"source": demoNodes[0]["id"].(string), "target": demoNodes[2]["id"].(string)},
		{"source": demoNodes[1]["id"].(string), "target": demoNodes[3]["id"].(string)},
		{"source": demoNodes[1]["id"].(string), "target": demoNodes[4]["id"].(string)},
		{"source": demoNodes[1]["id"].(string), "target": demoNodes[5]["id"].(string)},
		{"source": demoNodes[3]["id"].(string), "target": demoNodes[4]["id"].(string)},
		{"source": demoNodes[5]["id"].(string), "target": demoNodes[6]["id"].(string)},
	}
	return map[string]interface{}{
		"nodes": demoNodes,
		"edges": edges,
	}
}

func mockNodeDetails(nodeID string) map[string]string {
	for _, n := range demoNodes {
		if n["id"].(string) == nodeID {
			name := n["name"].(string)
			// Demo-only: seed a couple of elevated nodes (by name) so the red
			// node + blue lightning-bolt badge is visible offline. On a live
			// mesh this flag comes from the rascal's real isElevated() check.
			ln := strings.ToLower(name)
			elevated := strings.Contains(ln, "admin") || strings.Contains(ln, "root") || strings.Contains(ln, "system")
			return map[string]string{
				"hostname": name + ".aperture.local",
				"os":       "windows/amd64",
				"username": "APERTURE\\" + strings.Split(name, "-")[0],
				"elevated": fmt.Sprintf("%t", elevated),
				"pid":      fmt.Sprintf("%d", 5000+rand.Intn(10000)),
				"cwd":      "C:\\Users\\" + strings.Split(name, "-")[0],
			}
		}
	}
	return map[string]string{"hostname": "unknown"}
}

func mockInfo(peerID string) string {
	d := mockNodeDetails(peerID)
	return fmt.Sprintf("Hostname:  %s\nOS/Arch:   %s\nUsername:  %s\nElevated:  %s\nPID:       %s\nCWD:       %s",
		d["hostname"], d["os"], d["username"], d["elevated"], d["pid"], d["cwd"])
}

func mockPS() string {
	lines := []string{
		"PID     PPID    USER            PROCESS",
	}
	procs := []struct {
		pid, ppid int
		user, exe string
	}{
		{4, 0, "", "System"},
		{976, 4, "", "smss.exe"},
		{1200, 976, "", "csrss.exe"},
		{1392, 1200, "WIN11\\user", "msedge.exe"},
		{3628, 976, "", "sysmon.exe [!] Sysmon"},
		{3636, 976, "", "MsMpEng.exe [!] Windows Defender"},
		{5724, 976, "WIN11\\user", "explorer.exe"},
		{6168, 5724, "WIN11\\user", "claude.exe"},
		{6440, 5724, "WIN11\\user", "conhost.exe"},
		{8200, 976, "", "svchost.exe"},
		{9400, 976, "", "svchost.exe"},
		{10832, 5724, "WIN11\\user", "Code.exe"},
		{14200, 976, "", "svchost.exe"},
		{14588, 1392, "WIN11\\user", "msedge.exe"},
		{14604, 6168, "WIN11\\user", "claude.exe"},
		{14620, 6440, "WIN11\\user", "conhost.exe"},
		{14844, 1392, "WIN11\\user", "msedge.exe"},
		{14876, 14604, "", "conhost.exe"},
		{15000, 14604, "WIN11\\user", "claude.exe"},
		{15088, 14604, "WIN11\\user", "claude.exe"},
		{15120, 14604, "WIN11\\user", "claude.exe"},
		{15168, 14604, "WIN11\\user", "claude.exe"},
		{15324, 14604, "WIN11\\user", "claude.exe"},
		{15400, 6808, "WIN11\\user", "mintty.exe"},
		{15460, 14604, "WIN11\\user", "claude.exe"},
		{15468, 14604, "WIN11\\user", "claude.exe"},
		{15488, 16176, "WIN11\\user", "taint-me.exe"},
		{15632, 6568, "", "OpenConsole.exe"},
		{15640, 976, "", "WUDFHost.exe"},
		{15700, 976, "", "svchost.exe"},
		{15784, 10832, "WIN11\\user", "Code.exe"},
		{15868, 15784, "WIN11\\user", "Code.exe"},
		{15884, 5724, "WIN11\\user", "rascal-debug.exe [*] <self>"},
		{15924, 14604, "WIN11\\user", "claude.exe"},
		{16012, 15924, "", "conhost.exe"},
		{16176, 14604, "WIN11\\user", "claude.exe"},
	}

	for _, p := range procs {
		lines = append(lines, fmt.Sprintf("%-8d%-8d%-16s%s", p.pid, p.ppid, p.user, p.exe))
	}

	lines = append(lines, "")
	lines = append(lines, fmt.Sprintf("%d processes | security products: Sysmon, Windows Defender", len(procs)))

	return strings.Join(lines, "\n")
}

func mockLS() string {
	return `MODE         SIZE     NAME
drwxr-xr-x   -        Documents/
drwxr-xr-x   -        Downloads/
drwxr-xr-x   -        Desktop/
-rw-r--r--   15234    notes.txt
-rw-r--r--   4096     config.yaml
-rwxr-xr-x   2831360  rascal.exe`
}

func mockLSJson() map[string]interface{} {
	return map[string]interface{}{
		"path": "C:\\Users\\njadmin\\Desktop",
		"entries": []map[string]interface{}{
			{"name": ".ssh", "size": 0, "modified": "2026-08-01 09:00", "isDir": true, "permissions": "drwx------"},
			{"name": "Documents", "size": 0, "modified": "2026-08-10 14:30", "isDir": true, "permissions": "drwxr-xr-x"},
			{"name": "Downloads", "size": 0, "modified": "2026-08-12 09:15", "isDir": true, "permissions": "drwxr-xr-x"},
			{"name": "Desktop", "size": 0, "modified": "2026-08-14 11:22", "isDir": true, "permissions": "drwxr-xr-x"},
			{"name": "AppData", "size": 0, "modified": "2026-07-20 08:00", "isDir": true, "permissions": "drwxr-xr-x"},
			{"name": "Pictures", "size": 0, "modified": "2026-08-05 16:00", "isDir": true, "permissions": "drwxr-xr-x"},
			{"name": "rascal.exe", "size": 2831360, "modified": "2026-08-14 13:00", "isDir": false, "permissions": "-rwxr-xr-x"},
			{"name": "deploy.ps1", "size": 4820, "modified": "2026-08-13 10:22", "isDir": false, "permissions": "-rwxr-xr-x"},
			{"name": "notes.txt", "size": 15234, "modified": "2026-08-13 16:45", "isDir": false, "permissions": "-rw-r--r--"},
			{"name": "config.yaml", "size": 4096, "modified": "2026-08-11 08:30", "isDir": false, "permissions": "-rw-r--r--"},
			{"name": "backup.zip", "size": 52428800, "modified": "2026-08-09 02:00", "isDir": false, "permissions": "-rw-r--r--"},
			{"name": "id_rsa.pub", "size": 574, "modified": "2026-08-01 09:05", "isDir": false, "permissions": "-rw-r--r--"},
			{"name": "screenshot.png", "size": 1843200, "modified": "2026-08-12 15:30", "isDir": false, "permissions": "-rw-r--r--"},
			{"name": "report.pdf", "size": 8192000, "modified": "2026-08-10 11:00", "isDir": false, "permissions": "-rw-r--r--"},
			{"name": "main.go", "size": 3200, "modified": "2026-08-14 09:45", "isDir": false, "permissions": "-rw-r--r--"},
			{"name": ".env", "size": 256, "modified": "2026-08-11 08:00", "isDir": false, "permissions": "-rw-------"},
			{"name": "NTUSER.DAT", "size": 262144000, "modified": "2026-08-14 13:01", "isDir": false, "permissions": "-rw-r--r--"},
			{"name": "access.log", "size": 15728640, "modified": "2026-08-14 13:05", "isDir": false, "permissions": "-rw-r--r--"},
		},
	}
}

func mockRadar() string {
	var sb strings.Builder
	for i, n := range demoNodes {
		latency := 10 + rand.Intn(180)
		sb.WriteString(fmt.Sprintf("  %d. %-24s %4dms", i+1, n["name"].(string), latency))
		switch {
		case latency < 50:
			sb.WriteString("  ████▓░░ EXCELLENT")
		case latency < 100:
			sb.WriteString("  ███▓░░░ GOOD")
		case latency < 200:
			sb.WriteString("  ██▓░░░░ FAIR")
		default:
			sb.WriteString("  █▓░░░░░ WEAK")
		}
		sb.WriteString("\n")
	}
	return sb.String()
}

func mockEnv() string {
	return `COMPUTERNAME=WIN11-USER
USERNAME=njadmin
USERDOMAIN=APERTURE
USERPROFILE=C:\Users\njadmin
HOMEDRIVE=C:
HOMEPATH=\Users\njadmin
OS=Windows_NT
PROCESSOR_ARCHITECTURE=AMD64
NUMBER_OF_PROCESSORS=8
SYSTEMROOT=C:\Windows
TEMP=C:\Users\njadmin\AppData\Local\Temp
PATH=C:\Windows\system32;C:\Windows;C:\Users\njadmin\AppData\Local\Programs
LOGONSERVER=\\CA01-NJADMIN`
}
