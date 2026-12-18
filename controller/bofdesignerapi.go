package main

// HTTP surface for the BOF Designer (see bofdesigner.go for the engine). It mirrors
// the evasion live-build API (buildapi.go): an in-memory job registry, an SSE stream
// that replays buffered events to a late subscriber, and a 30-min TTL sweeper.
//
//	GET  /api/bof/toolchain          → which compilers are present (drives UI enablement)
//	GET  /api/bof/templates          → starter templates + read-only bof-src/ sources
//	GET  /api/bof/template?id=…       → one template's source
//	GET  /api/bof/designer           → saved designer BOFs
//	GET  /api/bof/source?name=…       → a saved designer BOF's source + meta
//	POST /api/bof/save               → persist source + meta to the designer dir
//	POST /api/bof/compile            → start a compile job, returns {"job":"<id>"}
//	GET  /api/bof/compile/stream?job= → SSE: compile log + lint report + terminal event
//	GET  /api/bof/compile/artifact?job= → download the compiled object/.bin
//	POST /api/bof/deploy             → add the compiled object to the Private Armory
//
// OPSEC: loopback-only (graphOn's 127.0.0.1 listener). Compile/deploy are audited with
// os/arch/lang only — never source, never key material. The operator signing key is
// passed in-process to armory.Add, never on argv (mirrors buildengine's --sign posture).

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"internal/sync-mesh/pkg/audit"
	"internal/sync-mesh/pkg/safego"
)

// bofEvent is one SSE event on a compile stream.
type bofEvent struct {
	Type   string `json:"type"` // stage | log | lint | done | error
	Stage  string `json:"stage,omitempty"`
	State  string `json:"state,omitempty"` // running | done | failed
	Line   string `json:"line,omitempty"`
	Detail string `json:"detail,omitempty"`

	// done
	Artifact string `json:"artifact,omitempty"` // base filename
	Path     string `json:"path,omitempty"`     // absolute path (operator-side)
	Size     int64  `json:"size,omitempty"`
	SHA256   string `json:"sha256,omitempty"`

	// lint
	Lint *bofLintReport `json:"lint,omitempty"`

	// loadcheck (static Verify)
	LoadCheck *bofLoadCheck `json:"loadcheck,omitempty"`
}

// bofCompileJob is one live compile and its buffered event log + result metadata.
type bofCompileJob struct {
	id        string
	mu        sync.Mutex
	events    []bofEvent
	terminal  bool
	failed    bool
	artifact  string       // absolute object/.bin path, set on success
	meta      designerMeta // the compiled BOF's metadata, for deploy
	lint      *bofLintReport
	loadCheck *bofLoadCheck
	workDir   string
	createdAt time.Time
	cancel    context.CancelFunc
}

func (j *bofCompileJob) emit(ev bofEvent) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.events = append(j.events, ev)
	switch ev.Type {
	case "lint":
		j.lint = ev.Lint
	case "loadcheck":
		j.loadCheck = ev.LoadCheck
	case "done":
		j.terminal = true
		j.artifact = ev.Path
	case "error":
		j.terminal = true
		j.failed = true
	}
}

func (j *bofCompileJob) snapshot(idx int) ([]bofEvent, bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if idx >= len(j.events) {
		return nil, j.terminal
	}
	out := make([]bofEvent, len(j.events)-idx)
	copy(out, j.events[idx:])
	return out, j.terminal
}

type bofJobRegistry struct {
	mu   sync.Mutex
	jobs map[string]*bofCompileJob
}

var (
	bofJobs       = &bofJobRegistry{jobs: map[string]*bofCompileJob{}}
	bofJobSweeper sync.Once
	bofCompileTTL = 30 * time.Minute
)

func (r *bofJobRegistry) add(j *bofCompileJob) {
	r.mu.Lock()
	r.jobs[j.id] = j
	r.mu.Unlock()
}

func (r *bofJobRegistry) get(id string) *bofCompileJob {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.jobs[id]
}

func (r *bofJobRegistry) sweep() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, j := range r.jobs {
		if time.Since(j.createdAt) > bofCompileTTL {
			if j.cancel != nil {
				j.cancel()
			}
			if j.workDir != "" {
				os.RemoveAll(j.workDir)
			}
			delete(r.jobs, id)
		}
	}
}

// registerBofDesignerHandlers wires the designer endpoints onto the graph mux.
func registerBofDesignerHandlers(mux *http.ServeMux) {
	bofJobSweeper.Do(func() {
		safego.Go("bof-designer-sweeper", func() {
			t := time.NewTicker(5 * time.Minute)
			defer t.Stop()
			for range t.C {
				bofJobs.sweep()
			}
		})
	})

	mux.HandleFunc("/api/bof/toolchain", handleBofToolchain)
	mux.HandleFunc("/api/bof/templates", handleBofTemplates)
	mux.HandleFunc("/api/bof/template", handleBofTemplate)
	mux.HandleFunc("/api/bof/designer", handleBofDesignerList)
	mux.HandleFunc("/api/bof/source", handleBofSource)
	mux.HandleFunc("/api/bof/save", handleBofSave)
	mux.HandleFunc("/api/bof/compile", handleBofCompile)
	mux.HandleFunc("/api/bof/compile/stream", handleBofCompileStream)
	mux.HandleFunc("/api/bof/compile/artifact", handleBofCompileArtifact)
	mux.HandleFunc("/api/bof/deploy", handleBofDeploy)
	mux.HandleFunc("/api/bof/testpeer", handleBofTestPeer)
}

func handleBofToolchain(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, detectBofToolchain())
}

func handleBofTemplates(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]interface{}{
		"builtin":  listBuiltinTemplates(),
		"bofSrc":   listBofSrcTemplates(),
		"designer": listDesignerBofs(),
	})
}

func handleBofTemplate(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if id == "" {
		http.Error(w, `{"error":"id required"}`, 400)
		return
	}
	// bof-src:<name> → read-only in-tree source; else a builtin template id.
	if strings.HasPrefix(id, "bof-src:") {
		src, err := readBofSrcTemplate(strings.TrimPrefix(id, "bof-src:"))
		if err != nil {
			writeJSON(w, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, map[string]string{"id": id, "lang": bofLangC, "source": src})
		return
	}
	tpl, err := readBuiltinTemplate(id)
	if err != nil {
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, tpl)
}

func handleBofDesignerList(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, listDesignerBofs())
}

func handleBofSource(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	src, meta, err := readDesignerSource(name)
	if err != nil {
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, map[string]interface{}{"source": src, "meta": meta})
}

func handleBofSave(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"POST only"}`, 405)
		return
	}
	var spec bofSpec
	if err := json.NewDecoder(r.Body).Decode(&spec); err != nil {
		writeJSON(w, map[string]string{"error": "decode: " + err.Error()})
		return
	}
	if err := saveDesignerSource(spec); err != nil {
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, map[string]string{"ok": "saved"})
}

func handleBofCompile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"POST only"}`, 405)
		return
	}
	var spec bofSpec
	if err := json.NewDecoder(r.Body).Decode(&spec); err != nil {
		writeJSON(w, map[string]string{"error": "decode: " + err.Error()})
		return
	}
	name, err := sanitizeBofName(spec.Name)
	if err != nil {
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	spec.Name = name
	if spec.Lang == "" {
		spec.Lang = bofLangC
	}
	if spec.OS == "" {
		spec.OS = "windows"
	}
	if spec.Arch == "" {
		spec.Arch = "x64"
	}
	// Persist the source alongside compiling so the tree survives a reload.
	if err := saveDesignerSource(spec); err != nil {
		writeJSON(w, map[string]string{"error": "save: " + err.Error()})
		return
	}

	workDir, err := os.MkdirTemp("", "rd-bof-designer-*")
	if err != nil {
		writeJSON(w, map[string]string{"error": "workspace: " + err.Error()})
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	job := &bofCompileJob{
		id: newBuildID(), workDir: workDir, createdAt: time.Now(), cancel: cancel,
		meta: designerMeta{
			Name: spec.Name, Lang: spec.Lang, OS: spec.OS, Arch: spec.Arch,
			Type: spec.Type, Opsec: spec.Opsec, Description: spec.Description, Author: spec.Author,
		},
	}
	bofJobs.add(job)

	if auditLog != nil {
		auditLog.Log(audit.EventExternalTool, "", "bof-designer-compile",
			fmt.Sprintf("name=%s lang=%s os=%s arch=%s", spec.Name, spec.Lang, spec.OS, spec.Arch))
	}

	safego.GoOnce("bof-compile-"+job.id, func() {
		defer cancel()
		runBofCompile(ctx, spec, workDir, job)
	})

	writeJSON(w, map[string]string{"job": job.id})
}

// runBofCompile drives compile → lint → done, emitting SSE events to the job.
func runBofCompile(ctx context.Context, spec bofSpec, workDir string, job *bofCompileJob) {
	job.emit(bofEvent{Type: "stage", Stage: "compile", State: "running"})
	obj, err := compileBOF(ctx, spec, workDir, func(line string) {
		job.emit(bofEvent{Type: "log", Line: redactLine(line)})
	})
	if err != nil {
		job.emit(bofEvent{Type: "stage", Stage: "compile", State: "failed"})
		job.emit(bofEvent{Type: "error", Detail: err.Error()})
		return
	}
	job.emit(bofEvent{Type: "stage", Stage: "compile", State: "done"})

	// OPSEC lint — always runs, never fails the build (operator decides).
	job.emit(bofEvent{Type: "stage", Stage: "lint", State: "running"})
	rep := lintObject(obj)
	job.emit(bofEvent{Type: "lint", Lint: &rep})
	state := "done"
	if !rep.AttributionClean {
		state = "failed" // surfaced as a warn strip in the UI; deploy still allowed
	}
	job.emit(bofEvent{Type: "stage", Stage: "lint", State: state})

	// Static load-check ("Verify") — will the object load at all? Parses the
	// compiled COFF/ELF for a defined go() entry, an arch match, and externals that
	// resolve against the loader's Beacon API + MODULE$Func imports. Runs no code.
	job.emit(bofEvent{Type: "stage", Stage: "loadcheck", State: "running"})
	lc := loadCheckObject(obj, spec.OS, spec.Arch)
	job.emit(bofEvent{Type: "loadcheck", LoadCheck: &lc})
	lcState := "done"
	if !lc.Compatible {
		lcState = "failed" // surfaced as a warn strip; deploy/test still allowed
	}
	job.emit(bofEvent{Type: "stage", Stage: "loadcheck", State: lcState})

	data, _ := os.ReadFile(obj)
	sum := sha256.Sum256(data)
	job.emit(bofEvent{
		Type:     "done",
		Artifact: filepath.Base(obj),
		Path:     obj,
		Size:     int64(len(data)),
		SHA256:   hex.EncodeToString(sum[:]),
	})
}

func handleBofCompileStream(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("job")
	job := bofJobs.get(id)
	if job == nil {
		http.Error(w, `{"error":"unknown job"}`, 404)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, `{"error":"streaming unsupported"}`, 500)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	idx := 0
	for {
		evs, terminal := job.snapshot(idx)
		for _, ev := range evs {
			b, _ := json.Marshal(ev)
			fmt.Fprintf(w, "data: %s\n\n", b)
		}
		idx += len(evs)
		flusher.Flush()
		if terminal && len(evs) == 0 {
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-time.After(120 * time.Millisecond):
		}
	}
}

func handleBofCompileArtifact(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("job")
	job := bofJobs.get(id)
	if job == nil {
		http.Error(w, `{"error":"unknown job"}`, 404)
		return
	}
	job.mu.Lock()
	art, terminal, failed := job.artifact, job.terminal, job.failed
	job.mu.Unlock()
	if !terminal || failed || art == "" {
		http.Error(w, `{"error":"compile not finished or produced no artifact"}`, 409)
		return
	}
	f, err := os.Open(art)
	if err != nil {
		http.Error(w, `{"error":"artifact missing"}`, 410)
		return
	}
	defer f.Close()
	name := filepath.Base(art)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment; filename=\""+name+"\"")
	http.ServeContent(w, r, name, time.Now(), f)
}

// bofDeployRequest deploys a finished compile job into the Private Armory.
type bofDeployRequest struct {
	Job         string   `json:"job"`
	Description string   `json:"description"`
	Author      string   `json:"author"`
	Tags        []string `json:"tags"`
	Sign        bool     `json:"sign"`
}

func handleBofDeploy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"POST only"}`, 405)
		return
	}
	var dr bofDeployRequest
	if err := json.NewDecoder(r.Body).Decode(&dr); err != nil {
		writeJSON(w, map[string]string{"error": "decode: " + err.Error()})
		return
	}
	job := bofJobs.get(dr.Job)
	if job == nil {
		writeJSON(w, map[string]string{"error": "unknown job"})
		return
	}
	job.mu.Lock()
	art, terminal, failed := job.artifact, job.terminal, job.failed
	meta := job.meta
	job.mu.Unlock()
	if !terminal || failed || art == "" {
		writeJSON(w, map[string]string{"error": "compile not finished or produced no artifact"})
		return
	}
	if dr.Description != "" {
		meta.Description = dr.Description
	}
	if dr.Author != "" {
		meta.Author = dr.Author
	}

	signed := dr.Sign && loadOperatorPriv() != nil
	entry, err := deployBOFToArmory(art, meta, dr.Sign)
	if err != nil {
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	if auditLog != nil {
		auditLog.Log(audit.EventExternalTool, "", "bof-designer-deploy",
			fmt.Sprintf("name=%s os=%s arch=%s signed=%t", entry.Name, entry.OS, entry.Arch, signed))
	}
	resp := map[string]interface{}{
		"ok":     true,
		"entry":  entry,
		"signed": signed,
	}
	if dr.Sign && !signed {
		resp["warning"] = "no operator signing key configured — added UNSIGNED (--require-signed-bofs will reject it)"
	}
	writeJSON(w, resp)
}

// bofTestPeerRequest detonates a finished compile job on a live mesh peer — the
// "test directly in the editor" path. It re-sends the just-compiled object ad-hoc
// (no armory round-trip) and streams the BeaconOutput back to the console.
type bofTestPeerRequest struct {
	Job  string `json:"job"`
	Peer string `json:"peer"`
	Args string `json:"args"` // optional; `-- z:str i:42` packing supported
}

func handleBofTestPeer(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"POST only"}`, 405)
		return
	}
	var tr bofTestPeerRequest
	if err := json.NewDecoder(r.Body).Decode(&tr); err != nil {
		writeJSON(w, map[string]string{"error": "decode: " + err.Error()})
		return
	}
	if client == nil {
		writeJSON(w, map[string]string{"error": "no local rascal connected (IPC unavailable)"})
		return
	}
	tr.Peer = strings.TrimSpace(tr.Peer)
	if tr.Peer == "" {
		writeJSON(w, map[string]string{"error": "no peer selected — pick a mesh node first"})
		return
	}
	job := bofJobs.get(tr.Job)
	if job == nil {
		writeJSON(w, map[string]string{"error": "unknown job"})
		return
	}
	job.mu.Lock()
	art, terminal, failed := job.artifact, job.terminal, job.failed
	meta := job.meta
	job.mu.Unlock()
	if !terminal || failed || art == "" {
		writeJSON(w, map[string]string{"error": "compile not finished or produced no artifact"})
		return
	}
	// Entropia/COFF/ELF alike: the object is executed by the peer's BOF loader; a
	// wrong-OS object simply fails there. We don't gate on the peer OS here (the
	// operator picks the node), but we surface the compiled target for context.
	raw, err := os.ReadFile(art)
	if err != nil {
		writeJSON(w, map[string]string{"error": "artifact missing: " + err.Error()})
		return
	}

	// Sign if a key is configured (a --require-signed-bofs rascal rejects unsigned).
	sealed, signed := maybeSignBOF(raw)
	payload := "bof " + base64.StdEncoding.EncodeToString(sealed)

	// Optional typed args, same packing as the REPL `bof <file> -- <args>` path.
	if fields := strings.Fields(tr.Args); len(fields) > 0 {
		entry, rawArgs, packed, perr := splitEntryAndPackArgs(fields, "go")
		if perr != nil {
			writeJSON(w, map[string]string{"error": "args: " + perr.Error()})
			return
		}
		if packed {
			payload += " " + entry + " " + rawArgs
		} else {
			payload += " " + strings.Join(fields, " ")
		}
	}

	if auditLog != nil {
		auditLog.Log(audit.EventCommandSent, tr.Peer, "bof-designer-testpeer",
			fmt.Sprintf("name=%s os=%s arch=%s size=%d signed=%t", meta.Name, meta.OS, meta.Arch, len(raw), signed))
	}

	cmdID, err := client.Send("send", tr.Peer, payload)
	if err != nil {
		writeJSON(w, map[string]string{"error": "send: " + err.Error()})
		return
	}
	if cmdID == "" {
		writeJSON(w, map[string]string{"error": "send returned no command id (peer unreachable?)"})
		return
	}
	resp, err := client.WaitAsync(cmdID, 30*time.Second)
	out := map[string]interface{}{"cmdID": cmdID, "signed": signed}
	if err != nil {
		if err.Error() == "timeout" {
			out["note"] = "BOF sent; output did not return within 30s — it will arrive asynchronously in the peer's output pane"
		} else {
			out["error"] = err.Error()
			writeJSON(w, out)
			return
		}
	}
	out["output"] = resp
	writeJSON(w, out)
}
