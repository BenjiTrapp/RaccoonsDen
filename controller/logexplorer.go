package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"net/http"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"internal/sync-mesh/pkg/attackgroups"
	"internal/sync-mesh/pkg/logmark"
	"internal/sync-mesh/pkg/store"
)

// Log Explorer — the operator-side viewer for the on-target `logtap` telemetry
// plane (Windows ETW / macOS Unified Logging / Linux journald). The rascal ships
// only opaque NDJSON envelopes (pkg/command/logtap.go); ALL normalization, secret/
// hash/threat-intel marking (pkg/logmark), redaction and the UI live here — the
// implant carries none of it (mirrors the pkg/tlsview split for `intercept`).
//
// Flow: POST /start sends the `logtap` peer command and gets back the IPC stream
// cmdID; a goroutine drains that stream, reassembles NDJSON across chunk
// boundaries, normalizes each event into a uniform row, scans the message for
// credentials/hashes/IOCs/CVEs + known threat-group names, keeps a bounded ring,
// and serves rows over SSE. Findings (the marked spans) are aggregated into a
// separate, filterable panel; each stays masked-by-default and can be revealed or
// saved to the engagement store (honoring the persistFull redaction gate).

// logRingCap bounds a session's in-memory row ring (older rows drop off; a slow
// SSE client may miss the very oldest, which is acceptable and documented).
const logRingCap = 2000

// ── uniform row + envelope ──────────────────────────────────────────────────

// logEnvelope mirrors pkg/command.logEnvelope: the neutral wire shape the rascal
// emits ({"s":source,"t":ms,"d":native,"n":notice}). Opaque single-letter keys.
type logEnvelope struct {
	S string          `json:"s"`
	T int64           `json:"t"`
	D json.RawMessage `json:"d,omitempty"`
	N string          `json:"n,omitempty"`
}

// logRow is the source-agnostic row the UI renders and scans.
type logRow struct {
	Seq      int64           `json:"seq"`
	TS       int64           `json:"ts"` // unix millis
	Source   string          `json:"source"`
	Provider string          `json:"provider,omitempty"`
	Process  string          `json:"process,omitempty"`
	PID      int64           `json:"pid,omitempty"`
	Level    string          `json:"level,omitempty"`
	Message  string          `json:"message"`
	Notice   string          `json:"notice,omitempty"`
	Marks    []logmark.Match `json:"marks,omitempty"`
}

// ── session + registry ────────────────────────────────────────────────────────

type logFinding struct {
	Key      string           `json:"key"`
	Category logmark.Category `json:"category"`
	Kind     string           `json:"kind"`
	Reason   string           `json:"reason"`
	Masked   string           `json:"masked"`
	Source   string           `json:"source"`
	Peer     string           `json:"peer"`
	Count    int              `json:"count"`
	Sample   string           `json:"sample"` // a masked message the mark appeared in
	FirstTS  int64            `json:"firstTs"`
	LastTS   int64            `json:"lastTs"`
	raw      string           // the unredacted value, kept only in memory
}

type logSession struct {
	mu       sync.Mutex
	peer     string
	source   string
	started  time.Time
	seq      int64
	rows     []logRow // ring, capped at logRingCap
	findings map[string]*logFinding
	cancel   func()
	stopped  bool
}

func (s *logSession) append(r logRow) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seq++
	r.Seq = s.seq
	s.rows = append(s.rows, r)
	if len(s.rows) > logRingCap {
		s.rows = s.rows[len(s.rows)-logRingCap:]
	}
	for _, m := range r.Marks {
		s.aggregate(m, r)
	}
}

// aggregate folds a mark into the findings map, keyed by category|kind|value so
// repeat sightings coalesce into one row with a count. Caller holds s.mu.
func (s *logSession) aggregate(m logmark.Match, r logRow) {
	key := findingKey(m)
	f, ok := s.findings[key]
	if !ok {
		f = &logFinding{
			Key: key, Category: m.Category, Kind: m.Kind, Reason: m.Reason,
			Masked: m.Masked, Source: r.Source, Peer: s.peer,
			Sample: logmark.Redact(r.Message), FirstTS: r.TS, raw: m.Value,
		}
		s.findings[key] = f
	}
	f.Count++
	f.LastTS = r.TS
}

// snapshot returns rows with Seq > afterSeq (SSE incremental delivery).
func (s *logSession) snapshot(afterSeq int64) []logRow {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []logRow
	for _, r := range s.rows {
		if r.Seq > afterSeq {
			out = append(out, r)
		}
	}
	return out
}

func findingKey(m logmark.Match) string {
	h := fnv.New64a()
	h.Write([]byte(string(m.Category)))
	h.Write([]byte{0})
	h.Write([]byte(m.Kind))
	h.Write([]byte{0})
	h.Write([]byte(m.Value))
	return fmt.Sprintf("%s-%x", m.Category, h.Sum64())
}

var logSessions = struct {
	mu sync.Mutex
	m  map[string]*logSession // keyed by peer
}{m: map[string]*logSession{}}

func getLogSession(peer string) *logSession {
	logSessions.mu.Lock()
	defer logSessions.mu.Unlock()
	return logSessions.m[peer]
}

// ── TI matcher (offline, from the embedded ATT&CK corpus) ─────────────────────

var (
	tiOnce    sync.Once
	tiMatcher *logmark.TIMatcher
)

// buildTIMatcher assembles a name matcher from ATT&CK group names + aliases
// (actors). This is the honest offline TI signal: ATT&CK carries no atomic
// IP/domain/hash IOCs, so offline enrichment = CVE (handled by logmark) + mentions
// of known threat-group names. Tool/technique names are not in the cheap Search
// index, so we stick to actor names/aliases here.
func getTIMatcher() *logmark.TIMatcher {
	tiOnce.Do(func() {
		briefs, err := attackgroups.Search("", 4096)
		if err != nil {
			return
		}
		var ents []logmark.Entity
		for _, b := range briefs {
			if b.Name != "" {
				ents = append(ents, logmark.Entity{Name: b.Name, Kind: "actor", RefID: b.AttackID})
			}
			for _, al := range b.Aliases {
				ents = append(ents, logmark.Entity{Name: al, Kind: "actor", RefID: b.AttackID})
			}
		}
		tiMatcher = logmark.NewTIMatcher(ents)
	})
	return tiMatcher
}

// scanMessage runs the secret/hash/IOC/CVE scan plus the TI-name scan and returns
// the combined, de-duplicated marks.
func scanMessage(msg string) []logmark.Match {
	marks := logmark.Scan(msg)
	if tm := getTIMatcher(); tm != nil {
		marks = logmark.Combine(marks, tm.Scan(msg))
	}
	return marks
}

// ── normalization ─────────────────────────────────────────────────────────────

// normalize turns one envelope into a uniform row. env.D is the native event
// (an object, or a JSON string for non-JSON collector output).
func normalize(env logEnvelope) logRow {
	ts := env.T
	if ts == 0 {
		ts = time.Now().UnixMilli()
	}
	r := logRow{TS: ts, Source: strings.ToLower(env.S), Notice: env.N}
	if env.N != "" && len(env.D) == 0 {
		r.Message = env.N
		return r
	}

	// env.D may be a JSON object or a JSON-encoded string.
	var obj map[string]interface{}
	if err := json.Unmarshal(env.D, &obj); err != nil || obj == nil {
		var s string
		if err := json.Unmarshal(env.D, &s); err == nil {
			r.Message = s
		} else {
			r.Message = string(env.D)
		}
		r.Marks = scanMessage(r.Message)
		return r
	}

	switch r.Source {
	case "uls":
		r.Message = jsGet(obj, "eventMessage", "composedMessage", "message")
		r.Process = baseName(jsGet(obj, "processImagePath", "process"))
		r.PID = jsInt(obj, "processID", "pid")
		r.Level = jsGet(obj, "messageType", "level")
		r.Provider = joinNonEmpty(":", jsGet(obj, "subsystem"), jsGet(obj, "category"))
	case "jrn":
		r.Message = jrnMessage(obj)
		r.Process = jsGet(obj, "_COMM", "SYSLOG_IDENTIFIER")
		r.PID = jsInt(obj, "_PID")
		r.Level = syslogPriority(jsGet(obj, "PRIORITY"))
		r.Provider = jsGet(obj, "_SYSTEMD_UNIT", "_TRANSPORT")
	case "etw":
		r.Provider = jsGet(obj, "providerName", "provider")
		r.PID = jsInt(obj, "pid")
		r.Level = etwLevel(jsInt(obj, "level"))
		r.Message = fmt.Sprintf("ETW %s id=%d task=%d opcode=%d keyword=0x%x userBytes=%d",
			jsGet(obj, "providerName", "provider"), jsInt(obj, "eventId"), jsInt(obj, "task"),
			jsInt(obj, "opcode"), uint64(jsInt(obj, "keyword")), jsInt(obj, "userBytes"))
	default:
		// Unknown source: scan the whole raw object so nothing is missed.
		r.Message = string(env.D)
	}
	if r.Message == "" {
		r.Message = string(env.D)
	}
	r.Marks = scanMessage(r.Message)
	return r
}

func jsGet(m map[string]interface{}, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			switch t := v.(type) {
			case string:
				if t != "" {
					return t
				}
			case float64:
				return strconv.FormatFloat(t, 'f', -1, 64)
			}
		}
	}
	return ""
}

func jsInt(m map[string]interface{}, keys ...string) int64 {
	for _, k := range keys {
		switch t := m[k].(type) {
		case float64:
			return int64(t)
		case string:
			if n, err := strconv.ParseInt(strings.TrimSpace(t), 10, 64); err == nil {
				return n
			}
		}
	}
	return 0
}

// jrnMessage extracts journald's MESSAGE, which is a string or (for non-UTF8
// payloads) an array of byte values.
func jrnMessage(m map[string]interface{}) string {
	switch t := m["MESSAGE"].(type) {
	case string:
		return t
	case []interface{}:
		b := make([]byte, 0, len(t))
		for _, e := range t {
			if f, ok := e.(float64); ok {
				b = append(b, byte(int(f)))
			}
		}
		return string(b)
	}
	return ""
}

func baseName(p string) string {
	if p == "" {
		return ""
	}
	return path.Base(p)
}

func joinNonEmpty(sep string, parts ...string) string {
	var kept []string
	for _, p := range parts {
		if p != "" {
			kept = append(kept, p)
		}
	}
	return strings.Join(kept, sep)
}

func syslogPriority(p string) string {
	switch strings.TrimSpace(p) {
	case "0":
		return "emerg"
	case "1":
		return "alert"
	case "2":
		return "crit"
	case "3":
		return "err"
	case "4":
		return "warning"
	case "5":
		return "notice"
	case "6":
		return "info"
	case "7":
		return "debug"
	}
	return p
}

func etwLevel(n int64) string {
	switch n {
	case 1:
		return "critical"
	case 2:
		return "error"
	case 3:
		return "warning"
	case 4:
		return "info"
	case 5:
		return "verbose"
	}
	if n == 0 {
		return ""
	}
	return strconv.FormatInt(n, 10)
}

// ── ingest ───────────────────────────────────────────────────────────────────

// ingest drains the base64 IPC push stream, reassembles NDJSON across chunk
// boundaries, normalizes + scans each line, and appends rows to the session.
func ingest(sess *logSession, ch <-chan string) {
	var buf []byte
	for b64 := range ch {
		data, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			continue
		}
		buf = append(buf, data...)
		for {
			i := indexByte(buf, '\n')
			if i < 0 {
				break
			}
			line := buf[:i]
			buf = buf[i+1:]
			if len(line) == 0 {
				continue
			}
			var env logEnvelope
			if err := json.Unmarshal(line, &env); err != nil {
				continue
			}
			sess.append(normalize(env))
		}
		// Guard against an unbounded partial line (malformed/hostile stream).
		if len(buf) > logmarkMaxLine {
			buf = buf[:0]
		}
	}
}

const logmarkMaxLine = 512 * 1024

func indexByte(b []byte, c byte) int {
	for i := range b {
		if b[i] == c {
			return i
		}
	}
	return -1
}

// ── HTTP handlers ─────────────────────────────────────────────────────────────

func registerLogExplorerHandlers(mux *http.ServeMux) {
	mux.HandleFunc("/api/logexplorer/start", handleLogStart)
	mux.HandleFunc("/api/logexplorer/stop", handleLogStop)
	mux.HandleFunc("/api/logexplorer/status", handleLogStatus)
	mux.HandleFunc("/api/logexplorer/events", handleLogEvents)
	mux.HandleFunc("/api/logexplorer/findings", handleLogFindings)
	mux.HandleFunc("/api/logexplorer/analyze", handleLogAnalyze)
	mux.HandleFunc("/api/logexplorer/reveal", handleLogReveal)
	mux.HandleFunc("/api/logexplorer/finding/save", handleLogSave)
	mux.HandleFunc("/api/logexplorer/enrich", handleLogEnrich)
}

type logStartReq struct {
	Peer      string   `json:"peer"`
	Source    string   `json:"source"`
	Predicate string   `json:"predicate"`
	Providers []string `json:"providers"`
	Units     []string `json:"units"`
	Since     string   `json:"since"`
	Path      string   `json:"path"` // source "file": log file to tail
}

// shellQuoteArg wraps a value so the implant's quote-aware tokeniser receives it
// as ONE argument.
//
// Single quotes, because the values that need this are macOS predicates full of
// double quotes (`process == "logger"`). A value containing a single quote is
// refused rather than mangled: there is no escaping inside single quotes in the
// implant's tokeniser, so a silent half-value would be worse than an error the
// operator can see.
func shellQuoteArg(v string) string {
	if v == "" {
		return "''"
	}
	if !strings.ContainsAny(v, " \t\n\"'") {
		return v // nothing to quote; keep the command line readable
	}
	if strings.Contains(v, "'") {
		// Fall back to double quotes, which the tokeniser also honours. If the
		// value contains BOTH quote kinds there is no safe form, and the caller
		// gets it back unchanged so the failure is visible rather than silent.
		if !strings.Contains(v, "\"") {
			return "\"" + v + "\""
		}
		return v
	}
	return "'" + v + "'"
}

// buildLogtapCmd renders a start request into the `logtap start …` peer command.
func buildLogtapCmd(req logStartReq) string {
	var sb strings.Builder
	sb.WriteString("logtap start")
	if s := strings.TrimSpace(req.Source); s != "" {
		sb.WriteString(" ")
		sb.WriteString(s)
	}
	// QUOTED. A macOS predicate is normally several words — `process == "logger"`
	// — and this used to concatenate it raw, so the implant's tokeniser split it
	// into four arguments and `log` got a one-word predicate that matched
	// nothing. Silently: the session started and reported 0 rows forever.
	if p := strings.TrimSpace(req.Predicate); p != "" {
		sb.WriteString(" --predicate ")
		sb.WriteString(shellQuoteArg(p))
	}
	if len(req.Providers) > 0 {
		sb.WriteString(" --providers ")
		sb.WriteString(strings.Join(req.Providers, ","))
	}
	for _, u := range req.Units {
		if u = strings.TrimSpace(u); u != "" {
			sb.WriteString(" --unit ")
			sb.WriteString(shellQuoteArg(u))
		}
	}
	if s := strings.TrimSpace(req.Since); s != "" {
		sb.WriteString(" --since ")
		sb.WriteString(s)
	}
	if p := strings.TrimSpace(req.Path); p != "" {
		sb.WriteString(" --path ")
		sb.WriteString(shellQuoteArg(p))
	}
	return sb.String()
}

// startLogtapSession sends the `logtap` peer command, subscribes to the resulting
// IPC stream, and registers the ingest session. Shared by the HTTP endpoint and
// the REPL. Returns the stream cmdID.
func startLogtapSession(req logStartReq) (string, error) {
	if client == nil {
		return "", fmt.Errorf("no rascal connection")
	}
	req.Peer = strings.TrimSpace(req.Peer)
	if req.Peer == "" {
		return "", fmt.Errorf("peer required")
	}

	// Tear down any prior session for this peer before starting a new one.
	stopLogtap(req.Peer)

	cmdID, err := client.Send("logtap", req.Peer, buildLogtapCmd(req))
	if err != nil {
		return "", err
	}
	if cmdID == "" || strings.HasPrefix(cmdID, "error:") || strings.HasPrefix(cmdID, "usage:") {
		return "", fmt.Errorf("rascal: %s", cmdID)
	}

	ch, cancel := client.SubscribeStream(cmdID)
	sess := &logSession{
		peer: req.Peer, source: strings.ToLower(strings.TrimSpace(req.Source)),
		started: time.Now(), findings: map[string]*logFinding{}, cancel: cancel,
	}
	logSessions.mu.Lock()
	logSessions.m[req.Peer] = sess
	logSessions.mu.Unlock()
	go ingest(sess, ch)
	return cmdID, nil
}

// stopLogtap tears down the local ingest session AND tells the target to stop its
// collector. Shared by the HTTP endpoint and the REPL.
func stopLogtap(peer string) {
	stopLogSession(peer)
	if client != nil {
		_, _ = client.Send("logtap-stop", peer)
	}
}

func handleLogStart(w http.ResponseWriter, r *http.Request) {
	var req logStartReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"bad request"}`, http.StatusBadRequest)
		return
	}
	cmdID, err := startLogtapSession(req)
	if err != nil {
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, map[string]interface{}{"ok": true, "peer": strings.TrimSpace(req.Peer), "cmdID": cmdID})
}

func handleLogStop(w http.ResponseWriter, r *http.Request) {
	peer := strings.TrimSpace(r.URL.Query().Get("peer"))
	if peer == "" {
		var req struct {
			Peer string `json:"peer"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		peer = strings.TrimSpace(req.Peer)
	}
	if peer == "" {
		http.Error(w, `{"error":"peer required"}`, http.StatusBadRequest)
		return
	}
	stopLogtap(peer)
	writeJSON(w, map[string]bool{"ok": true})
}

// stopLogSession cancels the IPC subscription and drops the session; the target
// is told separately (handleLogStop) via the logtap-stop verb.
func stopLogSession(peer string) {
	logSessions.mu.Lock()
	sess := logSessions.m[peer]
	delete(logSessions.m, peer)
	logSessions.mu.Unlock()
	if sess != nil {
		sess.mu.Lock()
		sess.stopped = true
		cancel := sess.cancel
		sess.mu.Unlock()
		if cancel != nil {
			cancel()
		}
	}
}

func handleLogStatus(w http.ResponseWriter, r *http.Request) {
	logSessions.mu.Lock()
	defer logSessions.mu.Unlock()
	type stat struct {
		Peer     string `json:"peer"`
		Source   string `json:"source"`
		Rows     int    `json:"rows"`
		Findings int    `json:"findings"`
		AgeSec   int64  `json:"ageSec"`
	}
	out := []stat{}
	for _, s := range logSessions.m {
		s.mu.Lock()
		out = append(out, stat{
			Peer: s.peer, Source: s.source, Rows: len(s.rows),
			Findings: len(s.findings), AgeSec: int64(time.Since(s.started).Seconds()),
		})
		s.mu.Unlock()
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Peer < out[j].Peer })
	writeJSON(w, map[string]interface{}{"sessions": out})
}

func handleLogEvents(w http.ResponseWriter, r *http.Request) {
	peer := strings.TrimSpace(r.URL.Query().Get("peer"))
	sess := getLogSession(peer)
	if sess == nil {
		http.Error(w, `{"error":"no session for peer"}`, http.StatusNotFound)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, `{"error":"streaming unsupported"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	var after int64
	if v := r.URL.Query().Get("after"); v != "" {
		after, _ = strconv.ParseInt(v, 10, 64)
	}
	for {
		rows := sess.snapshot(after)
		for _, row := range rows {
			b, _ := json.Marshal(row)
			fmt.Fprintf(w, "data: %s\n\n", b)
			after = row.Seq
		}
		flusher.Flush()
		// Terminate the stream if the session was stopped and fully drained.
		sess.mu.Lock()
		stopped := sess.stopped
		sess.mu.Unlock()
		if stopped && len(rows) == 0 {
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-time.After(300 * time.Millisecond):
		}
	}
}

func handleLogFindings(w http.ResponseWriter, r *http.Request) {
	peer := strings.TrimSpace(r.URL.Query().Get("peer"))
	sess := getLogSession(peer)
	if sess == nil {
		writeJSON(w, map[string]interface{}{"findings": []logFinding{}})
		return
	}
	category := strings.ToLower(r.URL.Query().Get("category"))
	source := strings.ToLower(r.URL.Query().Get("source"))
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))

	sess.mu.Lock()
	out := make([]logFinding, 0, len(sess.findings))
	for _, f := range sess.findings {
		if category != "" && category != "all" && string(f.Category) != category {
			continue
		}
		if source != "" && source != "all" && f.Source != source {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(f.Masked+" "+f.Reason+" "+f.Kind+" "+f.Sample), q) {
			continue
		}
		out = append(out, *f) // copy; raw stays behind (unexported, never serialized)
	}
	sess.mu.Unlock()

	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Key < out[j].Key
	})
	writeJSON(w, map[string]interface{}{"findings": out})
}

type analyzeReq struct {
	Text   string `json:"text"`
	Source string `json:"source"`
}

// handleLogAnalyze scans an operator-pasted NDJSON export or plain log text with
// NO target — it makes the marking engine usable and testable fully offline.
func handleLogAnalyze(w http.ResponseWriter, r *http.Request) {
	var req analyzeReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"bad request"}`, http.StatusBadRequest)
		return
	}
	src := strings.ToLower(strings.TrimSpace(req.Source))
	if src == "" {
		src = "paste"
	}
	rows := []logRow{}
	findings := map[string]*logFinding{}
	var seq int64
	for _, line := range strings.Split(req.Text, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		var env logEnvelope
		if json.Valid([]byte(line)) {
			if err := json.Unmarshal([]byte(line), &env); err != nil || (env.S == "" && len(env.D) == 0) {
				// A bare JSON object with no envelope wrapper: treat it as the native
				// event for the chosen source.
				env = logEnvelope{S: src, D: json.RawMessage(line)}
			} else if env.S == "" {
				env.S = src
			}
		} else {
			b, _ := json.Marshal(line)
			env = logEnvelope{S: src, D: b}
		}
		row := normalize(env)
		seq++
		row.Seq = seq
		rows = append(rows, row)
		for _, m := range row.Marks {
			key := findingKey(m)
			f, ok := findings[key]
			if !ok {
				f = &logFinding{
					Key: key, Category: m.Category, Kind: m.Kind, Reason: m.Reason,
					Masked: m.Masked, Source: row.Source, Peer: "(local)",
					Sample: logmark.Redact(row.Message),
				}
				findings[key] = f
			}
			f.Count++
		}
		if len(rows) >= logRingCap {
			break
		}
	}
	fList := make([]logFinding, 0, len(findings))
	for _, f := range findings {
		fList = append(fList, *f)
	}
	sort.Slice(fList, func(i, j int) bool { return fList[i].Count > fList[j].Count })
	writeJSON(w, map[string]interface{}{"rows": rows, "findings": fList})
}

// handleLogReveal returns the unredacted value for one finding, on an explicit
// operator action only. Never logged.
func handleLogReveal(w http.ResponseWriter, r *http.Request) {
	peer := strings.TrimSpace(r.URL.Query().Get("peer"))
	key := strings.TrimSpace(r.URL.Query().Get("key"))
	sess := getLogSession(peer)
	if sess == nil {
		http.Error(w, `{"error":"no session"}`, http.StatusNotFound)
		return
	}
	sess.mu.Lock()
	f := sess.findings[key]
	var raw string
	if f != nil {
		raw = f.raw
	}
	sess.mu.Unlock()
	if f == nil {
		http.Error(w, `{"error":"unknown finding"}`, http.StatusNotFound)
		return
	}
	writeJSON(w, map[string]string{"value": raw})
}

type saveReq struct {
	Peer string `json:"peer"`
	Key  string `json:"key"`
}

// handleLogSave persists a finding into the engagement store. The raw value is
// carried on the record but the store's persistFull gate drops it unless the
// operator has explicitly enabled full-material persistence (store/findings.go).
func handleLogSave(w http.ResponseWriter, r *http.Request) {
	var req saveReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"bad request"}`, http.StatusBadRequest)
		return
	}
	sess := getLogSession(req.Peer)
	if sess == nil {
		http.Error(w, `{"error":"no session"}`, http.StatusNotFound)
		return
	}
	sess.mu.Lock()
	f := sess.findings[req.Key]
	var rec store.Finding
	if f != nil {
		rec = store.Finding{
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			Peer:      f.Peer,
			Collector: "logtap",
			Type:      string(f.Category) + "/" + f.Kind,
			Preview:   f.Masked,
			Detail:    f.Reason + " (" + f.Source + " log)",
			Value:     f.raw,
			Source:    f.Source,
		}
	}
	sess.mu.Unlock()
	if f == nil {
		http.Error(w, `{"error":"unknown finding"}`, http.StatusNotFound)
		return
	}
	s, ok := storeOr409(w)
	if !ok {
		return
	}
	if err := s.AddFinding(rec); err != nil {
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, map[string]interface{}{"ok": true, "persistedFull": s.PersistFull()})
}

// ── opt-in online enrichment ──────────────────────────────────────────────────

type enrichReq struct {
	Indicator string `json:"indicator"`
	Kind      string `json:"kind"` // optional hint: ip|domain|hash|cve
}

// handleLogEnrich is the ONLY path that can touch the network, and only when the
// operator clicks "enrich online" AND a key is configured. With no key it returns
// a clean not-configured response — zero phone-home by default (OPSEC-quiet).
func handleLogEnrich(w http.ResponseWriter, r *http.Request) {
	var req enrichReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"bad request"}`, http.StatusBadRequest)
		return
	}
	ind := strings.TrimSpace(req.Indicator)
	if ind == "" {
		http.Error(w, `{"error":"indicator required"}`, http.StatusBadRequest)
		return
	}
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	if kind == "" {
		kind = classifyIndicator(ind)
	}

	// VirusTotal is the reputation source for atomic indicators; it is key-gated.
	vtKey, _ := resolveReconKey(getStore(), reconKeyByName("vt_key"))
	if vtKey == "" {
		writeJSON(w, map[string]interface{}{
			"configured": false,
			"kind":       kind,
			"note":       "no VirusTotal key configured (RD_VT_KEY / store) — enrichment stays offline, nothing was sent",
		})
		return
	}

	var url string
	switch kind {
	case "ip":
		url = "https://www.virustotal.com/api/v3/ip_addresses/" + ind
	case "domain":
		url = "https://www.virustotal.com/api/v3/domains/" + ind
	case "hash":
		url = "https://www.virustotal.com/api/v3/files/" + ind
	default:
		writeJSON(w, map[string]interface{}{
			"configured": true,
			"kind":       kind,
			"note":       "online enrichment supports ip/domain/hash indicators; CVE + threat-group names are matched offline",
		})
		return
	}

	client, _ := reconHTTPClient(12 * time.Second) // routes via mesh SOCKS5 when active
	httpReq, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	httpReq.Header.Set("x-apikey", vtKey)
	resp, err := client.Do(httpReq)
	if err != nil {
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	defer resp.Body.Close()
	var vt struct {
		Data struct {
			Attributes struct {
				LastAnalysisStats map[string]int `json:"last_analysis_stats"`
				Reputation        int            `json:"reputation"`
				MeaningfulName    string         `json:"meaningful_name"`
				TypeDescription   string         `json:"type_description"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if resp.StatusCode == http.StatusNotFound {
		writeJSON(w, map[string]interface{}{"configured": true, "kind": kind, "found": false,
			"note": "VirusTotal has no record for this indicator"})
		return
	}
	if resp.StatusCode != http.StatusOK {
		writeJSON(w, map[string]interface{}{"configured": true, "kind": kind,
			"error": "VirusTotal HTTP " + strconv.Itoa(resp.StatusCode)})
		return
	}
	if err := json.NewDecoder(resp.Body).Decode(&vt); err != nil {
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	a := vt.Data.Attributes
	writeJSON(w, map[string]interface{}{
		"configured": true,
		"kind":       kind,
		"found":      true,
		"malicious":  a.LastAnalysisStats["malicious"],
		"suspicious": a.LastAnalysisStats["suspicious"],
		"harmless":   a.LastAnalysisStats["harmless"],
		"reputation": a.Reputation,
		"label":      joinNonEmpty(" ", a.TypeDescription, a.MeaningfulName),
	})
}

// classifyIndicator makes a cheap guess at an indicator's type.
func classifyIndicator(s string) string {
	switch {
	case cveLooks(s):
		return "cve"
	case ipLooks(s):
		return "ip"
	case hexLooks(s):
		return "hash"
	case strings.Contains(s, "."):
		return "domain"
	}
	return "unknown"
}

func cveLooks(s string) bool {
	return strings.HasPrefix(strings.ToUpper(s), "CVE-")
}

func ipLooks(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 255 {
			return false
		}
	}
	return true
}

func hexLooks(s string) bool {
	if l := len(s); l != 32 && l != 40 && l != 64 {
		return false
	}
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}
