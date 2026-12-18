package audit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"
)

type EventType string

const (
	EventSessionStart     EventType = "session_start"
	EventSessionEnd       EventType = "session_end"
	EventSignIn           EventType = "sign_in"
	EventCommandSent      EventType = "cmd_sent"
	EventCommandResult    EventType = "cmd_result"
	EventPeerConnected    EventType = "peer_connected"
	EventPeerDisconnected EventType = "peer_disconnected"
	EventFileUpload       EventType = "file_upload"
	EventFileDownload     EventType = "file_download"
	EventBlueCheck        EventType = "bluecheck_alert"
	EventExternalTool     EventType = "external_tool"
	// EventCanary is a burn-tripwire trip: a canary token was resolved/fetched
	// (passive) or a running agent self-detected analysis (mesh-native). It rides
	// the same surfacing path as EventBlueCheck (Operator Log + webhooks).
	EventCanary EventType = "canary_trip"
)

type Entry struct {
	Timestamp string    `json:"ts"`
	Event     EventType `json:"event"`
	Peer      string    `json:"peer,omitempty"`
	Command   string    `json:"cmd,omitempty"`
	Detail    string    `json:"detail,omitempty"`
	// Actor is the operator handle that produced this entry, auto-populated from
	// the package-level Operator var (if set) so every existing Log() call site is
	// attributed without change. Empty when no operator handle is configured (e.g.
	// a lone/unnamed operator) — it is a free-form display label, never a secret.
	Actor string `json:"actor,omitempty"`
	// Techniques holds the MITRE ATT&CK technique IDs this command maps to,
	// auto-populated from Command via TechniqueMapper (if set). Empty for
	// commands with no known TTP mapping and for non-command events. This lets
	// an operator produce a TTP-focused view of the log by filtering on it.
	Techniques []string `json:"ttps,omitempty"`
}

// TechniqueMapper, if set, is called on every logged Command to auto-tag the
// entry with the MITRE ATT&CK technique IDs it exercises. It is wired once at
// controller startup (audit.TechniqueMapper = attack.IDs) so pkg/audit stays
// decoupled from the ATT&CK catalog and no Log() call site has to change.
// It must be safe for concurrent use (the mapper in pkg/attack is pure).
var TechniqueMapper func(command string) []string

// Operator, if set, is the operator display handle stamped onto every logged
// Entry's Actor field. Like TechniqueMapper it is wired once at controller startup
// (audit.Operator = <handle from the daemon's --op-name>) so multi-operator
// attribution appears in the log without touching any Log() call site. It is a
// free-form label, never a secret; empty means "no handle configured".
var Operator string

// Sink, if set, receives a copy of every logged Entry after it is written to the
// file. The controller wires it to mirror entries into the per-engagement
// encrypted store, keeping pkg/audit decoupled from pkg/store. It is called
// under the logger mutex, so it must not call back into the logger; it must be
// safe for concurrent use across Reopen. A panic in the sink must not take down
// logging — the controller's sink is panic-safe.
var Sink func(Entry)

// defaultRingSize is how many recent entries are kept in memory for read-back
// (the "Operator Log" web widget). The file remains the complete durable record;
// the ring is only a bounded tail so the UI can poll without re-reading the file.
const defaultRingSize = 500

type Logger struct {
	mu   sync.Mutex
	file *os.File
	enc  *json.Encoder
	path string // current file path (for Reopen bookkeeping / status)

	// ring is a bounded in-memory tail of the most recent entries (oldest first).
	// Callers already redact secrets before Log(), so the ring holds no plaintext
	// credentials the file wouldn't also hold.
	ring    []Entry
	ringMax int

	// writeErr is the FIRST write failure, and lost counts the entries that did
	// not reach the file afterwards.
	//
	// WHY THESE EXIST. json.Encoder.Encode returns an error and this code used
	// to discard it. A full disk, a read-only mount or a closed descriptor
	// would then stop the durable log while the in-memory ring kept filling —
	// so the console went on showing entries, and the Loot card went on telling
	// the operator "this reveal is in the audit log" on the strength of nothing.
	// An audit trail that can go silent without saying so is worse than none,
	// because decisions get made on it.
	writeErr error
	lost     int

	// total is the lifetime count of entries in the durable file (seeded by the
	// startup load, incremented on each Log). Unlike len(ring) — which is capped
	// at ringMax — this reflects the full multi-week history, so the UI can show
	// an accurate "N events" even when only the tail is held in memory.
	total int
}

func New(path string) (*Logger, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return nil, fmt.Errorf("audit: open %s: %w", path, err)
	}
	l := &Logger{file: f, enc: json.NewEncoder(f), path: path, ringMax: defaultRingSize}
	// Seed the in-memory ring from the tail of any existing history so a restart
	// mid-engagement doesn't blank the Operator Log until new events arrive.
	l.ring, l.total = loadTail(path, l.ringMax)
	return l, nil
}

// Reopen re-points the logger at a different audit file (e.g. when the operator
// switches the active engagement from the GUI), atomically under the lock: the
// new file is opened first, and only on success is the old one closed and the
// ring re-seeded from the new file's tail. On failure the logger keeps writing
// to its current file, so a bad switch never loses the audit channel. The
// *Logger pointer itself never changes, so the ~50 unsynchronized readers of
// the controller's global logger stay race-free.
// Reopen points the logger at a different file. It CLEARS a previous write
// failure: a new file is a new attempt, and carrying the old error forward would
// report a healthy log as broken for the rest of the process.
func (l *Logger) Reopen(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("audit: reopen %s: %w", path, err)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		l.file.Close()
	}
	l.file = f
	l.enc = json.NewEncoder(f)
	l.path = path
	l.ring, l.total = loadTail(path, l.ringMax)
	l.writeErr, l.lost = nil, 0
	return nil
}

// loadTail reads a JSONL audit file and returns the last `max` well-formed
// entries (oldest-first) plus the total number of entries in the file. Missing
// file → empty. Corrupt lines are counted toward neither total nor ring (they
// are skipped, mirroring readAudit's tolerance in pkg/engagement).
func loadTail(path string, max int) (ring []Entry, total int) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0
	}
	defer f.Close()
	if max <= 0 {
		max = defaultRingSize
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var e Entry
		if json.Unmarshal(line, &e) != nil {
			continue // tolerate a corrupt line rather than fail the whole load
		}
		total++
		ring = append(ring, e)
		if len(ring) > max {
			ring = ring[len(ring)-max:]
		}
	}
	return ring, total
}

func (l *Logger) Log(event EventType, peer, command, detail string) {
	e := Entry{
		Event:   event,
		Peer:    peer,
		Command: command,
		Detail:  detail,
	}
	if TechniqueMapper != nil && command != "" {
		e.Techniques = TechniqueMapper(command)
	}
	l.write(e)
}

// LogTechniques logs an entry exactly like Log, except the MITRE ATT&CK
// technique IDs are supplied by the caller (techniques) instead of being
// derived from TechniqueMapper(command). It exists for callers that already
// hold a resolved technique a command-string mapper could never reach —
// pkg/persist's catalogue, reached through attack.TagPersistInstall, is the
// motivating case: persist's own command-line mapping was retired (Ruling
// R64) precisely because tagging from the catalogue is more honest than
// guessing from the command line, so this is the one route that honesty
// requires. TechniqueMapper is NOT consulted here at all — a nil/empty
// techniques is recorded as "no tags" rather than silently falling back to
// the weaker command-string path, which would quietly reintroduce exactly
// what TagPersistInstall replaced.
//
// Log and every existing call site are untouched: this is additive.
func (l *Logger) LogTechniques(event EventType, peer, command, detail string, techniques []string) {
	e := Entry{
		Event:      event,
		Peer:       peer,
		Command:    command,
		Detail:     detail,
		Techniques: techniques,
	}
	l.write(e)
}

// write is Log and LogTechniques' shared tail: timestamp, stamp the operator
// handle, encode to the durable file, track the ring/total/write-failure
// bookkeeping, and mirror to Sink. Factored out so the two entry points
// cannot drift on any of that — the only difference between them is how
// Entry.Techniques got populated, which is decided before either calls this.
//
// Timestamp is set HERE, under the lock, not by either caller above: Log
// used to call time.Now() as its very first statement, before taking the
// lock at all, so two goroutines racing into Log/LogTechniques could have
// their Entry.Timestamp values ordered one way while the mutex serialised
// their actual ring/file insertion the other way — a file and a ring that
// can show a pair out of timestamp order. Stamping after the lock is held
// makes insertion order and timestamp order agree.
func (l *Logger) write(e Entry) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e.Timestamp = time.Now().UTC().Format(time.RFC3339)
	e.Actor = Operator
	if err := l.enc.Encode(e); err != nil {
		// NOT incremented on failure: total is documented as the count in the
		// DURABLE file, and an entry that never reached it must not be counted
		// there — otherwise the UI's "N events" is the one number nobody can
		// check against the file.
		if l.writeErr == nil {
			l.writeErr = err
		}
		l.lost++
	} else {
		l.total++
	}

	if l.ringMax <= 0 {
		l.ringMax = defaultRingSize
	}
	l.ring = append(l.ring, e)
	if len(l.ring) > l.ringMax {
		l.ring = l.ring[len(l.ring)-l.ringMax:]
	}

	if Sink != nil {
		Sink(e)
	}
}

// Recent returns up to limit of the most recent entries, NEWEST FIRST. limit <= 0
// returns everything currently retained (bounded by the ring size). The returned
// slice is a copy safe for the caller to serialize.
func (l *Logger) Recent(limit int) []Entry {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := len(l.ring)
	if limit > 0 && limit < n {
		n = limit
	}
	out := make([]Entry, 0, n)
	for i := len(l.ring) - 1; i >= 0 && len(out) < n; i-- {
		out = append(out, l.ring[i])
	}
	return out
}

// Len reports how many entries are currently retained in the in-memory ring.
func (l *Logger) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.ring)
}

// Total reports the lifetime number of entries in the durable file for the
// currently-open engagement (seeded on New/Reopen from the file, then
// incremented per Log). This is >= Len() once history exceeds the ring size.
func (l *Logger) Total() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.total
}

// WriteFailure reports whether the durable log has stopped accepting entries,
// and how many were lost. A caller that promises an action is audited has to be
// able to find out that the promise is no longer true.
func (l *Logger) WriteFailure() (error, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.writeErr, l.lost
}

func (l *Logger) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.file.Close()
}
