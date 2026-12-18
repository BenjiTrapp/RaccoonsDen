package main

import (
	"strings"
	"sync"
	"time"
)

// Command queue / status registry.
//
// Commands dispatched to peers are asynchronous: the controller sends, waits a
// bounded window, and if the peer has not answered yet the result arrives LATER
// on the async channel (pkg/ipc AsyncMessage). Before this registry the late
// result was only printed to the controller's stdout by handleAsyncMessages and
// was LOST to the web UI entirely (the /api/exec caller had already returned
// "…Output will appear asynchronously." with no way to fetch the result).
//
// This registry is the single source of truth for in-flight and recently
// completed commands. It is fed by two hooks:
//   - dispatch time (register): /api/exec when it sends a peer command ("web"),
//     so the browser can show a live queue.
//   - completion time (complete): handleAsyncMessages for EVERY CmdID-tagged
//     async result — this captures late results for both the web UI and the
//     REPL, and auto-creates an entry for REPL-issued async commands that were
//     never registered at dispatch (source "repl").
//
// Consumed by the REPL `queue` command and the web UI header widget
// (/api/queue). In-memory only, loopback-only server; secrets are redacted
// before an entry is stored (redactCommandForQueue).
type cmdStatus string

const (
	cmdRunning cmdStatus = "running"
	cmdDone    cmdStatus = "done"
	cmdError   cmdStatus = "error"
)

// queuedCmd is one tracked command. Output is only populated once complete.
type queuedCmd struct {
	ID        string    `json:"id"`
	Short     string    `json:"short"`
	Command   string    `json:"command"` // redacted (see redactCommandForQueue)
	Peer      string    `json:"peer,omitempty"`
	PeerShort string    `json:"peer_short,omitempty"`
	Status    cmdStatus `json:"status"`
	Output    string    `json:"output,omitempty"`
	OutputLen int       `json:"output_len"`
	Source    string    `json:"source"` // "web" | "repl"
	Created   time.Time `json:"created"`
	Updated   time.Time `json:"updated"`
}

type cmdQueue struct {
	mu    sync.Mutex
	items map[string]*queuedCmd
	order []string // insertion order; oldest first (ring, capped at max)
	max   int
}

// commandQueue is the process-wide registry (bounded to the last N commands).
var commandQueue = newCmdQueue(200)

func newCmdQueue(max int) *cmdQueue {
	if max <= 0 {
		max = 200
	}
	return &cmdQueue{items: make(map[string]*queuedCmd), max: max}
}

func shortID(id string) string {
	if len(id) > 8 {
		return id[len(id)-8:]
	}
	return id
}

// register records a freshly-dispatched command as running. A second call for
// the same id (e.g. re-register) is a no-op so a completion is never clobbered.
func (q *cmdQueue) register(id, command, peer, source string) {
	if id == "" {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if _, ok := q.items[id]; ok {
		return
	}
	now := time.Now()
	q.items[id] = &queuedCmd{
		ID:        id,
		Short:     shortID(id),
		Command:   redactCommandForQueue(command),
		Peer:      peer,
		PeerShort: shortID(peer),
		Status:    cmdRunning,
		Source:    source,
		Created:   now,
		Updated:   now,
	}
	q.push(id)
}

// complete stores a command's result. If the id was never registered (a REPL
// async command, or a late result after eviction), a minimal entry is created
// so nothing is silently dropped.
func (q *cmdQueue) complete(id, output string, status cmdStatus) {
	if id == "" {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	it, ok := q.items[id]
	if !ok {
		it = &queuedCmd{
			ID:      id,
			Short:   shortID(id),
			Command: "(async result)",
			Source:  "repl",
			Created: time.Now(),
		}
		q.items[id] = it
		q.push(id)
	}
	it.Output = output
	it.OutputLen = len(output)
	it.Status = status
	it.Updated = time.Now()

	// AUTOMATIC LOOT COLLECTION HAPPENS HERE AND NOWHERE ELSE.
	//
	// This is the single funnel every command result passes through — a BOF, a
	// harvest, the MITM workbench, an LDAP query — so one hook covers every
	// tool instead of each tool remembering to file what it found. Before this,
	// pkg/harvest walked a host for DPAPI blobs, SSH keys and browser stores and
	// NOTHING persisted them: they appeared in one command's output and were
	// gone when the operator scrolled.
	//
	// The peer and the command line are both in hand at this point, which is
	// why automatic collection satisfies the provenance rule for free.
	//
	// It runs in a goroutine with the lock already released by the defer,
	// because filing touches the engagement store and a slow disk must not hold
	// the command queue's mutex — every peer's results come through here.
	if status == cmdDone && output != "" {
		cmd, peer := it.Command, it.Peer
		go autoFileLoot(cmd, peer, output)
		// The same funnel carries netintel's SRV observations to the AD
		// sighting store. It reads output that already arrived and sends nothing.
		go autoFileADSighting(cmd, peer, output)
	}
}

// commandOf returns the (redacted) command line recorded for an id, or "" if
// the id is unknown. Used by the async print path to pick an output colorizer.
func (q *cmdQueue) commandOf(id string) string {
	if id == "" {
		return ""
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if it, ok := q.items[id]; ok {
		return it.Command
	}
	return ""
}

// push appends id to the ring, evicting the oldest entry past the cap.
func (q *cmdQueue) push(id string) {
	q.order = append(q.order, id)
	for len(q.order) > q.max {
		oldest := q.order[0]
		q.order = q.order[1:]
		delete(q.items, oldest)
	}
}

// get resolves a command by full id, then by short (suffix) match, then prefix.
func (q *cmdQueue) get(idOrShort string) (queuedCmd, bool) {
	idOrShort = strings.TrimSpace(strings.TrimPrefix(idOrShort, "cmd:"))
	q.mu.Lock()
	defer q.mu.Unlock()
	if it, ok := q.items[idOrShort]; ok {
		return *it, true
	}
	// Newest-first suffix/prefix match so an ambiguous short id resolves to the
	// most recent command.
	for i := len(q.order) - 1; i >= 0; i-- {
		it := q.items[q.order[i]]
		if it == nil {
			continue
		}
		if it.Short == idOrShort || strings.HasSuffix(it.ID, idOrShort) || strings.HasPrefix(it.ID, idOrShort) {
			return *it, true
		}
	}
	return queuedCmd{}, false
}

// list returns a copy of tracked commands, newest first, WITHOUT the (possibly
// large) output body — callers fetch a single command's output via get.
func (q *cmdQueue) list() []queuedCmd {
	q.mu.Lock()
	defer q.mu.Unlock()
	out := make([]queuedCmd, 0, len(q.order))
	for i := len(q.order) - 1; i >= 0; i-- {
		it := q.items[q.order[i]]
		if it == nil {
			continue
		}
		c := *it
		c.Output = "" // omit body from the list; OutputLen still signals presence
		out = append(out, c)
	}
	return out
}

// export returns a deep copy of every tracked command in insertion order
// (oldest first), INCLUDING output bodies, for persisting the queue to an
// engagement's on-disk state. Entries are already redacted at register/complete
// time, so the snapshot carries no plaintext credentials.
func (q *cmdQueue) export() []queuedCmd {
	q.mu.Lock()
	defer q.mu.Unlock()
	out := make([]queuedCmd, 0, len(q.order))
	for _, id := range q.order {
		if it := q.items[id]; it != nil {
			out = append(out, *it)
		}
	}
	return out
}

// replace clears the queue and repopulates it from items (oldest first),
// honoring the ring cap. Used when switching engagements to load the incoming
// engagement's persisted queue. A nil/empty slice simply empties the queue.
func (q *cmdQueue) replace(items []queuedCmd) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.items = make(map[string]*queuedCmd, len(items))
	q.order = q.order[:0]
	for i := range items {
		it := items[i]
		if it.ID == "" {
			continue
		}
		if it.Short == "" {
			it.Short = shortID(it.ID)
		}
		copy := it
		q.items[it.ID] = &copy
		q.push(it.ID)
	}
}

// counts returns how many tracked commands are in each state.
func (q *cmdQueue) counts() (running, done, errored int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, it := range q.items {
		switch it.Status {
		case cmdRunning:
			running++
		case cmdDone:
			done++
		case cmdError:
			errored++
		}
	}
	return
}

// secretArgCommands carry a credential in the "<base> <host> <user> <secret> …"
// shape — i.e. the secret is the 3rd argument AFTER the base word, which in the
// full command string stored here is whitespace token index 3 (base=0, host=1,
// user=2, secret=3). This mirrors the audit-log redaction, which masks args[2]
// on the base-word-stripped argv (main.go winrm/ldap cases). We mask it before
// storing so a plaintext password never lands in the registry / /api/queue
// response.
var secretArgCommands = map[string]bool{
	"winrm": true, "wql": true, "ldap": true,
}

// secretTokenIndex is the position of the credential in the full command string
// (including the base word) for secretArgCommands.
const secretTokenIndex = 3

// rlySecretFlagNames are the flag names whose VALUE is a credential in `rly`'s
// `--arg` passthrough, keyed by the name with dashes stripped and folded to
// lower case.
//
// WHY `rly` NEEDS ITS OWN SHAPE. The commands above carry their secret in a
// FIXED POSITION; `rly` has no such position — an operator who wants to put the
// mesh PSK on the sibling's argv types `rly deliver --arg -psk --arg <secret>`,
// so the credential is wherever the repeated `--arg` happens to put it. This is
// therefore the ONE table that decides anything about `rly` redaction: a token
// folding to a name in here withholds the whole argument tail, and nothing else
// about the line is inspected (see redactRlyCommand for why).
//
// WHY IT IS REDACTED HERE AT ALL, when the agent REFUSES that flag
// (pkg/rlysibling.RejectExtraArg): the refusal happens on the AGENT, and this
// controller has already stored the line in the queue and written it to the
// audit log by then. The audit log is a persisted artefact, which is exactly
// what a credential may not reach — so this is the second line of defence the
// agent's refusal cannot be, and it is the one that runs first.
//
// THE THIRD OF THREE SECRET LISTS, and the only one that REFUSES rather than
// redacts. The others: pkg/command/persist.go's sensitiveFlags (the argv
// written into a persistence artefact on the target host) and
// controller/external.go's secretFlags (an external tool's argv in the audit
// log, where -p/-H/--hashes belong and a rascal's flags do not). The names
// differ by surface, so this list holding `lots-token` — which is not a flag
// anywhere in the tree — is deliberate: it is a name a kit COULD be handed,
// refused before anyone tries.
var rlySecretFlagNames = map[string]bool{
	"psk": true, "mesh_psk": true, "lots-token": true, "lots_token": true, "token": true,
}

// redactCommandForQueue masks a credential token in commands known to carry one,
// mirroring the audit-log redaction. `-env` (secret sourced from the
// environment, not on argv) and anything unknown are stored verbatim.
func redactCommandForQueue(command string) string {
	fields := strings.Fields(command)
	if len(fields) == 0 {
		return command
	}
	base := strings.ToLower(fields[0])
	if base == "rly" {
		return redactRlyCommand(fields)
	}
	if secretArgCommands[base] && len(fields) > secretTokenIndex && fields[secretTokenIndex] != "-env" {
		fields[secretTokenIndex] = "***"
		return strings.Join(fields, " ")
	}
	return command
}

// rlyArgsWithheld replaces an `rly` command line's entire argument tail when
// any token on it names a credential flag. It is what the reader of an audit
// line or a queue entry meets instead of the arguments, so it has to say that
// something was withheld, why, and that the withholding was a decision.
const rlyArgsWithheld = "<arguments withheld: a token on this line named a credential flag, " +
	"which the agent refuses; the whole tail is dropped rather than parsed>"

// rlySubcommands are `rly`'s own verbs. A redacted line keeps the verb so it
// still records WHICH rly operation was attempted — that is the audit value
// this function has to preserve, and it is all of it.
//
// A verb added to pkg/command/rly.go and missed here costs a redacted audit
// line that one word (it reads `rly <arguments withheld…>`). It cannot cost a
// redaction, because a token that is not in this set is withheld with the rest
// of the tail. Drift in this table is a readability loss and never a leak,
// which is why it needs no guard and the arity table it replaced did.
//
// `step` is the one verb here that is NOT in pkg/command/rly.go: the guided
// surface is controller-side and never relayed to an agent. It belongs in this
// set anyway, because the line still reaches the audit log and the queue, and
// an operator reading a withheld entry should still learn which rly operation
// was attempted.
var rlySubcommands = map[string]bool{"deliver": true, "status": true, "close": true, "step": true}

// redactRlyCommand drops the ENTIRE argument tail of an `rly` command line as
// soon as any token on it names a credential flag, and replaces it with
// rlyArgsWithheld. It keeps the base word and the verb and nothing else.
//
// WHY PRECISION WAS TRADED FOR SAFETY HERE, stated plainly because a future
// reader will otherwise try to restore it. This function used to identify the
// credential's VALUE and mask only that, so the audit line kept the rest of the
// operator's argv. Doing that means deciding which token is a value, which
// means reconstructing Go's flag-parsing semantics from a flattened string —
// and three consecutive attempts at it each closed one family of leak shapes
// and opened another:
//
//   - a positional mask (arm on `-psk`, mask the next token) was defeated by an
//     interleaved flag: `--arg -psk --as a.out --arg <secret>` masks `--as` and
//     leaves the secret one token on;
//   - a parse over the `--arg` payloads alone dropped its pending mask at the
//     end of the payload list, so `--arg -psk <secret>` — the repeated `--arg`
//     omitted once, the likeliest mistype of the very shape this exists for —
//     went out in clear;
//   - carrying the mask over a widened "argv intent" slot list fixed those and
//     let a foreign flag, a `--` or a positional between two `--arg` payloads
//     consume the pending mask instead, which a differential sweep over a
//     nine-token alphabet showed regressed 275 shapes at body length 5.
//
// The diagnosis is not that any of those was careless; it is that a heuristic
// approximating a parser cannot be shown correct over a space no hand-written
// table covers. So this function stopped approximating. It has NO notion of a
// flag-name position, a value position, an arity or a parse order — it looks at
// every token independently, and if any of them folds to a name in
// rlySecretFlagNames the tail goes, whatever that token was doing there.
//
// WHY THAT IS NOT A LOSS WORTH MOURNING. The audit log needs to record THAT an
// `rly deliver` was attempted and that it named a credential flag — which is
// the interesting fact, since the agent refuses such a line. It does not need
// the exact argv: the operator already has that in their own shell history, and
// this controller is not its only copy. Over-masking is this function's declared
// safe direction, and whole-tail redaction is that direction followed to its
// conclusion: it is structurally incapable of leaking rather than leaking fewer
// shapes. TestRedactRlyCommandCannotLeakOverASweep is the evidence, and it is a
// sweep and not a table precisely because a table is what the three earlier
// rounds each had.
//
// THE PRICE, so nobody discovers it. A token that merely SPELLS a credential
// flag name while being somebody's value — `rly deliver --as token --kit
// /tmp/k`, where the sibling's chosen process name happens to be `token` — also
// withholds the tail. The line is not corrupted (nothing is substituted
// mid-line and no flag name is hidden); it is withheld, with a marker that says
// so. Distinguishing that case from a real credential is exactly the
// position-reasoning this function gave up, and buying the readability back
// costs the property.
func redactRlyCommand(fields []string) string {
	for _, tok := range fields {
		if !rlyNamesACredential(tok) {
			continue
		}
		head := fields[:1:1] // the base word `rly`; the cap keeps append off fields
		if len(fields) > 1 && rlySubcommands[strings.ToLower(fields[1])] {
			head = fields[:2:2]
		}
		return strings.Join(append(head, rlyArgsWithheld), " ")
	}
	return strings.Join(fields, " ")
}

// rlyNamesACredential reports whether any part of one token on an `rly` command
// line names a flag from rlySecretFlagNames.
//
// It folds the way pkg/rlysibling.RejectExtraArg folds on the agent side —
// dashes stripped, lower case — and it does so for EVERY `=`-separated segment
// of the token rather than just the head. That is not fussiness: `--arg=-psk`
// carries the credential flag in its PAYLOAD and `MESH_PSK=<secret>` carries it
// in its head, and splitting on `=` covers both without this function having to
// decide which part of a token is a name and which is a value — the decision
// redactRlyCommand exists to avoid making.
//
// It is applied to every token in the line, including ones that are plainly
// somebody's value. That over-reaches by design; see redactRlyCommand.
//
// The segment walk is index-based rather than a strings.Split so that it
// allocates nothing: this runs over every token of every command the controller
// queues, and over two million lines in the sweep that guards it.
func rlyNamesACredential(tok string) bool {
	for {
		seg, rest := tok, ""
		split := strings.IndexByte(tok, '=')
		if split >= 0 {
			seg, rest = tok[:split], tok[split+1:]
		}
		if rlySecretFlagNames[strings.ToLower(strings.TrimLeft(seg, "-"))] {
			return true
		}
		if split < 0 {
			return false
		}
		tok = rest
	}
}

// settle closes out a command that was dispatched and waited on inline, the
// way the web path in graph.go does. client.WaitAsync hands the response to its
// own waiter and never to the async channel, so complete() is NOT reached by
// itself: without this the entry stays "running" forever and no result-driven
// hook ever sees the output.
//
// A timeout is the one error that settles nothing: the result is genuinely
// still outstanding and the late async path will complete it.
func (q *cmdQueue) settle(id, resp string, err error) {
	switch {
	case err == nil:
		q.complete(id, resp, cmdDone)
	case err.Error() == "timeout":
	default:
		q.complete(id, err.Error(), cmdError)
	}
}
