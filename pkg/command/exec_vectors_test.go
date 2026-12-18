package command

// Conformance vectors for how an executed command's OUTPUT becomes a reply, and
// for the two commands that answer and then end the process.
//
// WHY A SEPARATE FILE FROM thin-vectors.json. The thin vectors pin replies that
// are a pure function of the filesystem. These pin a reply assembled around a
// CHILD PROCESS: its two streams, its runtime cap, its output cap and its exit
// status. Nothing here can be derived from a directory listing, and the rules
// are easy to get subtly wrong in a way no happy path shows.
//
// WHAT A PORT GETS WRONG HERE, which is what these vectors are chosen to catch:
//
//   - THE TIMEOUT PATH RETURNS EARLY, so a command that both timed out AND
//     overflowed its output cap gets the kill banner and NO truncation marker.
//     A port that appended both produces a reply the operator reads as two
//     separate faults.
//   - The trim happens BEFORE the banner and before the marker, so the banner's
//     newline is never trimmed away and the marker is appended to trimmed text.
//   - stderr is joined to stdout with a newline only when BOTH are non-empty.
//     A port that always inserted one makes every stderr-only reply start with
//     a blank line.
//   - The error message replaces the output only when the output is EMPTY. A
//     port that always appended it leaks Go's (or Rust's) own error prose into
//     a reply that already carried the program's own.
//   - THE TRUNCATION MARKER SAYS "1MB" AS A LITERAL while the cap is a
//     constant. A port that formatted the constant writes "1048576 bytes" and
//     every operator-facing string diff fails.
//   - `kill` AND `purge` ANSWER FIRST AND ACT AFTER A DELAY. A port that ended
//     the process inside the handler is correct about the effect and silent
//     about it: the reply never leaves, so the operator sees a timeout and
//     cannot tell a shut-down implant from a lost one.
//
// Regenerate with: go test ./pkg/command/ -run TestExecVectorsFileIsCurrent -update

import (
	"bytes"
	"encoding/json"
	"flag"
	"internal/sync-mesh/pkg/vectorcount"
	"os"
	"path/filepath"
	"testing"
)

var updateExecVectors = flag.Bool("update-exec", false,
	"rewrite pkg/command/testdata/exec-vectors.json from this implementation")

const execVectorsPath = "testdata/exec-vectors.json"
const execVectorsRustCopy = "../../core-rs/testdata/exec-vectors.json"

type execVectorFile struct {
	Note      string         `json:"note"`
	Constants map[string]any `json:"constants"`
	Assembly  []assemblyVec  `json:"assembly"`
	Lifecycle []lifecycleVec `json:"lifecycle"`
}

// assemblyVec is one (stdout, stderr, caps, status) → reply case. The inputs are
// strings rather than a recorded process, because a process cannot be committed
// to a file and the ASSEMBLY is the part a second implementation must match.
type assemblyVec struct {
	Name string `json:"name"`

	Stdout string `json:"stdout"`
	Stderr string `json:"stderr"`
	// Truncated is true when either stream reached the output cap.
	Truncated bool `json:"truncated"`
	// TimedOut is true when the runtime cap expired.
	TimedOut bool `json:"timed_out"`
	// ErrText is the child's failure as the runtime reported it, or "" for none.
	ErrText string `json:"err_text"`

	Reply string `json:"reply"`
	Why   string `json:"why"`
}

type lifecycleVec struct {
	Command string `json:"command"`
	Reply   string `json:"reply"`
	// DelayMs is how long after the reply the process acts.
	DelayMs int    `json:"delay_ms"`
	Action  string `json:"action"`
	Why     string `json:"why"`
}

func buildExecVectors(t *testing.T) execVectorFile {
	t.Helper()

	cases := []assemblyVec{
		{
			Name: "stdout-only", Stdout: "hello\n",
			Why: "the ordinary case, trailing newline trimmed",
		},
		{
			Name: "stderr-only", Stderr: "sh: nope: not found\n",
			Why: "a stderr-only reply does NOT begin with a blank line — but note that the " +
				"trim is what guarantees that, not the join's condition: see " +
				"AssembleExecOutput, where removing the condition changes no vector",
		},
		{
			Name: "both-streams", Stdout: "out", Stderr: "err",
			Why: "joined by exactly one newline, in that order",
		},
		{
			Name: "both-streams-stdout-already-ends-in-a-newline", Stdout: "out\n", Stderr: "err",
			Why: "the join does not look at what stdout ends with, so this carries TWO " +
				"newlines between them. Recorded rather than smoothed over: a port that " +
				"tidied it would disagree with the reference on every multi-line failure",
		},
		{
			Name: "nothing-at-all",
			Why:  "an empty reply is legal; a command can succeed silently",
		},
		{
			Name: "whitespace-only", Stdout: "  \n\t\n",
			Why: "trimmed to nothing, which is the same as silence",
		},
		{
			Name: "leading-whitespace", Stdout: "\n  hello\n",
			Why: "THE TRIM IS BOTH ENDS. Added after a mutation survived: with only the " +
				"whitespace-only and trailing-newline vectors, a trailing-only trim passed " +
				"every one of them, and a reply beginning with a blank line is a reply the " +
				"operator's transcript grep does not match",
		},
		{
			Name: "error-with-no-output", ErrText: "exit status 127",
			Why: "the runtime's own message is the reply ONLY here. It is the operator's " +
				"single clue when the program said nothing",
		},
		{
			Name: "error-with-output", Stdout: "partial work", ErrText: "exit status 1",
			Why: "the program's own words win: a port that appended the runtime's error too " +
				"would leak its implementation language into every failed command",
		},
		{
			Name: "truncated", Stdout: "a lot of bytes", Truncated: true,
			Why: "the marker is APPENDED to the trimmed text and says \"1MB\" as a literal; " +
				"a port that formatted the byte constant writes something else",
		},
		{
			Name: "timed-out", Stdout: "some progress", TimedOut: true,
			Why: "the banner is PREPENDED with its own newline, after the trim, so the " +
				"operator sees the cause above whatever the program managed to say",
		},
		{
			Name: "timed-out-and-truncated", Stdout: "lots", Truncated: true, TimedOut: true,
			Why: "THE ONE THAT CATCHES A REORDERED RETURN. The reference returns on the " +
				"timeout, so there is NO truncation marker here — a port that appended both " +
				"reports two faults where the reference reports one",
		},
		{
			Name: "timed-out-with-no-output", TimedOut: true,
			Why: "the banner still carries its newline, so the reply ends with one. Pinned " +
				"because trimming it is the obvious tidy-up and it changes the bytes",
		},
	}

	for i := range cases {
		cases[i].Reply = AssembleExecOutput(
			cases[i].Stdout, cases[i].Stderr,
			cases[i].Truncated, cases[i].TimedOut, cases[i].ErrText,
		)
	}

	life := []lifecycleVec{
		{
			Command: "kill", Reply: killReply, DelayMs: shutdownDelayMs,
			Action: "interrupt this process",
			Why: "ANSWERS FIRST. The delay exists so the reply reaches the mesh before the " +
				"process stops being able to send it; a handler that signalled immediately " +
				"would be correct about the effect and silent about it, and the operator " +
				"could not tell a shut-down implant from a lost one",
		},
		{
			Command: "purge", Reply: purgeReply, DelayMs: shutdownDelayMs,
			Action: "delete this executable, then interrupt this process",
			Why: "same delay and the same reason. The delete is BEST EFFORT: a running " +
				"executable cannot be removed on Windows and the reference ignores the " +
				"failure, so the reply does not promise the file is gone",
		},
	}

	return execVectorFile{
		Note: "Conformance vectors for the reply assembled around an executed child process " +
			"(pkg/command's AssembleExecOutput, shared by the shell fallback, `run` and " +
			"DirectExec) and for the two commands that answer before ending the process. " +
			"NORMATIVE: an implementation is correct when, for every `assembly` vector, it " +
			"produces `reply` byte for byte from the five inputs; and when `kill` and `purge` " +
			"return their `reply` and act only after `delay_ms`. " +
			"ASSEMBLY ORDER: stdout, then a newline and stderr IF BOTH are non-empty, then " +
			"trim; then, IF the runtime cap expired, prepend the kill banner and RETURN -- so " +
			"a timed-out command never carries the truncation marker; otherwise, IF either " +
			"stream reached the output cap, append the truncation marker; finally, IF the " +
			"child failed AND the reply is still empty, the runtime's own error text becomes " +
			"the reply. `timed-out-and-truncated` is the vector that catches a port which " +
			"applies both. " +
			"THE MARKER'S \"1MB\" IS A LITERAL. The cap is max_output_bytes and the text does " +
			"not render it; a port that formatted the constant writes a different string. " +
			"kill AND purge ANSWER FIRST. The delay is what lets the reply reach the mesh " +
			"before the process can no longer send it. purge's delete is best effort -- a " +
			"running executable cannot be removed on Windows -- and the reply does not claim " +
			"the file is gone. " +
			"WHAT THIS FILE DOES NOT DEFINE: how the child is started (a shell -c line for " +
			"the fallback and `run`, an argv for DirectExec), the PROCESS GROUP rules (the " +
			"reference puts the child in its own group and kills the group on timeout, which " +
			"is an effect and not a reply), the caps' values as policy rather than as the " +
			"numbers in `constants`, and which signal ends the process. " +
			"Regenerate with: go test ./pkg/command/ -run TestExecVectorsFileIsCurrent -update-exec",
		Constants: map[string]any{
			"exec_timeout_seconds": int(ExecTimeout.Seconds()),
			"max_output_bytes":     MaxOutputSize,
			"shutdown_delay_ms":    shutdownDelayMs,
			"kill_banner":          execKillBanner,
			"truncation_marker":    execTruncationMarker,
			"stream_join":          "\n",
		},
		Assembly:  cases,
		Lifecycle: life,
	}
}

func TestExecVectorsFileIsCurrent(t *testing.T) {
	enc, err := json.MarshalIndent(buildExecVectors(t), "", "  ")
	if err != nil {
		t.Fatalf("encoding the exec vectors: %v", err)
	}
	enc = append(enc, '\n')

	if *updateExecVectors {
		if err := os.MkdirAll(filepath.Dir(execVectorsPath), 0o755); err != nil {
			t.Fatalf("mkdir testdata: %v", err)
		}
		if err := os.WriteFile(execVectorsPath, enc, 0o644); err != nil {
			t.Fatalf("writing the exec vectors: %v", err)
		}
		t.Logf("wrote %s (%d bytes); now: cp %s %s",
			execVectorsPath, len(enc), execVectorsPath, execVectorsRustCopy)
		return
	}

	have, err := os.ReadFile(execVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v — regenerate with -update-exec", execVectorsPath, err)
	}
	if !bytes.Equal(have, enc) {
		t.Errorf("%s is stale. Regenerate with: go test ./pkg/command/ -run TestExecVectorsFileIsCurrent -update-exec",
			execVectorsPath)
	}
}

// TestExecVectorsAreSatisfiedByThisImplementation replays the committed file, so
// an emitter bug cannot become the contract.
func TestExecVectorsAreSatisfiedByThisImplementation(t *testing.T) {
	raw, err := os.ReadFile(execVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v", execVectorsPath, err)
	}
	var vf execVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("parsing %s: %v", execVectorsPath, err)
	}
	// THE EXPECTATION EXISTS ONCE PER ROW, and the message is generated from
	// the rows that drifted (review A-M7): this guard used to write every
	// count twice, in the condition and in the prose, so the two could
	// disagree -- and in six of twenty-three sites they did.
	if msg := vectorcount.Mismatch(execVectorsPath, []vectorcount.Row{
		{What: "assembly", Got: len(vf.Assembly), Want: 13},
		{What: "lifecycle", Got: len(vf.Lifecycle), Want: 2},
	}); msg != "" {
		t.Fatal(msg)
	}
	if got := vf.Constants["max_output_bytes"]; got != float64(MaxOutputSize) {
		t.Errorf("max_output_bytes in the file is %v, the implementation uses %d", got, MaxOutputSize)
	}
	if got := vf.Constants["exec_timeout_seconds"]; got != ExecTimeout.Seconds() {
		t.Errorf("exec_timeout_seconds in the file is %v, the implementation uses %v",
			got, ExecTimeout.Seconds())
	}

	for _, v := range vf.Assembly {
		got := AssembleExecOutput(v.Stdout, v.Stderr, v.Truncated, v.TimedOut, v.ErrText)
		if got != v.Reply {
			t.Errorf("assembly/%s: produced %q, the file says %q. %s",
				v.Name, got, v.Reply, v.Why)
		}
	}

	for _, v := range vf.Lifecycle {
		switch v.Command {
		case "kill":
			if v.Reply != killReply {
				t.Errorf("kill's reply is %q, the file says %q", killReply, v.Reply)
			}
		case "purge":
			if v.Reply != purgeReply {
				t.Errorf("purge's reply is %q, the file says %q", purgeReply, v.Reply)
			}
		default:
			t.Errorf("the file carries a lifecycle vector for %q, which this test does not know",
				v.Command)
		}
		if v.DelayMs != shutdownDelayMs {
			t.Errorf("%s's delay is %d ms, the implementation uses %d",
				v.Command, v.DelayMs, shutdownDelayMs)
		}
	}
}

// TestTheThreeExecCallSitesUseTheSharedAssembly is the guard that matters most
// here: the assembly was COPIED three times (shell_unix, shell_windows,
// directexec) before it was extracted, and three copies of a dozen ordering
// rules is how two of them come to disagree. A fourth copy would also make the
// vectors above describe only one of the paths.
func TestTheThreeExecCallSitesUseTheSharedAssembly(t *testing.T) {
	for _, f := range []string{"shell_unix.go", "shell_windows.go", "directexec.go"} {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("reading %s: %v", f, err)
		}
		if !bytes.Contains(src, []byte("AssembleExecOutput")) {
			t.Errorf("%s does not call AssembleExecOutput: it has its own copy of the reply "+
				"assembly, which the vectors do not cover", f)
		}
		// The literals must live in one place too, or a copy can drift while
		// still calling the shared function for the rest.
		for _, lit := range []string{"killed: exceeded", "truncated: output exceeded"} {
			if bytes.Contains(src, []byte(lit)) {
				t.Errorf("%s still carries the literal %q; it belongs to AssembleExecOutput alone",
					f, lit)
			}
		}
	}
}

// The byte-identity guard for this file's Rust copy lives in ONE table now,
// docs/vectorcopies_test.go, together with the twenty-nine others and a check
// that the table names every vectors file the crate carries. Twenty-nine
// hand-written copies of this guard could not notice the thirtieth file, which
// is how persist-facts-vectors.json went unguarded.
