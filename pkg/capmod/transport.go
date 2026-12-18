package capmod

import (
	"encoding/json"
	"fmt"
	"io"
)

// PSKEnv names the environment variable that carries the pre-shared key to a
// module. It is the ONLY way the key reaches one: an argument vector is readable
// by every local user (ps, /proc/<pid>/cmdline), an environment is readable by
// the owner and root. pkg/staging and the project's builder make the same
// choice.
const PSKEnv = "CAPMOD_PSK"

// The task/result transport, written down once.
//
// A Class II module is a child process of the agent and the whole conversation
// is frames (WriteFrame/ReadFrame) on exactly two byte streams: the module's
// stdin (agent -> module) and its stdout (module -> agent). Stderr is not
// protocol; the agent keeps it only to explain a failure.
//
//	agent -> module:  task, then svc_response / dial_frame traffic
//	module -> agent:  svc_request / dial_frame traffic, then ONE result, last
//
// Why the same two streams carry the host services too, rather than a
// dedicated result channel: an extra file descriptor does not exist on every
// platform os/exec supports (ExtraFiles is not available on Windows), and a
// transport that is "an fd on Linux and something else elsewhere" is a
// contract a second implementation has to learn twice. Two streams work
// identically everywhere.
//
// The price is in the discrimination rule. A result has neither a "svc" nor a
// "dial" key, so ServeHost, which classifies every frame it reads, would call
// the module's last frame malformed and end the conversation. ServeHost is
// deliberately left alone (its rule is pinned by the svc vectors and 'neither
// key' is exactly how it refuses a confused peer). The runner sorts each frame
// first, with isResultFrame, and hands ServeHost only what is not a result.
//
// The trade-off, so a reader can disagree with it: the cleaner design is a
// third class in ServeHost's own rule, but that changes ServeHost's return
// type (it would have to hand back the Result) and re-opens a contract Task 6
// has already published. Sorting in the layer above costs one extra JSON probe
// per frame and keeps Task 5's behaviour byte-identical.

// ReadTask is the module's first act: read the task the agent sent. It is the
// first frame on stdin; nothing precedes it.
//
// An agent that went away before sending one is an error and not an empty
// task: a module that ran a default command because its stdin was closed
// would be doing something nobody asked for.
func ReadTask(r io.Reader) (Task, error) {
	b, err := ReadFrame(r)
	if err == io.EOF {
		return Task{}, fmt.Errorf("capmod: no task: stdin closed before the agent sent one: %w", io.ErrUnexpectedEOF)
	}
	if err != nil {
		return Task{}, fmt.Errorf("capmod: reading the task: %w", err)
	}
	var t Task
	if err := json.Unmarshal(b, &t); err != nil {
		return Task{}, fmt.Errorf("capmod: the task frame is not a task: %w", err)
	}
	if t.Command == "" {
		return Task{}, fmt.Errorf("capmod: the task frame names no command")
	}
	return t, nil
}

// WriteResult is the module's last act: send the one result, then exit. A
// result over the frame cap is an error and writes nothing, so a module that
// cannot fit its output must say so (a Result with Err set) or fail; it can
// never produce a result the agent would see in pieces.
func WriteResult(w io.Writer, res Result) error {
	b, err := json.Marshal(res)
	if err != nil {
		return fmt.Errorf("capmod: cannot encode the result: %w", err)
	}
	if err := WriteFrame(w, b); err != nil {
		return fmt.Errorf("capmod: cannot send the result (%d bytes encoded): %w", len(b), err)
	}
	return nil
}

// isResultFrame sorts one module->agent frame. A frame is the result when it is
// a JSON object with neither a "svc" nor a "dial" key and with an "output" or an
// "err" key; everything else is host-service traffic, to be judged (and, if
// need be, refused) by ServeHost.
//
// "output or err", not "output": the published task vectors accept
// {"err":"boom"} as a Result, and a module that reports only a failure must not
// have its failure called malformed. {} and {"hello":1} are not results, so a
// confused module still ends the conversation instead of "succeeding" with an
// empty result.
//
// The probe types are ServeHost's own (*SvcName, *uint32), so a frame is judged
// svc/dial here exactly as ServeHost would judge it; a frame that fails the
// probe is passed on and refused there.
//
// isResult && err != nil means the frame is shaped like a result but would not
// decode as one (output is not a string): a failure, not host traffic.
func isResultFrame(b []byte) (res Result, isResult bool, err error) {
	var probe struct {
		Svc    *SvcName         `json:"svc"`
		Dial   *uint32          `json:"dial"`
		Output *json.RawMessage `json:"output"`
		Err    *json.RawMessage `json:"err"`
	}
	if json.Unmarshal(b, &probe) != nil {
		return Result{}, false, nil
	}
	if probe.Svc != nil || probe.Dial != nil || (probe.Output == nil && probe.Err == nil) {
		return Result{}, false, nil
	}
	if err := json.Unmarshal(b, &res); err != nil {
		return Result{}, true, fmt.Errorf("capmod: the result frame is unreadable: %w", err)
	}
	return res, true, nil
}
