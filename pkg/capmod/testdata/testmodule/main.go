// Command testmodule is the stand-in Class II module that pkg/capmod's tests
// build with `go build` in TestMain and then run through the real exec path.
// It is not a mock of the runner: it is a real executable that behaves badly
// on request, so that "never exits", "exits without a result", "crashes" and
// "sends too much" are things the runner is shown to survive rather than
// things its tests assert about a fake.
//
// The mode is the task's Command; its parameter is the task's Args. It lives
// under testdata so `go build ./...` and `go vet ./...` never see it.
package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"internal/sync-mesh/pkg/capmod"
)

// stream is the module's end of the agent conversation.
var stream = struct {
	io.Reader
	io.Writer
}{os.Stdin, os.Stdout}

func main() {
	t, err := capmod.ReadTask(os.Stdin)
	if err != nil {
		fmt.Fprintln(os.Stderr, "testmodule: cannot read the task:", err)
		os.Exit(97)
	}

	if os.Getenv("CAPMOD_TEST_SCRIPT") != "" {
		play(t) // a conformance vector is being replayed; the command is the vector's, not a mode
	}

	switch t.Command {
	case "echo":
		reply(capmod.Result{Output: "echo:" + t.Args})
	case "echo-len":
		reply(capmod.Result{Output: strconv.Itoa(len(t.Args))})
	case "module-error":
		// A module reporting its own failure is a *result*, not a transport failure.
		reply(capmod.Result{Err: t.Args})
	case "big-result":
		n, _ := strconv.Atoi(t.Args)
		reply(capmod.Result{Output: strings.Repeat("x", n)})
	case "result-too-big":
		// What a well-behaved Go module learns when its output cannot fit a frame.
		n, _ := strconv.Atoi(t.Args)
		if err := capmod.WriteResult(os.Stdout, capmod.Result{Output: strings.Repeat("x", n)}); err != nil {
			fmt.Fprintln(os.Stderr, "testmodule: cannot send the result:", err)
			os.Exit(4)
		}
	case "oversize-header":
		// A header declaring one byte over the cap, which no capmod writer would
		// emit: a hostile or broken module.
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], capmod.MaxFrame+1)
		os.Stdout.Write(hdr[:])
		time.Sleep(time.Hour)
	case "short-frame":
		// Dies inside a frame: the header promises 100 bytes, three arrive.
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], 100)
		os.Stdout.Write(hdr[:])
		os.Stdout.WriteString("abc")
	case "hang":
		// Reports its pid through the host service first so a test can check
		// that the killed process is really gone, then never answers.
		callProgress("pid=" + strconv.Itoa(os.Getpid()))
		time.Sleep(time.Hour)
	case "hang-after-result":
		reply(capmod.Result{Output: "done"})
		time.Sleep(time.Hour)
	case "hang-with-child":
		// Starts a long-lived grandchild in the module's process group, reports
		// its pid, and hangs. Killing only the module would orphan the child.
		c := exec.Command("sleep", "300")
		if err := c.Start(); err != nil {
			fmt.Fprintln(os.Stderr, "testmodule: cannot start the grandchild:", err)
			os.Exit(5)
		}
		callProgress("pid=" + strconv.Itoa(c.Process.Pid))
		time.Sleep(time.Hour)
	case "fire-and-forget":
		// Sends a host-service request and does NOT wait for the answer. With
		// Args "result" it then reports a result and exits 0; otherwise it
		// exits having sent none. The point is a Host call that is still
		// running when the module has gone.
		req, _ := json.Marshal(map[string]any{"svc": "loot.write", "arg": capmod.LootWriteArg{Kind: "late", Data: []byte{9}}})
		capmod.WriteFrame(os.Stdout, req)
		if t.Args == "result" {
			reply(capmod.Result{Output: "done"})
		}
	case "noresult":
		// Exits 0 having said nothing: the shape of a module that "succeeded".
	case "stderr-exit1":
		fmt.Fprintln(os.Stderr, t.Args)
		os.Exit(1)
	case "stderr-flood":
		chunk := strings.Repeat("flood ", 1000)
		for i := 0; i < 400; i++ {
			fmt.Fprint(os.Stderr, chunk)
		}
		os.Exit(1)
	case "panic":
		panic(t.Args)
	case "exit-after-result":
		reply(capmod.Result{Output: "done"})
		fmt.Fprintln(os.Stderr, "testmodule: cleanup failed")
		os.Exit(3)
	case "frame-after-result":
		reply(capmod.Result{Output: "first"})
		reply(capmod.Result{Output: "second"})
	case "unrecognised-frame":
		capmod.WriteFrame(os.Stdout, []byte(`{"hello":1}`))
		time.Sleep(time.Hour)
	case "unreadable-result":
		capmod.WriteFrame(os.Stdout, []byte(`{"output":7}`))
		time.Sleep(time.Hour)
	case "report-self":
		reportSelf()
	case "host":
		hostServices()
	default:
		fmt.Fprintf(os.Stderr, "testmodule: unknown mode %q\n", t.Command)
		os.Exit(98)
	}
}

func reply(r capmod.Result) {
	if err := capmod.WriteResult(os.Stdout, r); err != nil {
		fmt.Fprintln(os.Stderr, "testmodule: cannot write the result:", err)
		os.Exit(4)
	}
}

func callProgress(text string) {
	if err := capmod.CallHost(stream, capmod.SvcProgress, text, nil); err != nil {
		fmt.Fprintln(os.Stderr, "testmodule: progress:", err)
		os.Exit(6)
	}
}

// reportSelf answers with what the process can see of itself, so the tests can
// check where it was exec'd from and what it was given.
func reportSelf() {
	exe, _ := os.Executable()
	cmdline, _ := os.ReadFile("/proc/self/cmdline") // Linux only; absent elsewhere
	b, _ := json.Marshal(map[string]any{
		"exe":     exe,
		"args":    os.Args,
		"cmdline": strings.ReplaceAll(string(cmdline), "\x00", " "),
		"psk_env": os.Getenv(capmod.PSKEnv),
		"pid":     os.Getpid(),
	})
	reply(capmod.Result{Output: string(b)})
}

// hostServices exercises one of each of the services that fits a single
// request/answer, and reports what it got back.
func hostServices() {
	var in, out bool
	if err := capmod.CallHost(stream, capmod.SvcScopeCheck, "10.0.0.5", &in); err != nil {
		reply(capmod.Result{Err: "scope.check: " + err.Error()})
		return
	}
	if err := capmod.CallHost(stream, capmod.SvcScopeCheck, "203.0.113.9", &out); err != nil {
		reply(capmod.Result{Err: "scope.check: " + err.Error()})
		return
	}
	if err := capmod.CallHost(stream, capmod.SvcLootWrite, capmod.LootWriteArg{Kind: "ntds", Data: []byte{1, 2, 3}}, nil); err != nil {
		reply(capmod.Result{Err: "loot.write: " + err.Error()})
		return
	}
	callProgress("scanning 3/9")
	reply(capmod.Result{Output: fmt.Sprintf("in=%v out=%v", in, out)})
}

// script is a scripted conversation, supplied by a conformance vector.
type script struct {
	Steps []struct {
		Dir  string `json:"dir"`
		JSON string `json:"json"`
	} `json:"steps"`
	Exit int `json:"exit"`
}

// play replays the module's side of a conformance vector: it writes every
// module->agent step and checks every agent->module step byte for byte,
// failing loudly (exit 97) on the first frame that is not the one the contract
// says. The first agent->module step is the task, which ReadTask already
// consumed, so it is checked by re-encoding.
func play(t capmod.Task) {
	var s script
	if err := json.Unmarshal([]byte(os.Getenv("CAPMOD_TEST_SCRIPT")), &s); err != nil {
		fmt.Fprintln(os.Stderr, "testmodule: bad CAPMOD_TEST_SCRIPT:", err)
		os.Exit(99)
	}
	first := true
	for i, st := range s.Steps {
		switch st.Dir {
		case "module->agent":
			if err := capmod.WriteFrame(os.Stdout, []byte(st.JSON)); err != nil {
				fmt.Fprintln(os.Stderr, "testmodule: write:", err)
				os.Exit(96)
			}
		case "agent->module":
			var got string
			if first {
				first = false
				b, _ := json.Marshal(t)
				got = string(b)
			} else {
				b, err := capmod.ReadFrame(os.Stdin)
				if err != nil {
					fmt.Fprintf(os.Stderr, "testmodule: step %d: expected an agent frame, got %v\n", i, err)
					os.Exit(97)
				}
				got = string(b)
			}
			if got != st.JSON {
				fmt.Fprintf(os.Stderr, "testmodule: step %d: agent sent %s, contract says %s\n", i, got, st.JSON)
				os.Exit(97)
			}
		}
	}
	os.Exit(s.Exit)
}
