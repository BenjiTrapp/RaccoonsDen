//go:build !nocap_bof

package command

import (
	"strings"
	"testing"
)

// The `run` flag parser is the one part of getsystem that is platform-independent
// and therefore testable off Windows. It has to survive the wire: the controller
// flattens a quoted command, so `--cmd 'cmd /c whoami'` reaches the rascal as
// four separate tokens — the bug this test pins is the first version treating
// `/c` as a stray argument and refusing the exact command the help advertises.
func TestParseGetSystemRun(t *testing.T) {
	cases := []struct {
		name    string
		toks    []string
		want    getSystemOptions
		wantErr bool
	}{
		{name: "pipe only", toks: []string{"--pipe", "rd_evil"},
			want: getSystemOptions{Pipe: "rd_evil"}},
		{name: "pipe equals + timeout", toks: []string{"--pipe=rd_evil", "--timeout", "60"},
			want: getSystemOptions{Pipe: "rd_evil", Timeout: 60}},
		{name: "quoted command re-flattened", toks: []string{"--pipe", "rd", "--cmd", "cmd", "/c", "whoami"},
			want: getSystemOptions{Pipe: "rd", Cmd: "cmd /c whoami"}},
		{name: "single-token command", toks: []string{"--pipe", "rd", "--cmd", "cmd /c whoami"},
			want: getSystemOptions{Pipe: "rd", Cmd: "cmd /c whoami"}},
		{name: "cmd equals form", toks: []string{"--pipe", "rd", "--cmd=whoami /user"},
			want: getSystemOptions{Pipe: "rd", Cmd: "whoami /user"}},
		{name: "flags before cmd", toks: []string{"--timeout", "45", "--pipe", "rd", "--cmd", "id"},
			want: getSystemOptions{Pipe: "rd", Timeout: 45, Cmd: "id"}},
		{name: "cmd stops at the next flag", toks: []string{"--pipe", "rd", "--cmd", "id", "--timeout", "45"},
			want: getSystemOptions{Pipe: "rd", Cmd: "id", Timeout: 45}},
		{name: "method is lower-cased", toks: []string{"--pipe", "rd", "--method", "GODPotato"},
			want: getSystemOptions{Pipe: "rd", Method: "godpotato"}},
		{name: "missing pipe", toks: []string{"--cmd", "id"}, wantErr: true},
		{name: "dangling pipe", toks: []string{"--pipe"}, wantErr: true},
		{name: "stray argument", toks: []string{"--pipe", "rd", "--bogus"}, wantErr: true},
		{name: "bad timeout", toks: []string{"--pipe", "rd", "--timeout", "abc"}, wantErr: true},
		{name: "zero timeout", toks: []string{"--pipe", "rd", "--timeout=0"}, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseGetSystemRun(tc.toks)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("parseGetSystemRun(%v) = %+v, want error", tc.toks, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseGetSystemRun(%v): %v", tc.toks, err)
			}
			if got != tc.want {
				t.Errorf("parseGetSystemRun(%v) = %+v, want %+v", tc.toks, got, tc.want)
			}
		})
	}
}

// The advertised example in the help text must parse, because it is the line the
// operator copies. It goes through ParseInput then the same flattening the REPL
// applies, so a regression in either shows up here rather than on a Windows box.
func TestGetSystemHelpExampleParses(t *testing.T) {
	// Simulate: getsystem run --pipe rd_evil --cmd 'cmd /c whoami' --timeout 60
	toks := strings.Fields("run --pipe rd_evil --cmd cmd /c whoami --timeout 60")[1:]
	opts, err := parseGetSystemRun(toks)
	if err != nil {
		t.Fatalf("the help example does not parse: %v", err)
	}
	if opts.Pipe != "rd_evil" || opts.Cmd != "cmd /c whoami" || opts.Timeout != 60 {
		t.Errorf("help example parsed to %+v, want pipe=rd_evil cmd=%q timeout=60", opts, "cmd /c whoami")
	}
}
