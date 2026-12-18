package reconcmd

// The weblogs wrapper.
//
// WHAT IS VERIFIED WHERE: pkg/weblogfind's scanner is verified against real
// Apache, nginx and Caddy configurations (its own tests) AND was run inside the
// Apache 2.4 and nginx 1.27 containers the sibling corpus came from, where it
// found all ten configured logs with their format strings resolved. This covers
// the WRAPPER — flag mapping and rendering — and like the k8s and pegraph
// commands it has NOT been exercised over the mesh, because the rascal takes
// commands from the mesh and has no single-shot flag.

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWebLogsReadsAConfigurationGivenExplicitly(t *testing.T) {
	dir := t.TempDir()
	logDir := filepath.Join(dir, "logs")
	if err := os.MkdirAll(logDir, 0o755); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(logDir, "access.log")
	if err := os.WriteFile(logPath,
		[]byte(`1.2.3.4 - - [11/Oct/2026:11:21:12 +0000] "GET / HTTP/1.1" 200 1`+"\n"),
		0o644); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "httpd.conf")
	if err := os.WriteFile(cfg, []byte(
		`LogFormat "%h %l %u %t \"%r\" %>s %b" common`+"\n"+
			`CustomLog "`+logPath+`" common`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	c := NewWebLogsCommand()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	out, err := c.Execute(ctx, cfg)
	if err != nil {
		t.Fatalf("%v", err)
	}
	for _, want := range []string{logPath, "found by config", `"common"`, "first "} {
		if !strings.Contains(out, want) {
			t.Errorf("the rendering does not mention %q:\n%s", want, out)
		}
	}
	// The footprint statement has to be in the operator-facing output, not
	// only in a comment.
	if !strings.Contains(out, "read files and nothing else") {
		t.Error("the output does not state what the sweep did on the target")
	}
	// And it must point at the command that actually streams a log.
	if !strings.Contains(out, "logtap start file --path") {
		t.Error("the output does not say how to stream one of the files it found")
	}

	jsonOut, err := c.Execute(ctx, cfg+" json")
	if err != nil {
		t.Fatal(err)
	}
	var res struct {
		OS         string `json:"os"`
		Candidates []struct {
			Path       string   `json:"path"`
			Source     string   `json:"source"`
			FormatSpec string   `json:"formatSpec"`
			Head       []string `json:"head"`
		} `json:"candidates"`
	}
	if err := json.Unmarshal([]byte(jsonOut), &res); err != nil {
		t.Fatalf("the json output did not decode: %v", err)
	}
	if len(res.Candidates) == 0 {
		t.Fatal("no candidates in the json output")
	}
	if res.Candidates[0].FormatSpec == "" {
		t.Error("the resolved format string is missing from the json the console consumes")
	}
	if len(res.Candidates[0].Head) == 0 {
		t.Error("no sampled line in the json; the console detects the format from it")
	}
}

func TestEveryDocumentedWebLogsFlagParses(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "httpd.conf")
	if err := os.WriteFile(cfg, []byte("# empty\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c := NewWebLogsCommand()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	for _, args := range []string{
		cfg,
		cfg + " --no-sample",
		cfg + " --lines 5",
		cfg + " --max 10",
		cfg + " json",
		cfg + " --no-sample --lines 1 --max 5 json",
	} {
		if _, err := c.Execute(ctx, args); err != nil {
			if strings.Contains(err.Error(), "unknown weblogs argument") ||
				strings.Contains(err.Error(), "requires a value") {
				t.Errorf("%q: %v", args, err)
			}
		}
	}
}

func TestWebLogsRejectsBadValuesByName(t *testing.T) {
	c := NewWebLogsCommand()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for _, tc := range []struct{ args, wantIn string }{
		{"--lines zero", "1..50"},
		{"--lines 500", "1..50"},
		{"--max nope", "positive number"},
		{"--nonsense", "nonsense"},
		{"--lines", "requires a value"},
	} {
		if _, err := c.Execute(ctx, tc.args); err == nil {
			t.Errorf("%q was accepted", tc.args)
		} else if !strings.Contains(err.Error(), tc.wantIn) {
			t.Errorf("%q: the error does not mention %q: %v", tc.args, tc.wantIn, err)
		}
	}
}

// A configuration with no filename — piped, syslog, a variable path, logging
// off — must be rendered as its own line with its reason, because each tells
// the operator something the absence of a file does not.
func TestAConfigurationWithNoFilenameIsStillRendered(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "nginx.conf")
	if err := os.WriteFile(cfg, []byte(
		"access_log syslog:server=10.0.0.1 main;\n"+
			"server { access_log off; }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c := NewWebLogsCommand()
	out, err := c.Execute(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "(no file)") {
		t.Errorf("a path-less configuration entry was not rendered:\n%s", out)
	}
	for _, want := range []string{"syslog", "turned OFF"} {
		if !strings.Contains(out, want) {
			t.Errorf("the rendering loses %q, which is the whole content of that entry:\n%s",
				want, out)
		}
	}
}

func TestWebLogsAdvertisesItself(t *testing.T) {
	d := strings.ToLower(NewWebLogsCommand().Description())
	for _, want := range []string{"access log", "iis", "read-only"} {
		if !strings.Contains(d, want) {
			t.Errorf("the description does not mention %q: %q", want, d)
		}
	}
	if NewWebLogsCommand().Name() != "weblogs" {
		t.Error("the command name changed")
	}
}
