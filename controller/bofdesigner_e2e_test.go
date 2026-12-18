package main

// Live end-to-end test for the BOF Designer: it drives the real HTTP surface
// (registerBofDesignerHandlers) through the full write → compile → lint → deploy
// loop against the REAL `zig cc` toolchain, then verifies the compiled object
// landed in a (temp) Private Armory. Skipped when zig is absent so a toolchain-less
// CI stays green. Everything is confined to a temp HOME + temp armory dir, so it is
// leave-no-trace.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"internal/sync-mesh/pkg/bof/armory"
)

// bofE2EServer stands up an httptest server with only the designer handlers and an
// initialised temp Private Armory, mirroring the controller's main.go wiring.
func bofE2EServer(t *testing.T) (*httptest.Server, *armory.PrivateRepo) {
	t.Helper()
	tmp := t.TempDir()
	t.Setenv("HOME", tmp) // bofDesignerDir() + template staging land here

	pr, err := armory.OpenPrivateRepo(tmp + "/armory")
	if err != nil {
		t.Fatalf("OpenPrivateRepo: %v", err)
	}
	if err := pr.Init(); err != nil {
		t.Fatalf("private armory Init: %v", err)
	}

	// Swap the package globals for the duration of the test, then restore.
	prevArmory, prevIdx := privateArmory, armoryIndex
	privateArmory = pr
	armoryIndex = armory.NewIndex()
	armoryIndex.AddProvider(pr)
	t.Cleanup(func() { privateArmory, armoryIndex = prevArmory, prevIdx })

	mux := http.NewServeMux()
	registerBofDesignerHandlers(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, pr
}

func bofGetJSON(t *testing.T, url string, out interface{}) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("GET %s -> %d: %s", url, resp.StatusCode, b)
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		t.Fatalf("decode %s: %v", url, err)
	}
}

func bofPostJSON(t *testing.T, url string, body, out interface{}) {
	t.Helper()
	b, _ := json.Marshal(body)
	resp, err := http.Post(url, "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	defer resp.Body.Close()
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		t.Fatalf("decode POST %s: %v", url, err)
	}
}

// consumeCompileStream reads the SSE compile stream to its terminal event and
// returns the ordered events plus the terminal ("done"/"error") event.
func consumeCompileStream(t *testing.T, url string) (events []bofEvent, terminal bofEvent) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("stream GET: %v", err)
	}
	defer resp.Body.Close()

	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "data: ") {
			continue
		}
		var ev bofEvent
		if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &ev); err != nil {
			continue
		}
		events = append(events, ev)
		if ev.Type == "done" || ev.Type == "error" {
			terminal = ev
			return events, terminal
		}
	}
	return events, terminal
}

// TestBofDesignerLiveE2E_C compiles the embedded hello.c template for windows/x64
// via the real zig cc, streams the compile, checks the OPSEC lint, downloads the
// artifact (verifies the COFF magic), and deploys it into the Private Armory.
func TestBofDesignerLiveE2E_C(t *testing.T) {
	if _, err := exec.LookPath("zig"); err != nil {
		t.Skip("zig not on PATH — skipping live C compile E2E")
	}
	srv, pr := bofE2EServer(t)

	// 1) toolchain reports zig.
	var tc bofToolchain
	bofGetJSON(t, srv.URL+"/api/bof/toolchain", &tc)
	if !tc.Zig {
		t.Fatal("toolchain did not report zig despite being on PATH")
	}

	// 2) templates include the hello builtin; fetch its source.
	var templates struct {
		Builtin []builtinTemplate `json:"builtin"`
	}
	bofGetJSON(t, srv.URL+"/api/bof/templates", &templates)
	var helloSrc string
	for _, b := range templates.Builtin {
		if b.ID == "hello" {
			var one builtinTemplate
			bofGetJSON(t, srv.URL+"/api/bof/template?id=hello", &one)
			helloSrc = one.Source
		}
	}
	if strings.TrimSpace(helloSrc) == "" {
		t.Fatal("hello template source empty")
	}

	// 3) start the compile.
	spec := bofSpec{
		Name: "e2e_hello", Lang: bofLangC, OS: "windows", Arch: "x64",
		Source: helloSrc, Description: "live e2e", Author: "e2e",
	}
	var started struct {
		Job   string `json:"job"`
		Error string `json:"error"`
	}
	bofPostJSON(t, srv.URL+"/api/bof/compile", spec, &started)
	if started.Job == "" {
		t.Fatalf("compile did not start: %q", started.Error)
	}

	// 4) consume the SSE stream to completion.
	events, terminal := consumeCompileStream(t, srv.URL+"/api/bof/compile/stream?job="+started.Job)
	if terminal.Type != "done" {
		var b strings.Builder
		for _, e := range events {
			b.WriteString(e.Type + ":" + e.Stage + ":" + e.Line + e.Detail + "\n")
		}
		t.Fatalf("compile did not finish cleanly (terminal=%q detail=%q)\n%s", terminal.Type, terminal.Detail, b.String())
	}
	if terminal.Size == 0 || terminal.SHA256 == "" || terminal.Artifact == "" {
		t.Fatalf("done event missing artifact metadata: %+v", terminal)
	}

	// A lint event must have been emitted and be attribution-clean for hello.c.
	var sawLint bool
	for _, e := range events {
		if e.Type == "lint" && e.Lint != nil {
			sawLint = true
			if !e.Lint.AttributionClean {
				t.Errorf("hello.c flagged as attribution-dirty: %v", e.Lint.AttributionHits)
			}
			// nm is present on this bench → externals should be listed (best-effort).
			if e.Lint.SymbolTool != "" && len(e.Lint.Externals) == 0 {
				t.Logf("note: %s found but listed no externals", e.Lint.SymbolTool)
			}
		}
	}
	if !sawLint {
		t.Error("no lint event on the compile stream")
	}

	// A static load-check ("Verify") event must have been emitted; hello.c defines
	// go(), targets x64, and uses only Beacon API + MODULE$Func externals → compatible.
	var sawLoadCheck bool
	for _, e := range events {
		if e.Type == "loadcheck" && e.LoadCheck != nil {
			sawLoadCheck = true
			if !e.LoadCheck.EntryFound {
				t.Errorf("load-check did not find the go() entry point")
			}
			if e.LoadCheck.Machine != "x64" {
				t.Errorf("load-check machine = %q, want x64", e.LoadCheck.Machine)
			}
			if !e.LoadCheck.Compatible {
				t.Errorf("hello.c load-check not compatible: warnings=%v other=%v", e.LoadCheck.Warnings, e.LoadCheck.OtherExternals)
			}
		}
	}
	if !sawLoadCheck {
		t.Error("no loadcheck event on the compile stream")
	}

	// 5) download the artifact and verify the COFF/AMD64 machine magic (0x8664 LE).
	resp, err := http.Get(srv.URL + "/api/bof/compile/artifact?job=" + started.Job)
	if err != nil {
		t.Fatalf("artifact GET: %v", err)
	}
	obj, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if len(obj) < 2 || obj[0] != 0x64 || obj[1] != 0x86 {
		t.Fatalf("artifact is not an x86_64 COFF object (magic %x)", obj[:min(4, len(obj))])
	}
	if int64(len(obj)) != terminal.Size {
		t.Errorf("artifact size %d != done size %d", len(obj), terminal.Size)
	}

	// 6) deploy into the Private Armory (unsigned).
	var dep struct {
		OK      bool         `json:"ok"`
		Entry   armory.Entry `json:"entry"`
		Signed  bool         `json:"signed"`
		Warning string       `json:"warning"`
		Error   string       `json:"error"`
	}
	bofPostJSON(t, srv.URL+"/api/bof/deploy", bofDeployRequest{Job: started.Job}, &dep)
	if !dep.OK || dep.Error != "" {
		t.Fatalf("deploy failed: ok=%v err=%q", dep.OK, dep.Error)
	}
	if dep.Entry.Name != "e2e_hello" || dep.Entry.Format != armory.FormatCOFF {
		t.Errorf("unexpected armory entry: %+v", dep.Entry)
	}

	// 7) the entry must be visible in the real Private Armory listing.
	list, err := pr.List()
	if err != nil {
		t.Fatalf("armory List: %v", err)
	}
	found := false
	for _, e := range list {
		if e.Name == "e2e_hello" {
			found = true
			if e.SHA256 == "" {
				t.Error("deployed entry has no SHA256")
			}
		}
	}
	if !found {
		t.Fatal("deployed BOF not found in Private Armory listing")
	}
}

// TestBuiltinCTemplatesCompile guards the starter-template catalog: every embedded
// C template must compile with the real zig toolchain AND pass the static load-check
// (go() entry present, correct machine, no unresolved externals). This is the tripwire
// that catches a newly-added template that references an undeclared Win32 import or
// otherwise won't load — before it ships in the Designer's "New from template" list.
func TestBuiltinCTemplatesCompile(t *testing.T) {
	if _, err := exec.LookPath("zig"); err != nil {
		t.Skip("zig not on PATH — skipping builtin C template compile sweep")
	}
	for _, tmpl := range listBuiltinTemplates() {
		if tmpl.Lang != bofLangC {
			continue // Entropia templates need entc; covered elsewhere / detect-only.
		}
		tmpl := tmpl
		t.Run(tmpl.ID, func(t *testing.T) {
			full, err := readBuiltinTemplate(tmpl.ID)
			if err != nil {
				t.Fatalf("readBuiltinTemplate(%s): %v", tmpl.ID, err)
			}
			if strings.TrimSpace(full.Source) == "" {
				t.Fatalf("template %s has empty source", tmpl.ID)
			}
			work := t.TempDir()
			spec := bofSpec{
				Name: "tmpl_" + strings.ReplaceAll(tmpl.ID, "-", "_"),
				Lang: bofLangC, OS: tmpl.OS, Arch: tmpl.Arch, Source: full.Source,
			}
			obj, err := compileBOF(context.Background(), spec, work, func(string) {})
			if err != nil {
				t.Fatalf("compile %s failed: %v", tmpl.ID, err)
			}
			lc := loadCheckObject(obj, tmpl.OS, tmpl.Arch)
			if !lc.EntryFound {
				t.Errorf("%s: load-check found no go() entry", tmpl.ID)
			}
			if tmpl.OS == "windows" && !lc.Compatible {
				t.Errorf("%s: load-check not compatible: warnings=%v unresolved=%v",
					tmpl.ID, lc.Warnings, lc.OtherExternals)
			}
		})
	}
}

// TestBofDesignerLiveE2E_Signed exercises the signed-deploy leg: with an operator
// key configured, deployBOFToArmory must mark the entry signed and write a detached
// signature. Uses a freshly compiled object from the same zig path.
func TestBofDesignerLiveE2E_Signed(t *testing.T) {
	if _, err := exec.LookPath("zig"); err != nil {
		t.Skip("zig not on PATH — skipping signed deploy E2E")
	}
	srv, pr := bofE2EServer(t)

	// Configure an operator signing key for the duration of the test.
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	prevKey := operatorSignKeyB64
	operatorSignKeyB64 = base64.StdEncoding.EncodeToString(priv)
	t.Cleanup(func() { operatorSignKeyB64 = prevKey })
	if loadOperatorPriv() == nil {
		t.Fatal("loadOperatorPriv returned nil for a valid configured key")
	}

	one := builtinTemplate{}
	bofGetJSON(t, srv.URL+"/api/bof/template?id=hello", &one)
	spec := bofSpec{Name: "e2e_signed", Lang: bofLangC, OS: "windows", Arch: "x64", Source: one.Source}
	var started struct {
		Job string `json:"job"`
	}
	bofPostJSON(t, srv.URL+"/api/bof/compile", spec, &started)
	if started.Job == "" {
		t.Fatal("signed-path compile did not start")
	}
	_, terminal := consumeCompileStream(t, srv.URL+"/api/bof/compile/stream?job="+started.Job)
	if terminal.Type != "done" {
		t.Fatalf("signed-path compile failed: %+v", terminal)
	}

	var dep struct {
		OK      bool   `json:"ok"`
		Signed  bool   `json:"signed"`
		Warning string `json:"warning"`
	}
	bofPostJSON(t, srv.URL+"/api/bof/deploy", bofDeployRequest{Job: started.Job, Sign: true}, &dep)
	if !dep.OK {
		t.Fatal("signed deploy not ok")
	}
	if !dep.Signed {
		t.Errorf("deploy with a configured key did not report signed=true (warning=%q)", dep.Warning)
	}

	// A detached signature must physically exist under the armory signatures dir.
	sigs, err := os.ReadDir(filepath.Join(pr.Dir(), "signatures"))
	if err != nil {
		t.Fatalf("read signatures dir: %v", err)
	}
	var sawSig bool
	for _, s := range sigs {
		if strings.HasSuffix(s.Name(), ".sig") {
			sawSig = true
		}
	}
	if !sawSig {
		t.Error("signed deploy wrote no detached .sig")
	}
}
