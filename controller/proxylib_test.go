package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/pegraph"
	"internal/sync-mesh/pkg/proxylib"
)

// TestProxylibVerbRequiresAHostBinary is the brief's first test: a build
// with no --host-binary at all must be refused, by name, before this verb
// ever touches a file — there is nothing to derive a platform from
// without one.
func TestProxylibVerbRequiresAHostBinary(t *testing.T) {
	_, err := runProxylib("--mode forward --proxy-name proxy.dll --forward-to real")
	if err == nil {
		t.Fatal("runProxylib with no --host-binary succeeded; it has nothing to derive a " +
			"platform or an architecture from")
	}
	if !strings.Contains(err.Error(), "--host-binary") {
		t.Errorf("error %q does not name the missing flag", err.Error())
	}
}

// TestProxylibVerbRefusesAMisspelledFlagDifferentlyFromAMissingOne pins the
// task brief's own named distinction: "--host-binry" (a typo) is an
// argument this parser has never heard of and must be refused during
// PARSING, before validation ever runs — a different failure, with a
// different message, from "--host-binary" being correctly spelled but
// simply never given (caught afterward, by validateProxylibOptions,
// naming the flag it is missing). Collapsing the two into one generic
// "bad arguments" error would make a typo indistinguishable from an
// omission, which is exactly the two-state collapse this task was
// dispatched to avoid.
func TestProxylibVerbRefusesAMisspelledFlagDifferentlyFromAMissingOne(t *testing.T) {
	_, typoErr := runProxylib("--mode forward --host-binry x --proxy-name proxy.dll --forward-to real")
	if typoErr == nil {
		t.Fatal("a misspelled flag (--host-binry) was accepted")
	}
	if !strings.Contains(typoErr.Error(), "unrecognised argument") {
		t.Errorf("misspelled-flag error %q does not say the argument is unrecognised", typoErr.Error())
	}

	_, omittedErr := runProxylib("--mode forward --proxy-name proxy.dll --forward-to real")
	if omittedErr == nil {
		t.Fatal("an omitted required flag (--host-binary) was accepted")
	}
	if !strings.Contains(omittedErr.Error(), "missing required flag") {
		t.Errorf("omitted-flag error %q does not say a required flag is missing", omittedErr.Error())
	}

	if typoErr.Error() == omittedErr.Error() {
		t.Fatalf("a misspelled flag and an omitted flag produced the IDENTICAL error %q — an "+
			"operator cannot tell a typo from something they forgot", typoErr.Error())
	}
}

// TestProxylibPlatformFromHeaderNamesELFAndUnrecognisedDifferently pins the
// brief's "a platform it cannot build for" three-state place: a PE and a
// Mach-O header each pick a real builder; an ELF header is a RECOGNISED
// format proxylib simply has no pipeline for (named by itself, not folded
// into "unsupported"); and bytes mutate.Sniff cannot place at all —
// truncated, corrupt, not an executable — must be reported as "could not
// determine", never silently guessed into one of the other two outcomes.
func TestProxylibPlatformFromHeaderNamesELFAndUnrecognisedDifferently(t *testing.T) {
	elf := append([]byte{0x7f, 'E', 'L', 'F'}, make([]byte, 16)...)
	_, elfErr := proxylibPlatformFromHeader("victim.elf", elf)
	if elfErr == nil {
		t.Fatal("an ELF header was accepted; proxylib has no Linux pipeline")
	}
	if !strings.Contains(elfErr.Error(), "ELF") {
		t.Errorf("ELF error %q does not name ELF", elfErr.Error())
	}

	garbage := []byte{0x01, 0x02, 0x03, 0x04, 0x05}
	_, unkErr := proxylibPlatformFromHeader("mystery.bin", garbage)
	if unkErr == nil {
		t.Fatal("unrecognisable bytes were accepted as some platform")
	}
	if !strings.Contains(unkErr.Error(), "could not determine") {
		t.Errorf("unrecognised-header error %q does not say the platform could not be "+
			"determined — an unknown header must never be reported as confidently as a known, "+
			"unsupported one", unkErr.Error())
	}
	if elfErr.Error() == unkErr.Error() {
		t.Fatalf("ELF (a recognised, unsupported format) and unrecognisable garbage produced "+
			"the IDENTICAL error %q", elfErr.Error())
	}
}

// buildProxylibJSONOrSkip runs the proxylib verb's --json path against the
// committed pkg/proxylib Windows fixtures and skips (never fails) when zig
// is not on PATH — an environment limit, not a content failure, mirroring
// pkg/proxylib/windows_test.go's own buildOrSkip.
func buildProxylibJSONOrSkip(t *testing.T, args string) proxylibReplyJSON {
	t.Helper()
	out, err := runProxylib(args)
	if err != nil {
		if errors.Is(err, proxylib.ErrZigNotFound) || strings.Contains(err.Error(), "zig is not on PATH") {
			t.Skipf("SKIP (environment limit, not a content failure): %v", err)
		}
		t.Fatalf("runProxylib: %v", err)
	}
	var reply proxylibReplyJSON
	if uerr := json.Unmarshal([]byte(out), &reply); uerr != nil {
		t.Fatalf("runProxylib --json produced invalid JSON (%v):\n%s", uerr, out)
	}
	return reply
}

// TestProxylibVerbJSONReportsWhatWasEmittedNotWhatWasAsked is the brief's
// second test: it builds a real proxy DLL from the committed fixtures,
// then independently re-parses the FILE the verb wrote (via pkg/pegraph,
// completely bypassing runProxylib's own report) and requires the JSON's
// Forwarded/Exported/Machine/SHA256 to match that independent parse
// exactly — proving the JSON describes the emitted file, not the
// --genuine/--forward-to flags the operator typed (which never contain an
// export name at all, so a JSON that echoed the request could not
// possibly produce "real.GenuineNamed" or "real.#55" on its own).
func TestProxylibVerbJSONReportsWhatWasEmittedNotWhatWasAsked(t *testing.T) {
	outDir := t.TempDir()
	args := strings.Join([]string{
		"--mode", "forward",
		"--genuine", "../pkg/proxylib/testdata/genuine-amd64.dll",
		"--host-binary", "../pkg/proxylib/testdata/importer-amd64.exe",
		"--proxy-name", "proxy.dll",
		"--forward-to", "real",
		"--marker", "deadbeefcafef00d",
		"--out", outDir,
		"--json",
	}, " ")
	reply := buildProxylibJSONOrSkip(t, args)

	if reply.Mode != "forward" {
		t.Errorf("reply.Mode = %q, want %q", reply.Mode, "forward")
	}
	wantPath := filepath.Join(outDir, "proxy.dll")
	if reply.Path != wantPath {
		t.Errorf("reply.Path = %q, want %q", reply.Path, wantPath)
	}

	// The independent re-parse: nothing below this line consults
	// runProxylib, opts, or the Request at all.
	bin, err := pegraph.Parse(reply.Path)
	if err != nil {
		t.Fatalf("independently re-parsing the emitted file %q: %v", reply.Path, err)
	}
	if bin.Machine != reply.Machine {
		t.Errorf("reply.Machine = %q, but the emitted file's own header says %q", reply.Machine, bin.Machine)
	}
	if bin.SHA256 != reply.SHA256 {
		t.Errorf("reply.SHA256 = %q, but the emitted file's own hash is %q", reply.SHA256, bin.SHA256)
	}
	if len(bin.ForwardedExports) == 0 {
		t.Fatal("the independent re-parse found zero forwarders — the fixture build is broken, " +
			"not just the JSON")
	}
	wantForwards := map[string]string{}
	for _, f := range bin.ForwardedExports {
		wantForwards[f.Name] = f.Target
	}
	if len(reply.Forwarded) != len(wantForwards) {
		t.Fatalf("reply.Forwarded has %d entries, the file's own export directory has %d: %+v vs %+v",
			len(reply.Forwarded), len(wantForwards), reply.Forwarded, wantForwards)
	}
	for _, f := range reply.Forwarded {
		want, ok := wantForwards[f.Name]
		if !ok {
			t.Errorf("reply.Forwarded names %q, which the independently re-parsed file does not forward at all", f.Name)
			continue
		}
		if f.Target != want {
			t.Errorf("reply.Forwarded says %q -> %q, but the file itself forwards it to %q", f.Name, f.Target, want)
		}
	}
	// The three fixture exports windows_test.go itself documents
	// (testdata/README.md): a named export, a decorated stdcall name,
	// and an ordinal-only export at 55 — present by TARGET string, since
	// an ordinal-only forward's own Name is always empty (see
	// pkg/proxylib/windows.go's forwardPresent doc comment).
	var targets []string
	for _, f := range reply.Forwarded {
		targets = append(targets, f.Target)
	}
	for _, want := range []string{"real.GenuineNamed", "real._GenuineDecorated@4", "real.#55"} {
		found := false
		for _, got := range targets {
			if got == want {
				found = true
			}
		}
		if !found {
			t.Errorf("reply.Forwarded targets %v do not include %q", targets, want)
		}
	}
}

// TestProxylibIsALocalCommandAndNotAPeerCommand is the brief's third test
// and its own structural guard: it greps controller/main.go's SOURCE TEXT
// for the peerCommands slice literal and fails if "proxylib" appears
// inside it — never trusting this package's own peerCommands variable at
// runtime, because the point of the guard is to catch a future edit to
// main.go's TEXT landing it in the wrong list, which a runtime check of
// the variable that edit just changed cannot do.
func TestProxylibIsALocalCommandAndNotAPeerCommand(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatalf("reading controller/main.go: %v", err)
	}
	text := string(src)

	start := strings.Index(text, "var peerCommands = []string{")
	if start < 0 {
		t.Fatal("could not find the peerCommands literal in main.go")
	}
	end := strings.Index(text[start:], "\n}")
	if end < 0 {
		t.Fatal("could not find the end of the peerCommands literal in main.go")
	}
	peerBlock := text[start : start+end]
	if strings.Contains(peerBlock, strconv.Quote("proxylib")) {
		t.Error("\"proxylib\" appears in main.go's peerCommands literal — proxylib is a LOCAL " +
			"command that contacts no peer at all; it must live only in globalCommands")
	}

	gstart := strings.Index(text, "var globalCommands = []string{")
	if gstart < 0 {
		t.Fatal("could not find the globalCommands literal in main.go")
	}
	gend := strings.Index(text[gstart:], "\n}")
	if gend < 0 {
		t.Fatal("could not find the end of the globalCommands literal in main.go")
	}
	globalBlock := text[gstart : gstart+gend]
	if !strings.Contains(globalBlock, strconv.Quote("proxylib")) {
		t.Error("\"proxylib\" is missing from main.go's globalCommands literal — it must be " +
			"registered there to be reachable at all")
	}
}
