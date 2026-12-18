//go:build darwin

package proxylib

import (
	"bytes"
	"debug/macho"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"internal/sync-mesh/pkg/persistwire"
)

// ── test helpers ─────────────────────────────────────────────────────

// requireClang, requireCodesignTool and requireInstallNameTool skip, by
// name, rather than failing: a missing Xcode Command Line Tools component
// is an environment limit, never a content failure — this repo draws that
// line hard and consistently (see ErrClangNotFound's own doc comment, and
// requireZig's identical reasoning in windows_test.go).
func requireClang(t *testing.T) string {
	t.Helper()
	p, err := exec.LookPath("clang")
	if err != nil {
		t.Skipf("SKIP (environment limit, not a content failure): clang not found on PATH: %v", err)
	}
	return p
}

func requireCodesignTool(t *testing.T) string {
	t.Helper()
	p, err := exec.LookPath("codesign")
	if err != nil {
		t.Skipf("SKIP (environment limit, not a content failure): codesign not found on PATH: %v", err)
	}
	return p
}

func requireInstallNameTool(t *testing.T) string {
	t.Helper()
	p, err := exec.LookPath("install_name_tool")
	if err != nil {
		t.Skipf("SKIP (environment limit, not a content failure): install_name_tool not found on PATH: %v", err)
	}
	return p
}

func buildOrSkipDarwin(t *testing.T, req Request, outDir string) Built {
	t.Helper()
	requireClang(t)
	requireCodesignTool(t)
	if req.Mode == ModeForward {
		requireInstallNameTool(t)
	}
	built, err := BuildDarwin(req, outDir)
	if errors.Is(err, ErrClangNotFound) || errors.Is(err, ErrCodesignNotFound) ||
		errors.Is(err, ErrInstallNameToolNotFound) {
		t.Skipf("SKIP (environment limit, not a content failure): %v", err)
	}
	if err != nil {
		t.Fatalf("BuildDarwin: %v", err)
	}
	return built
}

func runClang(t *testing.T, args ...string) {
	t.Helper()
	clangPath := requireClang(t)
	cmd := exec.Command(clangPath, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("clang %v: %v\n%s", args, err, out)
	}
}

// writeGenuineLibrary builds a tiny dylib exporting real_add, standing in
// for a genuine library the operator pulled off a target. Its OWN install
// name deliberately does not matter and is never asserted on anywhere in
// this file: BuildDarwin always retags a scratch copy before re-exporting
// it (retagInstallName's own doc comment explains why), so whatever name
// this fixture happens to carry is never what ends up in the proxy.
func writeGenuineLibrary(t *testing.T, dir string) string {
	t.Helper()
	src := filepath.Join(dir, "genuine.c")
	if err := os.WriteFile(src, []byte("int real_add(int a, int b) { return a + b; }\n"), 0o644); err != nil {
		t.Fatalf("writing genuine.c: %v", err)
	}
	out := filepath.Join(dir, "genuine.dylib")
	runClang(t, "-dynamiclib", "-o", out, src, "-install_name", "@rpath/an-arbitrary-original-name.dylib")
	return out
}

// buildGenuineLibraryForArch is writeGenuineLibrary's cross-arch sibling.
// -Wl,-reexport_library requires the reexported file's architecture to
// MATCH the proxy's own -arch (measured for this task's fix report: a
// mismatched arch is not refused — it is a silent WARNING,
// "ignoring file ... found architecture 'arm64', required architecture
// 'x86_64'", and the resulting proxy carries ZERO LC_REEXPORT_DYLIB load
// commands, exactly the zero-forwarder shape design §5.1 names, now
// reproduced by an arch mismatch rather than a bad .def). An x86_64 test
// therefore needs its own matching genuine fixture, not writeGenuineLibrary's
// native one.
func buildGenuineLibraryForArch(t *testing.T, dir, arch string) string {
	t.Helper()
	src := filepath.Join(dir, "genuine_"+arch+".c")
	if err := os.WriteFile(src, []byte("int real_add(int a, int b) { return a + b; }\n"), 0o644); err != nil {
		t.Fatalf("writing %s: %v", src, err)
	}
	out := filepath.Join(dir, "genuine_"+arch+".dylib")
	runClang(t, "-dynamiclib", "-arch", arch, "-o", out, src,
		"-install_name", "@rpath/an-arbitrary-original-name.dylib")
	return out
}

// buildHostFixtureForArch builds a tiny Mach-O executable for arch, used
// only as a Request.HostBinary so machoMachine derives the architecture
// BuildDarwin should target — it is never run (it may not even be
// runnable on this console), only parsed.
func buildHostFixtureForArch(t *testing.T, dir, arch string) string {
	t.Helper()
	src := filepath.Join(dir, "host_"+arch+".c")
	if err := os.WriteFile(src, []byte("int main(void) { return 0; }\n"), 0o644); err != nil {
		t.Fatalf("writing %s: %v", src, err)
	}
	out := filepath.Join(dir, "host_"+arch)
	runClang(t, "-arch", arch, "-o", out, src)
	return out
}

func selfExecutable(t *testing.T) string {
	t.Helper()
	p, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	return p
}

// writePayloadScript returns a path that, when executed, touches
// markerFile — the observable side effect the constructor's fire-and-
// forget posix_spawn produces, standing in for "the constructor ran" the
// way design §5.2's own demonstration used a printf for the same purpose.
// A real payload stub is silent by design (see stub_darwin.c's own doc
// comment on why it never prints); this is a TEST fixture, not part of
// what ships.
func writePayloadScript(t *testing.T, dir, markerFile string) string {
	t.Helper()
	payloadPath := filepath.Join(dir, "payload.sh")
	script := "#!/bin/sh\n/usr/bin/touch " + markerFile + "\n"
	if err := os.WriteFile(payloadPath, []byte(script), 0o755); err != nil {
		t.Fatalf("writing the payload script: %v", err)
	}
	return payloadPath
}

// waitForFile polls for path to exist, up to 3 seconds — the fire-and-
// forget launch (stub_darwin.c's own doc comment explains why it is never
// waited on) means the payload may still be arriving after the process
// that triggered the constructor has already exited.
func waitForFile(t *testing.T, path, context string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, err := os.Stat(path); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: %q never appeared within 3s", context, path)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// ── TestBuildDarwinEmitsAReexportLoadCommandNamingTheGenuineLibrary ────

func TestBuildDarwinEmitsAReexportLoadCommandNamingTheGenuineLibrary(t *testing.T) {
	dir := t.TempDir()
	genuinePath := writeGenuineLibrary(t, dir)
	outDir := t.TempDir()
	req := Request{
		Platform:   PlatformDarwin,
		Mode:       ModeForward,
		Genuine:    genuinePath,
		HostBinary: selfExecutable(t),
		ProxyName:  "libproxy.dylib",
		ForwardTo:  "libreal_backup.dylib",
		Marker:     "deadbeefcafef00d",
	}
	built := buildOrSkipDarwin(t, req, outDir)

	f, err := macho.Open(built.Path)
	if err != nil {
		t.Fatalf("re-opening the built proxy: %v", err)
	}
	defer f.Close()

	// The whole point of this test, stated as code rather than prose:
	// read the load commands, never nm. Re-exported symbols are absent
	// from the proxy's own dynamic symbol table (design §5.2's own
	// measured property), so nm -gU would report "forwards nothing"
	// about a dylib that correctly forwards everything.
	targets, _, err := inspectLoadCommands(f)
	if err != nil {
		t.Fatalf("inspectLoadCommands: %v", err)
	}
	want := persistwire.DarwinForwardPrefix + "libreal_backup.dylib"
	if len(targets) != 1 || targets[0] != want {
		t.Fatalf("LC_REEXPORT_DYLIB targets = %v, want exactly [%q]", targets, want)
	}

	if len(built.Forwarded) == 0 {
		t.Fatal("Built.Forwarded is empty — a correctly built ModeForward proxy must report the " +
			"re-export relationship the load commands just proved exists")
	}
	if built.Forwarded[0].Target != want {
		t.Errorf("Built.Forwarded[0].Target = %q, want %q", built.Forwarded[0].Target, want)
	}

	if nmPath, err := exec.LookPath("nm"); err == nil {
		out, _ := exec.Command(nmPath, "-gU", built.Path).CombinedOutput()
		if strings.Contains(string(out), "real_add") {
			t.Errorf("nm -gU %s lists real_add — re-exported symbols are supposed to be ABSENT "+
				"from the proxy's own symbol table; this is the measurement that proves nm would "+
				"have been the wrong verification tool, and it must keep failing this way", built.Path)
		}
	}
}

// ── TestBuildDarwinSignsTheOutputAdHoc ──────────────────────────────────

// TestBuildDarwinSignsTheOutputAdHoc must be able to fail if adHocSign
// stops happening — a plain `codesign -v` cannot do that on an arm64
// console, because clang's own linker already attaches an ad-hoc
// "linker-signed" signature to every arm64 dylib it produces (measured
// for this task's fix report: `codesign -v` on a clang-built dylib that
// this package never touched with codesign at all already exits 0). So
// this reads `codesign -dvv`'s own flags and requires EXACTLY
// "flags=0x2(adhoc)" — what an explicit `codesign -s -` leaves behind,
// confirmed to overwrite the linker's own "0x20002(adhoc,linker-signed)"
// rather than being refused for signing an already-signed file — and
// requires the "linker-signed" word to be ABSENT, which is only true once
// adHocSign has actually run.
func TestBuildDarwinSignsTheOutputAdHoc(t *testing.T) {
	dir := t.TempDir()
	genuinePath := writeGenuineLibrary(t, dir)
	outDir := t.TempDir()
	req := Request{
		Platform:   PlatformDarwin,
		Mode:       ModeForward,
		Genuine:    genuinePath,
		HostBinary: selfExecutable(t),
		ProxyName:  "libproxy.dylib",
		ForwardTo:  "libreal.dylib",
	}
	built := buildOrSkipDarwin(t, req, outDir)

	codesignPath := requireCodesignTool(t)
	out, err := exec.Command(codesignPath, "-dvv", built.Path).CombinedOutput()
	if err != nil {
		t.Fatalf("codesign -dvv %s failed: %v\n%s — a proxy that is not at least ad-hoc signed "+
			"will not load on a modern macOS at all", built.Path, err, out)
	}
	if !strings.Contains(string(out), "flags=0x2(adhoc)") {
		t.Errorf("codesign -dvv %s = %s, want flags=0x2(adhoc) — this is what adHocSign's own "+
			"codesign -s - leaves behind; a different flags value (e.g. the linker's own "+
			"auto-applied 0x20002(adhoc,linker-signed)) would mean this generator's own sign step "+
			"never actually ran and the toolchain's own default is doing the work instead", built.Path, out)
	}
	if strings.Contains(string(out), "linker-signed") {
		t.Errorf("codesign -dvv %s = %s still carries the toolchain's own linker-signed flag — "+
			"adHocSign's explicit codesign -s - is supposed to overwrite it, and this test exists "+
			"specifically to prove that overwrite happened rather than relying on the linker's "+
			"own default", built.Path, out)
	}
}

// TestBuildDarwinSignsAnArchWhereClangDoesNotAutoSign is the cross-arch
// test IMPORTANT 2 absorbed: every other test in this file derives the
// target architecture from selfExecutable(t), which is always this
// console's own native arch (arm64) — so clangArchFlag("amd64") → "x86_64"
// has never actually been exercised before this test, on the one arch
// where adHocSign is not a belt-and-suspenders step but the ONLY thing
// that signs the output at all (measured for this task's fix report:
// an -arch x86_64 `clang -dynamiclib` output is, unlike arm64,
// unsigned — `codesign -v` on it fails outright before this generator's
// own sign step ever runs).
func TestBuildDarwinSignsAnArchWhereClangDoesNotAutoSign(t *testing.T) {
	dir := t.TempDir()
	genuinePath := buildGenuineLibraryForArch(t, dir, "x86_64")
	hostBinary := buildHostFixtureForArch(t, dir, "x86_64")
	outDir := t.TempDir()
	req := Request{
		Platform:   PlatformDarwin,
		Mode:       ModeForward,
		Genuine:    genuinePath,
		HostBinary: hostBinary,
		ProxyName:  "libproxy.dylib",
		ForwardTo:  "libreal.dylib",
	}
	built := buildOrSkipDarwin(t, req, outDir)

	if built.Machine != "amd64" {
		t.Fatalf("Built.Machine = %q, want amd64 — this test is only meaningful on the arch "+
			"clang does not auto-sign; an arm64 build here would prove nothing new over "+
			"TestBuildDarwinSignsTheOutputAdHoc", built.Machine)
	}

	codesignPath := requireCodesignTool(t)
	out, err := exec.Command(codesignPath, "-dvv", built.Path).CombinedOutput()
	if err != nil {
		t.Fatalf("codesign -dvv %s failed: %v\n%s — on amd64 clang does NOT auto-sign its own "+
			"output, so this failing means adHocSign's own step did not run or did not take "+
			"effect, with no toolchain default to fall back on", built.Path, err, out)
	}
	if !strings.Contains(string(out), "adhoc") {
		t.Errorf("codesign -dvv %s = %s, want an adhoc signature", built.Path, out)
	}
}

// ── TestBuildDarwinHostResolvesTheForwardedSymbolAndRunsTheConstructor ─

// This is the task's centre of gravity: the end-to-end proof measured in
// design §5.2 — build a genuine dylib and a proxy, link a host against the
// proxy ONLY, run it, and require both the constructor's own effect and
// the forwarded symbol's correct return value.
func TestBuildDarwinHostResolvesTheForwardedSymbolAndRunsTheConstructor(t *testing.T) {
	dir := t.TempDir()
	genuinePath := writeGenuineLibrary(t, dir)

	markerFile := filepath.Join(dir, "payload-ran")
	payloadPath := writePayloadScript(t, dir, markerFile)

	outDir := t.TempDir()
	req := Request{
		Platform:   PlatformDarwin,
		Mode:       ModeForward,
		Genuine:    genuinePath,
		HostBinary: selfExecutable(t),
		ProxyName:  "libproxy.dylib",
		ForwardTo:  "libreal.dylib",
		Marker:     "deadbeefcafef00d",
		Payload:    payloadPath,
	}
	built := buildOrSkipDarwin(t, req, outDir)

	// Stage the test's stand-in for the renamed-aside backup: the genuine
	// library, under the bare name the proxy's own LC_REEXPORT_DYLIB
	// resolves to.
	//
	// The install_name_tool call is a requirement of THIS TEST's own
	// host-building step, NOT something applyDylibProxySlot does — it
	// does not, deliberately (ruling R28: retagging a real,
	// explicitly-signed library invalidates its signature and gets the
	// host process SIGKILLed, and dyld resolves a re-export by path
	// without ever reading the opened file's own install name back). The
	// reason it is needed here is that this test COMPILES its host
	// against the proxy, and `ld` records the indirect library's own
	// install name into the host's load commands while doing two-level
	// namespace bookkeeping: leave the backup copy tagged with the
	// fixture's arbitrary original name and the HOST ends up depending on
	// THAT name and dies at startup on it (measured directly while
	// fixing Critical 2). A real target host was linked long before any
	// of this and carries no such dependency —
	// TestBuildDarwinForwardsThroughANoRpathHostLoadingByAbsolutePath
	// builds that shape instead, linking its host against the genuine
	// library BEFORE the install, and needs no retag at all.
	installNameToolPath := requireInstallNameTool(t)
	backupPath := filepath.Join(outDir, req.ForwardTo)
	if err := copyFile(genuinePath, backupPath); err != nil {
		t.Fatalf("staging the test's stand-in for the renamed-aside backup: %v", err)
	}
	if out, err := exec.Command(installNameToolPath, "-id", persistwire.DarwinForwardPrefix+req.ForwardTo, backupPath).
		CombinedOutput(); err != nil {
		t.Fatalf("retagging the test backup's install name: %v\n%s", err, out)
	}

	hostSrc := filepath.Join(dir, "host.c")
	hostCode := "#include <stdio.h>\n" +
		"extern int real_add(int, int);\n" +
		"int main(void) { printf(\"real_add(2,3)=%d\\n\", real_add(2, 3)); return 0; }\n"
	if err := os.WriteFile(hostSrc, []byte(hostCode), 0o644); err != nil {
		t.Fatalf("writing host.c: %v", err)
	}
	hostPath := filepath.Join(outDir, "host")
	// -L outDir lets ld find the backup at LINK time for two-level
	// namespace bookkeeping (measured: without it, linking fails with
	// "ignoring missing indirect library"); -Wl,-rpath,@executable_path
	// is the RUNTIME resolution for the PROXY's own @rpath install name,
	// which is how this host — built from source, here — finds the proxy
	// at all.
	//
	// It is NOT what resolves the forward target, and an earlier version
	// of this comment claimed it was "the only one of the two that
	// matters on a real already-built target host". That was false, and
	// it is why the final review's Critical 2 survived to the end of the
	// plan: a host linked WITH an rpath is the one shape in which an
	// @rpath forward target cannot fail, so this test could never have
	// caught it. The forward target is @loader_path/<ForwardTo> now
	// (persistwire.DarwinForwardPrefix), which resolves with no LC_RPATH
	// anywhere — and
	// TestBuildDarwinForwardsThroughANoRpathHostLoadingByAbsolutePath is
	// the test that proves that on the host shape this one cannot build.
	// This test is kept as the rpath-carrying variant: both host shapes
	// are real, and the forward target has to work in both.
	runClang(t, "-o", hostPath, hostSrc, built.Path, "-L", outDir, "-Wl,-rpath,@executable_path")

	out, err := exec.Command(hostPath).CombinedOutput()
	if err != nil {
		t.Fatalf("running host: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "real_add(2,3)=5") {
		t.Errorf("host output = %q, want it to contain real_add(2,3)=5 — the host links ONLY "+
			"against the proxy (see otool -L below), so this is the proof the re-export chain "+
			"actually resolves to the genuine code", out)
	}
	if lddOut, err := exec.Command("otool", "-L", hostPath).CombinedOutput(); err == nil {
		if strings.Contains(string(lddOut), "libreal") {
			t.Errorf("otool -L %s names libreal directly: %s — the host must depend on the proxy "+
				"only, never on the genuine library, or this is not actually testing the re-export", hostPath, lddOut)
		}
	}

	waitForFile(t, markerFile, "the payload never ran")
}

// ── TestBuildDarwinForwardsThroughANoRpathHost ──────────────────────────

// TestBuildDarwinForwardsThroughANoRpathHostLoadingByAbsolutePath is the
// test the final review's Critical 2 named as missing, and it is the one
// that actually proves the forward target resolves on a REAL target host.
//
// The difference from TestBuildDarwinHostResolvesTheForwardedSymbolAnd-
// RunsTheConstructor above is the entire point: that test links its host
// with -Wl,-rpath,@executable_path, and the host binary on a real
// engagement carries an LC_RPATH only if whoever built it chose to. This
// one builds the ordinary shape instead — a genuine library with an
// ABSOLUTE install name, a host linked against it with NO -rpath at all,
// and no LC_RPATH anywhere in the loading chain (the proxy carries none
// either; nothing in BuildDarwin adds one). Measured against the
// @rpath/<ForwardTo> forward target this package used before the fix:
//
//	dyld[…]: Library not loaded: @rpath/libreal.dylib.bk7xq
//	  Referenced from: …/app/libreal.dylib
//	  Reason: no LC_RPATH's found          → SIGABRT, exit 134
//
// With @loader_path/<ForwardTo> — resolved relative to the PROXY's own
// directory, which is exactly the same-directory invariant
// applyDylibProxySlot enforces for the backup — the identical pipeline
// and the identical install print real_add(2,3)=5 and exit 0.
//
// The install below is applyDylibProxySlot's own two steps performed by
// hand (rename the genuine library aside under basename+suffix, then put
// the proxy at the position it vacated), because pkg/proxylib must not
// import pkg/command and this package's tests are the only place the
// console-side half of the agreement can be proved end to end.
func TestBuildDarwinForwardsThroughANoRpathHostLoadingByAbsolutePath(t *testing.T) {
	dir := t.TempDir()
	appDir := filepath.Join(dir, "app")
	if err := os.MkdirAll(appDir, 0o755); err != nil {
		t.Fatalf("creating the app directory: %v", err)
	}

	// The genuine library's install name is its own ABSOLUTE path — the
	// ordinary shape for a library shipped beside the program that loads
	// it, and the shape pkg/recon/dylib.go classifies findings from
	// (alongside @loader_path/ and @executable_path/, none of which
	// produce an LC_RPATH in the host either).
	genuinePosition := filepath.Join(appDir, "libreal.dylib")
	genuineSrc := filepath.Join(dir, "real.c")
	if err := os.WriteFile(genuineSrc, []byte("int real_add(int a, int b) { return a + b; }\n"), 0o644); err != nil {
		t.Fatalf("writing real.c: %v", err)
	}
	runClang(t, "-dynamiclib", "-o", genuinePosition, genuineSrc, "-install_name", genuinePosition)

	// The host links against the genuine library and nothing else, with
	// NO -rpath flag: its LC_LOAD_DYLIB is the absolute path above, and
	// `otool -l` shows no LC_RPATH at all. This is the host shape the
	// rpath-linked test above cannot produce.
	hostSrc := filepath.Join(dir, "host.c")
	hostCode := "#include <stdio.h>\n" +
		"extern int real_add(int, int);\n" +
		"int main(void) { printf(\"real_add(2,3)=%d\\n\", real_add(2, 3)); return 0; }\n"
	if err := os.WriteFile(hostSrc, []byte(hostCode), 0o644); err != nil {
		t.Fatalf("writing host.c: %v", err)
	}
	hostPath := filepath.Join(appDir, "host")
	runClang(t, "-o", hostPath, hostSrc, genuinePosition)

	if out, err := exec.Command("otool", "-l", hostPath).CombinedOutput(); err == nil {
		if strings.Contains(string(out), "LC_RPATH") {
			t.Fatalf("the host fixture carries an LC_RPATH — this test exists precisely to cover "+
				"the host that does NOT, so a host built with one tests nothing:\n%s", out)
		}
	}
	if out, err := exec.Command(hostPath).CombinedOutput(); err != nil {
		t.Fatalf("the host does not even run before any install: %v\n%s", err, out)
	}

	markerFile := filepath.Join(dir, "payload-ran")
	payloadPath := writePayloadScript(t, dir, markerFile)

	// applyDylibProxySlot's own backup name: basename(genuine) plus the
	// operator-supplied backup-suffix (fixed here as a test constant,
	// since the install no longer generates one), a new NAME in the SAME
	// directory.
	const backupSuffix = ".bk7xq"
	forwardTo := filepath.Base(genuinePosition) + backupSuffix

	outDir := t.TempDir()
	req := Request{
		Platform:   PlatformDarwin,
		Mode:       ModeForward,
		Genuine:    genuinePosition,
		HostBinary: hostPath,
		ProxyName:  "libproxy.dylib",
		ForwardTo:  forwardTo,
		Marker:     "deadbeefcafef00d",
		Payload:    payloadPath,
	}
	built := buildOrSkipDarwin(t, req, outDir)

	// applyDylibProxySlot, by hand: rename aside, then install.
	backupPath := filepath.Join(appDir, forwardTo)
	if err := os.Rename(genuinePosition, backupPath); err != nil {
		t.Fatalf("moving the genuine library aside: %v", err)
	}
	if err := copyFile(built.Path, genuinePosition); err != nil {
		t.Fatalf("installing the proxy at the genuine library's position: %v", err)
	}

	out, err := exec.Command(hostPath).CombinedOutput()
	if err != nil {
		t.Fatalf("running the host through the installed proxy: %v\n%s\n"+
			"a forward target the loading chain cannot resolve is this family's central promise "+
			"failing: the host program the operator chose to hijack no longer starts", err, out)
	}
	if !strings.Contains(string(out), "real_add(2,3)=5") {
		t.Errorf("host output = %q, want it to contain real_add(2,3)=5", out)
	}
	waitForFile(t, markerFile, "the payload never ran")
}

// ── TestBuildDarwinStampsTheEngagementMarkerIntoItsOwnSection ──────────

func TestBuildDarwinStampsTheEngagementMarkerIntoItsOwnSection(t *testing.T) {
	dir := t.TempDir()
	genuinePath := writeGenuineLibrary(t, dir)
	outDir := t.TempDir()
	req := Request{
		Platform:   PlatformDarwin,
		Mode:       ModeForward,
		Genuine:    genuinePath,
		HostBinary: selfExecutable(t),
		ProxyName:  "libproxy.dylib",
		ForwardTo:  "libreal.dylib",
		Marker:     "deadbeefcafef00d",
	}
	built := buildOrSkipDarwin(t, req, outDir)

	f, err := macho.Open(built.Path)
	if err != nil {
		t.Fatalf("re-opening the built proxy: %v", err)
	}
	defer f.Close()

	sec := f.Section(persistwire.ProxyMarkerSection)
	if sec == nil {
		t.Fatalf("no %s section in the emitted library", persistwire.ProxyMarkerSection)
	}
	data, err := sec.Data()
	if err != nil {
		t.Fatalf("reading the %s section: %v", persistwire.ProxyMarkerSection, err)
	}
	got := strings.TrimRight(string(data), "\x00")
	if got != req.Marker {
		t.Errorf("the %s section holds %q, want %q", persistwire.ProxyMarkerSection, got, req.Marker)
	}
}

// ── TestBuildDarwinRefusesANonEmptyExportsOverride ─────────────────────

// IMPORTANT 1's regression test: req.Exports used to be silently dropped
// on darwin — an operator setting it got no signal at all that it had no
// effect. BuildDarwin now refuses by name instead, both because there is
// no per-export list on the Mach-O side to honour it with (a whole-library
// re-export forwards everything, not a chosen subset) and because this is
// exactly the "confident default" house style forbids: discarding an
// explicit request silently is worse than refusing it.
func TestBuildDarwinRefusesANonEmptyExportsOverride(t *testing.T) {
	outDir := t.TempDir()
	req := Request{
		Platform:   PlatformDarwin,
		Mode:       ModeForward,
		Genuine:    "whatever.dylib", // never read: the refusal fires before Genuine is touched
		HostBinary: "whatever-host",
		ProxyName:  "libproxy.dylib",
		ForwardTo:  "libreal.dylib",
		Exports:    []string{"SomeExport"},
	}
	_, err := BuildDarwin(req, outDir)
	if err == nil {
		t.Fatal("expected a refusal: req.Exports has no per-export override to honour on the " +
			"Mach-O side, and BuildDarwin must say so rather than silently ignoring it")
	}
	// Deliberately no requireClang/buildOrSkipDarwin, and deliberately
	// fake Genuine/HostBinary paths: the Exports check runs before any
	// tool is looked up on PATH and before either file is read, so this
	// refusal is not an environment-dependent outcome — it must happen
	// on every console, clang present or not, and happen first.
	// clang present or not.
	if !strings.Contains(err.Error(), "Exports") {
		t.Errorf("error = %q, want it to name Exports", err.Error())
	}
	entries, rerr := os.ReadDir(outDir)
	if rerr != nil {
		t.Fatalf("reading outDir: %v", rerr)
	}
	if len(entries) != 0 {
		t.Errorf("outDir contains %d entries after a refused build, want 0 — the refusal happens "+
			"before anything is compiled", len(entries))
	}
}

// ── ModeStub (dylib-proxy-weak phantom row) ────────────────────────────

// TestBuildDarwinStubModeEmitsNoReexportAndRunsTheConstructor mirrors the
// Windows side's TestBuildWindowsStubModeExportsTheImportersNamesAndForwardsNothing,
// adapted to what design §8.4 actually says for the weak-dylib case: there
// is nothing to satisfy, because dyld skipped the missing library
// entirely, so the only things worth proving are "no re-export appears"
// and "the constructor still runs."
func TestBuildDarwinStubModeEmitsNoReexportAndRunsTheConstructor(t *testing.T) {
	dir := t.TempDir()
	markerFile := filepath.Join(dir, "stub-payload-ran")
	payloadPath := writePayloadScript(t, dir, markerFile)

	outDir := t.TempDir()
	req := Request{
		Platform:   PlatformDarwin,
		Mode:       ModeStub,
		HostBinary: selfExecutable(t),
		ProxyName:  "libphantom.dylib",
		Marker:     "cafebabe",
		Payload:    payloadPath,
	}
	built := buildOrSkipDarwin(t, req, outDir)

	if len(built.Forwarded) != 0 {
		t.Errorf("Built.Forwarded = %+v, want none — ModeStub has no genuine library to forward "+
			"to, and no LC_REEXPORT_DYLIB at all is what a CORRECT stub build looks like", built.Forwarded)
	}

	// A true phantom has no host to link against (there is nothing to
	// forward and nothing the host statically depends on by name) — so
	// this proves load success and the constructor's effect via dlopen,
	// which is what dyld does under the hood once a weak dylib that was
	// previously missing shows up at its expected position.
	loaderSrc := filepath.Join(dir, "loader.c")
	loaderCode := "#include <dlfcn.h>\n#include <stdio.h>\n" +
		"int main(int argc, char **argv) {\n" +
		"\tvoid *h = dlopen(argv[1], RTLD_NOW);\n" +
		"\tif (!h) { fprintf(stderr, \"dlopen: %s\\n\", dlerror()); return 1; }\n" +
		"\treturn 0;\n}\n"
	if err := os.WriteFile(loaderSrc, []byte(loaderCode), 0o644); err != nil {
		t.Fatalf("writing loader.c: %v", err)
	}
	loaderPath := filepath.Join(dir, "loader")
	runClang(t, "-o", loaderPath, loaderSrc)

	if out, err := exec.Command(loaderPath, built.Path).CombinedOutput(); err != nil {
		t.Fatalf("dlopen-ing the phantom proxy failed: %v\n%s — a ModeStub dylib must load "+
			"cleanly with no symbols required of it", err, out)
	}

	waitForFile(t, markerFile, "the constructor did not run on dlopen")
}

// ── environment-limit and hygiene regression tests ─────────────────────

// Mirrors windows_test.go's TestBuildWindowsNamesZigNotFoundWhenItIsNotOnPATH:
// a missing clang is an environment limit, never a content failure, and
// this is the test that actually exercises that path rather than merely
// asserting on the sentinel's text.
func TestBuildDarwinNamesClangNotFoundWhenItIsNotOnPATH(t *testing.T) {
	emptyPath := t.TempDir()
	t.Setenv("PATH", emptyPath)

	_, err := BuildDarwin(Request{
		Platform:   PlatformDarwin,
		Mode:       ModeForward,
		Genuine:    "whatever.dylib",
		HostBinary: "whatever-host",
		ProxyName:  "proxy.dylib",
		ForwardTo:  "real.dylib",
	}, t.TempDir())

	if !errors.Is(err, ErrClangNotFound) {
		t.Fatalf("BuildDarwin with no clang on PATH returned %v, want it to wrap ErrClangNotFound", err)
	}
}

func TestBuildDarwinDerivesTheMachineFromTheHostBinary(t *testing.T) {
	dir := t.TempDir()
	genuinePath := writeGenuineLibrary(t, dir)
	outDir := t.TempDir()
	hostBinary := selfExecutable(t)
	req := Request{
		Platform:   PlatformDarwin,
		Mode:       ModeForward,
		Genuine:    genuinePath,
		HostBinary: hostBinary,
		ProxyName:  "libproxy.dylib",
		ForwardTo:  "libreal.dylib",
	}
	built := buildOrSkipDarwin(t, req, outDir)

	wantMachine, err := machoMachine(hostBinary)
	if err != nil {
		t.Fatalf("machoMachine(%q): %v", hostBinary, err)
	}
	if built.Machine != wantMachine {
		t.Errorf("Built.Machine = %q, want %q (derived from HostBinary's own header)", built.Machine, wantMachine)
	}

	f, err := macho.Open(built.Path)
	if err != nil {
		t.Fatalf("re-opening the built proxy: %v", err)
	}
	defer f.Close()
	if got := machoCpuName(f.Cpu); got != wantMachine {
		t.Errorf("the emitted library's own Cpu reports %q, want %q — Built.Machine must "+
			"describe what the file actually is, not what the request asked for", got, wantMachine)
	}
}

func TestBuildDarwinLeavesOnlyTheLibraryInOutDir(t *testing.T) {
	dir := t.TempDir()
	genuinePath := writeGenuineLibrary(t, dir)
	outDir := t.TempDir()
	req := Request{
		Platform:   PlatformDarwin,
		Mode:       ModeForward,
		Genuine:    genuinePath,
		HostBinary: selfExecutable(t),
		ProxyName:  "libproxy.dylib",
		ForwardTo:  "libreal.dylib",
		Marker:     "deadbeefcafef00d",
	}
	buildOrSkipDarwin(t, req, outDir)

	entries, err := os.ReadDir(outDir)
	if err != nil {
		t.Fatalf("reading outDir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != req.ProxyName {
		names := make([]string, len(entries))
		for i, e := range entries {
			names[i] = e.Name()
		}
		t.Fatalf("outDir contains %v, want exactly [%q] — the scratch copy of Genuine made for "+
			"retagging (and anything else -reexport_library touches) must land in a scratch "+
			"directory, never in outDir", names, req.ProxyName)
	}
}

// Measured before the fix (this task): -O2 -g0 alone still left this
// package's own local symbol names (rd_proxy_launch, rd_proxy_constructor)
// in the emitted dylib's symbol table — a proxy whose whole point is not
// shipping avoidable indicators, shipping its own generator's function
// names anyway.
func TestBuildDarwinStripsItsOwnSymbolNamesFromTheEmittedLibrary(t *testing.T) {
	dir := t.TempDir()
	genuinePath := writeGenuineLibrary(t, dir)
	outDir := t.TempDir()
	req := Request{
		Platform:   PlatformDarwin,
		Mode:       ModeForward,
		Genuine:    genuinePath,
		HostBinary: selfExecutable(t),
		ProxyName:  "libproxy.dylib",
		ForwardTo:  "libreal.dylib",
		Marker:     "deadbeefcafef00d",
		Payload:    "/Users/redacted/payload",
	}
	built := buildOrSkipDarwin(t, req, outDir)

	raw, err := os.ReadFile(built.Path)
	if err != nil {
		t.Fatalf("reading the emitted library: %v", err)
	}
	for _, needle := range []string{
		"rd_proxy_launch", "rd_proxy_constructor",
		"proxylib-build-", "proxylib-stub-", "stub_darwin.c",
	} {
		if bytes.Contains(raw, []byte(needle)) {
			t.Errorf("the emitted library contains %q — this generator's own scratch path, "+
				"source file name, or local symbol name leaked into an artefact built to ship to "+
				"a target", needle)
		}
	}
}

// Exercises verifyBuiltDarwin's own refusal directly, bypassing BuildDarwin
// entirely — a hand-built dylib with no -reexport_library at all, claiming
// ModeForward. Mirrors windows_test.go's
// TestBuildWindowsRefusesWhenTheEmittedLibraryForwardsNothing: the measured
// anti-goal is that a build can exit zero while forwarding nothing, and
// this proves the self-check refuses that by name rather than trusting
// clang's exit code.
func TestVerifyBuiltDarwinRefusesWhenModeForwardCarriesNoReexport(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "noreexport.c")
	if err := os.WriteFile(src, []byte("__attribute__((constructor)) static void ctor(void) {}\n"), 0o644); err != nil {
		t.Fatalf("writing noreexport.c: %v", err)
	}
	out := filepath.Join(dir, "noreexport.dylib")
	runClang(t, "-dynamiclib", "-o", out, src, "-install_name", "@rpath/noreexport.dylib")
	codesignPath := requireCodesignTool(t)
	if cout, err := exec.Command(codesignPath, "-s", "-", out).CombinedOutput(); err != nil {
		t.Fatalf("codesign -s -: %v\n%s", err, cout)
	}

	_, err := verifyBuiltDarwin(out, Request{Mode: ModeForward, ForwardTo: "whatever.dylib"})
	if err == nil {
		t.Fatal("expected a refusal: the library carries no LC_REEXPORT_DYLIB at all, the Mach-O " +
			"shape of the measured zero-forwarder failure")
	}
	if !strings.Contains(err.Error(), "LC_REEXPORT_DYLIB") {
		t.Errorf("error = %q, want it to name LC_REEXPORT_DYLIB", err.Error())
	}
}

// TestStubDarwinSourceFailsToCompileWithoutRequiredDefines mirrors
// windows_test.go's TestStubSourceFailsToCompileWithoutRequiredDefines: all
// three defines omitted at once, each named in the compiler's own error
// output.
func TestStubDarwinSourceFailsToCompileWithoutRequiredDefines(t *testing.T) {
	clangPath := requireClang(t)
	dir := t.TempDir()
	stubPath := filepath.Join(dir, "stub_darwin.c")
	if err := os.WriteFile(stubPath, stubDarwinSource, 0o644); err != nil {
		t.Fatalf("writing the embedded stub source: %v", err)
	}
	outPath := filepath.Join(dir, "shouldnotbuild.dylib")

	// Deliberately every -D compileDarwin always passes is omitted here.
	cmd := exec.Command(clangPath, "-dynamiclib", "-o", outPath, stubPath, "-install_name", "@rpath/shouldnotbuild.dylib")
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected a compile error with RD_PROXY_MARKER_SECTION/RD_PROXY_PAYLOAD "+
			"undefined, got exit 0 and:\n%s", out)
	}
	for _, want := range []string{"RD_PROXY_MARKER_SECTION", "RD_PROXY_PAYLOAD"} {
		if !bytes.Contains(out, []byte(want)) {
			t.Errorf("compile error output does not mention the missing define %s:\n%s", want, out)
		}
	}
}

// TestStubDarwinSourceFailsToCompileWithoutRD_PROXY_MARKER is IMPORTANT
// 3's own regression test, precise about the exact bug: csrc/stub_darwin.c
// used to carry a `#ifndef RD_PROXY_MARKER` fallback that let THIS EXACT
// compile succeed — with an empty marker baked in, byte-identical to a
// legitimately empty Request.Marker — while the file's own doc comment,
// nine lines above the fallback, claimed "deliberately no #ifndef
// fallback for either". The other two defines are supplied correctly
// here, so the only way this compile can still fail is if RD_PROXY_MARKER
// itself is genuinely required, isolating exactly the one define the
// bug was about rather than the broader "something is missing" signal
// TestStubDarwinSourceFailsToCompileWithoutRequiredDefines already gives.
func TestStubDarwinSourceFailsToCompileWithoutRDPROXYMARKER(t *testing.T) {
	clangPath := requireClang(t)
	dir := t.TempDir()
	stubPath := filepath.Join(dir, "stub_darwin.c")
	if err := os.WriteFile(stubPath, stubDarwinSource, 0o644); err != nil {
		t.Fatalf("writing the embedded stub source: %v", err)
	}
	outPath := filepath.Join(dir, "shouldnotbuild.dylib")

	cmd := exec.Command(clangPath, "-dynamiclib", "-o", outPath, stubPath,
		"-install_name", "@rpath/shouldnotbuild.dylib",
		"-DRD_PROXY_MARKER_SECTION=\".rdmark\"",
		"-DRD_PROXY_PAYLOAD=\"\"",
	)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected a compile error with only RD_PROXY_MARKER undefined, got exit 0 and:\n"+
			"%s — this is the exact shape of IMPORTANT 3's bug: an #ifndef fallback for just this "+
			"one define let this compile silently succeed with an empty marker, indistinguishable "+
			"from a legitimately empty Request.Marker", out)
	}
	if !bytes.Contains(out, []byte("RD_PROXY_MARKER")) {
		t.Errorf("compile error output does not mention RD_PROXY_MARKER:\n%s", out)
	}
}
