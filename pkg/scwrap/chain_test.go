package scwrap

// DOES THE CHAIN COMPOSE? Every package in this pipeline has unit tests, and
// none of them answers that question.
//
//	pkg/scgen      produces bytes
//	pkg/shellcode  seals them under environmental facts, and renders them as text
//	pkg/packer     binds them to a launcher's own bytes
//	pkg/scwrap     wraps them in something the target will load
//
// Each stage is verified in isolation. What was never verified is that a payload
// survives the whole pipeline and STILL RUNS at the end — and that is exactly
// where an off-by-one, a stray header or a compression round-trip bug would live
// without any single package's tests noticing.
//
// So these tests put a payload through the pipeline and then execute it, with
// the same two-part proof used elsewhere: an exit code nothing else would
// produce, and a file on disk. They are gated on RD_SCWRAP_EXEC=1 for the
// execution half; the pipeline half runs everywhere.

import (
	"bytes"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/packer"
	"internal/sync-mesh/pkg/scfit"
	"internal/sync-mesh/pkg/scgen"
	"internal/sync-mesh/pkg/shellcode"
)

// runWrapped wraps sc in a Mach-O executable and runs it, returning the exit
// code and the marker file's contents.
func runWrapped(t *testing.T, sc []byte, dir, marker string) (int, string) {
	t.Helper()
	res, err := Wrap(Spec{
		Kind: KindMachOExe, Platform: scfit.Platform{OS: "darwin", Arch: "arm64"},
		Shellcode: sc, OutPath: filepath.Join(dir, "wrapped"),
	})
	if err != nil {
		t.Fatalf("wrap: %v", err)
	}
	cmd := exec.Command(res.Path)
	_ = cmd.Run()
	code := cmd.ProcessState.ExitCode()
	b, readErr := os.ReadFile(marker)
	if readErr != nil {
		return code, ""
	}
	return code, strings.TrimSpace(string(b))
}

// scgen -> shellcode.Seal -> shellcode.Open -> container -> EXECUTE.
//
// Environmental keying is the stage most likely to corrupt a payload silently:
// it compresses nothing but it does prepend a header, authenticate a recipe and
// run the bytes through ChaCha20-Poly1305. If Open returns something subtly
// wrong, every unit test still passes — the bytes decrypt, they are just not
// executable any more. Running them is the only check that catches it.
func TestChainSealOpenAndExecute(t *testing.T) {
	skipUnlessDarwinARM64(t)
	dir := t.TempDir()
	marker := filepath.Join(dir, "marker.txt")

	sc, err := scgen.Generate(scgen.Spec{
		OS: "darwin", Arch: "arm64", Payload: scgen.PayloadExec,
		Command: "printf %s RD-CHAIN-SEAL > " + marker + "; exit 51",
	})
	if err != nil {
		t.Fatal(err)
	}

	facts := map[shellcode.FactKind]string{
		shellcode.FactHostname: "testhost",
		shellcode.FactUsername: "operator",
	}
	kinds := []shellcode.FactKind{shellcode.FactHostname, shellcode.FactUsername}

	sealed, err := shellcode.Seal(sc.Code, kinds, facts)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(sealed.Blob, sc.Code) {
		t.Fatal("the sealed blob is byte-identical to the plaintext; nothing was encrypted")
	}

	opened, err := shellcode.Open(sealed.Blob, facts)
	if err != nil {
		t.Fatalf("open with the right facts failed: %v", err)
	}
	if !bytes.Equal(opened, sc.Code) {
		t.Fatalf("the round-trip changed the payload: %d bytes out, %d in", len(opened), len(sc.Code))
	}

	// THE WRONG FACTS MUST FAIL. This is the whole claim of environmental
	// keying, and it is cheap to assert here where the plaintext is known.
	wrong := map[shellcode.FactKind]string{
		shellcode.FactHostname: "otherhost",
		shellcode.FactUsername: "operator",
	}
	if _, err := shellcode.Open(sealed.Blob, wrong); err == nil {
		t.Error("the blob opened with a WRONG hostname — the keying does nothing")
	}

	if os.Getenv("RD_SCWRAP_EXEC") != "1" {
		t.Skip("pipeline verified; set RD_SCWRAP_EXEC=1 to also execute the result")
	}
	code, got := runWrapped(t, opened, dir, marker)
	if code != 51 {
		t.Fatalf("exit code %d, want 51 — the payload did not survive seal/open", code)
	}
	if got != "RD-CHAIN-SEAL" {
		t.Errorf("marker holds %q", got)
	}
}

// scgen -> packer.Pack -> packer.Unpack -> container -> EXECUTE.
//
// The packer compresses, derives a key from the launcher's own bytes and pads
// both ends. That is four opportunities to hand back something almost right.
func TestChainPackUnpackAndExecute(t *testing.T) {
	skipUnlessDarwinARM64(t)
	dir := t.TempDir()
	marker := filepath.Join(dir, "marker.txt")

	sc, err := scgen.Generate(scgen.Spec{
		OS: "darwin", Arch: "arm64", Payload: scgen.PayloadExec,
		Command: "printf %s RD-CHAIN-PACK > " + marker + "; exit 53",
	})
	if err != nil {
		t.Fatal(err)
	}

	// A launcher stands in for a real one: the packer binds the key to these
	// bytes, so what matters is that they are the SAME bytes at unpack time.
	launcher := make([]byte, 4096)
	for i := range launcher {
		launcher[i] = byte(i*31 + 7)
	}

	packed, err := packer.Pack(launcher, sc.Code, 0)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(packed.Bytes, sc.Code) {
		t.Error("the plaintext payload is present verbatim in the packed output; " +
			"it was supposed to be encrypted")
	}

	unpacked, err := packer.Unpack(packed.Bytes, packed.Offset)
	if err != nil {
		t.Fatalf("unpack: %v", err)
	}
	if !bytes.Equal(unpacked, sc.Code) {
		t.Fatalf("the round-trip changed the payload: %d bytes out, %d in",
			len(unpacked), len(sc.Code))
	}

	// A TAMPERED LAUNCHER MUST BREAK IT. The key is derived from the launcher's
	// own bytes, which is the one property that distinguishes this from "a blob
	// with a password in it".
	tampered := append([]byte(nil), packed.Bytes...)
	tampered[10] ^= 0xFF // inside the launcher region, before the payload header
	if _, err := packer.Unpack(tampered, packed.Offset); err == nil {
		t.Error("unpacking succeeded after a byte of the LAUNCHER was changed — " +
			"the key is not actually bound to it")
	}

	if os.Getenv("RD_SCWRAP_EXEC") != "1" {
		t.Skip("pipeline verified; set RD_SCWRAP_EXEC=1 to also execute the result")
	}
	code, got := runWrapped(t, unpacked, dir, marker)
	if code != 53 {
		t.Fatalf("exit code %d, want 53 — the payload did not survive pack/unpack", code)
	}
	if got != "RD-CHAIN-PACK" {
		t.Errorf("marker holds %q", got)
	}
}

// BOTH STAGES AT ONCE, in the order an operator would use them: generate, seal
// to the target's facts, pack into the launcher that will carry it, then unwind.
// Two independent transformations compose or they do not, and nothing else in
// this tree asks.
func TestChainSealThenPackThenExecute(t *testing.T) {
	skipUnlessDarwinARM64(t)
	dir := t.TempDir()
	marker := filepath.Join(dir, "marker.txt")

	sc, err := scgen.Generate(scgen.Spec{
		OS: "darwin", Arch: "arm64", Payload: scgen.PayloadExec,
		Command: "printf %s RD-CHAIN-BOTH > " + marker + "; exit 57",
	})
	if err != nil {
		t.Fatal(err)
	}
	facts := map[shellcode.FactKind]string{shellcode.FactHostname: "testhost"}
	sealed, err := shellcode.Seal(sc.Code, []shellcode.FactKind{shellcode.FactHostname}, facts)
	if err != nil {
		t.Fatal(err)
	}
	launcher := bytes.Repeat([]byte{0xA5}, 2048)
	packed, err := packer.Pack(launcher, sealed.Blob, 0)
	if err != nil {
		t.Fatal(err)
	}
	unpacked, err := packer.Unpack(packed.Bytes, packed.Offset)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := shellcode.Open(unpacked, facts)
	if err != nil {
		t.Fatalf("open after pack/unpack: %v", err)
	}
	if !bytes.Equal(opened, sc.Code) {
		t.Fatalf("two transformations did not compose: %d bytes out, %d in",
			len(opened), len(sc.Code))
	}

	if os.Getenv("RD_SCWRAP_EXEC") != "1" {
		t.Skip("pipeline verified; set RD_SCWRAP_EXEC=1 to also execute the result")
	}
	code, got := runWrapped(t, opened, dir, marker)
	if code != 57 {
		t.Fatalf("exit code %d, want 57", code)
	}
	if got != "RD-CHAIN-BOTH" {
		t.Errorf("marker holds %q", got)
	}
}

// The RENDERED forms must parse back to the same bytes. An operator who copies
// a C array out of the UI and pastes it into a project is relying on this, and a
// rendering bug would only show up as a payload that crashes.
func TestRenderedFormsParseBackToTheSameBytes(t *testing.T) {
	sc, err := scgen.Generate(scgen.Spec{OS: "darwin", Arch: "arm64", Command: "id"})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []shellcode.Format{shellcode.FormatC, shellcode.FormatHex,
		shellcode.FormatPython, shellcode.FormatCSharp, shellcode.FormatPowerShell} {
		text, err := shellcode.Render(sc.Code, f, "buf")
		if err != nil {
			t.Errorf("%s: %v", f, err)
			continue
		}
		got := parseRenderedBytes(text)
		if !bytes.Equal(got, sc.Code) {
			t.Errorf("%s: parsed %d bytes back out of %d rendered — the rendering and the "+
				"payload disagree", f, len(got), len(sc.Code))
			if len(got) > 0 && len(sc.Code) > 0 {
				for i := 0; i < len(got) && i < len(sc.Code); i++ {
					if got[i] != sc.Code[i] {
						t.Errorf("%s: first difference at %d: %02x vs %02x", f, i, got[i], sc.Code[i])
						break
					}
				}
			}
		}
	}
}

// parseRenderedBytes reads the byte values back out of a rendered form.
//
// A FIRST VERSION OF THIS WAS WRONG, and wrong in an instructive way: it scanned
// for any two hex-looking characters, so it read "ed" out of "unsign\ed" and
// "66" out of "buf[66]" and reported the RENDERER as broken. The renderer was
// fine. A parser that is more permissive than the format it parses will blame
// the wrong component every time.
//
// So this requires the prefix the format actually uses — 0x or \x — and falls
// back to "the whole thing is one hex run" only for the bare hex format.
func parseRenderedBytes(s string) []byte {
	m := prefixedHexRe.FindAllStringSubmatch(s, -1)
	if len(m) > 0 {
		out := make([]byte, 0, len(m))
		for _, g := range m {
			v, err := strconv.ParseUint(g[1], 16, 8)
			if err != nil {
				return nil
			}
			out = append(out, byte(v))
		}
		return out
	}
	// The bare hex format: one unbroken run of hex digits.
	run := bareHexRe.FindString(s)
	if run == "" || len(run)%2 != 0 {
		return nil
	}
	out, err := hex.DecodeString(run)
	if err != nil {
		return nil
	}
	return out
}

var (
	prefixedHexRe = regexp.MustCompile(`(?:0x|\\x)([0-9a-fA-F]{2})`)
	bareHexRe     = regexp.MustCompile(`[0-9a-fA-F]{8,}`)
)
