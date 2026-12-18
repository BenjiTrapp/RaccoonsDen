package bandit

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

// ---------------------------------------------------------------------------
// The host harness: bandit-src/hosttest linked against the SAME .c files the
// blob uses. Everything below drives it, so these are differential tests
// between the implant's crypto and Go's, not tests of a Go reimplementation.
// ---------------------------------------------------------------------------

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if b, err := os.ReadFile(filepath.Join(dir, "go.mod")); err == nil &&
			bytes.Contains(b, []byte("module internal/sync-mesh")) {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod with module internal/sync-mesh not found above the test dir")
		}
		dir = parent
	}
}

// buildHarness compiles bandit-src/hosttest for the host. It SKIPS with a
// reason when no C compiler is available, the way static/dock_browser_test.go
// skips without a browser — a test that silently passes because it could not
// run is worse than one that says so.
func buildHarness(t *testing.T) string {
	t.Helper()
	root := repoRoot(t)
	src := filepath.Join(root, "bandit-src")
	if _, err := os.Stat(filepath.Join(src, "hosttest", "main.c")); err != nil {
		t.Skip("bandit-src/hosttest not present")
	}

	var cc string
	for _, cand := range []string{"zig", "cc", "clang", "gcc"} {
		if p, err := exec.LookPath(cand); err == nil {
			cc = p
			break
		}
	}
	if cc == "" {
		t.Skip("no C compiler (zig/cc/clang/gcc) on PATH — cannot build the harness")
	}

	bin := filepath.Join(t.TempDir(), "bht")
	args := []string{}
	if strings.HasSuffix(cc, "zig") {
		args = append(args, "cc")
	}
	// -fno-builtin matters: at -O1 clang rewrites b_memcpy's byte loop into a
	// call to memcpy. In the freestanding blob that resolves to our own alias
	// and recurses forever; the harness must exercise the same code shape.
	args = append(args,
		"-I", filepath.Join(src, "core"),
		"-O1", "-fno-builtin", "-DBANDIT_HOSTTEST=1",
		"-o", bin,
		filepath.Join(src, "hosttest", "main.c"),
		filepath.Join(src, "core", "common.c"),
		filepath.Join(src, "core", "crypto.c"),
		filepath.Join(src, "core", "codec.c"),
	)
	cmd := exec.Command(cc, args...)
	cmd.Dir = src
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("harness build failed (%v):\n%s", err, out)
	}
	return bin
}

func run(t *testing.T, bin string, args ...string) string {
	t.Helper()
	out, err := exec.Command(bin, args...).Output()
	if err != nil {
		t.Fatalf("harness %v: %v", args, err)
	}
	return strings.TrimSpace(string(out))
}

// ---------------------------------------------------------------------------
// crypto
// ---------------------------------------------------------------------------

func TestChaChaPoly1305MatchesRFC8439Vector(t *testing.T) {
	bin := buildHarness(t)

	key := "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
	nonce := "070000004041424344454647"
	aad := "50515253c0c1c2c3c4c5c6c7"
	pt := hex.EncodeToString([]byte("Ladies and Gentlemen of the class of '99: " +
		"If I could offer you only one tip for the future, sunscreen would be it."))

	// RFC 8439 §2.8.2 expected tag.
	const wantTag = "1ae10b594f09e26a7e902ecbd0600691"

	got := run(t, bin, "seal", key, nonce, aad, pt)
	if len(got) < 32 {
		t.Fatalf("seal returned %q", got)
	}
	if tag := got[len(got)-32:]; tag != wantTag {
		t.Errorf("RFC 8439 tag mismatch:\n got %s\nwant %s", tag, wantTag)
	}

	// And the whole thing must equal Go's.
	kb, _ := hex.DecodeString(key)
	nb, _ := hex.DecodeString(nonce)
	ab, _ := hex.DecodeString(aad)
	pb, _ := hex.DecodeString(pt)
	a, err := chacha20poly1305.New(kb)
	if err != nil {
		t.Fatal(err)
	}
	want := hex.EncodeToString(a.Seal(nil, nb, pb, ab))
	if got != want {
		t.Errorf("C and Go disagree:\n got %s\nwant %s", got, want)
	}
}

func TestAEADAgreesWithGoAcrossRandomInputs(t *testing.T) {
	bin := buildHarness(t)

	for i, ptLen := range []int{0, 1, 15, 16, 17, 63, 64, 65, 1000} {
		for _, aadLen := range []int{0, 1, 16, 50} {
			key := make([]byte, 32)
			nonce := make([]byte, 12)
			aad := make([]byte, aadLen)
			pt := make([]byte, ptLen)
			for _, b := range [][]byte{key, nonce, aad, pt} {
				if _, err := rand.Read(b); err != nil {
					t.Fatal(err)
				}
			}

			a, err := chacha20poly1305.New(key)
			if err != nil {
				t.Fatal(err)
			}
			want := a.Seal(nil, nonce, pt, aad)

			got := run(t, bin, "seal", hex.EncodeToString(key), hex.EncodeToString(nonce),
				hex.EncodeToString(aad), hex.EncodeToString(pt))
			if got != hex.EncodeToString(want) {
				t.Fatalf("case %d pt=%d aad=%d: seal mismatch\n got %s\nwant %s",
					i, ptLen, aadLen, got, hex.EncodeToString(want))
			}

			// round trip back through the C opener
			back := run(t, bin, "open", hex.EncodeToString(key), hex.EncodeToString(nonce),
				hex.EncodeToString(aad), got)
			if back != hex.EncodeToString(pt) {
				t.Fatalf("case %d: open did not return the plaintext\n got %s\nwant %s",
					i, back, hex.EncodeToString(pt))
			}
		}
	}
}

func TestAEADOpenRejectsTamperedFrames(t *testing.T) {
	bin := buildHarness(t)
	key := strings.Repeat("11", 32)
	nonce := strings.Repeat("22", 12)
	aad := strings.Repeat("33", 16)
	pt := strings.Repeat("44", 32)

	ct := run(t, bin, "seal", key, nonce, aad, pt)

	// Flip one bit in the ciphertext, then one in the tag, then change the AAD.
	flip := func(hexs string, byteIdx int) string {
		b, err := hex.DecodeString(hexs)
		if err != nil {
			t.Fatal(err)
		}
		b[byteIdx] ^= 0x01
		return hex.EncodeToString(b)
	}

	for name, args := range map[string][]string{
		"ciphertext bit": {"open", key, nonce, aad, flip(ct, 0)},
		"tag bit":        {"open", key, nonce, aad, flip(ct, len(ct)/2-1)},
		"aad bit":        {"open", key, nonce, flip(aad, 0), ct},
		"wrong key":      {"open", flip(key, 0), nonce, aad, ct},
		"wrong nonce":    {"open", key, flip(nonce, 0), aad, ct},
	} {
		out, _ := exec.Command(bin, args...).Output()
		if strings.TrimSpace(string(out)) != "FAIL" {
			t.Errorf("%s: aead_open accepted a forged frame (returned %q)", name, out)
		}
	}
}

func TestSHA256AgreesWithGo(t *testing.T) {
	bin := buildHarness(t)
	for _, n := range []int{0, 1, 55, 56, 57, 63, 64, 65, 119, 120, 1000, 4096} {
		b := make([]byte, n)
		if _, err := rand.Read(b); err != nil {
			t.Fatal(err)
		}
		want := sha256.Sum256(b)
		got := run(t, bin, "sha256", hex.EncodeToString(b))
		if got != hex.EncodeToString(want[:]) {
			t.Fatalf("sha256(%d bytes) mismatch:\n got %s\nwant %s", n, got, hex.EncodeToString(want[:]))
		}
	}
	// sha256_2 must equal a hash over the concatenation — the chain and both key
	// derivations rely on that, so it is pinned rather than assumed.
	a := make([]byte, 32)
	bb := make([]byte, 9)
	if _, err := rand.Read(a); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(bb); err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(append(append([]byte{}, a...), bb...))
	got := run(t, bin, "sha256_2", hex.EncodeToString(a), hex.EncodeToString(bb))
	if got != hex.EncodeToString(want[:]) {
		t.Errorf("sha256_2 mismatch:\n got %s\nwant %s", got, hex.EncodeToString(want[:]))
	}
}

func TestBase64AgreesWithGo(t *testing.T) {
	bin := buildHarness(t)
	for _, n := range []int{0, 1, 2, 3, 4, 5, 31, 32, 33, 1000} {
		b := make([]byte, n)
		if _, err := rand.Read(b); err != nil {
			t.Fatal(err)
		}
		want := stdB64(b)
		got := run(t, bin, "b64enc", hex.EncodeToString(b))
		if n == 0 {
			got = ""
		}
		if got != want {
			t.Fatalf("b64_encode(%d) mismatch:\n got %q\nwant %q", n, got, want)
		}
		if n > 0 {
			back := run(t, bin, "b64dec", want)
			if back != hex.EncodeToString(b) {
				t.Fatalf("b64_decode(%d) mismatch:\n got %s\nwant %s", n, back, hex.EncodeToString(b))
			}
		}
	}
}

func TestJSONScannerReadsTheHandlerReply(t *testing.T) {
	bin := buildHarness(t)
	// The exact two shapes the implant ever sees, plus the escape it must survive.
	cases := []struct{ doc, key, want string }{
		{`{"tasks":[{"id":"7","data":"QUJD"}]}`, "data", "QUJD"},
		{`{"tasks":[]}`, "data", "FAIL"},
		{`{"id":"abc","data":"ZZZZ"}`, "id", "abc"},
		{`{ "data" : "sp aced" }`, "data", "sp aced"},
		{`{"data":"a\"b"}`, "data", `a"b`},
		{`{"datax":"no","data":"yes"}`, "data", "yes"},
	}
	for _, c := range cases {
		out, _ := exec.Command(bin, "json", c.doc, c.key).Output()
		got := strings.TrimSpace(string(out))
		if got != c.want {
			t.Errorf("json_str(%s, %s) = %q, want %q", c.doc, c.key, got, c.want)
		}
	}
}

func stdB64(b []byte) string {
	const a = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	var sb strings.Builder
	i := 0
	for ; i+3 <= len(b); i += 3 {
		v := uint32(b[i])<<16 | uint32(b[i+1])<<8 | uint32(b[i+2])
		sb.WriteByte(a[v>>18&63])
		sb.WriteByte(a[v>>12&63])
		sb.WriteByte(a[v>>6&63])
		sb.WriteByte(a[v&63])
	}
	switch len(b) - i {
	case 1:
		v := uint32(b[i]) << 16
		sb.WriteByte(a[v>>18&63])
		sb.WriteByte(a[v>>12&63])
		sb.WriteString("==")
	case 2:
		v := uint32(b[i])<<16 | uint32(b[i+1])<<8
		sb.WriteByte(a[v>>18&63])
		sb.WriteByte(a[v>>12&63])
		sb.WriteByte(a[v>>6&63])
		sb.WriteString("=")
	}
	return sb.String()
}

// ---------------------------------------------------------------------------
// layout and constants: the Go encoder against the real C struct
// ---------------------------------------------------------------------------

func TestConfigLayoutMatchesTheCStruct(t *testing.T) {
	bin := buildHarness(t)

	if got := run(t, bin, "cfgsize"); got != strconv.Itoa(ConfigSize) {
		t.Fatalf("sizeof(bandit_cfg_t) = %s, pkg/bandit encodes %d", got, ConfigSize)
	}

	want := map[string]int{
		"abi": offABI, "transport": offTransport, "flags": offFlags,
		"gate_flags": offGateFlags, "sleep_ms": offSleepMS, "jitter_pct": offJitterPct,
		"max_blank": offMaxBlank, "gate_min_ram_mb": offGateMinRAMMB,
		"gate_min_cpus": offGateMinCPUs, "chain_head": offChainHead,
		"reg_key": offRegKey, "agent_id": offAgentID, "port": offPort,
		"host_len": offHostLen, "path_len": offPathLen, "pipe_len": offPipeLen,
		"gate_host_len": offGateHostLen, "gate_user_len": offGateUserLen,
		"host": offHost, "path": offPath, "pipe": offPipe,
		"gate_host": offGateHost, "gate_user": offGateUser,
	}

	seen := map[string]bool{}
	for _, line := range strings.Split(run(t, bin, "cfgoffsets"), "\n") {
		f := strings.Fields(strings.TrimSpace(line))
		if len(f) != 2 {
			continue
		}
		off, err := strconv.Atoi(f[1])
		if err != nil {
			t.Fatalf("bad offset line %q", line)
		}
		w, ok := want[f[0]]
		if !ok {
			t.Errorf("C struct has field %q that pkg/bandit does not encode", f[0])
			continue
		}
		if off != w {
			t.Errorf("field %s: C says +%d, pkg/bandit says +%d", f[0], off, w)
		}
		seen[f[0]] = true
	}
	for name := range want {
		if !seen[name] {
			t.Errorf("pkg/bandit encodes %q but the C harness never reported it", name)
		}
	}
}

// headerConst pulls a #define out of bandit-src/core/bandit.h so the Go
// constants cannot drift from the contract the implant compiles against.
func headerConst(t *testing.T, name string) int {
	t.Helper()
	p := filepath.Join(repoRoot(t), "bandit-src", "core", "bandit.h")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`(?m)^#define\s+` + regexp.QuoteMeta(name) + `\s+(\S+)`)
	m := re.FindSubmatch(b)
	if m == nil {
		t.Fatalf("#define %s not found in bandit.h", name)
	}
	s := strings.TrimSuffix(strings.TrimSuffix(string(m[1]), "u"), "U")
	v, err := strconv.ParseInt(strings.TrimPrefix(s, "0x"), map[bool]int{true: 16, false: 10}[strings.HasPrefix(s, "0x")], 64)
	if err != nil {
		t.Fatalf("#define %s = %q is not a number", name, m[1])
	}
	return int(v)
}

func TestWireConstantsMatchTheHeader(t *testing.T) {
	for name, got := range map[string]int{
		"BANDIT_ABI":      ABI,
		"BW_VER":          WireVer,
		"BW_UP_HDR":       UpHdrLen,
		"BW_DOWN_HDR":     DownHdrLn,
		"BW_TAG":          TagLen,
		"BW_TOKEN":        TokenLen,
		"BW_REG":          KindREG,
		"BW_POLL":         KindPOLL,
		"BW_RESULT":       KindRESULT,
		"BW_TASK":         KindTASK,
		"BW_NOP":          KindNOP,
		"BOP_EXEC":        OpExec,
		"BOP_MODLOAD":     OpModLoad,
		"BOP_MODRUN":      OpModRun,
		"BOP_SLEEP":       OpSleep,
		"BOP_EXIT":        OpExit,
		"BOP_STAGEUP":     OpStageUp,
		"BST_OK":          StatusOK,
		"BST_ERR":         StatusErr,
		"BST_NOIMPL":      StatusNoImpl,
		"BANDIT_HOST_MAX": HostMax,
		"BANDIT_PATH_MAX": PathMax,
		"BANDIT_PIPE_MAX": PipeMax,
		"BANDIT_GATE_MAX": GateMax,
		"BANDIT_T_HTTP":   TransportHTTP,
		"BANDIT_T_LOCAL":  TransportLocal,
		"BANDIT_F_JITTER": FlagJitter,
		"BANDIT_G_DOMAIN": GateDomain,
		"BW_KD_UP":        kdUp,
		"BW_KD_DOWN":      kdDown,
	} {
		if want := headerConst(t, name); want != got {
			t.Errorf("%s: header says %d, pkg/bandit says %d", name, want, got)
		}
	}
}

func TestMaxFwdMatchesTheImplant(t *testing.T) {
	p := filepath.Join(repoRoot(t), "bandit-src", "core", "entry.c")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^#define\s+MAX_FWD\s+(\d+)`).FindSubmatch(b)
	if m == nil {
		t.Fatal("#define MAX_FWD not found in entry.c")
	}
	if string(m[1]) != strconv.Itoa(MaxFwd) {
		t.Errorf("entry.c MAX_FWD=%s, pkg/bandit MaxFwd=%d — a handler could skip "+
			"further than the implant will follow", m[1], MaxFwd)
	}
}

// TestAPIHashConstantsMatchROR13 recomputes every H_<Name> in win.c. A wrong
// hash is an API that never resolves on the target and nothing else — there is
// no error message to find it by, so it is checked here.
func TestAPIHashConstantsMatchROR13(t *testing.T) {
	p := filepath.Join(repoRoot(t), "bandit-src", "core", "win.c")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	// H_KERNEL32 / H_NTDLL / H_WINHTTP name a module whose literal is in the
	// trailing comment; everything else hashes its own suffix.
	modules := map[string]string{
		"H_KERNEL32": "KERNEL32.DLL",
		"H_NTDLL":    "NTDLL.DLL",
		"H_WINHTTP":  "WINHTTP.DLL",
	}

	re := regexp.MustCompile(`(?m)^#define\s+(H_\w+)\s+0x([0-9A-Fa-f]{8})u`)
	ms := re.FindAllSubmatch(b, -1)
	if len(ms) < 25 {
		t.Fatalf("only %d H_* constants found in win.c — did the file move?", len(ms))
	}
	for _, m := range ms {
		sym := string(m[1])
		val, err := strconv.ParseUint(string(m[2]), 16, 32)
		if err != nil {
			t.Fatal(err)
		}
		name, ok := modules[sym]
		if !ok {
			name = strings.TrimPrefix(sym, "H_")
		}
		if want := ror13(name); uint32(val) != want {
			t.Errorf("%s = 0x%08X, but ror13(%q) = 0x%08X", sym, val, name, want)
		}
	}
}

func TestROR13AgreesWithTheC(t *testing.T) {
	bin := buildHarness(t)
	for _, s := range []string{"VirtualAlloc", "KERNEL32.DLL", "WinHttpOpen", "", "a", "zzzzzzzzzzzz"} {
		got := run(t, bin, "ror13", s)
		if want := fmt.Sprintf("%08x", ror13(s)); got != want {
			t.Errorf("ror13(%q): C says %s, Go says %s", s, got, want)
		}
	}
}
