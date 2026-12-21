package command

// Conformance vectors for the thin-tier command replies.
//
// WHY THEY EXIST. A second implementation of this agent core, in Rust
// (`core-rs/`), has to answer the same command names with the same replies, or
// an operator driving a Rust peer from the console sees a different shape for
// every command and cannot tell a port bug from a real result. Six other
// cross-language contracts in this repository are settled the same way — the Go
// side emits a file, and BOTH implementations are checked against the FILE,
// never against each other (`pkg/corecfg/testdata/vectors.json`,
// `pkg/command/testdata/refusal-vectors.json`,
// `pkg/protocol/testdata/signed-vectors.json`,
// `pkg/stealth/testdata/knock-vectors.json`,
// `pkg/protocol/testdata/fs-vectors.json`, and
// `core-rs/testdata/keyderiv-vectors.json`).
//
// HOW A HOST-SPECIFIC REPLY IS PINNED. Most of these replies embed a path, a
// size or a modification time, so the literal text cannot be a vector. Rather
// than weaken the contract to a prefix check, the emitter substitutes the values
// it chose back out of the reply and commits the result as a TEMPLATE:
//
//	"Created directory: <DIR>/made"   instead of   "Created directory: /tmp/x/made"
//
// The Rust side substitutes the same way and compares the whole string. That
// pins the wording, the punctuation, the column layout and the field order —
// everything except the values a host decides.
//
// Regenerate with: go test ./pkg/command/ -run TestThinVectorsFileIsCurrent -update

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
)

// The package already registers -update in refusalvectors_test.go, and
// registering it twice panics at init. One -update that regenerates EVERY
// vectors file in the package is also the behaviour worth having: a change to a
// reply shape should not leave one file fresh and another stale.
var updateThinVectors = &updateRefusalVectors

const thinVectorsPath = "testdata/thin-vectors.json"

// The placeholders the emitter substitutes out. They are deliberately ugly so a
// literal occurrence in a real reply could not be mistaken for one.
const (
	phDir   = "<DIR>"
	phMTime = "<MTIME>"
	// The permission bits of a symlink are host-defined (Linux reports
	// 0777, macOS 0755), so the symlink row's mode is substituted out. Its
	// L type letter still has to match: a port that renders the target's
	// permissions or treats the symlink as a regular file will not produce
	// this placeholder.
	phLinkMode = "<LINKMODE>"
)

type thinVectorFile struct {
	Note     string            `json:"note"`
	Pinned   map[string]string `json:"pinned_per_command"`
	NotPin   map[string]string `json:"not_pinned_per_command"`
	Vectors  []thinVector      `json:"vectors"`
	Commands []string          `json:"commands"`
	// ModeStrings is the MODE column on its own, over every type-and-bit
	// combination a unix `st_mode` can hold — not only the ones a scratch
	// directory can be made to contain.
	ModeStrings []modeStringVector `json:"mode_strings"`
}

// modeStringVector is one `st_mode` and the column Go renders for it.
//
// WHY THE RAW NUMBER AND NOT A FIXTURE. `ls`'s rows can only cover the entries
// a test can create in a temp directory: no block device, no socket, and no
// combination of a device with setuid. The type letters are exactly where the
// port was wrong, so the contract has to reach the shapes a fixture cannot —
// and the only way to do that is to pin the FUNCTION over the NUMBER.
//
// The mode is written as a Go/C octal literal string (`"0120777"`) rather than
// a JSON number, because a reader of this file is thinking in `st_mode` and a
// decimal 41471 tells them nothing.
type modeStringVector struct {
	Mode string `json:"st_mode"`
	Want string `json:"go_renders"`
	Why  string `json:"why,omitempty"`
}

// buildModeStringVectors renders Go's own FileMode.String() for every type
// and every combination of the three extra bits, over three permission
// patterns.
//
// THE MAPPING IS GO'S, taken from os/stat_unix.go's fillFileStatFromSys rather
// than invented here: that is the function whose output `ls` prints, and a
// table built from the kernel's own meaning of the bits would be a different
// claim.
func buildModeStringVectors() []modeStringVector {
	types := []struct {
		ifmt uint32
		name string
	}{
		{0o100000, "regular file"},
		{0o040000, "directory"},
		{0o120000, "symlink"},
		{0o010000, "fifo"},
		{0o140000, "socket"},
		{0o060000, "block device"},
		{0o020000, "character device"},
	}
	extras := []struct {
		bits uint32
		name string
	}{
		{0, "no extra bits"},
		{0o4000, "setuid"},
		{0o2000, "setgid"},
		{0o1000, "sticky"},
		{0o6000, "setuid+setgid"},
		{0o5000, "setuid+sticky"},
		{0o3000, "setgid+sticky"},
		{0o7000, "setuid+setgid+sticky"},
	}
	perms := []uint32{0o000, 0o644, 0o755, 0o777}

	var out []modeStringVector
	for _, ty := range types {
		for _, ex := range extras {
			for _, pm := range perms {
				st := ty.ifmt | ex.bits | pm
				out = append(out, modeStringVector{
					Mode: fmt.Sprintf("0%o", st),
					Want: goModeFromStatMode(st).String(),
					Why:  ty.name + ", " + ex.name,
				})
			}
		}
	}
	return out
}

// goModeFromStatMode is os/stat_unix.go's fillFileStatFromSys, kept to the
// mode bits.
func goModeFromStatMode(st uint32) os.FileMode {
	mode := os.FileMode(st & 0o777)
	switch st & 0o170000 {
	case 0o060000: // S_IFBLK
		mode |= os.ModeDevice
	case 0o020000: // S_IFCHR
		mode |= os.ModeDevice | os.ModeCharDevice
	case 0o040000: // S_IFDIR
		mode |= os.ModeDir
	case 0o010000: // S_IFIFO
		mode |= os.ModeNamedPipe
	case 0o120000: // S_IFLNK
		mode |= os.ModeSymlink
	case 0o100000: // S_IFREG
	case 0o140000: // S_IFSOCK
		mode |= os.ModeSocket
	}
	if st&0o2000 != 0 {
		mode |= os.ModeSetgid
	}
	if st&0o4000 != 0 {
		mode |= os.ModeSetuid
	}
	if st&0o1000 != 0 {
		mode |= os.ModeSticky
	}
	return mode
}

type thinVector struct {
	Command string `json:"command"`
	// Args as given, with phDir standing for the scratch directory.
	Args string `json:"args"`
	// Reply is the full reply text with host-specific values substituted out.
	Reply string `json:"reply"`
	// ErrText is non-empty when the handler returned an error; Reply is then "".
	ErrText string `json:"err_text"`
	Why     string `json:"why"`
}

// thinExec is the handler shape every command in this tier implements.
type thinExec interface {
	Execute(context.Context, string) (string, error)
}

// scrub replaces the values this emitter chose with their placeholders, so the
// committed reply is a template rather than one host's output.
//
// BOTH SPELLINGS OF THE DIRECTORY, which is the whole point of the second
// replacement. A reply from `lsjson` is JSON, so a Windows path appears in it
// with its separators DOUBLED (`C:\\Users\\…`), and replacing the raw
// `C:\Users\…` matched nothing — a `-update` run on Windows would have
// committed an absolute host path into a file read by every implementation.
// Nothing caught it because this emitter has only ever been run on darwin and
// linux, where the two spellings are the same string.
//
// The escaped spelling is taken from `json.Marshal` rather than written out, so
// it is the encoder's own answer and cannot drift from it.
func scrubHostValues(s, dir string) string {
	s = strings.ReplaceAll(s, dir, phDir)
	if enc, err := json.Marshal(dir); err == nil {
		// Marshal returns the value WITH its quotes; the spelling inside them
		// is what appears mid-string in a JSON reply.
		if inner := string(enc[1 : len(enc)-1]); inner != dir {
			s = strings.ReplaceAll(s, inner, phDir)
		}
	}
	// A symlink's own permission bits are host-defined (and meaningless to the
	// kernel); the type letter and every other entry's mode are still pinned.
	if md, err := os.Lstat(filepath.Join(dir, "link")); err == nil {
		s = strings.ReplaceAll(s, md.Mode().String(), phLinkMode)
	}
	// lsjson's "modified" is a wall-clock minute; nothing can pin it.
	//
	// The scan ADVANCES past each match. An earlier version restarted from the
	// beginning of the string, found the same key again — now followed by the
	// placeholder — and replaced the placeholder with itself forever. The test
	// hung for ten minutes and the panic named the test, not the helper.
	const key = `"modified":"`
	var b strings.Builder
	for {
		i := strings.Index(s, key)
		if i < 0 {
			b.WriteString(s)
			return b.String()
		}
		rest := s[i+len(key):]
		j := strings.Index(rest, `"`)
		if j < 0 {
			b.WriteString(s)
			return b.String()
		}
		b.WriteString(s[:i+len(key)])
		b.WriteString(phMTime)
		s = rest[j:]
	}
}

// thinScratchExtras adds the entries whose MODE COLUMN is not `d` or `-`.
//
// WHY THEY ARE HERE NOW. The fixture was one regular file and one directory,
// so every mode string the contract carried began with `d` or `-` — and a port
// that rendered ONLY those two type letters reproduced every vector byte for
// byte while being wrong about everything else. MEASURED LIVE on mesh A
// 2026-12-08, fld-a-rust against fld-a-r1, same command, same session:
//
//	/etc/mtab   go Lrwxrwxrwx     rust -rwxrwxrwx
//	/tmp        go dtrwxrwxrwx    rust drwxrwxrwx
//
// A symlink read as a regular file and a world-writable STICKY directory read
// as a plain world-writable one. The second is the one that costs something:
// `/tmp` without the sticky bit is a finding an operator would act on.
//
// `FileMode.String()` renders every type bit it has, in the order of
// `io/fs`'s own "dalTLDpSugct?" table, before the nine permission characters —
// so the column is not even always ten characters wide. These four entries
// cover the letters a unix host can actually produce here without privilege:
// L (symlink), t (sticky), u (setuid), g (setgid). Device, socket and
// named-pipe letters need a node this emitter will not create in a temp dir;
// a fifo is the one exception and it is included, because mkfifo needs nothing.
//
// SET WITH CHMOD AFTER CREATION, for the reason the loop below already
// states: the mode passed to Mkdir and OpenFile is masked by the process
// umask and Chmod is not.
func thinScratchExtras(t *testing.T, dir string) {
	t.Helper()
	// A SYMLINK, whose own mode is always 0777 on Linux and macOS and whose
	// type letter is L. Its TARGET does not exist on purpose: Go's ReadDir
	// gives lstat data, so a port that followed the link would fail to stat
	// and fall back to the type-only mode instead of rendering L.
	if err := os.Symlink("a.txt", filepath.Join(dir, "link")); err != nil {
		t.Fatalf("making the scratch symlink: %v", err)
	}
	if err := os.Mkdir(filepath.Join(dir, "stickydir"), 0o755); err != nil {
		t.Fatalf("making the sticky scratch dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "setuid.bin"), []byte("x"), 0o644); err != nil {
		t.Fatalf("writing the setuid scratch file: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "setgid.bin"), []byte("x"), 0o644); err != nil {
		t.Fatalf("writing the setgid scratch file: %v", err)
	}
	if err := makeThinFifo(filepath.Join(dir, "fifo"), 0o644); err != nil {
		t.Fatalf("making the scratch fifo: %v", err)
	}
	for path, mode := range map[string]os.FileMode{
		filepath.Join(dir, "stickydir"):  0o755 | os.ModeSticky,
		filepath.Join(dir, "setuid.bin"): 0o755 | os.ModeSetuid,
		filepath.Join(dir, "setgid.bin"): 0o755 | os.ModeSetgid,
		filepath.Join(dir, "fifo"):       0o644,
	} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatalf("fixing the mode of %s: %v", path, err)
		}
	}
}

func buildThinVectors(t *testing.T) thinVectorFile {
	t.Helper()

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatalf("writing the scratch file: %v", err)
	}
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatalf("making the scratch dir: %v", err)
	}
	thinScratchExtras(t, dir)
	// THE MODE IS SET AFTER CREATION, because the mode passed to Create and
	// Mkdir is MASKED BY THE PROCESS UMASK and Chmod is not. Measured: under
	// `umask 077` this emitter produced `-rw-------` and `drwx------`, so
	// TestThinVectorsFileIsCurrent failed on an unchanged tree — the committed
	// contract depended on whose shell wrote it.
	//
	// So the mode column is PINNED NOW, deliberately, instead of being declared
	// unpinned while being compared byte for byte. The not_pinned notes below
	// used to say the opposite of what this file did.
	for path, mode := range map[string]os.FileMode{
		filepath.Join(dir, "a.txt"): 0o644,
		filepath.Join(dir, "sub"):   0o755,
	} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatalf("fixing the mode of %s: %v", path, err)
		}
	}
	ctx := context.Background()

	cases := []struct {
		h    thinExec
		name string
		args string
		why  string
	}{
		{NewLsCommand(), "ls", dir,
			"a fixed three-column header then one line per entry; a directory shows size \"-\" and a " +
				"trailing slash. THE MODE COLUMN'S TYPE LETTER IS THE POINT OF THE EXTRA ENTRIES: " +
				"FileMode.String() renders every type bit it has from io/fs's \"dalTLDpSugct?\" " +
				"table BEFORE the nine permission characters, so a symlink is L, a sticky " +
				"directory dt, a setuid file u, a setgid file g and a fifo p — and the column is " +
				"then not always ten characters wide. A port that rendered only `d` and `-` " +
				"reproduced the old two-entry fixture byte for byte; measured live on mesh A " +
				"2026-12-08 it reported /etc/mtab as a regular file and /tmp as a plain " +
				"world-writable directory, which is a different security finding"},
		{NewLsJsonCommand(), "lsjson", dir,
			"one JSON object with path and entries; field ORDER is part of the shape because the reply is compared as text"},
		{NewMkdirCommand(), "mkdir", filepath.Join(dir, "made"),
			"the created path is echoed back, so a caller can see what was interpreted"},
		{NewMkdirCommand(), "mkdir", "",
			"no argument is a usage error, not a silent success in the current directory"},
		{NewHashCommand(), "hash", filepath.Join(dir, "a.txt"),
			"four labelled lines, column-aligned; the three digests are the whole point of the command"},
		{NewPeekCommand(), "peek", filepath.Join(dir, "a.txt") + " 3",
			"a bounded base64 prefix with the read count and the eof flag, so a caller knows whether more exists"},
		{NewPeekCommand(), "peek", filepath.Join(dir, "a.txt"),
			"peek needs both a path and a byte count; one argument is a usage error"},
		{NewCdCommand(), "cd", filepath.Join(dir, "sub"),
			"cd is last on purpose: it changes the process working directory, so an earlier case would see a different cwd"},
	}

	var out []thinVector
	for _, c := range cases {
		reply, err := c.h.Execute(ctx, c.args)
		v := thinVector{Command: c.name, Args: scrubHostValues(c.args, dir), Why: c.why}
		if err != nil {
			v.ErrText = err.Error()
		} else {
			v.Reply = scrubHostValues(reply, dir)
		}
		out = append(out, v)
	}

	// pwd runs after cd, and its reply is nothing but a host path, so the
	// template is the placeholder alone. That still pins something real: that
	// the reply is the bare path with no label and no trailing newline.
	pwdReply, pwdErr := NewPwdCommand().Execute(ctx, "")
	if pwdErr != nil {
		t.Fatalf("pwd: %v", pwdErr)
	}
	out = append(out, thinVector{
		Command: "pwd", Args: "",
		Reply: scrubHostValues(pwdReply, filepath.Join(dir, "sub")),
		Why:   "the bare path, no label and no trailing newline; it follows cd so the value is the directory cd moved to",
	})

	return thinVectorFile{
		Vectors: out,
		Note: "Conformance vectors for the thin-tier command replies (pkg/command). NORMATIVE: a " +
			"second implementation is correct when it reproduces every reply here after the same " +
			"substitution, not when it resembles the Go source. " +
			"`" + phDir + "` stands for a scratch directory the runner chooses and `" + phMTime +
			"` for a wall-clock minute; both are substituted out because no file can pin them. " +
			"`" + phLinkMode + "` stands for the host-defined permission bits of the scratch symlink (Linux reports 0777, macOS 0755); the L type letter is still pinned. " +
			"WHAT THIS FILE DOES NOT DEFINE: (1) the seven remaining thin-tier commands — ps, kill, " +
			"purge, scan, run, retime, reident — which are not here; ps and run shell out, scan opens " +
			"sockets, kill and purge end the process, and retime and reident answer about a polling " +
			"beacon a Rust core does not have, so each needs its own treatment. (2) Any ORDERING " +
			"between commands, except that `cd` and `pwd` are emitted last and in that order, because " +
			"cd changes the process working directory and would otherwise alter every later reply. " +
			"(3) Error CLASSIFICATION: err_text is Go's exact wording, which a second implementation " +
			"should reproduce, but nothing here says which errors are retryable. " +
			"(4) Platform differences: every vector was emitted on darwin/arm64 and the mode column " +
			"of `ls` in particular is not portable. " +
			"Regenerate with: go test ./pkg/command/ -run TestThinVectorsFileIsCurrent -update",
		Pinned: map[string]string{
			"ls":     "the header text, the column order, the directory marker and the size placeholder for a directory",
			"lsjson": "every JSON field name and their order; the modified value is substituted out",
			"mkdir":  "the echo wording, and that a missing argument is a usage error with Go's exact text",
			"hash":   "the four labels, their alignment, and all three digests of a known five-byte file",
			"peek":   "every JSON field name and their order, the base64 of a known prefix, the read count and the eof flag",
			"cd":     "that a successful cd replies with Go's exact text",
			"pwd":    "that the reply is the bare path, with no label and no trailing newline",
		},
		NotPin: map[string]string{
			"ls": "the size of a directory is reported as \"-\" and its real size is never " +
				"shown. The MODE column used to be declared unpinned HERE while being " +
				"compared byte for byte in every vector; it is pinned now, because this " +
				"emitter chmods its fixtures instead of leaving them to the umask. SINCE " +
				"2026-12-08 the fixture also carries a symlink, a sticky directory, a " +
				"setuid file, a setgid file and a fifo, so every type letter a unix host " +
				"can produce without privilege has a row: the two-entry fixture pinned " +
				"only `d` and `-`, and a port that rendered nothing else reproduced it " +
				"byte for byte. It " +
				"remains UNIX-ONLY: on Windows Go renders `-rw-rw-rw-` or `-r--r--r--` from " +
				"the read-only flag, a different answer that a placeholder would hide rather " +
				"than reconcile",
			"lsjson": "modified is a wall-clock minute, substituted out. `permissions` is the " +
				"same value as ls's mode column, pinned on the same terms",
			"hash": "the Size line's value depends on the scratch file, which this emitter fixes at five bytes",
			"pwd":  "the path itself, which is whatever directory the runner is in",
			"env":  "env is deliberately absent from the vectors: its reply is the host's whole environment. Its contract is pinned by TestEnvRedactsAndJoins instead",
		},
		Commands:    thinTierCommands(),
		ModeStrings: buildModeStringVectors(),
	}
}

// thinTierCommands is the set this tier's vectors and the Rust dispatch cover,
// in sorted order so the file is stable.
func thinTierCommands() []string {
	c := []string{"pwd", "cd", "ls", "lsjson", "mkdir", "hash", "peek"}
	sort.Strings(c)
	return c
}

func TestThinVectorsFileIsCurrent(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("thin vectors pin unix file-mode rendering; Windows renders the read-only flag instead (see the not_pinned note)")
	}
	want := buildThinVectors(t)
	enc, err := json.MarshalIndent(want, "", "  ")
	if err != nil {
		t.Fatalf("encoding the vectors: %v", err)
	}
	enc = append(enc, '\n')

	if **updateThinVectors {
		if err := os.MkdirAll(filepath.Dir(thinVectorsPath), 0o755); err != nil {
			t.Fatalf("mkdir testdata: %v", err)
		}
		if err := os.WriteFile(thinVectorsPath, enc, 0o644); err != nil {
			t.Fatalf("writing the vectors: %v", err)
		}
		t.Logf("wrote %s (%d bytes)", thinVectorsPath, len(enc))
		return
	}

	have, err := os.ReadFile(thinVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v — regenerate with: go test ./pkg/command/ -run TestThinVectorsFileIsCurrent -update", thinVectorsPath, err)
	}
	if !bytes.Equal(have, enc) {
		t.Errorf("%s is stale: it no longer matches what this implementation emits, so the Rust core "+
			"would be built against replies this one no longer gives. Regenerate with: "+
			"go test ./pkg/command/ -run TestThinVectorsFileIsCurrent -update", thinVectorsPath)
	}
}

// TestThinVectorsAreSatisfiedByThisImplementation replays the committed file
// through the Go handlers, so a bug in the emitter cannot be pinned as the
// contract. Without it, the freshness test above would be satisfied by any
// emitter, correct or not.
func TestThinVectorsAreSatisfiedByThisImplementation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("thin vectors pin unix file-mode rendering; Windows renders the read-only flag instead (see the not_pinned note)")
	}
	raw, err := os.ReadFile(thinVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v", thinVectorsPath, err)
	}
	var vf thinVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("parsing %s: %v", thinVectorsPath, err)
	}
	if len(vf.Vectors) < 9 {
		t.Fatalf("the file carries %d vectors; the emitter produces 9, so the replay below would "+
			"check less than the contract", len(vf.Vectors))
	}

	// Rebuild the same scratch tree the emitter used, then replay.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatalf("scratch file: %v", err)
	}
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatalf("scratch dir: %v", err)
	}
	thinScratchExtras(t, dir)
	// THE SAME CHMOD THE EMITTER DOES, for the same reason: the mode handed to
	// Create and Mkdir is masked by the umask, so without this the replay
	// disagrees with the committed file on any host whose umask is not 022.
	for path, mode := range map[string]os.FileMode{
		filepath.Join(dir, "a.txt"): 0o644,
		filepath.Join(dir, "sub"):   0o755,
	} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatalf("fixing the mode of %s: %v", path, err)
		}
	}
	ctx := context.Background()

	handlers := map[string]func() thinExec{
		"ls":     func() thinExec { return NewLsCommand() },
		"lsjson": func() thinExec { return NewLsJsonCommand() },
		"mkdir":  func() thinExec { return NewMkdirCommand() },
		"hash":   func() thinExec { return NewHashCommand() },
		"peek":   func() thinExec { return NewPeekCommand() },
		"cd":     func() thinExec { return NewCdCommand() },
		"pwd":    func() thinExec { return NewPwdCommand() },
	}

	checked := 0
	for _, v := range vf.Vectors {
		newHandler, ok := handlers[v.Command]
		if !ok {
			t.Errorf("the file carries a vector for %q, which this package has no handler for", v.Command)
			continue
		}
		args := strings.ReplaceAll(v.Args, phDir, dir)
		reply, err := newHandler().Execute(ctx, args)
		if v.ErrText != "" {
			if err == nil {
				t.Errorf("%s %q: the file says this is the error %q and the handler succeeded",
					v.Command, v.Args, v.ErrText)
			} else if err.Error() != v.ErrText {
				t.Errorf("%s %q: error is %q, the file says %q", v.Command, v.Args, err.Error(), v.ErrText)
			}
			checked++
			continue
		}
		if err != nil {
			t.Errorf("%s %q: the file says this succeeds and the handler returned %v", v.Command, v.Args, err)
			continue
		}
		// pwd's expected value follows cd, which the loop performs in order.
		got := scrubHostValues(reply, dir)
		if v.Command == "pwd" {
			got = scrubHostValues(reply, filepath.Join(dir, "sub"))
		}
		if got != v.Reply {
			t.Errorf("%s %q: reply is\n  %q\nthe file says\n  %q", v.Command, v.Args, got, v.Reply)
		}
		checked++
	}
	if checked != len(vf.Vectors) {
		t.Errorf("replayed %d of %d vectors; a vector that is skipped is a line of the contract nobody checks",
			checked, len(vf.Vectors))
	}
}

// TestEnvRedactsAndJoins pins env's contract without putting the host's whole
// environment in a committed file. Both properties matter to a port: the line
// shape, and that a value a reasonable person would call secret does not travel
// to the operator in clear.
func TestEnvRedactsAndJoins(t *testing.T) {
	t.Setenv("RD_VECTOR_PLAIN", "visible-value")
	t.Setenv("RD_VECTOR_TOKEN", "super-secret")

	out, err := NewEnvCommand().Execute(context.Background(), "")
	if err != nil {
		t.Fatalf("env: %v", err)
	}
	lines := strings.Split(out, "\n")
	if len(lines) < 2 {
		t.Fatalf("env returned %d line(s); the replay below would prove nothing", len(lines))
	}
	for _, l := range lines {
		if l != "" && !strings.Contains(l, "=") {
			t.Errorf("env line %q has no '='; the reply is KEY=VALUE joined by newlines and a port "+
				"that splits on the wrong separator would mangle every variable", l)
		}
	}
	if !strings.Contains(out, "RD_VECTOR_PLAIN=visible-value") {
		t.Error("env dropped a plain variable it was given: the command's whole purpose is to report " +
			"the environment the implant is running in")
	}
	if strings.Contains(out, "super-secret") {
		t.Error("env reported a TOKEN variable's value in clear — it travels to the operator over the " +
			"mesh and into a transcript, which is the reason this command redacts at all")
	}
}

// The byte-identity guard for this file's Rust copy lives in ONE table now,
// docs/vectorcopies_test.go, together with the twenty-nine others and a check
// that the table names every vectors file the crate carries. Twenty-nine
// hand-written copies of this guard could not notice the thirtieth file, which
// is how persist-facts-vectors.json went unguarded.

// THE SCRUB MUST CATCH A WINDOWS PATH AS JSON SPELLS IT, which is the one it
// used to miss.
//
// A reply from lsjson is JSON, so `C:\Users\op\scratch` appears in it as
// `C:\\Users\\op\\scratch`. The scrub replaced the raw spelling only, matched
// nothing, and a `-update` run on Windows would have committed an absolute host
// path into a file every implementation reads. Nothing caught it because this
// emitter has only ever run on darwin and linux, where the two spellings are the
// same string — so the test supplies the Windows spelling rather than waiting
// for the platform.
func TestTheScrubCatchesBothSpellingsOfTheDirectory(t *testing.T) {
	const dir = `C:\Users\op\scratch`
	for _, tc := range []struct{ in, why string }{
		{`{"path":"C:\\Users\\op\\scratch\\a.txt"}`,
			"the JSON-escaped spelling, which is how it actually appears in an lsjson reply"},
		{`total 0 C:\Users\op\scratch/a.txt`,
			"and the raw spelling, which plain-text replies carry"},
	} {
		got := scrubHostValues(tc.in, dir)
		if strings.Contains(got, "op") {
			t.Errorf("scrubHostValues(%q): the host path survived as %q — %s",
				tc.in, got, tc.why)
		}
		if !strings.Contains(got, phDir) {
			t.Errorf("scrubHostValues(%q) = %q: the placeholder is not there, so nothing "+
				"was replaced at all. %s", tc.in, got, tc.why)
		}
	}
}
