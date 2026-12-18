package texpdf

// Engine selection: the built-in renderer, or a real TeX distribution when the
// machine has one.
//
// WHY BOTH. Real TeX typesets better than this package ever will, and an
// operator who has a distribution installed should get its output. But most
// machines do not have one, an air-gapped machine cannot acquire one, and the
// report is the artifact the whole engagement exists to produce. So the
// built-in renderer is the floor, not the ceiling.
//
// WHY THE ARTIFACT ALWAYS NAMES ITS ENGINE. The two renderers do not produce
// the same PDF. If an operator proof-reads a built-in render, hands the project
// to a colleague who has TeX Live, and the colleague ships a differently
// paginated document, the only way anyone finds out is that a client quotes a
// page number that does not exist. So every compile records the engine in the
// store and stamps it into the result, and the UI shows it. "Which one made
// this?" must never need guessing.
//
// SHELL ESCAPE IS OFF, ALWAYS. A .tex file in this project can contain
// attacker-influenced text: a finding title, a hostname, a note pasted from a
// target's screen. TeX's \write18 turns such a document into a command
// execution primitive, and every engine here is invoked with it disabled —
// explicitly, by flag, not by trusting a distribution's default. The companion
// detection rule is detection/sigma/latex_engine_shell_escape.yml, because the
// same risk exists for every other LaTeX workflow on an operator's machine.
//
// OPERATOR-ONLY. Imported by the controller, never by the rascal.

import (
	"bytes"
	"compress/zlib"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// EngineBuiltin is the name the built-in renderer reports.
const EngineBuiltin = "built-in"

// Engine is one way to turn the project into a PDF.
type Engine struct {
	// Name is what goes in the artifact and the store: "built-in",
	// "tectonic", "latexmk", "xelatex", "lualatex", "pdflatex".
	Name string
	// Path is the resolved executable, empty for the built-in renderer.
	Path string
	// Version is the engine's self-reported version line, trimmed. Recorded
	// because "latexmk" alone does not identify what typeset a document.
	Version string
}

// External reports whether this engine is a separate program.
func (e Engine) External() bool { return e.Path != "" }

// externalEngines is the search order, best first.
//
// tectonic leads because it is a single static binary that fetches only the
// packages a document needs and has an explicit untrusted mode — the closest
// thing to "TeX without a 5 GB installation". latexmk follows because it
// handles the bibliography and the repeated passes a cross-referenced document
// needs without this package having to orchestrate them. The bare engines are
// last: they work, but a single pass leaves the table of contents and the
// bibliography empty on a first build, so compileExternal runs them twice.
var externalEngines = []struct {
	name    string
	bin     string
	version []string
}{
	{"tectonic", "tectonic", []string{"--version"}},
	{"latexmk", "latexmk", []string{"-version"}},
	{"xelatex", "xelatex", []string{"--version"}},
	{"lualatex", "lualatex", []string{"--version"}},
	{"pdflatex", "pdflatex", []string{"--version"}},
}

// DetectEngines returns every available engine, the built-in one first.
//
// The built-in renderer is first because it is the DEFAULT, deliberately: it
// needs no network, no package download and no megabytes of temporary files,
// and it cannot execute anything. An operator who wants real TeX chooses it.
func DetectEngines() []Engine {
	out := []Engine{{Name: EngineBuiltin}}
	for _, cand := range externalEngines {
		path, err := exec.LookPath(cand.bin)
		if err != nil {
			continue
		}
		out = append(out, Engine{Name: cand.name, Path: path,
			Version: probeVersion(path, cand.version)})
	}
	return out
}

// probeVersion asks an engine what it is, with a short deadline. A hang here
// would hang the console's compile endpoint, and an engine that cannot answer
// --version in two seconds is not one to hand a document to.
func probeVersion(path string, args []string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = minimalEnv()
	out, err := cmd.Output()
	if err != nil && len(out) == 0 {
		return ""
	}
	line := strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0])
	if len(line) > 120 {
		line = line[:120]
	}
	return line
}

// FindEngine resolves a requested engine name. An empty name, or
// EngineBuiltin, selects the built-in renderer. A name that is not installed is
// an error naming what IS installed, rather than a silent fallback: falling
// back silently is how an operator ends up believing a document was typeset by
// TeX when it was not.
func FindEngine(name string) (Engine, error) {
	avail := DetectEngines()
	name = strings.TrimSpace(strings.ToLower(name))
	if name == "" || name == EngineBuiltin {
		return avail[0], nil
	}
	for _, e := range avail {
		if e.Name == name {
			return e, nil
		}
	}
	var names []string
	for _, e := range avail {
		names = append(names, e.Name)
	}
	return Engine{}, fmt.Errorf("no TeX engine named %q is installed; available: %s",
		name, strings.Join(names, ", "))
}

// CompileResult is a finished compile, whichever engine made it.
type CompileResult struct {
	PDF   []byte
	Pages int
	// Engine and EngineVersion name what produced the bytes.
	Engine        string
	EngineVersion string
	// Log is the engine's own output for an external engine, or the built-in
	// renderer's notes. Always present, because a compile the operator cannot
	// inspect is a compile they cannot fix.
	Log string
	// Unsupported and Warnings are only populated by the built-in renderer.
	Unsupported []string
	Warnings    []string
	// Diagnostics are the messages WITH a file and a line, from whichever
	// engine ran — the built-in renderer knows where it was, a real engine
	// says so in its log. Same shape either way, so the editor does not have
	// to care which one compiled, and switching engines cannot silently lose
	// the ability to jump to an error.
	Diagnostics []Diagnostic
	Duration    time.Duration
}

// Compile renders the project with the named engine.
func Compile(engine Engine, opt Options) (CompileResult, error) {
	start := time.Now()
	if !engine.External() {
		res, err := Render(opt)
		if err != nil {
			return CompileResult{}, err
		}
		return CompileResult{
			PDF: res.PDF, Pages: res.Pages, Engine: EngineBuiltin,
			EngineVersion: "renderer in-tree",
			Log:           builtinLog(res), Unsupported: res.Unsupported,
			Warnings: res.Warnings, Diagnostics: res.Diagnostics,
			Duration: time.Since(start),
		}, nil
	}
	res, err := compileExternal(engine, opt)
	// A real engine says where the fault is, in its log. Turning that into the
	// same shape the built-in renderer produces is what lets the editor offer
	// "jump to line" regardless of which engine the operator chose.
	res.Diagnostics = ParseEngineLog(res.Log, engine.Name, opt.Files)
	res.Duration = time.Since(start)
	return res, err
}

// builtinLog is the built-in renderer's compile log: what it could not honour,
// then what was missing. Written in the same shape a TeX log reads so an
// operator does not have to learn a second format.
func builtinLog(res Result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "This is the Raccoon's Den built-in renderer (no TeX engine).\n")
	fmt.Fprintf(&b, "Output written on report.pdf (%d pages).\n", res.Pages)
	if len(res.Diagnostics) > 0 {
		b.WriteString("\nDiagnostics (file:line):\n")
		for _, d := range res.Diagnostics {
			loc := d.Location()
			if loc == "" {
				loc = "<document>"
			}
			fmt.Fprintf(&b, "  %s: %s\n", loc, d.Message)
		}
	}
	if len(res.Unsupported) > 0 {
		b.WriteString("\nNot supported by the built-in renderer — ")
		b.WriteString("install a TeX engine if the document needs these:\n")
		for _, u := range res.Unsupported {
			b.WriteString("  ! " + u + "\n")
		}
	}
	if len(res.Warnings) > 0 {
		b.WriteString("\nWarnings:\n")
		for _, w := range res.Warnings {
			b.WriteString("  ? " + w + "\n")
		}
	}
	if len(res.Unsupported) == 0 && len(res.Warnings) == 0 {
		b.WriteString("\nNo warnings.\n")
	}
	return b.String()
}

// externalTimeout bounds one external compile. A TeX run on a 40-page document
// takes seconds; a run that takes minutes is looping on an unresolvable
// reference or waiting on a prompt, and the console must not wait with it.
const externalTimeout = 90 * time.Second

// compileExternal materialises the project in a private temporary directory,
// runs the engine there, and reads the PDF back.
//
// The directory is mode 0700 and removed afterwards, because what is written
// into it is the deliverable: the client's name, the unredacted findings and
// the screenshots. That is the one moment this data exists outside the
// encrypted store, so the window is as small as it can be made.
func compileExternal(engine Engine, opt Options) (CompileResult, error) {
	res := CompileResult{Engine: engine.Name, EngineVersion: engine.Version}

	dir, err := os.MkdirTemp("", "rd-report-*")
	if err != nil {
		return res, fmt.Errorf("compile: temporary directory: %w", err)
	}
	defer os.RemoveAll(dir)
	if err := os.Chmod(dir, 0o700); err != nil {
		return res, fmt.Errorf("compile: securing temporary directory: %w", err)
	}

	if err := writeTree(dir, opt); err != nil {
		return res, err
	}

	entry := opt.Entry
	if entry == "" {
		entry = "main.tex"
	}

	args, passes := engineArgs(engine, entry)
	var log bytes.Buffer
	for pass := 0; pass < passes; pass++ {
		ctx, cancel := context.WithTimeout(context.Background(), externalTimeout)
		cmd := exec.CommandContext(ctx, engine.Path, args...)
		cmd.Dir = dir
		cmd.Env = minimalEnv()
		// stdin is /dev/null so a TeX error prompt cannot block the console
		// waiting for an answer nobody is there to give. (batchmode asks for
		// the same thing; both, because one flag typo must not hang a daemon.)
		cmd.Stdin = bytes.NewReader(nil)
		out, runErr := cmd.CombinedOutput()
		cancel()
		if passes > 1 {
			fmt.Fprintf(&log, "── pass %d of %d ──\n", pass+1, passes)
		}
		log.Write(out)
		if runErr != nil {
			// A non-zero exit is NOT fatal by itself: TeX exits non-zero for
			// an unresolved reference while still writing a usable PDF. The
			// PDF's existence decides, and the log travels with it either way.
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				res.Log = log.String()
				return res, fmt.Errorf("compile: %s timed out after %s",
					engine.Name, externalTimeout)
			}
			fmt.Fprintf(&log, "\n[%s exited: %v]\n", engine.Name, runErr)
		}
	}
	res.Log = log.String()

	pdfPath := filepath.Join(dir, strings.TrimSuffix(filepath.Base(entry), ".tex")+".pdf")
	pdf, err := os.ReadFile(pdfPath)
	if err != nil {
		return res, fmt.Errorf("compile: %s produced no PDF — see the log", engine.Name)
	}
	res.PDF = pdf
	res.Pages = countPages(pdf)
	return res, nil
}

// engineArgs builds the command line, and says how many passes it needs.
//
// Every entry disables shell escape EXPLICITLY. A distribution's default is
// usually restricted rather than off, and "usually" is not a security property.
func engineArgs(engine Engine, entry string) (args []string, passes int) {
	switch engine.Name {
	case "tectonic":
		// --untrusted disables shell escape and restricts file access to the
		// build directory. --keep-logs so the log survives for the operator.
		// One pass: tectonic re-runs internally until the references settle.
		return []string{"--untrusted", "--keep-logs", "--outdir", ".", entry}, 1
	case "latexmk":
		return []string{"-pdf", "-interaction=batchmode", "-halt-on-error",
			"-no-shell-escape", "-outdir=.", entry}, 1
	default:
		// A bare engine needs two passes: the first writes the .aux that the
		// table of contents and the cross-references are built from, the
		// second reads it. Without the second pass a first build ships with an
		// empty contents page — which looks like a bug in this console.
		return []string{"-no-shell-escape", "-interaction=batchmode",
			"-halt-on-error", "-output-directory=.", entry}, 2
	}
}

// minimalEnv is the environment an engine runs with: enough to find its own
// installation, and nothing else.
//
// A TeX run reads TEXINPUTS, BIBINPUTS and openout_any from the environment,
// and those control which files a document may read and write. Inheriting the
// console's whole environment would hand a document whatever an operator
// happens to have exported — including, on a shared machine, a TEXINPUTS that
// points somewhere they do not control.
func minimalEnv() []string {
	keep := []string{"PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "TERM",
		"SYSTEMROOT", "WINDIR", "USERPROFILE", "APPDATA", "LOCALAPPDATA"}
	var env []string
	for _, k := range keep {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	// openout_any=p confines \write to paths at or below the build directory;
	// openin_any=p does the same for \input. Belt and braces with --untrusted.
	env = append(env, "openout_any=p", "openin_any=p", "shell_escape=f")
	sort.Strings(env)
	return env
}

// writeTree materialises the project. Paths were validated when they entered
// the store, and are validated AGAIN here, because this is the moment a path
// becomes a filesystem operation and the cost of being wrong is a write
// outside the build directory.
func writeTree(dir string, opt Options) error {
	write := func(rel string, data []byte) error {
		clean, ok := safeRelPath(rel)
		if !ok {
			return fmt.Errorf("compile: refusing to write %q outside the build directory", rel)
		}
		full := filepath.Join(dir, clean)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			return err
		}
		return os.WriteFile(full, data, 0o600)
	}
	for path, body := range opt.Files {
		if err := write(path, []byte(body)); err != nil {
			return err
		}
	}
	for path, data := range opt.Assets {
		if err := write(path, data); err != nil {
			return err
		}
	}
	return nil
}

// safeRelPath accepts a canonical, relative, in-tree path and rejects anything
// else: absolute paths, "..", a Windows drive letter, a backslash separator, an
// empty component. Returns the slash-free cleaned form.
func safeRelPath(p string) (string, bool) {
	if p == "" || strings.ContainsAny(p, "\x00") {
		return "", false
	}
	if strings.Contains(p, `\`) {
		return "", false
	}
	if strings.HasPrefix(p, "/") || filepath.IsAbs(p) {
		return "", false
	}
	if len(p) > 1 && p[1] == ':' {
		return "", false // C:whatever
	}
	clean := filepath.ToSlash(filepath.Clean(p))
	if clean == "." || strings.HasPrefix(clean, "../") || clean == ".." {
		return "", false
	}
	// A path that is not ALREADY canonical is refused rather than cleaned.
	// "a//b.tex" and "./a/b.tex" are the same file to a filesystem but
	// different keys in the store, and quietly accepting both means the
	// project can hold two rows that write to one file — whichever is written
	// last wins, nondeterministically.
	if clean != p {
		return "", false
	}
	for _, seg := range strings.Split(clean, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", false
		}
	}
	return clean, true
}

// countPages counts the pages of a PDF produced by an EXTERNAL engine, where
// the count is not otherwise known. The built-in renderer counts its own.
//
// It has to look inside COMPRESSED OBJECT STREAMS, which is what caught this
// out: tectonic writes a PDF 1.5 file whose page objects live in a
// FlateDecode'd /ObjStm, so a plain byte scan found zero "/Type /Page" and the
// console reported a perfectly good one-page document as "0 pages". A count
// that is confidently wrong is worse than one that admits it does not know, so
// this inflates every stream it can and, failing that, returns 0 for the caller
// to render as "unknown" rather than as zero.
//
// It is a count, not a validation: the /Count entry in the page tree would be
// authoritative, but reading it means resolving the catalogue through an xref
// stream — a PDF parser, for a cosmetic number.
func countPages(pdf []byte) int {
	if n := countPageObjects(pdf); n > 0 {
		return n
	}
	// Object streams: inflate each one and count inside it.
	total := 0
	for _, chunk := range bytes.Split(pdf, []byte("stream\r\n")) {
		total += countPageObjects(inflatePrefix(chunk))
	}
	for _, chunk := range bytes.Split(pdf, []byte("stream\n")) {
		total += countPageObjects(inflatePrefix(chunk))
	}
	return total
}

// countPageObjects counts page objects in a plain byte range, tolerating both
// spellings a writer may use and never counting the /Pages tree node.
func countPageObjects(b []byte) int {
	if len(b) == 0 {
		return 0
	}
	n := bytes.Count(b, []byte("/Type /Page")) - bytes.Count(b, []byte("/Type /Pages"))
	if n2 := bytes.Count(b, []byte("/Type/Page")) - bytes.Count(b, []byte("/Type/Pages")); n2 > n {
		n = n2
	}
	if n < 0 {
		return 0
	}
	return n
}

// inflatePrefix zlib-inflates as much of b as it can, returning nil when b does
// not start with a zlib stream. "As much as it can" is deliberate: a stream's
// bytes are followed by "endstream" and the rest of the file, so the reader
// will stop with an error after the payload — and the payload is what we want.
func inflatePrefix(b []byte) []byte {
	if len(b) < 2 || b[0] != 0x78 {
		return nil // not a zlib header
	}
	zr, err := zlib.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil
	}
	defer zr.Close()
	out, _ := io.ReadAll(zr)
	return out
}
