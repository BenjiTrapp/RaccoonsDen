package reportdoc

// Export: the project as a .zip an operator can hand to a colleague, a build
// server, or Overleaf.
//
// WHY THIS EXISTS AT ALL, given that the console compiles the document itself.
// Because a report outlives the tool that made it. A client asks for the
// sources two years later; a colleague has TeX Live and a house style; a
// reviewer wants to diff the prose in git. A report engine that can only ever
// emit its own PDF is a trap of the same kind as a proprietary file format, and
// this project is plain LaTeX precisely so it does not have to be one.
//
// WHAT GOES IN, AND THE ONE THING THAT DOES NOT. Every file and asset, plus a
// README naming the engine the console used and the switch states, so whoever
// opens the archive can reproduce what the operator saw. The PDF itself is
// optional — the caller decides, because a zip that always carries the output
// doubles in size for a reader who only wants the sources.
//
// WHY A README RATHER THAN A MAKEFILE. A Makefile implies a supported build;
// this is a document whose build depends on which distribution the reader has.
// Naming the command for each of the three likely engines is honest and short.
// The archive also deliberately contains NO latexmkrc and no .vscode: a file
// that silently changes how someone else's toolchain behaves is not a courtesy.

import (
	"archive/zip"
	"bytes"
	"fmt"
	"sort"
	"strings"
	"time"
)

// ExportInput is everything the archive carries.
type ExportInput struct {
	// Files is path → body, as the store holds them.
	Files map[string]string
	// Assets is path → raw bytes.
	Assets map[string][]byte
	// Branding goes into the README, so a reader can see which sections were
	// switched on without reverse-engineering config.tex.
	Branding Branding
	// PDF, when non-empty, is included as report.pdf.
	PDF []byte
	// Engine is the name of whatever produced PDF ("built-in", "tectonic", …).
	Engine string
	// Engagement names the engagement, for the README and the file comment.
	Engagement string
	// Now is the archive timestamp; the zero value means time.Now().
	Now time.Time
}

// Zip builds the archive.
//
// Every entry is stored with a FIXED modification time — the export time, not
// each file's own — and in sorted path order, so exporting the same project
// twice produces byte-identical archives. That is what lets an operator check
// whether anything changed between two exports by comparing hashes, and it
// costs nothing.
func Zip(in ExportInput) ([]byte, error) {
	now := in.Now
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC().Truncate(time.Second)

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	add := func(name string, data []byte) error {
		h := &zip.FileHeader{
			Name:     name,
			Method:   zip.Deflate,
			Modified: now,
		}
		// 0644: a source tree a reader will open, not execute. A zip that
		// restores files as executable is a small, avoidable surprise.
		h.SetMode(0o644)
		w, err := zw.CreateHeader(h)
		if err != nil {
			return err
		}
		_, err = w.Write(data)
		return err
	}

	names := make([]string, 0, len(in.Files)+len(in.Assets))
	for p := range in.Files {
		names = append(names, p)
	}
	for p := range in.Assets {
		names = append(names, p)
	}
	sort.Strings(names)

	for _, p := range names {
		if body, ok := in.Files[p]; ok {
			if err := add(p, []byte(body)); err != nil {
				return nil, err
			}
			continue
		}
		if err := add(p, in.Assets[p]); err != nil {
			return nil, err
		}
	}

	if len(in.PDF) > 0 {
		if err := add("report.pdf", in.PDF); err != nil {
			return nil, err
		}
	}
	if err := add("README.md", []byte(exportReadme(in, now))); err != nil {
		return nil, err
	}

	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// exportReadme writes the one page a reader of the archive needs.
func exportReadme(in ExportInput, now time.Time) string {
	var b strings.Builder
	b.WriteString("# LaTeX report sources\n\n")
	if in.Engagement != "" {
		fmt.Fprintf(&b, "Engagement: `%s`  \n", in.Engagement)
	}
	if in.Branding.Company != "" {
		fmt.Fprintf(&b, "Client: %s  \n", in.Branding.Company)
	}
	fmt.Fprintf(&b, "Exported: %s UTC\n\n", now.Format("2006-01-02 15:04:05"))

	if len(in.PDF) > 0 {
		engine := in.Engine
		if engine == "" {
			engine = "unknown"
		}
		fmt.Fprintf(&b, "`report.pdf` in this archive was produced by the **%s** engine.\n"+
			"Rebuilding with a different engine will produce a different document —\n"+
			"different pagination above all — so quote page numbers from the PDF you ship,\n"+
			"not from a rebuild.\n\n", engine)
	}

	b.WriteString("## Building\n\n")
	b.WriteString("Any of these, from the directory containing `main.tex`:\n\n")
	b.WriteString("```\ntectonic --untrusted main.tex\n" +
		"latexmk -pdf -no-shell-escape main.tex\n" +
		"pdflatex -no-shell-escape main.tex && biber main && pdflatex -no-shell-escape main.tex\n```\n\n")
	b.WriteString("All three need **biber** on the PATH, including the `tectonic` line:\n" +
		"the bibliography uses biblatex's biber backend, and tectonic shells out to it\n" +
		"rather than bundling it. A mismatched pair stops the build with \"Found\n" +
		"biblatex control file version X, expected version Y\" — install the biber that\n" +
		"matches your TeX distribution rather than the newest one.\n\n")
	b.WriteString("`-no-shell-escape` is not optional. These sources contain text that came\n" +
		"from the target environment — hostnames, finding titles, pasted tool output —\n" +
		"and `\\write18` would turn any of it into command execution.\n\n")

	b.WriteString("## What is yours to edit\n\n")
	b.WriteString("| path | status |\n|---|---|\n")
	b.WriteString("| `main.tex`, `preamble.tex`, `content/*.tex` | authored — edit freely |\n")
	b.WriteString("| `config.tex`, `generated/*.tex`, `bib/*.bib` | generated — regenerated on every sync, so edits there are lost by design |\n")
	b.WriteString("| `assets/*` | images, including screenshots pulled from the operator notepad |\n\n")

	b.WriteString("## Section switches\n\n")
	b.WriteString("`config.tex` defines one `\\rdShow…` switch per chapter; `main.tex` guards\n" +
		"each `\\input` with it. Set a switch to 0 to drop a chapter without deleting\n" +
		"its file. Current state:\n\n")
	for _, s := range brandingSwitchStates(in.Branding) {
		b.WriteString("- " + s + "\n")
	}
	b.WriteString("\n## Confidentiality\n\n")
	b.WriteString("This archive is the deliverable in plaintext: the client's name, the\n" +
		"unredacted findings and the screenshots. Inside the console it lives in an\n" +
		"encrypted store; here it does not. Handle it accordingly.\n")
	return b.String()
}

// brandingSwitchStates renders the section switches as README bullets, in
// document order so the list reads like the report.
func brandingSwitchStates(b Branding) []string {
	out := make([]string, 0, len(SectionKeys))
	for _, key := range SectionKeys {
		on := true
		if b.Sections != nil {
			if v, ok := b.Sections[key]; ok {
				on = v
			}
		}
		state := "0 (dropped)"
		if on {
			state = "1 (included)"
		}
		out = append(out, "`\\rdShow"+sectionMacro(key)+"` = "+state)
	}
	return out
}
