package main

// wiki-tour — generate docs/wiki/Feature-Tour.md by actually running the thing being
// documented, against the live demo mesh, and recording verbatim what came back.
//
// WHY A GENERATOR AND NOT A HAND-WRITTEN PAGE. A feature tour is the document most likely to
// drift into fiction: it is written once, from memory, while the code moves. This one is
// regenerated, every command's description is read from controller/cmdhelp.go rather than
// retyped, and a test fails if a command exists that the tour does not mention. So "it covers
// all the features" is a checked claim.
//
// WHAT IT REFUSES TO DO. Pretty up a failure. If a command errors, the error is the evidence
// and it is pasted as it came. If something cannot run in this lab — no Windows, no AD, no
// SMB — the entry says so with the reason instead of showing an error message as if it were
// a feature. Those entries are the honest part of the page, not the missing part.
//
// Screenshots are taken separately (shoot.mjs, over CDP against the containerised Chromium,
// because the development browser panel renders the console soft). This program only records
// whether the image exists; it never claims one that is absent.

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

var (
	consoleURL = flag.String("console", "http://127.0.0.1:8727", "operator console base URL")
	repoRoot   = flag.String("repo", ".", "repository root")
	shotsDir   = flag.String("shots", "docs/wiki/img/tour", "where shoot.mjs put the PNGs")
	outPath    = flag.String("out", "docs/wiki/Feature-Tour.md", "page to write")
	peerID     = flag.String("peer", "", "peer id for on-rascal commands (default: first live peer)")
	dumpCards  = flag.Bool("dump-cards", false, "print the card list as JSON for shoot.mjs and exit")
	// replRun is a shell command that accepts a REPL script on STDIN. The web console's
	// /api/exec only takes a whitelist of global commands, so the local commands have to be
	// captured from a real REPL — in the demo that means a short-lived controller inside the
	// operator container, launched with the same -engagement so the engagement-scoped
	// commands answer instead of refusing.
	replRun = flag.String("repl", "", "shell command that runs a controller REPL with the script on stdin")
	timeout = flag.Duration("timeout", 40*time.Second, "per-command timeout")
)

func main() {
	flag.Parse()

	if *dumpCards {
		var cards []Entry
		for _, e := range AllEntries() {
			if e.Kind == KindCard {
				cards = append(cards, e)
			}
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", " ")
		if err := enc.Encode(cards); err != nil {
			die(err)
		}
		return
	}

	taglines, err := parseTaglines(filepath.Join(*repoRoot, "controller", "cmdhelp.go"))
	if err != nil {
		die(fmt.Errorf("reading the help text (the tour's descriptions come from there, not "+
			"from this program): %w", err))
	}

	peer := *peerID
	if peer == "" {
		peer = firstPeer()
	}

	results := make([]result, 0, len(AllEntries()))
	for _, e := range AllEntries() {
		results = append(results, run(e, peer))
	}

	md := render(results, taglines, peer)
	out := filepath.Join(*repoRoot, *outPath)
	if err := os.WriteFile(out, []byte(md), 0o644); err != nil {
		die(err)
	}
	var live, shell, card, none, errored int
	for _, r := range results {
		switch {
		case r.entry.Kind == KindNone || r.skipped:
			none++
		case r.entry.Kind == KindCard:
			card++
		case r.entry.Kind == KindShell:
			shell++
		default:
			live++
		}
		if r.errored {
			errored++
		}
	}
	fmt.Printf("wrote %s — %d live, %d local, %d screenshots, %d not demonstrable here, "+
		"%d ran with an error (recorded verbatim)\n", out, live, shell, card, none, errored)
}

type result struct {
	entry   Entry
	output  string
	errored bool
	skipped bool
	shot    string // relative image path, when the file really exists
}

func run(e Entry, peer string) result {
	r := result{entry: e}
	switch e.Kind {
	case KindNone, KindProse:
		// Prose has no output and must not be counted as a live capture: the first run showed
		// "🟢 live — ran and returned nothing" for the Architecture page, which reads as a
		// broken feature rather than as a page of reasoning.
		r.skipped = true
	case KindCard:
		p := filepath.Join(*shotsDir, strings.TrimSuffix(e.ID, "-card")+".png")
		if _, err := os.Stat(filepath.Join(*repoRoot, p)); err == nil {
			// The page lives in docs/wiki, so the reference has to be relative to IT, not to
			// the repo root — otherwise both the GitHub wiki and the offline build show a
			// broken image where the evidence should be.
			if rel, err := filepath.Rel(filepath.Dir(*outPath), p); err == nil {
				r.shot = rel
			} else {
				r.shot = p
			}
		} else {
			// No invented images: a missing screenshot is reported as missing.
			r.skipped = true
			r.entry.Reason = "no screenshot was captured in this run (" + p + " is absent). " +
				"Run scripts/wiki-tour.sh with the demo up and the CDP browser reachable."
		}
	case KindShell:
		if e.Cmd == "" {
			r.skipped = true
			return r
		}
		out, err := runShell(e.Cmd, e.TimeoutSec)
		r.output = out
		r.errored = err != nil
	case KindRepl:
		if e.Cmd == "" || *replRun == "" {
			r.skipped = true
			if e.Reason == "" {
				r.entry.Reason = "no REPL runner was configured for this run (-repl), and the " +
					"web console's /api/exec only accepts a whitelist of global commands — so " +
					"capturing this one through the API would record the API's limit, not the " +
					"command's behaviour"
			}
			return r
		}
		script := e.Cmd
		if e.Peer {
			if peer == "" {
				r.skipped = true
				r.entry.Reason = "no live peer to select with `use` at capture time"
				return r
			}
			script = "use " + peer + "\n" + e.Cmd
		}
		out, err := runRepl(script, e.TimeoutSec)
		r.output = out
		r.errored = err != nil || looksLikeError(out)
	case KindExec:
		if e.Cmd == "" {
			r.skipped = true
			return r
		}
		id := ""
		if e.Peer {
			id = peer
			if id == "" {
				r.skipped = true
				r.entry.Reason = "no live peer to run it on at capture time"
				return r
			}
		}
		out, err := runConsole(id, e.Cmd)
		r.output = out
		r.errored = err != nil || looksLikeError(out)
	}
	return r
}

// runRepl pipes a script into a real controller REPL and keeps only the answer: the banner,
// the prompts and the farewell are chrome, and pasting them into the wiki would bury the one
// line that is evidence.
func runRepl(script string, secs int) (string, error) {
	full := script + "\n"
	out, err := runShellInput(*replRun, full, secs)
	return cleanRepl(out), err
}

var replPrompt = regexp.MustCompile(`(?m)^\[[0-9]+ peers\]>\s?`)

func cleanRepl(s string) string {
	s = stripANSI(s)
	// Everything before the connection line is the ASCII banner.
	if i := strings.Index(s, "Connected to rascal"); i >= 0 {
		if j := strings.Index(s[i:], "\n"); j >= 0 {
			s = s[i+j+1:]
		}
	}
	s = strings.ReplaceAll(s, "Type help for commands, TAB for completion", "")
	s = replPrompt.ReplaceAllString(s, "")
	var keep []string
	for _, line := range strings.Split(s, "\n") {
		tl := strings.TrimSpace(line)
		if tl == "" || strings.Contains(tl, "Goodbye!") {
			continue
		}
		keep = append(keep, strings.TrimRight(line, " \t"))
	}
	return strings.Join(keep, "\n")
}

func runShell(cmd string, secs int) (string, error) {
	out, err := runShellInput(cmd, "", secs)
	return stripANSI(out), err
}

func runShellInput(cmd, stdin string, secs int) (string, error) {
	lim := *timeout
	if secs > 0 {
		lim = time.Duration(secs) * time.Second
	}
	c := exec.Command("sh", "-c", cmd)
	c.Dir = *repoRoot
	// NO_COLOR because several of these tools paint their output, and the wiki shows text.
	c.Env = append(os.Environ(), "NO_COLOR=1")
	if stdin != "" {
		c.Stdin = strings.NewReader(stdin)
	}
	var buf bytes.Buffer
	c.Stdout, c.Stderr = &buf, &buf
	done := make(chan error, 1)
	if err := c.Start(); err != nil {
		return err.Error(), err
	}
	go func() { done <- c.Wait() }()
	select {
	case err := <-done:
		return strings.TrimRight(buf.String(), "\n"), err
	case <-time.After(lim):
		_ = c.Process.Kill()
		return strings.TrimRight(buf.String(), "\n") + "\n[timed out]", fmt.Errorf("timeout")
	}
}

func runConsole(id, cmd string) (string, error) {
	body, _ := json.Marshal(map[string]any{
		"id": id, "command": cmd, "timeout": int(timeout.Seconds()),
	})
	req, _ := http.NewRequest("POST", strings.TrimRight(*consoleURL, "/")+"/api/exec",
		bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	cl := &http.Client{Timeout: *timeout + 10*time.Second}
	resp, err := cl.Do(req)
	if err != nil {
		return err.Error(), err
	}
	defer resp.Body.Close()
	var out struct {
		Output string `json:"output"`
		Result string `json:"result"`
		Error  string `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "console returned non-JSON", err
	}
	if out.Error != "" {
		return out.Error, fmt.Errorf("%s", out.Error)
	}
	s := out.Output
	if s == "" {
		s = out.Result
	}
	return strings.TrimRight(stripANSI(s), "\n"), nil
}

func firstPeer() string {
	resp, err := http.Get(strings.TrimRight(*consoleURL, "/") + "/api/route/state")
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	var st struct {
		Peers []struct{ ID string } `json:"peers"`
	}
	if json.NewDecoder(resp.Body).Decode(&st) != nil || len(st.Peers) == 0 {
		return ""
	}
	return st.Peers[0].ID
}

var ansiRE = regexp.MustCompile(`\x1b\[[0-9;]*[a-zA-Z]`)

// stripANSI also repairs the bytes. A capture is whatever a terminal wrote, and when
// `timeout` kills a process mid-write the tail is half a box-drawing character — the first
// generated page was not valid UTF-8 and the wiki build could not read it. Invalid sequences
// are replaced rather than dropped silently, so a mangled tail is visible as such.
func stripANSI(s string) string {
	return strings.ToValidUTF8(ansiRE.ReplaceAllString(s, ""), "\uFFFD")
}

func looksLikeError(s string) bool {
	l := strings.ToLower(strings.TrimSpace(s))
	return strings.HasPrefix(l, "error") || strings.Contains(l, "exit status 127") ||
		strings.Contains(l, "not found") && len(l) < 120
}

// parseTaglines reads the one-line descriptions out of controller/cmdhelp.go. Reading them is
// the point: the tour then cannot describe a command differently from its own help.
func parseTaglines(path string) (map[string]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	re := regexp.MustCompile(`\n\t"([a-z0-9-]+)": \{\n\t\ttagline:\s*"((?:[^"\\]|\\.)*)"`)
	out := map[string]string{}
	for _, m := range re.FindAllStringSubmatch(string(b), -1) {
		out[m[1]] = strings.ReplaceAll(m[2], `\"`, `"`)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no taglines matched — the help file's shape changed")
	}
	return out, nil
}

func render(results []result, taglines map[string]string, peer string) string {
	var b strings.Builder
	var live, shellN, cardN, noneN, proseN, errN int
	for _, r := range results {
		switch {
		case r.entry.Kind == KindProse:
			proseN++
		case r.entry.Kind == KindNone || r.skipped:
			noneN++
		case r.entry.Kind == KindCard:
			cardN++
		case r.entry.Kind == KindShell:
			shellN++
		default:
			live++
		}
		if r.errored {
			errN++
		}
	}

	b.WriteString("# Feature Tour\n\n")
	b.WriteString("**Generated, not written.** `scripts/wiki-tour.sh` runs each feature against " +
		"a live demo mesh and pastes back what it got; every command's description is read from " +
		"`controller/cmdhelp.go` rather than retyped here, and a test fails if a command exists " +
		"that this page does not mention. Re-run it and the page changes with the code.\n\n")
	b.WriteString("**Read the fourth column.** A tour that claims to cover everything has to be " +
		"explicit about what it could not run, or it is a brochure:\n\n")
	b.WriteString("| | meaning |\n|---|---|\n")
	b.WriteString("| 🟢 **live** | run against the live mesh; the output below is verbatim |\n")
	b.WriteString("| 🔧 **local** | run on the operator host — build tooling, linting, tests |\n")
	b.WriteString("| 📸 **picture** | the feature IS a picture, so it is a screenshot |\n")
	b.WriteString("| ⚪ **not here** | not demonstrable in this lab, with the reason. " +
		"No Windows, no Active Directory, no SMB service — or it would change a host we do not own |\n")
	b.WriteString("| 📖 **reasoning** | a wiki page that documents judgement rather than a " +
		"runnable feature. A screenshot of a judgement is still a judgement |\n")
	b.WriteString("| 🔴 **errored** | it ran and failed. The failure is the evidence and is pasted as it came |\n\n")
	fmt.Fprintf(&b, "This run: **%d live · %d local · %d screenshots · %d not demonstrable here · "+
		"%d pages of reasoning**", live, shellN, cardN, noneN, proseN)
	if errN > 0 {
		fmt.Fprintf(&b, " · **%d errored** (kept, not hidden)", errN)
	}
	b.WriteString(".\n\n")
	if peer != "" {
		fmt.Fprintf(&b, "On-rascal commands ran on `%s`. ", peer[:16])
	}
	b.WriteString("The lab is four Linux rascals in a docker network, which is why every " +
		"Windows- and AD-facing command below is ⚪ rather than 🟢: photographing those against " +
		"a container with no KDC would be a screenshot of an error message presented as a " +
		"feature.\n\n")
	b.WriteString("> The demo mesh is disposable and its PSK is regenerated on every redeploy. " +
		"Peer ids, ports and addresses in the captures below belong to that lab and nothing else.\n\n")

	// Group by wiki page, pages in the order they appear in the manifest.
	var pages []string
	seen := map[string]bool{}
	byPage := map[string][]result{}
	for _, r := range results {
		p := r.entry.Page
		if !seen[p] {
			seen[p] = true
			pages = append(pages, p)
		}
		byPage[p] = append(byPage[p], r)
	}
	sort.Strings(pages)

	for _, p := range pages {
		fmt.Fprintf(&b, "## %s\n\n", strings.ReplaceAll(p, "-", " "))
		for _, r := range byPage[p] {
			renderEntry(&b, r, taglines)
		}
	}

	b.WriteString("## What this page is not\n\n")
	b.WriteString("- **Not a coverage claim about the code.** Every command in " +
		"`controller/cmdhelp.go` appears here, enforced by a test — but appearing with a reason " +
		"why it could not run is not the same as working.\n")
	b.WriteString("- **Not a demonstration against defences.** The lab has no EDR, no AV and no " +
		"segmentation. Nothing below was evaded; it was simply not opposed.\n")
	b.WriteString("- **Not stable output.** Peer ids change on every redeploy, and several " +
		"captures include timings and ports from one specific run.\n")
	b.WriteString("- **The screenshots are palette-quantised** to 128 colours so the " +
		"single-file offline wiki stays openable (6 MB of captures become 1.4 MB). That is a " +
		"size change, not an evidence change — but it is lossy, and the originals are not kept.\n")
	b.WriteString("- **Several captures are usage text, not a result.** `recon`, `relay`, " +
		"`persist` and `deaddrop-encode` print how to be called, because calling them properly " +
		"needs credentials, an SMB host or a published carrier image that this lab does not " +
		"have. Usage text is honest evidence that the command exists and is wired; it is not " +
		"evidence that it works.\n")
	b.WriteString("- **Not a substitute for the honesty contract.** Each feature's own rest-gaps " +
		"live with the feature, in [OpSec and Honesty Contract](#opsec-and-honesty-contract) " +
		"and in the per-command notes of the [Command Reference](#command-reference).\n")
	return b.String()
}

func renderEntry(b *strings.Builder, r result, taglines map[string]string) {
	e := r.entry
	badge := "🟢 live"
	switch {
	case e.Kind == KindProse:
		badge = "📖 reasoning"
	case e.Kind == KindNone || r.skipped:
		badge = "⚪ not here"
	case e.Kind == KindCard:
		badge = "📸 picture"
	case e.Kind == KindShell:
		badge = "🔧 local"
	}
	if r.errored {
		badge = "🔴 errored"
	}
	fmt.Fprintf(b, "### `%s` — %s\n\n", e.ID, badge)
	if tl := taglines[e.ID]; tl != "" {
		fmt.Fprintf(b, "%s\n\n", tl)
	}
	switch {
	case r.shot != "":
		fmt.Fprintf(b, "![%s](%s)\n\n", e.ID, r.shot)
	case e.Kind == KindProse:
		fmt.Fprintf(b, "**This page documents reasoning, not a runnable feature:** %s\n\n", e.Reason)
	case r.skipped || e.Kind == KindNone:
		reason := e.Reason
		if reason == "" {
			reason = "no reason recorded — which is itself a defect in the manifest"
		}
		fmt.Fprintf(b, "**Not demonstrated here:** %s\n\n", reason)
	case r.output != "":
		where := "operator REPL"
		if e.Peer {
			where = "on the rascal"
		}
		switch e.Kind {
		case KindShell:
			where = "operator host"
		case KindExec:
			where = "console API"
		}
		fmt.Fprintf(b, "```console\n$ %s          # %s\n%s\n```\n\n", e.Cmd, where, clip(r.output, 2400))
	default:
		b.WriteString("Ran and returned nothing. An empty answer is recorded as empty rather " +
			"than filled in.\n\n")
	}
	if e.Caveat != "" {
		fmt.Fprintf(b, "> %s\n\n", e.Caveat)
	}
}

// clip cuts on RUNE boundaries. Cutting on bytes produced a file the wiki build could not
// decode — these outputs are full of box-drawing characters and raccoons.
func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "\n… clipped at " + fmt.Sprint(n) + " characters; the rest is the same shape"
}

func die(err error) {
	fmt.Fprintln(os.Stderr, "wiki-tour:", err)
	os.Exit(1)
}
