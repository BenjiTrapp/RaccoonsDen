package main

// BUILD PREFLIGHT — what this host can actually build, before anything is built.
//
// WHY. The Evasion Builder offers four strategies and four delivery modes, and
// which combinations work depends on toolchains that may or may not be on this
// machine. None of that was visible: the operator configured a profile, pressed
// Execute, and learned from a failed stage several seconds in that `nim` was not
// installed. Two combinations cannot work at all, and that was also only
// discoverable by trying.
//
// THE SPLIT. The RULES live in pkg/buildreq as pure functions, so they can be
// tested against a stated set of tools rather than against whatever happens to
// be installed on the machine running the tests. This file does the impure half:
// it looks at the host and reports what it found, including the version, because
// "go: present" and "go: 1.26.1 at /usr/local/go/bin/go" are different answers
// and only the second can be checked.
//
// WHAT IT DOES NOT CLAIM. Presence is not function. A `go` on PATH may still
// fail to build; a `docker` binary says nothing about whether the daemon is
// running. The docker daemon IS probed, because that one is cheap and is the
// most common way the strategy fails — but the rest is presence only, and the
// response says so.

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

	"internal/sync-mesh/pkg/buildreq"
)

// toolProbe is what the host actually has.
type toolProbe struct {
	Key     string `json:"key"`
	Binary  string `json:"binary"`
	Present bool   `json:"present"`
	Path    string `json:"path,omitempty"`
	Version string `json:"version,omitempty"`
	// Note carries what the probe could not establish, so a half-answer is
	// never shown as a whole one.
	Note string `json:"note,omitempty"`
}

// probeTimeout bounds each `--version` call.
//
// A VERSION CALL CAN HANG. `docker version` against a dead daemon blocks until
// its own timeout, and a preflight that takes 30 s to say "docker is not usable"
// is a preflight the operator skips. Two seconds is enough for every one of
// these tools to print a version locally.
const probeTimeout = 2 * time.Second

// versionOf runs `bin <args>` and returns its first line, or "" with a reason.
func versionOf(bin string, args ...string) (string, string) {
	ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, args...).CombinedOutput()
	if ctx.Err() != nil {
		return "", "the version call did not finish within " + probeTimeout.String() +
			" — the binary is there but not answering"
	}
	if err != nil {
		line := strings.TrimSpace(firstLine(string(out)))
		if line == "" {
			line = err.Error()
		}
		return "", "the binary is on PATH but did not report a version: " + line
	}
	return strings.TrimSpace(firstLine(string(out))), ""
}

// firstLine lives in routeprobe.go; it trims and caps at 90 characters, which is
// ample for a version string and keeps a tool that prints a paragraph from
// filling the response.

// envOr honours the overrides the build engine itself honours, so the preflight
// probes the SAME binary the build would run. Probing `docker` while the engine
// runs $DOCKER would make the preflight confidently wrong.
func envOr(envKey, def string) string {
	if v := strings.TrimSpace(os.Getenv(envKey)); v != "" {
		return v
	}
	return def
}

// probeBuildTools looks at the host once.
func probeBuildTools() ([]toolProbe, map[string]bool) {
	mingwBin := envOr("MINGW_GCC", "x86_64-w64-mingw32-gcc")
	dockerBin := envOr("DOCKER", "docker")
	cargoBin := envOr("CARGO", "cargo")
	nasmBin := envOr("NASM", "nasm")
	cmakeBin := envOr("CMAKE", "cmake")
	muslX64 := envOr("MUSL_GCC_X64", "x86_64-linux-musl-gcc")
	muslArm64 := envOr("MUSL_GCC_ARM64", "aarch64-linux-musl-gcc")

	specs := []struct {
		key, bin string
		vargs    []string
	}{
		{buildreq.KeyGo, "go", []string{"version"}},
		{buildreq.KeyKitgen, "kitgen", nil},
		{buildreq.KeyGarble, "garble", []string{"version"}},
		{buildreq.KeyNim, "nim", []string{"--version"}},
		{buildreq.KeyMingw, mingwBin, []string{"--version"}},
		{buildreq.KeyDocker, dockerBin, []string{"version", "--format", "{{.Server.Version}}"}},

		// The Rust path. Without these rows buildreq's six-target table is dead
		// code: present[KeyCargo] would always be false, so every Rust verdict
		// would name cargo missing on a host that has it. Found by an
		// end-to-end run, after the table itself had been reviewed and tested.
		// cargo especially: it lives in ~/.cargo/bin, which is on an operator's
		// interactive PATH and often not on the controller's, so $CARGO is the
		// difference between a correct preflight and a confidently wrong one.
		{buildreq.KeyCargo, cargoBin, []string{"--version"}},
		{buildreq.KeyNasm, nasmBin, []string{"-v"}},
		{buildreq.KeyCMake, cmakeBin, []string{"--version"}},
		{buildreq.KeyMuslX64, muslX64, []string{"--version"}},
		{buildreq.KeyMuslArm64, muslArm64, []string{"--version"}},
	}

	var out []toolProbe
	present := map[string]bool{}
	for _, sp := range specs {
		p := toolProbe{Key: sp.key, Binary: sp.bin}
		path, err := exec.LookPath(sp.bin)
		if err != nil {
			out = append(out, p)
			continue
		}
		p.Present = true
		p.Path = path
		if len(sp.vargs) > 0 {
			v, note := versionOf(path, sp.vargs...)
			p.Version, p.Note = v, note
		}
		// THE DOCKER DAEMON IS THE EXCEPTION TO "PRESENCE ONLY".
		//
		// `docker` on PATH with a stopped daemon is the single most common way
		// the docker strategy fails, and the probe above asks for the SERVER
		// version — which only answers when the daemon is reachable. So a
		// version here means the daemon answered, and its absence means the
		// strategy will not work however present the binary is.
		if sp.key == buildreq.KeyDocker && p.Version == "" {
			p.Present = false
			if p.Note == "" {
				p.Note = "the binary is on PATH but the daemon did not answer"
			}
			p.Note = "NOT USABLE: " + p.Note + ". The build runs inside a container, " +
				"so a stopped daemon makes this strategy unavailable even though " +
				"the binary exists."
		}
		if sp.key == buildreq.KeyMingw && mingwBin != "x86_64-w64-mingw32-gcc" {
			p.Note = strings.TrimSpace(p.Note + " (from $MINGW_GCC)")
		}
		present[sp.key] = p.Present
		out = append(out, p)
	}
	return out, present
}

func registerBuildPreflight(mux *http.ServeMux) {
	mux.HandleFunc("/api/evasion/preflight", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		// The switches that change the answer come from the query, so the grid
		// updates as the operator changes the target OS or ticks garble rather
		// than showing a verdict for a configuration they are not in.
		q := r.URL.Query()
		// EVERY field an operator can set is read here. Until 2026-11-19 only
		// the first three were, which made pkg/buildreq's whole Rust path and
		// its gatekeeper/obfs blocks unreachable from this screen: the rules
		// existed, were tested, and no operator could ever see them.
		// TestEveryOperatorSettableOptionIsWiredIntoThePreflight fails if a new
		// field is added to Options and not wired here.
		opt := buildreq.Options{
			Garble:       q.Get("garble") == "1",
			GOOS:         q.Get("goos"),
			HasShellcode: q.Get("shellcode") == "1",
			Language:     q.Get("language"),
			RustTarget:   q.Get("rust_target"),
			// THE HOST THIS CONTROLLER RUNS ON, which is not the operator's
			// choice and so is not a query parameter. Until it was filled in,
			// every host-dependent block in the Rust table was skipped: both
			// `*-apple-darwin` triples reported WORKABLE on a Linux controller,
			// because cargo is all they need, and the build then failed. That is
			// the shape this whole screen exists to prevent.
			HostOS: func() string { os, _ := goHostOSArch(); return os }(),
			// Requirements on the CORE rather than on this host: a peer that
			// cannot send the knock frame, wrap its stream or present the
			// promised ClientHello fails as a connection that never completes,
			// with nothing naming the cause. That is why they belong in a
			// preflight at all.
			Gatekeeper: q.Get("gatekeeper") == "1",
			Obfs:       q.Get("obfs") == "1",
			TLSMimic:   q.Get("tls_mimic") == "1",
		}
		if opt.GOOS == "" {
			opt.GOOS = "windows"
		}

		tools, present := probeBuildTools()
		verdicts := buildreq.Evaluate(present, opt)
		minimal, best, honesty := buildreq.Plans(present, opt)

		workable := 0
		for _, v := range verdicts {
			if v.Workable {
				workable++
			}
		}

		json.NewEncoder(w).Encode(map[string]any{
			"tools":    tools,
			"verdicts": verdicts,
			"minimal":  minimal,
			"best":     best,
			"workable": workable,
			"total":    len(verdicts),
			"options":  opt,
			"honesty":  honesty,
			// THE RUST TARGETS, so the console's picker is filled from the
			// table the verdicts come from. A hard-coded list in the page
			// would eventually offer a triple pkg/buildreq has no
			// requirements row for — a buildable-looking option with no
			// verdict behind it, which is this screen's own failure mode one
			// field along. Sent for every language, because the page decides
			// what to show and a second round trip to learn the list would
			// race the first.
			"rust_targets": buildreq.RustTargetTriples(),
		})
	})
}
