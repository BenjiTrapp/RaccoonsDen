package scripts

// CI SPENDING GUARDS.
//
// A workflow is a file nothing in the Go build reads, so a change that doubles
// the bill is invisible until the bill arrives. It did arrive: the repository's
// Actions budget was exhausted, and the cause was measurable afterwards —
// across 40 runs the garble job alone was 442 of 911 billed minutes (49%), and
// workflow_dispatch accounted for 483 billed minutes because every "just check
// CI" dispatch dragged the obfuscated matrix along with it.
//
// These tests encode the three properties that fix cost the most, each with the
// measurement in its failure message so the next person does not have to
// rediscover it:
//
//  1. macOS runners bill at 10x. Nothing here needs one.
//  2. The garble job must not fire on a bare dispatch.
//  3. Every job needs a timeout, because a timeout is a spending cap.
//
// They do NOT assert anything about correctness of the builds — that is what
// the workflows themselves and ci-local are for.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	yaml "go.yaml.in/yaml/v2"
)

type wfJob struct {
	RunsOn         any    `yaml:"runs-on"`
	If             string `yaml:"if"`
	TimeoutMinutes int    `yaml:"timeout-minutes"`
	Strategy       struct {
		Matrix map[string]any `yaml:"matrix"`
	} `yaml:"strategy"`
}

type workflow struct {
	Name string            `yaml:"name"`
	Jobs map[string]wfJob  `yaml:"jobs"`
	On   map[string]any    `yaml:"on"`
	Env  map[string]string `yaml:"env"`
}

func loadWorkflows(t *testing.T) map[string]workflow {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join("..", ".github", "workflows", "*.yml"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no workflows found: %v", err)
	}
	out := map[string]workflow{}
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		var w workflow
		if err := yaml.Unmarshal(b, &w); err != nil {
			t.Fatalf("%s: %v", filepath.Base(p), err)
		}
		out[filepath.Base(p)] = w
	}
	return out
}

// macOS runners bill at 10x linux. The release workflow used two of them to
// cross-compile darwin binaries that CGO_ENABLED=0 builds anywhere — measured
// during v0.5.1, where both Mach-O binaries were produced in a linux container
// and verified with `file`.
func TestNoWorkflowUsesAMacOSRunner(t *testing.T) {
	for name, w := range loadWorkflows(t) {
		raw, err := os.ReadFile(filepath.Join("..", ".github", "workflows", name))
		if err != nil {
			t.Fatal(err)
		}
		body := string(raw)
		for _, needle := range []string{"macos-latest", "macos-13", "macos-14", "macos-15"} {
			if !strings.Contains(body, needle) {
				continue
			}
			// A macOS runner is allowed, but only with a reason that says what it
			// buys — because the default assumption should be that it buys nothing.
			if !strings.Contains(body, "RUNTIME") && !strings.Contains(body, "needs a real macOS") {
				t.Errorf("%s uses %s and does not say what a macOS runner buys. It bills at "+
					"10x linux, and kitgen's darwin binaries were MEASURED to cross-compile "+
					"from a linux container (CGO_ENABLED=0, Mach-O arm64 and x86_64 verified "+
					"with `file`). If something must actually RUN on macOS, say so in a "+
					"comment containing \"RUNTIME\".", name, needle)
			}
		}
		_ = w
	}
}

// The obfuscated-build matrix is the most expensive thing in the repository. It
// must not run just because someone dispatched the workflow to look at the
// ordinary jobs.
func TestTheGarbleJobDoesNotRunOnABareDispatch(t *testing.T) {
	w, ok := loadWorkflows(t)["ci.yml"]
	if !ok {
		t.Fatal("ci.yml not found")
	}
	job, ok := w.Jobs["garble"]
	if !ok {
		t.Skip("no garble job any more")
	}
	cond := strings.Join(strings.Fields(job.If), " ")
	if cond == "" {
		t.Fatal("the garble job has no `if` at all, so it runs on every push — across 40 runs " +
			"it was 442 of 911 billed minutes")
	}
	// A bare `github.event_name == 'workflow_dispatch'` is the expensive form.
	if strings.Contains(cond, "github.event_name == 'workflow_dispatch'") &&
		!strings.Contains(cond, "inputs.garble") {
		t.Errorf("the garble job fires on ANY workflow_dispatch:\n  %s\n"+
			"Measured: dispatch accounted for 483 billed minutes, almost all of it this job. "+
			"Gate it behind an input so a dispatch to check ordinary CI stays cheap.", cond)
	}
	if !strings.Contains(cond, "schedule") || !strings.Contains(cond, "refs/tags/") {
		t.Errorf("the garble job no longer runs on the schedule or on tags:\n  %s\n"+
			"Those are the two places it has to run — a release must not ship an "+
			"obfuscated build nobody compiled.", cond)
	}
}

// A timeout is a spending cap, not just a hang detector. A hung windows job
// bills at 2x for the whole timeout.
func TestEveryJobHasATimeout(t *testing.T) {
	for name, w := range loadWorkflows(t) {
		for jobName, job := range w.Jobs {
			if job.TimeoutMinutes == 0 {
				t.Errorf("%s / %s has no timeout-minutes. GitHub's default is 360 minutes, "+
					"which on a windows runner is 720 billed minutes for one hung job.",
					name, jobName)
				continue
			}
			// And an unreasonably large one is the same problem with extra steps.
			if job.TimeoutMinutes > 60 {
				t.Errorf("%s / %s has timeout-minutes: %d. The largest MEASURED needs in this "+
					"repo are the test job at 27.4 min and build's windows leg at 20.9 min, "+
					"both in run 44520956929 — the first run in which either finished. The "+
					"test job's own `go test -race -short ./pkg/...` step is the variable "+
					"part, measured at 10.2, 14.4, 16.8, 17.4 and 17.9 min on identical "+
					"trees; it carried -cover until run 44757076361 put the job 0.6 min "+
					"from its cap, and dropping it took ~21%% off the step. Nothing has "+
					"been measured to need more than ~30. A big timeout is a big hole to "+
					"fall into, and on a windows runner it bills at 2x.",
					name, jobName, job.TimeoutMinutes)
			}
		}
	}
}

// Every workflow must cancel superseded runs, or a burst of pushes bills for
// all of them. The release workflow is the documented exception: cancelling a
// half-finished release upload is worse than paying for it.
func TestWorkflowsCancelSupersededRuns(t *testing.T) {
	for name := range loadWorkflows(t) {
		raw, err := os.ReadFile(filepath.Join("..", ".github", "workflows", name))
		if err != nil {
			t.Fatal(err)
		}
		body := string(raw)
		if !strings.Contains(body, "concurrency:") {
			t.Errorf("%s has no concurrency group, so a burst of pushes runs every one of them "+
				"to completion and bills for all of them", name)
			continue
		}
		if name == "release.yml" {
			continue // cancelling a release mid-upload leaves a half-populated release
		}
		if !strings.Contains(body, "cancel-in-progress: true") {
			t.Errorf("%s has a concurrency group but does not cancel in progress, which is the "+
				"half that saves anything", name)
		}
	}
}

// The fuzz split must stay justified by INPUT SURFACE, not quietly become
// "nothing runs on a push".
//
// FuzzUnmarshalMessage parses bytes that arrive from a peer over the network —
// the one target where a malformed input is an attacker's choice rather than an
// operator's. It runs on every push. The bof targets parse artefacts the
// operator supplies locally, and run weekly.
func TestAtLeastOneFuzzTargetRunsOnEveryPush(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", ".github", "workflows", "security.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var w struct {
		Jobs map[string]struct {
			Strategy struct {
				Matrix struct {
					Include []map[string]string `yaml:"include"`
				} `yaml:"matrix"`
			} `yaml:"strategy"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(raw, &w); err != nil {
		t.Fatal(err)
	}
	job, ok := w.Jobs["fuzz"]
	if !ok {
		t.Fatal("the fuzz job is gone")
	}
	always := 0
	for _, m := range job.Strategy.Matrix.Include {
		switch m["when"] {
		case "always":
			always++
		case "weekly":
		case "":
			t.Errorf("fuzz target %q has no `when`, so the cost/coverage split is implicit",
				m["target"])
		default:
			t.Errorf("fuzz target %q has when=%q, which the step's gate does not understand",
				m["target"], m["when"])
		}
	}
	if always == 0 {
		t.Error("no fuzz target runs on a push any more. This framework parses inputs that " +
			"arrive from a peer; the protocol target is the one that must not wait for Monday.")
	}
	// And the weekly ones need somewhere to run.
	if !strings.Contains(string(raw), "schedule:") {
		t.Error("security.yml has weekly fuzz targets and no schedule trigger, so they run " +
			"nowhere at all")
	}
}
