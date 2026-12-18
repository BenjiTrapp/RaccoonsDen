package test

import (
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	yaml "go.yaml.in/yaml/v2"
)

// workflowRunStep is one `run:` script, with enough context to name it in a
// failure and to know which parser belongs to it.
type workflowRunStep struct {
	File  string // e.g. "ci.yml"
	Job   string
	Label string // the step's name, or "step <n>" when it has none
	Shell string // as resolved: the step's own, else the job's default, else ""
	Run   string
}

// collectWorkflowRunSteps reads every workflow and returns its run steps.
//
// SHARED BY BOTH PARSE GUARDS BELOW, deliberately. Two copies of this walk
// would be two things that can drift — one of them covering a newly added
// workflow file or a `defaults.run.shell` while the other does not — and this
// repo has already paid for that shape once: scripts/test/windows-required-
// tests.txt exists because ci.yml and run-windows-tests.sh were each carrying
// their own hand-maintained copy of one list.
func collectWorkflowRunSteps(t *testing.T) []workflowRunStep {
	t.Helper()

	root := repoRoot(t)
	workflowDir := filepath.Join(root, ".github", "workflows")
	entries, err := os.ReadDir(workflowDir)
	if err != nil {
		t.Fatalf("reading %s: %v", workflowDir, err)
	}

	// A workflow's shape, read only as far as these guards need: the steps'
	// run scripts and the shell each one asks for. Deliberately NOT a full
	// Actions schema — a partial struct cannot drift out of date with
	// fields it does not name.
	type step struct {
		Name  string `yaml:"name"`
		Run   string `yaml:"run"`
		Shell string `yaml:"shell"`
	}
	type job struct {
		Steps    []step `yaml:"steps"`
		Defaults struct {
			Run struct {
				Shell string `yaml:"shell"`
			} `yaml:"run"`
		} `yaml:"defaults"`
	}
	type workflow struct {
		Jobs map[string]job `yaml:"jobs"`
	}

	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || (!strings.HasSuffix(e.Name(), ".yml") && !strings.HasSuffix(e.Name(), ".yaml")) {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)
	if len(names) == 0 {
		t.Fatalf("no workflow files under %s — a guard built on this would pass by having "+
			"nothing to check, which is the failure mode they are themselves about",
			workflowDir)
	}

	var out []workflowRunStep
	for _, name := range names {
		path := filepath.Join(workflowDir, name)
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("reading %s: %v", path, err)
		}
		var wf workflow
		if err := yaml.Unmarshal(raw, &wf); err != nil {
			t.Errorf(".github/workflows/%s does not parse as YAML, so neither these guards "+
				"nor GitHub can read its steps: %v", name, err)
			continue
		}
		jobNames := make([]string, 0, len(wf.Jobs))
		for jn := range wf.Jobs {
			jobNames = append(jobNames, jn)
		}
		sort.Strings(jobNames)
		for _, jn := range jobNames {
			j := wf.Jobs[jn]
			for i, s := range j.Steps {
				if strings.TrimSpace(s.Run) == "" {
					continue
				}
				shell := s.Shell
				if shell == "" {
					shell = j.Defaults.Run.Shell
				}
				label := s.Name
				if label == "" {
					label = "step " + itoa(i)
				}
				out = append(out, workflowRunStep{
					File: name, Job: jn, Label: label, Shell: shell, Run: s.Run,
				})
			}
		}
	}
	return out
}

// interpreter returns the first word of a shell value: "bash -e {0}" and
// friends name the interpreter with runner flags after it.
func (s workflowRunStep) interpreter() string {
	if f := strings.Fields(s.Shell); len(f) > 0 {
		return f[0]
	}
	return ""
}

func (s workflowRunStep) where() string {
	return ".github/workflows/" + s.File + " :: job " + s.Job + " :: " + s.Label
}

// EVERY `run:` SCRIPT IN EVERY WORKFLOW MUST AT LEAST PARSE AS A SHELL
// SCRIPT, BECAUSE A STEP THAT CANNOT PARSE NEVER RUNS AND SAYS SO ONLY IN
// ITS OWN LOG.
//
// MEASURED DEFECT, which is why this file exists. ci.yml's "Test the
// relayalt configuration" step read:
//
//	run: |
//	  if go test -json -tags relayalt ... >> test-output.json; then
//	    echo "the relayalt configuration passed"
//
// and nothing more: the `else`, the `fi` and the step's own `shell: bash`
// line were absent, so YAML ended the block scalar at the next, less
// indented comment. Bash then refused the script with "line 6: syntax
// error: unexpected end of file" and exited 2 — before running a single
// test. The step had therefore NEVER executed `go test -tags relayalt` on
// any commit, while presenting in the job list as a step that tests that
// configuration. Eleven packages' worth of a whole build tag, including
// pkg/command and controller, were unrun and looked covered.
//
// That is the shape this guard exists for: not a test that fails, but a
// check that silently never happens. `bash -n` is the same oracle the
// runner itself applies — it parses without executing — so a step this
// test accepts is one bash will at least begin.
//
// WHAT IT DOES NOT CHECK, stated rather than implied:
//
//   - It is a PARSE check, not a correctness check. A script that parses
//     and does the wrong thing passes here, as it should; that is what the
//     steps' own assertions are for.
//   - A step with `shell: pwsh`, `powershell`, `cmd` or `python` is skipped
//     outright, because bash is the wrong parser for it and running it
//     anyway would produce false failures, which is how a guard gets
//     weakened or deleted. The pwsh half is now covered by
//     TestEveryPowerShellRunScriptParses below; `cmd` and `python` are not,
//     and no step uses either today.
//   - A step with NO `shell:` key is checked, because GitHub's default on
//     ubuntu and macOS runners is `bash -e {0}` and because the relayalt
//     defect above was exactly such a step. In a job whose matrix includes
//     windows-latest, that same shell-less step runs under pwsh on the
//     windows leg, so passing here is necessary but not sufficient for it.
//     release.yml's build-kitgen job and ci.yml's garble job are the two
//     with that shape today.
func TestEveryWorkflowRunScriptParsesAsShell(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skipf("bash is not on PATH (%v), so the parser this guard checks against is "+
			"unavailable — every workflow run script is therefore UNCHECKED on this host. "+
			"The CI job that runs this package is ubuntu-hosted, where bash is present.", err)
	}

	notBash := map[string]bool{
		"pwsh": true, "powershell": true, "cmd": true, "python": true,
	}

	steps := collectWorkflowRunSteps(t)
	tmp := t.TempDir()
	var checked, skipped int
	var broken []string

	for _, s := range steps {
		if notBash[s.interpreter()] {
			skipped++
			continue
		}
		checked++
		scriptPath := filepath.Join(tmp, "step.sh")
		if err := os.WriteFile(scriptPath, []byte(s.Run), 0o600); err != nil {
			t.Fatalf("writing the script for %s: %v", s.where(), err)
		}
		out, err := exec.Command(bash, "-n", scriptPath).CombinedOutput()
		if err == nil {
			continue
		}
		msg := strings.TrimSpace(string(out))
		// bash names the temp file; the reader needs the step, not
		// the path this test happened to write it to.
		msg = strings.ReplaceAll(msg, scriptPath, "<this step's run: script>")
		broken = append(broken, s.where()+
			"\n      "+strings.ReplaceAll(msg, "\n", "\n      ")+
			"\n      script as YAML parsed it:\n      "+
			strings.ReplaceAll(strings.TrimRight(s.Run, "\n"), "\n", "\n      "))
	}

	if checked == 0 {
		t.Fatalf("this guard found NO bash run step to check among %d run steps "+
			"(%d skipped as another shell) — it is blind, not the workflows clean",
			len(steps), skipped)
	}
	if len(broken) > 0 {
		t.Errorf("%d of %d bash run step(s) do not parse, so each one NEVER RUNS and reports "+
			"only a syntax error in its own log:\n\n  %s\n\nA truncated `if` with no `fi` is the "+
			"measured shape: YAML ends a `run: |` block at the first line indented no further "+
			"than the key, so a comment at the step's own indentation silently cuts the script "+
			"off.", len(broken), checked, strings.Join(broken, "\n\n  "))
	}
}

// powershellParser is the pwsh equivalent of `bash -n`: the language parser
// GitHub's own runner uses, asked to parse without executing. Written to a
// file rather than passed with -Command so the quoting stays readable.
const powershellParser = `
param([Parameter(Mandatory=$true)][string]$Path)
$errs = $null
[void][System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$null, [ref]$errs)
if ($errs) {
    $errs | ForEach-Object { "line $($_.Extent.StartLineNumber): $($_.Message)" }
    exit 1
}
`

// THE SAME CHECK FOR THE pwsh STEPS, which the guard above names as the half
// it cannot do.
//
// WHY THESE TWO IN PARTICULAR MATTER. Both pwsh steps live in ci.yml's
// test-windows job, and the 33-line one is "Prove the Windows-only tests
// actually ran": it greps a `go test -v` log for every name in
// scripts/test/windows-required-tests.txt and fails when one is missing. That
// step exists because a build-tag mistake would compile the Windows-only tests
// out and `go test` would still exit 0 with nothing to show. So it is the
// guard that proves a whole platform's coverage was not silently zero — and
// until this test, a truncated `if` in it would have made it exit non-zero
// with a parse error, which reads as "the gate failed" rather than "the gate
// never ran". The bash side of exactly that is on record in this file's
// header.
//
// WHAT IT DOES NOT CHECK, for the same reasons as its bash sibling: a parse is
// not a correctness check, and `cmd`/`python` steps remain unparsed (no step
// uses either). It also does not check the shell-less steps in windows-matrix
// jobs, which GitHub runs under pwsh there while the bash guard checks them as
// bash — release.yml's build-kitgen and ci.yml's garble. Those scripts have to
// be valid in BOTH shells, so the bash side is the stricter test of the two
// and running them through this parser as well would add nothing.
func TestEveryPowerShellRunScriptParses(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skipf("pwsh is not on PATH (%v), so the pwsh run steps are UNCHECKED on this "+
			"host. ubuntu-latest, where the CI job that runs this package lives, ships "+
			"PowerShell — so this skip means a local run, not a gap in CI.", err)
	}

	isPowerShell := map[string]bool{"pwsh": true, "powershell": true}

	steps := collectWorkflowRunSteps(t)
	tmp := t.TempDir()
	parserPath := filepath.Join(tmp, "parse.ps1")
	if err := os.WriteFile(parserPath, []byte(powershellParser), 0o600); err != nil {
		t.Fatalf("writing the parser script: %v", err)
	}

	var checked int
	var broken []string
	for _, s := range steps {
		if !isPowerShell[s.interpreter()] {
			continue
		}
		checked++
		// .ps1, because ParseFile dispatches on the extension and GitHub
		// itself writes the step to a .ps1 before dot-sourcing it.
		scriptPath := filepath.Join(tmp, "step.ps1")
		if err := os.WriteFile(scriptPath, []byte(s.Run), 0o600); err != nil {
			t.Fatalf("writing the script for %s: %v", s.where(), err)
		}
		out, err := exec.Command(pwsh, "-NoProfile", "-NonInteractive",
			"-File", parserPath, scriptPath).CombinedOutput()
		if err == nil {
			continue
		}
		msg := strings.TrimSpace(string(out))
		msg = strings.ReplaceAll(msg, scriptPath, "<this step's run: script>")
		broken = append(broken, s.where()+
			"\n      "+strings.ReplaceAll(msg, "\n", "\n      ")+
			"\n      script as YAML parsed it:\n      "+
			strings.ReplaceAll(strings.TrimRight(s.Run, "\n"), "\n", "\n      "))
	}

	if checked == 0 {
		t.Fatalf("this guard found NO pwsh run step among %d run steps, which cannot be "+
			"right: ci.yml's test-windows job has two. The shell resolution or the walk is "+
			"wrong, and the guard is blind rather than the workflows clean", len(steps))
	}
	if len(broken) > 0 {
		t.Errorf("%d of %d pwsh run step(s) do not parse, so each one NEVER RUNS and reports "+
			"only a parse error in its own log:\n\n  %s", len(broken), checked,
			strings.Join(broken, "\n\n  "))
	}
	t.Logf("%d pwsh run step(s) parsed", checked)
}

// itoa is strconv.Itoa for the one unnamed-step case above, kept local so
// this file's imports stay to what the guards themselves need.
func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}
