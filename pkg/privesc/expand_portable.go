package privesc

// The placeholder expansion, in the PORTABLE file.
//
// It lived next to the Linux-only exploit driver first, which meant the tests
// that check it — and they are the guard against the nine broken templates —
// could not run on a developer's Mac. The expansion itself is pure string
// work with no platform in it, so there is no reason for it to be gated.

import (
	"encoding/base64"
	"strings"
)

// SudoPrefix is where a sudo template says the sudo invocation belongs.
//
// IT IS A PLACEHOLDER AND NOT A PREFIX THE ENGINE PREPENDS, and that is the fix
// for the worst bug this table has had. The templates carried no sudo at all
// and runTemplate added none, so `privesc exploit sudo-awk` ran awk AS THE
// UNPRIVILEGED USER and reported:
//
//	exploit sudo-awk (ran `id -u; id -un`): 1001 rd2
//
// — which an operator reads as a success. Only the `sudo-all` finding worked,
// because its hint was written by hand with `sudo -n` in it. Measured against
// the real engine in a lab container with a per-binary sudoers rule.
//
// Prepending would still be wrong for a pipe-shaped template: `echo … | tclsh`
// prefixed becomes `sudo -n echo … | tclsh`, which runs tclsh unprivileged and
// looks identical to a success. So each template states where sudo goes.
const SudoPrefix = "@SUDO@"

// ExpandSudo resolves @SUDO@. Called at SCAN time, because that is when the
// engine knows a finding is a sudo one — and it makes the ExploitHint shown to
// the operator a real, copy-pasteable command rather than a template.
func ExpandSudo(tmpl string) string {
	return strings.ReplaceAll(tmpl, SudoPrefix, "sudo -n ")
}

// expandTemplate substitutes the operator's command into a template.
//
// Two placeholders, both base64-based, because the environment does not survive
// sudo (see gtfobins.go's header for the measurement):
//
//	@CMD@  a safely-quoted shell word holding the decoded command, for argv
//	       slots: "$(printf %s <b64>|base64 -d)". Double-quoted command
//	       substitution preserves ANY content, newlines included.
//	@B64@  the raw base64, for decoding inside another language's string, or
//	       inside a context that is already double-quoted.
//
// The command text itself never appears in the result, so no quoting layer can
// break on it.
func expandTemplate(tmpl, cmd string) string {
	b64 := base64.StdEncoding.EncodeToString([]byte(cmd))
	tmpl = strings.ReplaceAll(tmpl, "@CMD@", `"$(printf %s `+b64+`|base64 -d)"`)
	return strings.ReplaceAll(tmpl, "@B64@", b64)
}

// ExpandTemplateForTest is the engine's own expansion, exported for the
// verification harnesses (cmd/gtfoprobe, cmd/privescprobe) and the tests.
//
// IN THE PORTABLE FILE deliberately. It lived next to the Linux-only driver
// first, and `go vet ./...` on a Mac then failed on the harness that calls it
// — but worse, the tests that guard the nine broken templates could not run
// off Linux either. The expansion is pure string work with no platform in it.
func ExpandTemplateForTest(tmpl, cmd string) string { return expandTemplate(tmpl, cmd) }

// expandTemplateForTestPortable is the in-package alias the tests use.
func expandTemplateForTestPortable(tmpl, cmd string) string { return expandTemplate(tmpl, cmd) }
