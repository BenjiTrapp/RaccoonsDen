// Package execbof ships the prebuilt direct-exec BOF and the helpers to run it.
//
// It is the "quieter run" counterpart to the shell-based `run` command: instead
// of executing a command line through /bin/sh -c (the shell fallback), the BOF
// fork()+execvp()s the target binary DIRECTLY, in the rascal's own process, with
// no shell intermediary. The process tree loses the /bin/sh node and its
// `sh -c "<cmdline>"` command-line artifact:
//
//	plain run:   rascal ── /bin/sh ── <target>
//	run --bof:   rascal ── <target>
//
// HONESTY / REST-GAPS (surfaced, not hidden):
//   - This STILL spawns a child process. Kernel/EDR process-creation telemetry
//     (auditd execve, Sysmon-for-Linux EID 1, the rascal→target parent-PID edge)
//     is UNCHANGED. Only the intermediate shell and its command line are removed.
//     This is tree-shaping, not a detection bypass. Paired detection:
//     detection/sigma/direct_exec_bof.yml.
//   - Windows (COFF) is NOT built. A no-cmd.exe CreateProcess variant is a
//     documented rest-gap; Object("windows", …) returns ErrUnsupportedPlatform
//     and `run --bof` degrades to an honest error on Windows rascals.
//   - No stdin/interactive channel: the child inherits no controlling TTY. Like
//     the shell `run`, this is one-shot request/response by design.
package execbof

import (
	"embed"
	"errors"
	"fmt"

	"internal/sync-mesh/pkg/bof"
)

//go:embed objs/execbof.elf.x64.o objs/execbof.elf.arm64.o
var objFS embed.FS

// ErrUnsupportedPlatform is returned when no direct-exec BOF object exists for
// the requested OS/arch (currently: any non-Linux OS — the Windows COFF variant
// is a documented rest-gap).
var ErrUnsupportedPlatform = errors.New("execbof: no direct-exec BOF for this platform (Windows COFF is a rest-gap; use `run` instead)")

// Object returns the embedded ELF BOF for the given target OS/arch. os is
// "linux" (or ""); arch is "x64"/"amd64" or "arm64"/"aarch64".
func Object(os, arch string) ([]byte, error) {
	switch os {
	case "linux", "":
		// ok
	default:
		return nil, ErrUnsupportedPlatform
	}
	var name string
	switch arch {
	case "arm64", "aarch64":
		name = "objs/execbof.elf.arm64.o"
	case "x64", "amd64", "x86_64", "":
		name = "objs/execbof.elf.x64.o"
	default:
		return nil, fmt.Errorf("execbof: unsupported arch %q", arch)
	}
	data, err := objFS.ReadFile(name)
	if err != nil {
		return nil, fmt.Errorf("execbof: embedded object %s missing: %w", name, err)
	}
	return data, nil
}

// PackArgv packs argv for the BOF: argc as a decimal string (Extract-consistent,
// avoiding the loader's length-prefixed-vs-bare Int() ambiguity) followed by
// each argv element as a NUL-terminated string. Must match the parse order in
// bof-src/execbof/execbof.c.
func PackArgv(argv []string) []byte {
	packed := make([]interface{}, 0, len(argv)+1)
	packed = append(packed, fmt.Sprintf("%d", len(argv)))
	for _, a := range argv {
		packed = append(packed, a)
	}
	return bof.PackArgs(packed...)
}

// Run selects the embedded object for the given OS/arch, executes the target
// argv directly (no shell), and returns the child's captured stdout+stderr plus
// a trailer line with the exit code. argv[0] is the program (PATH-searched via
// execvp); argv[1:] its arguments. Execution happens only where the BOF loader
// is active (Linux, matching arch) — on other platforms bof.Run reports the
// mismatch.
func Run(os, arch string, argv []string) (string, error) {
	if len(argv) == 0 || argv[0] == "" {
		return "", errors.New("execbof: empty argv")
	}
	obj, err := Object(os, arch)
	if err != nil {
		return "", err
	}
	res := bof.Run(obj, "go", PackArgv(argv))
	if res.Err != nil {
		return res.Output, res.Err
	}
	return res.Output, nil
}
