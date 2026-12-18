package command

import (
	"context"
	"encoding/base64"
	"fmt"
)

// BOF-PE support ---------------------------------------------------------------
//
// A "BOF-PE" is a COMPLETE native PE image (EXE/DLL) that an operator stores in
// the armory and ships over the mesh exactly like a COFF BOF — same signed
// envelope (Module S.6), same transfer-once in-memory cache (Module S.1), same
// `armory exec`/`push`/`run` verbs. The one difference is execution: a COFF/ELF
// BOF is a relocatable object loaded by the object loader (bof.Run) with a named
// entry point + beacon API; a BOF-PE is a full image with its own entry point,
// so the rascal runs it through the reflective PE loader (reflectiveExec →
// bof.RunPE on Windows / memfd on Linux — fileless, in-process, MITRE T1620).
//
// The `bof` and `bof-run` command handlers auto-detect a BOF-PE by its MZ magic
// AFTER the signature envelope has been verified/stripped, so BOF-PE inherits
// the exact same signing guarantee as a COFF BOF. No wire-protocol or cache
// change is needed: the cache stores raw bytes and the kind is recovered from
// the payload magic at run time.

// isBOFPE reports whether armory bytes are a full native PE image (a BOF-PE)
// rather than a relocatable COFF/ELF object.
func isBOFPE(data []byte) bool {
	return len(data) >= 2 && data[0] == 'M' && data[1] == 'Z'
}

// runBOFPE executes a cached/received BOF-PE through the reflective loader.
// nameTok sets argv[0] (the payload's self-name); the COFF entry-point default
// "go" is treated as "unset" since a PE has no such symbol. argsB64, if present,
// is a base64-encoded command line that is split into the remaining argv
// (whitespace-separated, honoring double quotes).
func runBOFPE(ctx context.Context, image []byte, nameTok, argsB64 string) (string, error) {
	argv0 := nameTok
	if argv0 == "" || argv0 == "go" {
		argv0 = "payload.exe"
	}
	argv := []string{argv0}
	if argsB64 != "" {
		raw, err := base64.StdEncoding.DecodeString(argsB64)
		if err != nil {
			return "", fmt.Errorf("decode BOF-PE command line: %w", err)
		}
		argv = append(argv, splitCommandLine(string(raw))...)
	}
	return reflectiveExec(ctx, image, argv, argv0, "")
}

// splitCommandLine splits a command-line string into argv fields on unquoted
// whitespace, honoring "double quotes" so an argument may contain spaces. It is
// deliberately simple (no backslash escaping) — enough for the typical native
// tool invocation an operator passes to a BOF-PE.
func splitCommandLine(s string) []string {
	var out []string
	var cur []rune
	inQuote := false
	have := false
	for _, r := range s {
		switch {
		case r == '"':
			inQuote = !inQuote
			have = true
		case (r == ' ' || r == '\t' || r == '\n' || r == '\r') && !inQuote:
			if have {
				out = append(out, string(cur))
				cur = cur[:0]
				have = false
			}
		default:
			cur = append(cur, r)
			have = true
		}
	}
	if have {
		out = append(out, string(cur))
	}
	return out
}
