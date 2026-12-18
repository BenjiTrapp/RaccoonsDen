package main

import (
	"encoding/base64"
	"fmt"
	"os"
	"strconv"
	"strings"

	"internal/sync-mesh/pkg/bof"
)

// bofpack.go — controller-side Beacon-argument packer.
//
// A generically-run BOF (`bof <file>` / `armory exec <name>` / `armory run <id>`)
// receives exactly ONE args token, which the rascal base64-decodes into the raw
// BeaconData buffer and walks with BeaconDataExtract/Int/Short (see
// pkg/bof.PackArgs on the wire side, pkg/bof/loader_*.go go_BeaconData* on the
// rascal side). Historically the operator had to hand-build that blob. This
// packer lets them type the logical argument vector instead — the controller
// packs it exactly the way the rascal expects.
//
// Format follows Cobalt Strike's bof_pack() type letters (the de-facto BOF
// convention echoed by tools like NimSyscallPacker / ReflectivePluginLoader), so
// BOFs written against that contract pack unchanged. Each CLI token may carry a
// type prefix; a BARE token is a string (the common case — e.g. every gporoll
// argument), so most invocations need no prefixes at all:
//
//	z:<s>  |  <s>    CS string   (int32 length + bytes + NUL)  -> BeaconDataExtract
//	i:<n>            int32       (raw little-endian, 4 bytes)   -> BeaconDataInt
//	s:<n>            int16       (raw little-endian, 2 bytes)   -> BeaconDataShort
//	b64:<data>       binary blob (int32 length + raw bytes)     -> BeaconDataExtract
//	file:<path>      file bytes  packed as a binary blob        -> BeaconDataExtract
//
// A token whose text before ':' is not a known type letter is taken verbatim as
// a string, so registry paths / values that contain ':' (e.g. C:\…) still pack
// correctly; use an explicit z: to force any literal string.
//
// Integers accept Go's 0x / 0o / 0b / decimal forms (strconv base 0).
func packBeaconArgs(tokens []string) (string, error) {
	packed := make([]interface{}, 0, len(tokens))
	for _, t := range tokens {
		typ, val := splitPackToken(t)
		switch typ {
		case "z":
			packed = append(packed, val)
		case "i":
			n, err := strconv.ParseInt(val, 0, 32)
			if err != nil {
				return "", fmt.Errorf("i:%s is not an int32: %w", val, err)
			}
			packed = append(packed, int32(n))
		case "s":
			n, err := strconv.ParseInt(val, 0, 16)
			if err != nil {
				return "", fmt.Errorf("s:%s is not an int16: %w", val, err)
			}
			packed = append(packed, int16(n))
		case "b64":
			b, err := base64.StdEncoding.DecodeString(val)
			if err != nil {
				return "", fmt.Errorf("b64:%s is not valid base64: %w", val, err)
			}
			packed = append(packed, b)
		case "file":
			b, err := os.ReadFile(val)
			if err != nil {
				return "", fmt.Errorf("file:%s: %w", val, err)
			}
			packed = append(packed, b)
		default:
			return "", fmt.Errorf("unknown arg type %q in %q (want z|i|s|b64|file)", typ, t)
		}
	}
	return base64.StdEncoding.EncodeToString(bof.PackArgs(packed...)), nil
}

// splitPackToken separates a type prefix from its value. Only the known type
// letters are treated as prefixes; anything else (including a value that merely
// contains a ':') is returned whole as a string.
func splitPackToken(t string) (typ, val string) {
	if i := strings.IndexByte(t, ':'); i > 0 {
		switch t[:i] {
		case "z", "i", "s", "b64", "file":
			return t[:i], t[i+1:]
		}
	}
	return "z", t
}

// packSepIndex returns the index of the "--" packer opt-in separator, or -1.
func packSepIndex(toks []string) int {
	for i, t := range toks {
		if t == "--" {
			return i
		}
	}
	return -1
}

// splitEntryAndPackArgs interprets the trailing tokens of a bof / armory-exec
// invocation. The packer is opt-in via a "--" separator, which keeps the legacy
// single pre-packed base64 token working unchanged:
//
//	(no "--")        -> legacy: entry = tok[0] if present, rawArgs = tok[1] if present
//	tok... -- a b c  -> entry = tok[0] if present (else "go"), pack a b c
//	-- a b c         -> entry "go", pack a b c
//
// Returns (entry, rawArgsToken, packed?, err). When packed is false the caller
// uses rawArgs as the single args token exactly as before.
func splitEntryAndPackArgs(toks []string, defaultEntry string) (entry, rawArgs string, packed bool, err error) {
	entry = defaultEntry
	sep := packSepIndex(toks)
	if sep < 0 {
		// Legacy positional form: [entry] [rawArgsToken].
		if len(toks) >= 1 {
			entry = toks[0]
		}
		if len(toks) >= 2 {
			rawArgs = toks[1]
		}
		return entry, rawArgs, false, nil
	}
	// Pack form. At most one token may precede "--" (the entry point).
	switch sep {
	case 0:
		// "-- args…": default entry.
	case 1:
		entry = toks[0]
	default:
		return "", "", false, fmt.Errorf("at most one entry token may precede \"--\" (got %d)", sep)
	}
	blob, err := packBeaconArgs(toks[sep+1:])
	if err != nil {
		return "", "", false, err
	}
	return entry, blob, true, nil
}
