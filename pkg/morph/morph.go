// Package morph implements runtime binary morphing (Module I): an operator can
// push a freshly-permuted, Ed25519-signed rascal variant to a running implant,
// which verifies the signature against the baked-in operator key(s), replaces
// its own on-disk image, and re-executes in place (same PID) via the new
// binary.
//
// This turns the build-time permutation done by kitgen (unique per-build
// hashes) into a live capability: rotate the on-host binary's hash/signature
// on demand to shed a burned indicator without redeploying.
//
// Signature scheme: the operator signs the raw bytes of the new binary with
// their Ed25519 private key (the same key baked into pkg/signing). The implant
// calls signing.Verify over the file bytes — no new trust root is introduced.
package morph

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"internal/sync-mesh/pkg/signing"
)

var (
	// ErrUnsupported is returned by ReplaceSelfAndExec on platforms without
	// syscall.Exec (e.g. Windows). Documented rest-gap: a spawn-new + exit
	// handoff would be required there and is not implemented.
	ErrUnsupported = errors.New("runtime morphing not supported on this platform (needs unix syscall.Exec)")

	// ErrBadSignature means the operator signature did not verify against any
	// configured operator public key.
	ErrBadSignature = errors.New("binary signature verification failed")

	// ErrNotExecutable means the payload does not carry a recognised native
	// executable magic (ELF / Mach-O / PE) — refuse to exec arbitrary bytes.
	ErrNotExecutable = errors.New("payload does not look like a native executable")

	// ErrEmpty means an empty payload was supplied.
	ErrEmpty = errors.New("empty binary payload")
)

// Digest returns the hex SHA-256 of b, used for operator-facing confirmation
// and audit lines (never the binary itself).
func Digest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// VerifiedLine is the operator-facing answer to `morph verify`.
//
// IT LIVES HERE, not in pkg/command, for the same reason AssembleExecOutput
// does: it is the one string a second implementation must reproduce, and
// producing it needs a trusted operator key — which pkg/command's test binary
// deliberately does not have, because signing.AddOperatorKey mutates
// process-global trust and cannot be undone. With the line here, the vectors
// can establish a key in a test binary of their own.
func VerifiedLine(path string, size int, digest string) string {
	return fmt.Sprintf("verified: %s (%d bytes, sha256 %s) — signature OK, executable OK; ready to morph",
		path, size, digest)
}

// SwapNotice is the out-of-band progress note emitted immediately before the
// re-exec, because syscall.Exec replaces the process image and the ordinary
// response never fires. Without a progress sink in the context it goes nowhere
// and the operator sees the implant reconnect instead — which is the reference's
// behaviour and not a gap in it.
func SwapNotice(size int, digest string) string {
	return fmt.Sprintf("morph: swapping to %d-byte variant (sha256 %s), re-executing in place now",
		size, digest)
}

// looksExecutable reports whether b begins with a known native-executable
// magic number: ELF, Mach-O (thin or fat, both endiannesses), or PE (MZ).
func looksExecutable(b []byte) bool {
	if len(b) < 4 {
		return false
	}
	switch {
	case b[0] == 0x7f && b[1] == 'E' && b[2] == 'L' && b[3] == 'F': // ELF
		return true
	case b[0] == 'M' && b[1] == 'Z': // PE / DOS
		return true
	case b[0] == 0xFE && b[1] == 0xED && b[2] == 0xFA && (b[3] == 0xCE || b[3] == 0xCF): // Mach-O BE
		return true
	case (b[0] == 0xCE || b[0] == 0xCF) && b[1] == 0xFA && b[2] == 0xED && b[3] == 0xFE: // Mach-O LE
		return true
	case b[0] == 0xCA && b[1] == 0xFE && b[2] == 0xBA && b[3] == 0xBE: // Mach-O universal (fat)
		return true
	}
	return false
}

// Verify checks the operator Ed25519 signature (base64) over the binary bytes.
func Verify(binary []byte, sigB64 string) error {
	if len(binary) == 0 {
		return ErrEmpty
	}
	if !signing.Verify(binary, sigB64) {
		return ErrBadSignature
	}
	return nil
}

// Prepare validates a candidate replacement binary: signature first, then that
// it is a plausible native executable. It performs no filesystem side effects.
func Prepare(binary []byte, sigB64 string) error {
	if err := Verify(binary, sigB64); err != nil {
		return err
	}
	if !looksExecutable(binary) {
		return ErrNotExecutable
	}
	return nil
}
