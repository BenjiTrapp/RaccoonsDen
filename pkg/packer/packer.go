// Package packer wraps a payload into a self-contained launcher whose
// decryption key is derived from the launcher's OWN BYTES.
//
// The idea is taken from pakkero (github.com/89luca89/pakkero, GPL-3, the same
// licence as this repository), which derives its key from a hash of the
// compiled launcher plus the random padding in front of the payload. It is a
// good idea and it is the one thing this project did not already have: the
// existing wrapped-payload path (pkg/loaderpack) masks with ONE hardcoded RC4
// constant, and the staged path fetches a key over a channel.
//
// # What the launcher-bound key actually buys, and what it does not
//
// IT DEFEATS PATCHING. An analyst who NOPs out a keying gate, flips a jump, or
// edits a string in the launcher changes the bytes the key is derived from, so
// the payload no longer decrypts. The usual move against a packer — find the
// check, remove the check, run it — stops working: there is nothing left to
// run, because the ciphertext cannot be opened by the patched binary.
//
// IT IS NOT CONFIDENTIALITY, AND ANYONE WHO SAYS OTHERWISE IS SELLING
// SOMETHING. The key is computable from the file itself: hash the prefix,
// derive, decrypt. Anybody holding the packed artefact can recover the payload
// offline without running it, in about as many lines as Unpack below. pakkero's
// own README says the same thing ("reversing the binary will reveal the
// secret"). So the honest claim is anti-tamper and a higher cost for automated
// unpackers — not secrecy, and not protection from an analyst who reads this
// file.
//
// For a key that genuinely does not exist off-target, see pkg/shellcode's
// environmental keying. That one an analyst cannot derive at all; its cost is
// that a wrong fact means no payload.
//
// # Layout
//
//	[0, launcherLen)  the launcher, unmodified
//	[launcherLen, offset)  random padding — part of the key material
//	[offset, ...)     header | nonce | ciphertext
//	tail              random padding, so the file does not end at the ciphertext
//
// The key is HKDF-SHA512 over everything before `offset`. HKDF rather than
// argon2 on purpose: the input is a whole launcher binary, which is high-entropy
// key material, not a password. argon2's work factor exists to slow down
// guessing a weak secret, and there is nothing to guess here — using it would
// look like security while buying none.
package packer

import (
	"bytes"
	"compress/flate"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

// magic marks the payload header. Not an ASCII word: a readable tag at a known
// offset is the first thing an unpacker greps for.
var magic = [4]byte{0x3F, 0x11, 0xA7, 0x5E}

const (
	version = 1
	// header: magic(4) | version(1) | reserved(1) | plainLen(4) | compLen(4) | crc32(4)
	headerLen = 18
	// MinTailPad keeps the ciphertext away from EOF. A file that ends exactly at
	// the last byte of an AEAD blob tells an unpacker where the blob ends.
	MinTailPad = 4096
)

// Result is a packed artefact and the accounting an operator should see.
type Result struct {
	Bytes []byte `json:"-"`
	// Offset is where the payload header starts — the launcher needs it at
	// runtime, so it is reported for baking in (e.g. -X main.packOffset).
	Offset int `json:"offset"`
	// LauncherLen, HeadPad, Payload and TailPad account for every byte, because
	// "it got bigger" is not a useful answer to "why is this 2 MB".
	LauncherLen int `json:"launcherLen"`
	HeadPad     int `json:"headPad"`
	PayloadLen  int `json:"payloadLen"`
	TailPad     int `json:"tailPad"`
	// PlainLen and CompLen show whether compression helped at all.
	PlainLen int      `json:"plainLen"`
	CompLen  int      `json:"compLen"`
	Notes    []string `json:"notes"`
}

// Notes is the honesty surface for a card.
func Notes() []string {
	return []string{
		"THE KEY IS DERIVED FROM THE LAUNCHER'S OWN BYTES, so patching the launcher breaks decryption: NOP out a check and the payload no longer opens. That is the point of it.",
		"IT IS NOT CONFIDENTIALITY. Anyone holding the packed file can hash the prefix, derive the key and decrypt offline WITHOUT running it — the derivation is in this package, in plain Go. It raises the cost of automated unpacking and of patching; it hides nothing from an analyst.",
		"For a key that genuinely does not exist off-target, use the Shellcode tab's environmental keying instead. Its cost is that a wrong fact means no payload at all.",
		"THE PADDING IS KEY MATERIAL, not filler: the bytes between the launcher and the payload are hashed into the key, so truncating or rewriting them is also a tamper. That is why a bigger offset is not free — it is file size traded for nothing except a longer prefix to get exactly right.",
		"A PACKED FILE IS HIGH-ENTROPY IN THE MIDDLE AND NOT AT THE EDGES. That shape — a normal-looking ELF header, a flat high-entropy region, more padding — is itself what entropy-profiling detectors look for. Packing is a trade against signatures, not against detection.",
		"NOTHING HERE EXECUTES ANYTHING. This package produces and parses the container; the launcher that reads it at runtime is a separate artefact and is not built here.",
	}
}

// Pack places payload after launcher, encrypted under a key derived from
// everything before it.
//
// offset is where the payload header lands. It must leave room for the launcher
// and for at least MinHeadPad bytes of key material; pass 0 to let Pack choose.
func Pack(launcher, payload []byte, offset int) (*Result, error) {
	if len(launcher) == 0 {
		return nil, errors.New("packer: no launcher supplied — this packs a payload INTO a launcher, " +
			"it does not generate one")
	}
	if len(payload) == 0 {
		return nil, errors.New("packer: nothing to pack")
	}

	// MinHeadPad: enough padding that the key material is not simply "the
	// launcher", so two artefacts built from the same launcher differ.
	const MinHeadPad = 64 * 1024
	if offset == 0 {
		n, err := randInt(MinHeadPad, 2*MinHeadPad)
		if err != nil {
			return nil, err
		}
		offset = len(launcher) + n
	}
	if offset < len(launcher)+MinHeadPad {
		return nil, fmt.Errorf("packer: offset %d leaves %d bytes of padding after a %d-byte "+
			"launcher; at least %d are needed so the key material is not just the launcher itself",
			offset, offset-len(launcher), len(launcher), MinHeadPad)
	}

	// Compress first, then encrypt. The other order cannot work: ciphertext is
	// incompressible by construction.
	var comp bytes.Buffer
	zw, err := flate.NewWriter(&comp, flate.BestCompression)
	if err != nil {
		return nil, err
	}
	if _, err := zw.Write(payload); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}

	headPad := make([]byte, offset-len(launcher))
	if _, err := rand.Read(headPad); err != nil {
		return nil, fmt.Errorf("packer: head padding: %w", err)
	}

	// THE PREFIX IS THE KEY MATERIAL. Everything before the payload — launcher
	// and padding — goes into the derivation, which is what makes a byte edit
	// anywhere in it fatal to decryption.
	prefix := make([]byte, 0, offset)
	prefix = append(prefix, launcher...)
	prefix = append(prefix, headPad...)
	key, err := deriveKey(prefix)
	if err != nil {
		return nil, err
	}

	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("packer: nonce: %w", err)
	}

	hdr := make([]byte, headerLen)
	copy(hdr, magic[:])
	hdr[4] = version
	binary.BigEndian.PutUint32(hdr[6:10], uint32(len(payload)))
	binary.BigEndian.PutUint32(hdr[10:14], uint32(comp.Len()))
	binary.BigEndian.PutUint32(hdr[14:18], crc32.ChecksumIEEE(payload))

	// The header is authenticated as additional data, so the lengths and the
	// checksum cannot be edited to make a truncated payload look whole.
	ct := aead.Seal(nil, nonce, comp.Bytes(), hdr)

	tailLen, err := randInt(MinTailPad, 4*MinTailPad)
	if err != nil {
		return nil, err
	}
	tail := make([]byte, tailLen)
	if _, err := rand.Read(tail); err != nil {
		return nil, fmt.Errorf("packer: tail padding: %w", err)
	}

	out := make([]byte, 0, offset+headerLen+len(nonce)+len(ct)+tailLen)
	out = append(out, prefix...)
	out = append(out, hdr...)
	out = append(out, nonce...)
	out = append(out, ct...)
	out = append(out, tail...)

	return &Result{
		Bytes: out, Offset: offset,
		LauncherLen: len(launcher), HeadPad: len(headPad),
		PayloadLen: headerLen + len(nonce) + len(ct), TailPad: tailLen,
		PlainLen: len(payload), CompLen: comp.Len(),
		Notes: sizeNotes(len(payload), comp.Len(), len(out)),
	}, nil
}

// Unpack is the runtime side, written here so the format has exactly one
// definition and the round trip is testable.
//
// `self` is the whole packed file — in a real launcher, its own bytes read from
// /proc/self/exe or the equivalent. That read is the launcher's problem, not
// this package's, and it is also the step a sandbox sees.
func Unpack(self []byte, offset int) ([]byte, error) {
	if offset <= 0 || offset+headerLen > len(self) {
		return nil, fmt.Errorf("packer: offset %d is not inside a %d-byte file", offset, len(self))
	}
	key, err := deriveKey(self[:offset])
	if err != nil {
		return nil, err
	}
	hdr := self[offset : offset+headerLen]
	if [4]byte{hdr[0], hdr[1], hdr[2], hdr[3]} != magic {
		// Reached when the offset is wrong OR when the prefix was edited and the
		// caller is reading the wrong place. Say both, because the operator
		// cannot tell them apart from the outside.
		return nil, errors.New("packer: no payload header at that offset — either the offset is " +
			"wrong or this file is not packed")
	}
	if hdr[4] != version {
		return nil, fmt.Errorf("packer: container version %d is not supported", hdr[4])
	}
	plainLen := int(binary.BigEndian.Uint32(hdr[6:10]))
	compLen := int(binary.BigEndian.Uint32(hdr[10:14]))
	sum := binary.BigEndian.Uint32(hdr[14:18])

	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	ns := aead.NonceSize()
	start := offset + headerLen
	if start+ns+aead.Overhead() > len(self) {
		return nil, errors.New("packer: file is truncated before the payload")
	}
	nonce := self[start : start+ns]
	ctEnd := start + ns + compLen + aead.Overhead()
	if ctEnd > len(self) {
		return nil, fmt.Errorf("packer: the header claims %d compressed bytes, which runs past the "+
			"end of a %d-byte file", compLen, len(self))
	}
	comp, err := aead.Open(nil, nonce, self[start+ns:ctEnd], hdr)
	if err != nil {
		// THE INTERESTING FAILURE. This is what a patched launcher gets.
		return nil, errors.New("packer: the payload did not decrypt. The key is derived from every " +
			"byte before the payload, so this is what a PATCHED launcher looks like — a NOP over a " +
			"check, an edited string, a changed byte of padding. It is also what a wrong offset " +
			"looks like")
	}
	plain, err := io.ReadAll(flate.NewReader(bytes.NewReader(comp)))
	if err != nil {
		return nil, fmt.Errorf("packer: decompress: %w", err)
	}
	if len(plain) != plainLen {
		return nil, fmt.Errorf("packer: decompressed %d bytes, header says %d", len(plain), plainLen)
	}
	if got := crc32.ChecksumIEEE(plain); got != sum {
		return nil, fmt.Errorf("packer: payload checksum mismatch (%08x vs %08x)", got, sum)
	}
	return plain, nil
}

// deriveKey turns the prefix into a ChaCha20-Poly1305 key.
//
// SHA-512 over the prefix, then HKDF-Expand with a fixed label. HKDF and not
// argon2: the input is a whole launcher binary — high-entropy key material, not
// a password. argon2's work factor exists to make guessing a weak secret
// expensive, and there is nothing here to guess. Using it anyway would look
// like security and buy none.
func deriveKey(prefix []byte) ([]byte, error) {
	sum := sha512.Sum512(prefix)
	r := hkdf.New(sha512.New, sum[:], magic[:], []byte("rd/packer/v1"))
	key := make([]byte, chacha20poly1305.KeySize)
	if _, err := io.ReadFull(r, key); err != nil {
		return nil, err
	}
	return key, nil
}

func randInt(lo, hi int) (int, error) {
	if hi <= lo {
		return lo, nil
	}
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0, err
	}
	return lo + int(binary.BigEndian.Uint32(b[:])%uint32(hi-lo)), nil
}

// sizeNotes reports whether the packing was worth it, in the operator's terms.
func sizeNotes(plain, comp, total int) []string {
	var out []string
	if comp >= plain {
		out = append(out, fmt.Sprintf("compression did NOT help: %d bytes became %d. The payload is "+
			"already compressed or encrypted, so the only thing packing adds here is the launcher "+
			"and the padding.", plain, comp))
	} else {
		out = append(out, fmt.Sprintf("compressed %d to %d bytes (%d%%), before encryption.",
			plain, comp, comp*100/plain))
	}
	if total > plain*2 {
		out = append(out, fmt.Sprintf("the packed file is %d bytes for a %d-byte payload — the "+
			"launcher and the key-material padding dominate. Packing a small payload makes it bigger, "+
			"and a 2 MB file where a 40 KB one would do is its own kind of conspicuous.",
			total, plain))
	}
	return out
}
