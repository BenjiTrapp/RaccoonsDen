// Package corecfg carries a core's build-time configuration in a blob appended
// to its own image, for a core that cannot be stamped at link time.
//
// WHY THIS EXISTS. Go's cores are configured with `-ldflags -X`, which writes
// values into the binary as it is linked. A Rust core has no equivalent for an
// ALREADY-BUILT binary, and one of the three build paths the operator chose is
// exactly that: a prebuilt core drawn from a published batch, configured
// afterwards. All three Rust paths read this blob rather than two of them baking
// values in — one configuration source exercised everywhere beats a
// compile-time micro-optimisation plus a precedence rule.
//
// Wire layout:
//
//	<core image> || blob || sha256(blob)[0:16] || Magic || uint32be(len(blob))
//
// The blob is JSON, so a second-language implementation needs a JSON parser and
// SHA-256 and nothing else. The normative artefact is testdata/vectors.json:
// an implementation is correct when it reproduces those vectors, not when it
// resembles this source.
//
// WHAT THIS IS NOT. The blob is integrity-checked, NOT signed. An earlier draft
// signed it with the operator key, which is circular — that key is one of the
// values inside the blob, so anyone able to rewrite the blob can re-sign it.
// What the digest actually buys is detection of corruption and truncation,
// which is what a fetched-and-appended artefact really risks. Authenticity of
// the image is the image's business: pkg/morph already signs whole images with
// the operator key and the implant verifies that before replacing itself. The
// security position is then exactly Go's, where signing.publicKeyB64 sits in
// .rdata and is equally rewritable by anyone who can write the file.
package corecfg

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
)

// Magic ends the trailer. It is a fixed, framework-attributing string, exactly
// as pkg/capmod's module magic is, and it is as attributable at rest: a
// configured core is identifiable by it. That is a recorded rest-gap rather
// than an oversight — the alternative, deriving it from the PSK, would make a
// core unreadable by the operator tooling that has to inspect it.
const Magic = "RDCORECFG"

// MaxConfig bounds the blob. The configuration is a dozen short strings plus a
// base64 module table; 64 KiB is far above any real one and small enough that
// a hostile length cannot become a large allocation.
const MaxConfig = 64 << 10

const digestLen = 16

// trailerLen is the fixed tail: digest, magic, length.
const trailerLen = digestLen + len(Magic) + 4

// scanWindow bounds the backward search for Magic.
//
// WHY A SCAN AND NOT A FIXED OFFSET FROM EOF. Appending anything after the blob
// displaces a fixed trailer. Nothing in this tree Authenticode-signs a PE today
// — kitgen/builder.go:973 says in so many words that there is no code-signing —
// but a certificate table is appended AFTER the overlay, so a reader that
// insisted the trailer were the last 29 bytes would break the day signing
// arrived, in a way that looks like a corrupt core. The scan costs a few
// kilobytes of search and removes that trap.
const scanWindow = MaxConfig + 4096

var (
	// ErrNoConfig: the image carries no configuration at all. Separate from
	// malformed because the operator action differs — configure it, rather than
	// fetch it again.
	ErrNoConfig = errors.New("corecfg: no configuration in this image")

	// ErrMalformedConfig: a trailer was found but the blob is unusable — a bad
	// length, a failed digest, or JSON that does not parse.
	ErrMalformedConfig = errors.New("corecfg: the configuration is malformed")

	// ErrIncompleteConfig: the blob parses but is missing something a core
	// cannot start without. Fatal for the same reason the other two are: a core
	// that ran with a partial configuration would be an implant whose operator
	// key, or whose target allowlist, was quietly absent.
	ErrIncompleteConfig = errors.New("corecfg: the configuration is incomplete")
)

// Append returns image with c's configuration appended.
//
// The image is kept as an exact prefix: a configured core is still the same
// executable, byte for byte, up to the blob.
//
// IT REFUSES AN IMAGE THAT IS ALREADY CONFIGURED, and that is a deliberate
// narrowing. Allowing two blobs makes two situations byte-identical: a
// coincidental magic in bytes appended after the real blob, which Parse must
// survive by skipping, and a corrupted newer blob shadowing an older one, which
// Parse must refuse. Nothing in the bytes tells them apart, so either choice is
// wrong half the time. With at most one real blob, any digest-failing candidate
// is by construction NOT the real blob and skipping it is unambiguously right.
//
// Re-configuring is therefore explicit: Strip, then Append.
func Append(image []byte, c Config) ([]byte, error) {
	if _, err := Parse(image); err == nil {
		return nil, fmt.Errorf("corecfg: this image is already configured; Strip it first " +
			"(two configuration blocks would make a corrupted one indistinguishable from a " +
			"coincidence)")
	}

	// The writer refuses what the reader must reject, so a build cannot produce
	// a core that is guaranteed not to start. This covered the size and not the
	// operator key, and the gap was load-bearing for the first version of the
	// tests, which is how it survived review once.
	if err := c.validate(); err != nil {
		return nil, err
	}

	blob, err := json.Marshal(c)
	if err != nil {
		return nil, fmt.Errorf("corecfg: encoding the configuration: %w", err)
	}
	if len(blob) > MaxConfig {
		// The writer refuses what the reader must reject, so a build cannot
		// produce a core that is guaranteed not to start.
		return nil, fmt.Errorf("corecfg: the configuration is %d bytes, over the %d-byte limit",
			len(blob), MaxConfig)
	}

	sum := sha256.Sum256(blob)
	out := make([]byte, 0, len(image)+len(blob)+trailerLen)
	out = append(out, image...)
	out = append(out, blob...)
	out = append(out, sum[:digestLen]...)
	out = append(out, Magic...)
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(blob)))
	return append(out, l[:]...), nil
}

// Parse reads the configuration from a core image.
//
// It scans backwards for Magic and takes the LAST candidate that validates, so
// a magic occurring by coincidence inside the image cannot shadow the real
// blob: the digest is what distinguishes them, and a candidate that fails it is
// skipped rather than fatal. A candidate whose digest passes and whose JSON
// does not is malformed, not skipped — at that point it is the real blob and
// something is wrong with it.
func Parse(image []byte) (Config, error) {
	var zero Config
	if len(image) < trailerLen {
		return zero, ErrNoConfig
	}

	from := len(image) - scanWindow
	if from < 0 {
		from = 0
	}
	window := image[from:]

	// Walk candidates from the end backwards.
	//
	// A candidate whose digest FAILS is skipped rather than fatal, which is what
	// makes a coincidental magic in appended bytes harmless — and appended bytes
	// are the whole reason this is a scan rather than a fixed offset.
	//
	// That is only sound because Append refuses to configure an already
	// configured image: with at most one real blob, a digest-failing candidate
	// cannot BE the real blob. If two were allowed, this skip would silently
	// return a stale configuration whenever the newest one was corrupted, and
	// nothing in the bytes could tell that from a coincidence.
	for off := len(window) - len(Magic) - 4; off >= 0; off-- {
		if !bytes.Equal(window[off:off+len(Magic)], []byte(Magic)) {
			continue
		}
		n := int(binary.BigEndian.Uint32(window[off+len(Magic) : off+len(Magic)+4]))
		if n == 0 || n > MaxConfig {
			continue
		}
		// The blob and its digest sit immediately before the magic.
		end := off - digestLen
		start := end - n
		if start < 0 {
			continue
		}
		blob := window[start:end]
		want := window[end : end+digestLen]
		sum := sha256.Sum256(blob)
		if !bytes.Equal(sum[:digestLen], want) {
			// Not the real blob. Append refuses to produce a second one, so a
			// digest-failing candidate can only be a coincidence in bytes that
			// arrived after it — which is what the scan exists to survive.
			continue
		}

		var c Config
		if err := json.Unmarshal(blob, &c); err != nil {
			return zero, fmt.Errorf("%w: %v", ErrMalformedConfig, err)
		}
		if err := c.validate(); err != nil {
			return zero, err
		}
		return c, nil
	}

	// Nothing validated. Distinguish "there is a trailer and it is broken" from
	// "there is no trailer", because the two call for different actions.
	if bytes.Equal(image[len(image)-len(Magic)-4:len(image)-4], []byte(Magic)) {
		return zero, ErrMalformedConfig
	}
	return zero, ErrNoConfig
}

// Strip removes a configuration block, returning the image as it was before
// Append. It is how a core is re-configured, since Append refuses to stack.
//
// It removes exactly one block — the one Parse would read — so a coincidental
// magic in trailing bytes is left where it was.
func Strip(image []byte) ([]byte, error) {
	if _, err := Parse(image); err != nil {
		return nil, err
	}
	from := len(image) - scanWindow
	if from < 0 {
		from = 0
	}
	window := image[from:]
	for off := len(window) - len(Magic) - 4; off >= 0; off-- {
		if !bytes.Equal(window[off:off+len(Magic)], []byte(Magic)) {
			continue
		}
		n := int(binary.BigEndian.Uint32(window[off+len(Magic) : off+len(Magic)+4]))
		if n == 0 || n > MaxConfig {
			continue
		}
		end := off - digestLen
		start := end - n
		if start < 0 {
			continue
		}
		sum := sha256.Sum256(window[start:end])
		if !bytes.Equal(sum[:digestLen], window[end:end+digestLen]) {
			continue
		}
		// Everything before the blob, plus anything that followed its trailer.
		out := make([]byte, 0, len(image)-n-trailerLen)
		out = append(out, image[:from+start]...)
		return append(out, window[off+len(Magic)+4:]...), nil
	}
	return nil, ErrNoConfig
}
