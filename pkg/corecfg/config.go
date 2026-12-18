package corecfg

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"strings"
)

// Config is a core's build-time configuration.
//
// The field names mirror pkg/buildtag's variable names, so the two cores'
// configurations read the same and an operator comparing a Go core's ldflags
// with a Rust core's blob is looking at the same vocabulary.
//
// NOT HERE, DELIBERATELY:
//
//   - `Stamp`. It feeds the permutation's opaque predicate at COMPILE time
//     (Go: `-X buildtag.Stamp`, read by the generated junkcode.go; Rust:
//     `option_env!`), so a value read at runtime arrives far too late to affect
//     anything. Carrying it here would be dead weight that reads as if it did
//     something. `BuildID` is the per-build identifier that IS surfaced, and it
//     belongs here.
//   - the PSK. It arrives at runtime, exactly as the Go core takes it
//     (`rascal/main.go` has `--psk` with a `$MESH_PSK` fallback). What is here
//     is `DeploymentSalt`, a build-time value, and no secret at all. That is
//     what makes an appended blob acceptable: it carries configuration and one
//     PUBLIC key.
type Config struct {
	// Profile and Caps are the capability scoping this core was built with,
	// surfaced to the operator by `info`.
	Profile string `json:"profile"`
	Caps    string `json:"caps"`

	// BuildID ties a check-in or a canary trip back to this exact build.
	BuildID string `json:"build_id"`

	// CanaryTokensB64 is the burn-tripwire set, base64 as the ldflag carries it.
	CanaryTokensB64 string `json:"canary_tokens_b64,omitempty"`

	// ModuleTableB64 is the baked capability-module table, and ModuleSource the
	// peer id a module is fetched from. Both empty means the module plane is
	// inert, which is a valid configuration and not an error.
	ModuleTableB64 string `json:"module_table_b64,omitempty"`
	ModuleSource   string `json:"module_source,omitempty"`

	// DeploymentSalt replaces the public appSalt for this engagement. Every peer
	// in one mesh must derive under the same salt or nothing interoperates.
	DeploymentSalt string `json:"deployment_salt,omitempty"`

	// PublicKeyB64 is the operator's Ed25519 public key: the core's trust root
	// for command and module verification. Required — see validate.
	PublicKeyB64 string `json:"public_key_b64"`

	// Argv0 is the name the process appears under.
	Argv0 string `json:"argv0,omitempty"`

	// IdentifyAgent is the libp2p identify string this core announces.
	//
	// It is configuration rather than a constant because a Go core announces a
	// version and a commit that change per build, while a prebuilt Rust batch is
	// built once at release time and cannot track them. A Rust peer announcing
	// `rust-libp2p/0.48.0` beside Go peers in one mesh is an anomaly by
	// contrast, not by content, so the value is set deliberately.
	IdentifyAgent string `json:"identify_agent,omitempty"`

	// VariantIndex and VariantChecksum record WHICH core out of a published
	// batch this is. Zero and empty mean "not drawn from a batch" — a core built
	// on the operator's own host.
	//
	// They are here, rather than only in a build log, because after a hash burns
	// the only question that matters is which variant is on which host, and an
	// operator who cannot read that off the artefact cannot answer it.
	VariantIndex    int    `json:"variant_index,omitempty"`
	VariantChecksum string `json:"variant_checksum,omitempty"`
}

// validate refuses a configuration a core must not start with.
//
// Only the operator key is required. Everything else has a meaningful empty
// value: no modules, no canaries, the default salt, the default argv[0]. The
// key has none — pkg/signing verifies NOTHING without one, so a core that
// started with an empty key would accept any command from anyone, which is
// fail-open in the one place this framework is least willing to be.
func (c Config) validate() error {
	if strings.TrimSpace(c.PublicKeyB64) == "" {
		return fmt.Errorf("%w: no operator public key, so this core would verify nothing",
			ErrIncompleteConfig)
	}
	// "Non-empty" is too weak a bar for the one required field. pkg/signing
	// decodes this as standard base64 and expects an Ed25519 public key, so
	// whitespace, a truncated value or four characters of padding would all
	// pass a non-empty check and then verify exactly as much as an empty one:
	// nothing.
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(c.PublicKeyB64))
	if err != nil {
		// The value is not echoed: it is public, but an operator who typed a
		// secret into the wrong field would not want it in a log either.
		return fmt.Errorf("%w: the operator public key is not valid base64", ErrIncompleteConfig)
	}
	if len(raw) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: the operator public key decodes to %d bytes, not the %d an "+
			"Ed25519 public key has, so it would verify nothing",
			ErrIncompleteConfig, len(raw), ed25519.PublicKeySize)
	}
	return nil
}
