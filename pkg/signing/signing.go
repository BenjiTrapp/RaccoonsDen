package signing

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
)

// Operator public key(s) for signature verification. Agents use these to
// verify that commands / BOFs come from an authorized operator.
//
// SECURITY: there is intentionally NO default key baked into source. A prior
// default was committed together with its matching PRIVATE key (git history),
// which permanently burned that keypair — anyone with the repo could forge
// operator signatures. The trust anchor MUST be injected per deployment at
// build time via `-ldflags -X ...signing.publicKeyB64=<b64[,b64...]>` (kitgen
// and the demo scripts do this from a freshly generated keypair). A binary
// built without an injected key runs fail-closed: Verify/VerifyRaw reject
// everything, so no signed command or BOF is ever trusted.
var (
	// Base64-encoded Ed25519 public key(s), comma-separated for multi-operator.
	// Empty by default; overridden at build time via -ldflags -X.
	publicKeyB64 = ""

	// Decoded public keys (initialized once, extendable via AddOperatorKey)
	publicKeys []ed25519.PublicKey
)

func init() {
	for _, keyStr := range strings.Split(publicKeyB64, ",") {
		keyStr = strings.TrimSpace(keyStr)
		if keyStr == "" {
			continue
		}
		if err := AddOperatorKey(keyStr); err != nil {
			panic("invalid baked operator key: " + err.Error())
		}
	}
	// No panic when empty: a keyless build is a valid (fail-closed) state.
	// Callers surface a loud warning at startup via Configured().
}

// AddOperatorKey registers an additional trusted operator public key
// (base64-encoded, 32-byte Ed25519). It exists for build-time tooling and
// tests that establish the trust anchor dynamically; production deployments
// should bake their key(s) via -ldflags -X. There is deliberately no wire
// command path that calls this — trust cannot be extended by a remote peer.
func AddOperatorKey(pubB64 string) error {
	pubBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(pubB64))
	if err != nil {
		return errors.New("invalid public key encoding")
	}
	if len(pubBytes) != ed25519.PublicKeySize {
		return errors.New("invalid public key size")
	}
	publicKeys = append(publicKeys, ed25519.PublicKey(pubBytes))
	return nil
}

// Configured reports whether at least one operator public key is trusted. When
// false the binary was built without a baked key and every signature check
// fails closed — signed-command / BOF trust is effectively OFF.
func Configured() bool {
	return len(publicKeys) > 0
}

// SignWithKey signs the given message with the provided private key.
// The privateKey should be base64-encoded (64 bytes).
// Returns the base64-encoded signature.
func SignWithKey(message []byte, privateKeyB64 string) (string, error) {
	privBytes, err := base64.StdEncoding.DecodeString(privateKeyB64)
	if err != nil {
		return "", errors.New("invalid private key encoding")
	}
	if len(privBytes) != ed25519.PrivateKeySize {
		return "", errors.New("invalid private key size")
	}
	privKey := ed25519.PrivateKey(privBytes)
	sig := ed25519.Sign(privKey, message)
	return base64.StdEncoding.EncodeToString(sig), nil
}

// Verify checks if the signature is valid for the given message against
// any of the configured operator public keys.
func Verify(message []byte, signatureB64 string) bool {
	sig, err := base64.StdEncoding.DecodeString(signatureB64)
	if err != nil {
		return false
	}
	for _, pk := range publicKeys {
		if ed25519.Verify(pk, message, sig) {
			return true
		}
	}
	return false
}

// OperatorID returns the canonical, unforgeable identifier for a base64 Ed25519
// operator PUBLIC key: the first 16 hex chars of SHA-256(pubkey). It lets a signed
// message name *which* operator key it claims to come from; VerifyBy then binds the
// signature to exactly that trusted key. Returns "" for an unparseable/wrong-size
// key. (It is derived from the public key alone, so it is not itself a secret.)
func OperatorID(pubB64 string) string {
	pub, err := base64.StdEncoding.DecodeString(strings.TrimSpace(pubB64))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return ""
	}
	return operatorIDBytes(pub)
}

func operatorIDBytes(pub []byte) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8]) // 16 hex chars — collision-resistant enough for an id
}

// PublicForPrivate derives the base64 Ed25519 public key from a base64 private key.
func PublicForPrivate(privB64 string) (string, error) {
	priv, err := base64.StdEncoding.DecodeString(strings.TrimSpace(privB64))
	if err != nil {
		return "", errors.New("invalid private key encoding")
	}
	if len(priv) != ed25519.PrivateKeySize {
		return "", errors.New("invalid private key size")
	}
	pub, ok := ed25519.PrivateKey(priv).Public().(ed25519.PublicKey)
	if !ok {
		return "", errors.New("could not derive public key")
	}
	return base64.StdEncoding.EncodeToString(pub), nil
}

// OperatorIDForPrivate returns the OperatorID of the public key matching privB64 —
// i.e. this operator's own identity, for stamping onto messages it signs.
func OperatorIDForPrivate(privB64 string) (string, error) {
	pub, err := PublicForPrivate(privB64)
	if err != nil {
		return "", err
	}
	return OperatorID(pub), nil
}

// VerifyBy reports whether sig is valid over message under the ONE trusted operator
// key whose OperatorID == id. Unlike Verify — which accepts a signature from ANY
// trusted key and so lets a holder of one operator key author as any other — this
// binds the message to a specific operator identity: a different trusted key cannot
// satisfy it for someone else's id. Fail-closed: false if id is empty or no trusted
// key has that id (so keyless builds reject everything).
func VerifyBy(id string, message []byte, sigB64 string) bool {
	if id == "" {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return false
	}
	for _, pk := range publicKeys {
		if operatorIDBytes(pk) == id {
			return ed25519.Verify(pk, message, sig)
		}
	}
	return false
}

// VerifyRaw reports whether sig is a valid detached Ed25519 signature over
// message under any configured operator public key. Unlike Verify it takes raw
// signature bytes rather than base64, for callers that carry the signature
// inline — e.g. the signed-BOF envelope the rascal checks before execution
// (Module S.6).
func VerifyRaw(message, sig []byte) bool {
	if len(sig) != ed25519.SignatureSize {
		return false
	}
	for _, pk := range publicKeys {
		if ed25519.Verify(pk, message, sig) {
			return true
		}
	}
	return false
}

// PrivateKeyMatchesConfigured reports whether the given base64 Ed25519 private
// key corresponds to one of the trusted operator public keys baked into this
// build. It exists so the operator-side "sign" path can reject a mismatched or
// stale key UP FRONT instead of silently accepting it and having every rascal
// drop the resulting (correctly-signed-but-untrusted) commands.
//
// Returns an error for a malformed key. When no operator key is configured
// (fail-closed build) it returns (false, nil): the caller cannot verify the key
// and should surface that, not claim a match.
func PrivateKeyMatchesConfigured(privB64 string) (bool, error) {
	priv, err := base64.StdEncoding.DecodeString(strings.TrimSpace(privB64))
	if err != nil {
		return false, errors.New("invalid private key encoding")
	}
	if len(priv) != ed25519.PrivateKeySize {
		return false, errors.New("invalid private key size")
	}
	pub, ok := ed25519.PrivateKey(priv).Public().(ed25519.PublicKey)
	if !ok {
		return false, errors.New("could not derive public key from private key")
	}
	for _, pk := range publicKeys {
		if bytes.Equal(pk, pub) {
			return true, nil
		}
	}
	return false, nil
}

// GetPublicKeyBase64 returns the raw public key string (comma-separated if multi-operator).
func GetPublicKeyBase64() string {
	return publicKeyB64
}

// OperatorCount returns the number of configured operator public keys.
func OperatorCount() int {
	return len(publicKeys)
}
