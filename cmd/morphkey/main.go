// Command morphkey is a tiny standalone helper for Module I (runtime morphing):
// it generates an Ed25519 operator keypair and signs binaries, in the exact
// base64 encoding that pkg/signing expects (32-byte public key, 64-byte private
// key, 64-byte signature). It intentionally depends only on crypto/ed25519 so
// it builds without kitgen's package-time embed assets.
//
// Usage:
//
//	morphkey gen                    # print a fresh PUB/PRIV keypair
//	morphkey sign <file> <priv-b64> # print base64 signature over <file>'s bytes
//	morphkey pub  <priv-b64>        # derive the public key from a private key
//	morphkey kid  <pub-b64>         # print the OperatorID (KID) of a public key
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "gen":
		gen()
	case "sign":
		if len(os.Args) != 4 {
			usage()
			os.Exit(2)
		}
		sign(os.Args[2], os.Args[3])
	case "pub":
		if len(os.Args) != 3 {
			usage()
			os.Exit(2)
		}
		pubFromPriv(os.Args[2])
	case "kid":
		if len(os.Args) != 3 {
			usage()
			os.Exit(2)
		}
		kidFromPub(os.Args[2])
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: morphkey gen | sign <file> <priv-b64> | pub <priv-b64> | kid <pub-b64>")
}

func gen() {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		fail("keygen: %v", err)
	}
	// Two lines, machine-parseable: "PUB <b64>" / "PRIV <b64>".
	fmt.Printf("PUB %s\n", base64.StdEncoding.EncodeToString(pub))
	fmt.Printf("PRIV %s\n", base64.StdEncoding.EncodeToString(priv))
}

func sign(path, privB64 string) {
	privBytes, err := base64.StdEncoding.DecodeString(privB64)
	if err != nil {
		fail("decode priv: %v", err)
	}
	if len(privBytes) != ed25519.PrivateKeySize {
		fail("priv key must be %d bytes, got %d", ed25519.PrivateKeySize, len(privBytes))
	}
	data, err := os.ReadFile(path)
	if err != nil {
		fail("read %s: %v", path, err)
	}
	sig := ed25519.Sign(ed25519.PrivateKey(privBytes), data)
	sum := sha256.Sum256(data)
	// "SIG <b64>" / "SHA256 <hex>".
	fmt.Printf("SIG %s\n", base64.StdEncoding.EncodeToString(sig))
	fmt.Printf("SHA256 %s\n", hex.EncodeToString(sum[:]))
}

func pubFromPriv(privB64 string) {
	privBytes, err := base64.StdEncoding.DecodeString(privB64)
	if err != nil {
		fail("decode priv: %v", err)
	}
	if len(privBytes) != ed25519.PrivateKeySize {
		fail("priv key must be %d bytes, got %d", ed25519.PrivateKeySize, len(privBytes))
	}
	pub := ed25519.PrivateKey(privBytes).Public().(ed25519.PublicKey)
	fmt.Printf("PUB %s\n", base64.StdEncoding.EncodeToString(pub))
}

// kidFromPub prints the OperatorID (KID) of a base64 Ed25519 public key: the first
// 16 hex chars of SHA-256(pubkey). This MUST match pkg/signing.OperatorID exactly —
// it is what the operator-label registry (signing.operatorLabels) is keyed by, so
// the multi-operator demo can bake "<kid>:<handle>" bindings.
func kidFromPub(pubB64 string) {
	pubBytes, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil {
		fail("decode pub: %v", err)
	}
	if len(pubBytes) != ed25519.PublicKeySize {
		fail("public key must be %d bytes, got %d", ed25519.PublicKeySize, len(pubBytes))
	}
	sum := sha256.Sum256(pubBytes)
	// "KID <hex>" — first 8 bytes = 16 hex chars, identical to signing.operatorIDBytes.
	fmt.Printf("KID %s\n", hex.EncodeToString(sum[:8]))
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "morphkey: "+format+"\n", args...)
	os.Exit(1)
}
