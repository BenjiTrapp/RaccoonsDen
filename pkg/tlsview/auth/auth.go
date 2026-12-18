// Package auth holds the shared secret that guards the agent channel and the
// browser UI.
//
// Both listeners are on loopback, which sounds like enough and is not: loopback
// TCP has no per-user access control, so on a machine with more than one account
// any of them can connect. That matters here more than usual, because one side
// serves decrypted traffic and the other accepts tamper rules that get pushed to
// every connected agent.
//
// On POSIX the agent channel can use a unix socket with 0600 instead, which is
// stronger. The token covers the TCP case and, unavoidably, the HTTP UI, which
// has no unix-socket equivalent.
package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
)

// Guard compares a presented secret against the configured one.
type Guard struct {
	token    string
	disabled bool
}

// ErrDisabledAndSet is returned when the caller asks for both no authentication
// and a specific token, which cannot both be what they meant.
var ErrDisabledAndSet = errors.New("auth: a token was supplied together with -no-auth")

/*
 * New builds a guard.
 *
 *   disabled       skip authentication entirely, for a single-user machine where
 *                  the operator has decided the friction is not worth it
 *   configured     an explicit token, or empty to generate one
 *   tokenFile      optional path to read the token from, so it survives restarts
 *
 * A generated token is returned so the caller can print it.
 */
func New(disabled bool, configured, tokenFile string) (*Guard, error) {
	if disabled {
		if configured != "" || tokenFile != "" {
			return nil, ErrDisabledAndSet
		}
		return &Guard{disabled: true}, nil
	}

	if configured != "" && tokenFile != "" {
		return nil, errors.New("auth: pass either -token or -token-file, not both")
	}

	if tokenFile != "" {
		b, err := os.ReadFile(tokenFile)
		if err == nil {
			tok := strings.TrimSpace(string(b))
			if tok == "" {
				return nil, fmt.Errorf("auth: %s is empty", tokenFile)
			}
			return &Guard{token: tok}, nil
		}
		if !os.IsNotExist(err) {
			return nil, fmt.Errorf("auth: reading %s: %w", tokenFile, err)
		}
		// Absent: create it, readable only by this user. The file is the whole
		// secret, so a permissive mode would defeat the point of having one.
		tok, err := generate()
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(tokenFile, []byte(tok+"\n"), 0o600); err != nil {
			return nil, fmt.Errorf("auth: writing %s: %w", tokenFile, err)
		}
		return &Guard{token: tok}, nil
	}

	if configured != "" {
		return &Guard{token: configured}, nil
	}

	tok, err := generate()
	if err != nil {
		return nil, err
	}
	return &Guard{token: tok}, nil
}

func generate() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("auth: generating a token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// Disabled reports whether authentication is off.
func (g *Guard) Disabled() bool { return g.disabled }

// Token returns the secret, for printing at startup. Empty when disabled.
func (g *Guard) Token() string { return g.token }

/*
 * Check reports whether the presented secret is acceptable.
 *
 * The comparison is constant time. A length-leaking compare against a local
 * attacker who can retry freely is not a large risk, but there is no reason to
 * hand it over either.
 */
func (g *Guard) Check(presented string) bool {
	if g.disabled {
		return true
	}
	if presented == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(presented), []byte(g.token)) == 1
}
