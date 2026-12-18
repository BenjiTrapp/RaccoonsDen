package egress

import (
	cryptorand "crypto/rand"
	"encoding/hex"
	mrand "math/rand/v2"
	"net/url"
)

// globalRandN returns a uniform int in [0,n); n<=0 yields 0.
func globalRandN(n int) int {
	if n <= 1 {
		return 0
	}
	return mrand.IntN(n)
}

// parseURL is url.Parse with the return types the proxy needs.
func parseURL(raw string) (*url.URL, error) { return url.Parse(raw) }

// hostFromURL returns the host (no port) of an absolute URL, "" if unparseable.
func hostFromURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return hostOnly(u.Host)
}

// randToken returns a hex-encoded cryptographically-random token of nbytes bytes,
// used for per-deploy shared secrets and resource-name suffixes.
func randToken(nbytes int) (string, error) {
	b := make([]byte, nbytes)
	if _, err := cryptorand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
