package entra

import "crypto/rand"

// randomBytes is crypto/rand in a named function so a test can see that the
// cookie's context is random by default — and so the one place that needs
// determinism (CookieOptions.Context) is visibly the exception.
func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}
