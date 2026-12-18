//go:build !darwin

package harvest

import "context"

// collectKeychain is a no-op off macOS: the keychain is an Apple-only secret
// store, so there is nothing to locate. Returning (nil, nil) keeps the
// collector wiring uniform without contributing spurious findings/errors.
func collectKeychain(ctx context.Context, opt Options) ([]Finding, error) {
	return nil, nil
}
