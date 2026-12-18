//go:build !darwin

package appbundle

// QuarantineAttr is defined for API parity; the com.apple.quarantine extended
// attribute only exists on darwin.
const QuarantineAttr = "com.apple.quarantine"

// Quarantine is unsupported off darwin. See ErrUnsupported (bundle.go).
func Quarantine(path string) (present bool, value string, err error) {
	return false, "", ErrUnsupported
}

// SetQuarantine is unsupported off darwin.
func SetQuarantine(path, value string) error { return ErrUnsupported }

// ClearQuarantine is unsupported off darwin.
func ClearQuarantine(path string) error { return ErrUnsupported }
