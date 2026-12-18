//go:build darwin

package appbundle

import "golang.org/x/sys/unix"

// QuarantineAttr is the extended attribute LaunchServices/Gatekeeper consult to
// decide whether a file needs assessment. Quarantine-aware transports (browsers,
// Mail, AirDrop, `curl -O` via some tools) set it; a file written directly to
// disk or copied off a network share generally does not carry it.
const QuarantineAttr = "com.apple.quarantine"

// Quarantine reports whether path carries the com.apple.quarantine attribute and
// its raw value. A missing attribute (ENOATTR) is not an error: it returns
// (false, "", nil), which is the "Gatekeeper will not gate this" state.
func Quarantine(path string) (present bool, value string, err error) {
	// First call sizes the value; a nil dest returns the length.
	size, err := unix.Getxattr(path, QuarantineAttr, nil)
	if err != nil {
		if err == unix.ENOATTR {
			return false, "", nil
		}
		return false, "", err
	}
	if size == 0 {
		return true, "", nil
	}
	buf := make([]byte, size)
	n, err := unix.Getxattr(path, QuarantineAttr, buf)
	if err != nil {
		if err == unix.ENOATTR {
			return false, "", nil
		}
		return false, "", err
	}
	return true, string(buf[:n]), nil
}

// SetQuarantine writes the com.apple.quarantine attribute on path. Used mainly
// to reproduce a quarantined-download state in tests and to demonstrate the
// difference Gatekeeper assessment makes.
func SetQuarantine(path, value string) error {
	return unix.Setxattr(path, QuarantineAttr, []byte(value), 0)
}

// ClearQuarantine removes the com.apple.quarantine attribute from path. It is
// idempotent: clearing an already-clean file (ENOATTR) returns nil.
func ClearQuarantine(path string) error {
	if err := unix.Removexattr(path, QuarantineAttr); err != nil && err != unix.ENOATTR {
		return err
	}
	return nil
}
