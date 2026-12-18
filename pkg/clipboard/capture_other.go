//go:build !windows && !darwin && !linux

package clipboard

// Read reports the platform as unsupported rather than silently returning empty.
func Read() (Snapshot, error) {
	return Snapshot{Kind: KindUnsupported, Note: "clipboard capture is not implemented on this platform"}, nil
}

// ChangeToken is a constant on unsupported platforms (monitor never fires).
func ChangeToken() uint64 { return 0 }

func restGapsOS() []string {
	return []string{"Clipboard capture is not implemented on this platform (only Windows, macOS and Linux are supported)."}
}
