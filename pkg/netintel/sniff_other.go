//go:build !linux

package netintel

// capture is unavailable off Linux: passive collection relies on an AF_PACKET
// raw socket, which is a Linux-specific facility. We degrade honestly rather
// than pretend, mirroring the BOF-loader / SYN-scan platform splits.
func capture(opts Options) (*Report, error) {
	return nil, ErrUnsupported
}
