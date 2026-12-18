package discovery

import "context"

// StaticDrop holds sealed blobs supplied at build time or via a flag. It is the
// always-available offline fallback in the cascade: no network needed, so even
// a fully air-gapped agent that shares the PSK can recover a last-known-good
// set of peers.
type StaticDrop struct {
	blobs [][]byte
}

// NewStaticDrop builds a static drop from base64-encoded sealed blobs (e.g. the
// comma-separated values of --deaddrop-static). Invalid entries are skipped.
func NewStaticDrop(base64Blobs []string) *StaticDrop {
	var blobs [][]byte
	for _, b := range base64Blobs {
		blobs = append(blobs, decodeBase64Blobs(b)...)
	}
	return &StaticDrop{blobs: blobs}
}

func (s *StaticDrop) Name() string { return "static" }

func (s *StaticDrop) Fetch(_ context.Context) ([][]byte, error) {
	return s.blobs, nil
}
