package mail

import (
	"encoding/base64"
	"io"
	"mime"
	"strings"
)

// encodeHeaderWord RFC 2047 encoded-word-wraps a header value only when it
// contains non-ASCII (e.g. German umlauts in a Subject). Pure-ASCII values are
// returned untouched so common subjects stay human-readable on the wire.
func encodeHeaderWord(s string) string {
	for _, r := range s {
		if r > 127 {
			return mime.QEncoding.Encode("utf-8", s)
		}
	}
	return s
}

// writeBase64 writes data as base64 with the RFC 2045 76-column line wrapping
// mail clients expect for a base64 attachment part.
func writeBase64(w io.Writer, data []byte) error {
	const lineLen = 76
	enc := base64.StdEncoding.EncodeToString(data)
	var b strings.Builder
	for i := 0; i < len(enc); i += lineLen {
		end := i + lineLen
		if end > len(enc) {
			end = len(enc)
		}
		b.WriteString(enc[i:end])
		b.WriteString("\r\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
}
