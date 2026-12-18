package command

import (
	"bytes"
	"encoding/json"
	"io"
	"testing"
)

// frameSaveStream reproduces the exact wire bytes OpenFileStream writes for a
// "save": a json.Encoder-encoded header (which appends one '\n') followed by the
// raw file body.
func frameSaveStream(t *testing.T, h FileHeader, body []byte) io.Reader {
	t.Helper()
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(h); err != nil {
		t.Fatalf("encode header: %v", err)
	}
	buf.Write(body)
	return &buf
}

// readSaved mirrors HandleFileStream's save decode: decode the header, then read
// the body via saveBodyReader.
func readSaved(t *testing.T, r io.Reader) (FileHeader, []byte) {
	t.Helper()
	dec := json.NewDecoder(r)
	var h FileHeader
	if err := dec.Decode(&h); err != nil {
		t.Fatalf("decode header: %v", err)
	}
	got, err := io.ReadAll(saveBodyReader(dec, r))
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return h, got
}

// TestSaveBodyReader_StripsHeaderSeparator locks the fix for the one-byte
// corruption: the json.Encoder separator '\n' after the header must never end up
// in the saved file. Regression guard for the leading-0x0a download/copy bug.
func TestSaveBodyReader_StripsHeaderSeparator(t *testing.T) {
	cases := []struct {
		name string
		body []byte
	}{
		{"text with trailing newline", []byte("raccoon-upload-test-content-marker-42\n")},
		{"empty file", []byte{}},
		{"binary with embedded newlines", []byte{0x00, 0x0a, 0xff, 0x0a, 0x7f, 0x00}},
		{"content that begins with a newline", []byte("\nleading-newline-is-real-data")},
		{"single byte", []byte{0x41}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := frameSaveStream(t, FileHeader{Cmd: "save", Path: "/tmp/x"}, tc.body)
			h, got := readSaved(t, r)
			if h.Cmd != "save" || h.Path != "/tmp/x" {
				t.Fatalf("header mismatch: %+v", h)
			}
			if !bytes.Equal(got, tc.body) {
				t.Errorf("body mismatch:\n want %q (%d bytes)\n got  %q (%d bytes)", tc.body, len(tc.body), got, len(got))
			}
		})
	}
}
