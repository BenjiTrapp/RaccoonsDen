package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestAScreenshotReplyWithNoImageDataIsRefused(t *testing.T) {
	for _, reply := range []string{`{"data":""}`, `{}`} {
		b, err := decodeShot(json.RawMessage(reply))
		if err == nil {
			t.Errorf("reply %s was accepted as a %d-byte image", reply, len(b))
		} else if !strings.Contains(err.Error(), "no image data") {
			t.Errorf("reply %s: the error does not say the image was empty: %v", reply, err)
		}
	}
	if b, err := decodeShot(json.RawMessage(`{"data":"iVBORw=="}`)); err != nil || len(b) == 0 {
		t.Errorf("a reply with image data was refused: %d bytes, %v", len(b), err)
	}
}
