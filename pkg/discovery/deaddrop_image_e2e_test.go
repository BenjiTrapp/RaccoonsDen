package discovery

// End-to-end on the operator/agent seam: seal -> carrier -> publish -> fetch -> open.
import (
	"context"
	"encoding/base64"
	"image/png"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestImageDropEndToEndWithTheRealEnvelope(t *testing.T) {
	const psk = "correct horse battery staple"
	addrs := []string{
		"/ip4/203.0.113.7/tcp/4001/p2p/12D3KooWHDp1B4PKACQP3ntcQtCi1XuJKtPgJDnSwUZvpiJmprmv",
		"/dns4/relay.example.org/tcp/443/wss/p2p/12D3KooWKhe1fw8A2Yoko8wnAnuCQgYWrruhMLE2TovhzJaBCGsN",
	}
	blob, err := EncodeDrop(psk, addrs, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(blob))
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("sealed blob: %d bytes, image capacity: %d bytes", len(sealed), ImageCapacity())

	carrier, err := EncodeImageDrop(sealed)
	if err != nil {
		t.Fatalf("a real sealed bootstrap drop does not fit the carrier: %v", err)
	}

	// Serve it the way a re-rendering avatar CDN would: scaled to ?s=512.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		img := rerender(t, carrier, 512, scaler{"box", scaleBox}, false, 0)
		w.Header().Set("Content-Type", "image/png")
		png.Encode(w, img)
	}))
	defer srv.Close()

	cascade := NewCascade(psk, NewImageDrop(srv.URL+"/avatar.png?s=512"))
	got, err := cascade.Resolve(context.Background())
	if err != nil {
		t.Fatalf("cascade could not resolve the image drop: %v", err)
	}
	if len(got) != len(addrs) {
		t.Fatalf("resolved %d addrs, want %d: %v", len(got), len(addrs), got)
	}
	for i := range addrs {
		found := false
		for _, g := range got {
			if g == addrs[i] {
				found = true
			}
		}
		if !found {
			t.Errorf("addr %q did not survive the round trip", addrs[i])
		}
	}

	// A cascade with the WRONG psk must resolve nothing: the carrier is public, the
	// payload is not.
	wrong := NewCascade("not the psk", NewImageDrop(srv.URL+"/avatar.png?s=512"))
	if addrs, err := wrong.Resolve(context.Background()); err == nil && len(addrs) > 0 {
		t.Errorf("a wrong PSK resolved %v — the envelope is not protecting the payload", addrs)
	}
}
