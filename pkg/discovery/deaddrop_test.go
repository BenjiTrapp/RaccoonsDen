package discovery

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const dropTestPSK = "drop-shared-secret"

func TestDropEnvelope_SealOpen(t *testing.T) {
	env := newDropEnvelope(dropTestPSK)
	plain := []byte(`{"peers":["/ip4/1.2.3.4/tcp/4001/p2p/xyz"]}`)

	sealed, err := env.seal(plain)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	opened, err := env.open(sealed)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if string(opened) != string(plain) {
		t.Errorf("got %q, want %q", opened, plain)
	}
}

func TestDropEnvelope_WrongPSK(t *testing.T) {
	sealed, _ := newDropEnvelope("key-a").seal([]byte("secret"))
	if _, err := newDropEnvelope("key-b").open(sealed); err == nil {
		t.Error("expected decryption failure with wrong PSK")
	}
}

func TestDropEnvelope_TooShort(t *testing.T) {
	if _, err := newDropEnvelope(dropTestPSK).open([]byte("short")); err == nil {
		t.Error("expected error for short payload")
	}
}

func TestEncodeDrop_RoundTrip(t *testing.T) {
	addrs := []string{
		"/ip4/1.2.3.4/tcp/4001/p2p/12D3KooWA",
		"/ip4/5.6.7.8/tcp/4001/p2p/12D3KooWB",
	}
	b64, err := EncodeDrop(dropTestPSK, addrs, time.Hour)
	if err != nil {
		t.Fatalf("EncodeDrop: %v", err)
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatalf("blob not valid base64: %v", err)
	}
	got, err := newDropEnvelope(dropTestPSK).decode(raw, time.Now().Unix())
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(got) != 2 || got[0] != addrs[0] || got[1] != addrs[1] {
		t.Errorf("decoded peers = %v, want %v", got, addrs)
	}
}

func TestEncodeDrop_Errors(t *testing.T) {
	if _, err := EncodeDrop("", []string{"/ip4/1.2.3.4/tcp/1/p2p/x"}, time.Hour); err == nil {
		t.Error("expected error for empty PSK")
	}
	if _, err := EncodeDrop(dropTestPSK, nil, time.Hour); err == nil {
		t.Error("expected error for no addresses")
	}
}

func TestDecodeDrop_FreshnessExpired(t *testing.T) {
	env := newDropEnvelope(dropTestPSK)
	// Published 2h ago with a 1h TTL -> expired.
	p := dropPayload{Peers: []string{"/ip4/1.2.3.4/tcp/1/p2p/x"}, TS: time.Now().Unix() - 7200, TTL: 3600}
	plain, _ := json.Marshal(p)
	sealed, _ := env.seal(plain)
	if _, err := env.decode(sealed, time.Now().Unix()); err == nil {
		t.Error("expected expired drop to be rejected")
	}
}

func TestDecodeDrop_NoTTLNeverExpires(t *testing.T) {
	env := newDropEnvelope(dropTestPSK)
	p := dropPayload{Peers: []string{"/ip4/1.2.3.4/tcp/1/p2p/x"}, TS: time.Now().Unix() - 999999, TTL: 0}
	plain, _ := json.Marshal(p)
	sealed, _ := env.seal(plain)
	got, err := env.decode(sealed, time.Now().Unix())
	if err != nil {
		t.Fatalf("ttl=0 drop should never expire: %v", err)
	}
	if len(got) != 1 {
		t.Errorf("expected 1 peer, got %d", len(got))
	}
}

func TestDecodeBase64Blobs(t *testing.T) {
	a := base64.StdEncoding.EncodeToString([]byte("aaaa"))
	b := base64.StdEncoding.EncodeToString([]byte("bbbb"))
	blobs := decodeBase64Blobs(a + "\n" + b + "\n!!!not-base64!!!\n")
	if len(blobs) != 2 {
		t.Fatalf("expected 2 valid blobs, got %d", len(blobs))
	}
	if string(blobs[0]) != "aaaa" || string(blobs[1]) != "bbbb" {
		t.Errorf("decoded blobs = %q,%q", blobs[0], blobs[1])
	}
}

func TestHTTPDrop_Fetch(t *testing.T) {
	addrs := []string{"/ip4/9.9.9.9/tcp/4001/p2p/12D3KooWZ"}
	b64, _ := EncodeDrop(dropTestPSK, addrs, time.Hour)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(b64 + "\n"))
	}))
	defer ts.Close()

	drop := NewHTTPDrop(ts.URL + "/drop.txt")
	blobs, err := drop.Fetch(context.Background())
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	got, err := newDropEnvelope(dropTestPSK).decode(blobs[0], time.Now().Unix())
	if err != nil {
		t.Fatalf("decode fetched blob: %v", err)
	}
	if len(got) != 1 || got[0] != addrs[0] {
		t.Errorf("got %v, want %v", got, addrs)
	}
}

func TestHTTPDrop_Non200(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer ts.Close()

	if _, err := NewHTTPDrop(ts.URL).Fetch(context.Background()); err == nil {
		t.Error("expected error on 404")
	}
}

func TestStaticDrop_Fetch(t *testing.T) {
	b64, _ := EncodeDrop(dropTestPSK, []string{"/ip4/1.1.1.1/tcp/1/p2p/x"}, time.Hour)
	drop := NewStaticDrop([]string{b64})
	blobs, err := drop.Fetch(context.Background())
	if err != nil || len(blobs) != 1 {
		t.Fatalf("static fetch: err=%v blobs=%d", err, len(blobs))
	}
}

// mustDecode is a helper: fetch a single blob, open it, and return the peers.
func mustDecode(t *testing.T, blobs [][]byte, want string) {
	t.Helper()
	if len(blobs) == 0 {
		t.Fatal("no blobs returned")
	}
	got, err := newDropEnvelope(dropTestPSK).decode(blobs[0], time.Now().Unix())
	if err != nil {
		t.Fatalf("decode fetched blob: %v", err)
	}
	if len(got) != 1 || got[0] != want {
		t.Errorf("got %v, want [%s]", got, want)
	}
}

func TestGistDrop_Fetch(t *testing.T) {
	addr := "/ip4/9.9.9.9/tcp/4001/p2p/12D3KooWG"
	b64, _ := EncodeDrop(dropTestPSK, []string{addr}, time.Hour)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(b64 + "\n"))
	}))
	defer ts.Close()

	blobs, err := NewGistDrop(ts.URL + "/raw/drop.txt").Fetch(context.Background())
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	mustDecode(t, blobs, addr)
}

func TestLoTSDrop_Fetch(t *testing.T) {
	addr := "/ip4/8.8.8.8/tcp/4001/p2p/12D3KooWL"
	b64, _ := EncodeDrop(dropTestPSK, []string{addr}, time.Hour)
	// The blob hides inside otherwise innocuous page content, wrapped in markers.
	page := "<html><body><p>Welcome to my paste.</p><!-- " + lotsOpen + b64 + lotsClose + " --></body></html>"
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(page))
	}))
	defer ts.Close()

	blobs, err := NewLoTSDrop("pastebin", ts.URL+"/p/abc123", "").Fetch(context.Background())
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	mustDecode(t, blobs, addr)
}

func TestLoTSDrop_NoMarker(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte("just an ordinary page, nothing to see"))
	}))
	defer ts.Close()
	if _, err := NewLoTSDrop("", ts.URL, "").Fetch(context.Background()); err == nil {
		t.Error("expected error when no [rd] marker is present")
	}
}

// TestLoTSDrop_DerivedMarker proves the PSK path is self-consistent: a blob
// wrapped with LoTSWrap (operator side) is retrieved by a LoTSDrop built with
// the same PSK, and the on-page marker is NOT the static "[rd]" literal.
func TestLoTSDrop_DerivedMarker(t *testing.T) {
	addr := "/ip4/8.8.8.8/tcp/4001/p2p/12D3KooWL"
	b64, _ := EncodeDrop(dropTestPSK, []string{addr}, time.Hour)
	placement := LoTSWrap(dropTestPSK, b64)
	if strings.Contains(placement, lotsOpen) {
		t.Fatalf("derived placement must not contain the static marker %q", lotsOpen)
	}
	page := "<html><body><p>hello</p><!-- " + placement + " --></body></html>"
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(page))
	}))
	defer ts.Close()

	// Correct PSK extracts the blob.
	blobs, err := NewLoTSDrop("pastebin", ts.URL, dropTestPSK).Fetch(context.Background())
	if err != nil {
		t.Fatalf("Fetch with matching PSK: %v", err)
	}
	mustDecode(t, blobs, addr)

	// A LoTSDrop built with the static (no-PSK) marker must NOT find the
	// derived-marker blob — confirming the marker is genuinely PSK-bound.
	if _, err := NewLoTSDrop("pastebin", ts.URL, "").Fetch(context.Background()); err == nil {
		t.Error("static-marker LoTSDrop should not extract a derived-marker blob")
	}
}

func TestBlockchainDrop_OpReturn(t *testing.T) {
	addr := "/ip4/7.7.7.7/tcp/4001/p2p/12D3KooWB"
	b64, _ := EncodeDrop(dropTestPSK, []string{addr}, time.Hour)
	blob, _ := base64.StdEncoding.DecodeString(b64)

	// Wrap the sealed blob in a Bitcoin OP_RETURN script (OP_PUSHDATA1, since a
	// sealed peer set exceeds 75 bytes) and expose it as hex, as an explorer's
	// scriptPubKey field would.
	script := append([]byte{0x6a, 0x4c, byte(len(blob))}, blob...)
	explorerJSON := `{"txid":"deadbeef","vout":[{"scriptPubKey":{"hex":"` + hex.EncodeToString(script) + `"}}]}`
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(explorerJSON))
	}))
	defer ts.Close()

	blobs, err := NewBlockchainDrop("btc", "bc1qexample", ts.URL+"/api/tx/deadbeef").Fetch(context.Background())
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	mustDecode(t, blobs, addr)
}

func TestParseOpReturn(t *testing.T) {
	data := []byte("hello-on-chain-payload")
	cases := map[string][]byte{
		"direct":    append([]byte{0x6a, byte(len(data))}, data...),
		"pushdata1": append([]byte{0x6a, 0x4c, byte(len(data))}, data...),
		"pushdata2": append([]byte{0x6a, 0x4d, byte(len(data)), 0x00}, data...),
	}
	for name, script := range cases {
		got, ok := parseOpReturn(script)
		if !ok {
			t.Errorf("%s: ok=false, want true", name)
			continue
		}
		if string(got) != string(data) {
			t.Errorf("%s: got %q, want %q", name, got, data)
		}
	}

	rejects := map[string][]byte{
		"not op_return":  {0x51, 0x01, 0x00},
		"too short":      {0x6a},
		"length overrun": {0x6a, 0x05, 0x01, 0x02}, // claims 5 bytes, only 2 present
	}
	for name, script := range rejects {
		if _, ok := parseOpReturn(script); ok {
			t.Errorf("%s: ok=true, want false", name)
		}
	}
}
