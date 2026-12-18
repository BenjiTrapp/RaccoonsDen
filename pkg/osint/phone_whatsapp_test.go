package osint

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const waTestKey = "k3y-UNIQUE-7f1c2e9a"

type waSeen struct {
	method, path, phone, body string
	key, host                 string
}

// waServer answers every request with h's status/ctype/body and records what it
// was sent.
type waServer struct {
	*httptest.Server
	mu   sync.Mutex
	seen []waSeen
}

func newWAServer(t *testing.T, status int, ctype, body string) *waServer {
	t.Helper()
	s := &waServer{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.seen = append(s.seen, waSeen{
			method: r.Method, path: r.URL.Path, phone: r.URL.Query().Get("phone"), body: string(b),
			key: r.Header.Get("X-RapidAPI-Key"), host: r.Header.Get("X-RapidAPI-Host"),
		})
		s.mu.Unlock()
		if ctype != "" {
			w.Header().Set("Content-Type", ctype)
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *waServer) opts() PhoneOptions {
	return PhoneOptions{HTTPClient: s.Client(), WhatsAppKey: waTestKey, BaseURL: s.URL, Timeout: 5 * time.Second}
}

func testPNG(t *testing.T) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 6, 6))
	for x := 0; x < 6; x++ {
		for y := 0; y < 6; y++ {
			img.Set(x, y, color.RGBA{R: uint8(40 * x), G: uint8(40 * y), B: 90, A: 255})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// waCall invokes one endpoint function by endpoint name.
func waCall(ep string, o PhoneOptions, digits string) (PhoneClaim, error) {
	ctx := context.Background()
	switch ep {
	case waEPPresence:
		c, _, err := waPresence(ctx, o, digits)
		return c, err
	case waEPAbout:
		return waAbout(ctx, o, digits)
	case waEPPhoto:
		c, _, err := waPhoto(ctx, o, digits)
		return c, err
	case waEPBusiness:
		return waBusiness(ctx, o, digits)
	case waEPDevices:
		return waDevices(ctx, o, digits)
	default:
		return waPrivacy(ctx, o, digits)
	}
}

var waAllEndpoints = []string{waEPPresence, waEPAbout, waEPPhoto, waEPBusiness, waEPDevices, waEPPrivacy}

func TestWhatsAppRequestShape(t *testing.T) {
	want := map[string]struct{ method, path string }{
		waEPPresence: {"GET", "/wspic/dck"},
		waEPAbout:    {"GET", "/about"},
		waEPPhoto:    {"GET", "/wspic/b64"},
		waEPBusiness: {"POST", "/bizos"},
		waEPDevices:  {"GET", "/devices"},
		waEPPrivacy:  {"GET", "/privacy"},
	}
	for _, ep := range waAllEndpoints {
		t.Run(ep, func(t *testing.T) {
			srv := newWAServer(t, 200, "application/json", `{}`)
			if _, err := waCall(ep, srv.opts(), "491512345678"); err != nil {
				t.Fatal(err)
			}
			if len(srv.seen) != 1 {
				t.Fatalf("requests = %d, want 1", len(srv.seen))
			}
			g, w := srv.seen[0], want[ep]
			if g.method != w.method || g.path != w.path {
				t.Fatalf("got %s %s, want %s %s", g.method, g.path, w.method, w.path)
			}
			if g.key != waTestKey || g.host != "whatsapp-osint.p.rapidapi.com" {
				t.Fatalf("headers key=%q host=%q", g.key, g.host)
			}
			if w.method == "POST" {
				if g.phone != "" {
					t.Fatalf("POST carried a query phone %q", g.phone)
				}
				var b map[string]string
				if err := json.Unmarshal([]byte(g.body), &b); err != nil || b["phone"] != "491512345678" || len(b) != 1 {
					t.Fatalf("POST body %q", g.body)
				}
			} else if g.phone != "491512345678" {
				t.Fatalf("phone query = %q", g.phone)
			}
		})
	}
}

func TestWhatsAppClaimEnvelope(t *testing.T) {
	bodies := map[string]string{
		waEPPresence: `{"verification_status":"verified"}`,
		waEPAbout:    `{"about":"hi"}`,
		waEPPhoto:    `{"data":"` + base64.StdEncoding.EncodeToString(testPNG(t)) + `"}`,
		waEPBusiness: `{"is_business":false}`,
		waEPDevices:  `{"devices":2}`,
		waEPPrivacy:  `{"last_seen":"nobody"}`,
	}
	kinds := map[string]string{
		waEPPresence: "presence", waEPAbout: "status", waEPPhoto: "photo",
		waEPBusiness: "business", waEPDevices: "devices", waEPPrivacy: "privacy",
	}
	for _, ep := range waAllEndpoints {
		srv := newWAServer(t, 200, "application/json", bodies[ep])
		c, err := waCall(ep, srv.opts(), "491512345678")
		if err != nil {
			t.Fatalf("%s: %v", ep, err)
		}
		if c.Source != "whatsapp-osint" || c.Endpoint != ep || c.Kind != kinds[ep] || c.Verified || c.Summary == "" {
			t.Errorf("%s: envelope %+v", ep, c)
		}
	}
}

func TestWhatsAppPresenceVerdict(t *testing.T) {
	tests := []struct {
		name, body string
		want       phonePresence
		kind       string
	}{
		{"registered true", `{"registered":true,"profile_info":{"name":"x"}}`, phonePresent, "presence"},
		{"exists true", `{"exists":true}`, phonePresent, "presence"},
		{"is_registered nested", `{"profile_info":{"is_registered":true}}`, phonePresent, "presence"},
		{"on_whatsapp false", `{"on_whatsapp":false}`, phoneAbsent, "presence"},
		{"registered false", `{"registered":false,"verification_status":"verified"}`, phoneAbsent, "presence"},
		{"status not registered", `{"verification_status":" Not Registered "}`, phoneAbsent, "presence"},
		{"status not_on_whatsapp", `{"verification_status":"not_on_whatsapp"}`, phoneAbsent, "presence"},
		{"status not found", `{"verification_status":"NOT_FOUND"}`, phoneAbsent, "presence"},
		{"status unregistered", `{"verification_status":"unregistered"}`, phoneAbsent, "presence"},
		{"verified is unmeasured", `{"verification_status":"verified","profile_info":{"about":"a"}}`, phoneIndeterminate, "presence"},
		{"contradiction", `{"registered":true,"verification_status":"not registered"}`, phoneIndeterminate, "presence"},
		{"unknown json", `{"foo":1}`, phoneIndeterminate, "raw"},
		{"json array", `[1,2]`, phoneIndeterminate, "raw"},
		{"string boolean is not a boolean", `{"registered":"true"}`, phoneIndeterminate, "presence"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := newWAServer(t, 200, "application/json", tc.body)
			c, got, err := waPresence(context.Background(), srv.opts(), "491512345678")
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("verdict = %d, want %d", got, tc.want)
			}
			if c.Kind != tc.kind || c.Verified {
				t.Fatalf("claim %+v", c)
			}
			if string(c.Raw) != tc.body {
				t.Fatalf("Raw = %s, want the whole body", c.Raw)
			}
		})
	}
}

func TestWhatsAppPresenceNonJSONIsIndeterminateError(t *testing.T) {
	srv := newWAServer(t, 200, "text/html", `<html>gateway</html>`)
	c, v, err := waPresence(context.Background(), srv.opts(), "491512345678")
	if err == nil || v != phoneIndeterminate || c.Source != "" {
		t.Fatalf("got claim %+v verdict %d err %v", c, v, err)
	}
	if strings.Contains(err.Error(), "gateway") {
		t.Fatalf("error leaks body text: %v", err)
	}
	if waStatus(err) != 0 {
		t.Fatalf("status = %d", waStatus(err))
	}
}

func TestWhatsAppPresenceFlattensScalars(t *testing.T) {
	srv := newWAServer(t, 200, "application/json",
		`{"verification_status":"verified","last_seen":"today","profile_info":{"about":"hey","n":3,"x":{"y":1}},"osint_data":{"a":1}}`)
	c, _, err := waPresence(context.Background(), srv.opts(), "491512345678")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"verification_status": "verified", "last_seen": "today", "profile_info.about": "hey", "profile_info.n": "3"}
	for k, v := range want {
		if c.Fields[k] != v {
			t.Errorf("Fields[%q] = %q, want %q (all: %v)", k, c.Fields[k], v, c.Fields)
		}
	}
	if len(c.Fields) != len(want) {
		t.Errorf("extra fields: %v", c.Fields)
	}
}

func TestWhatsAppAbout(t *testing.T) {
	tests := []struct {
		name, body string
		kind       string
		fields     map[string]string
	}{
		{"about preferred", `{"about":"busy","status":"other","last_seen":"yesterday","is_online":false}`, "status",
			map[string]string{"status": "busy", "last_seen": "yesterday", "is_online": "false"}},
		{"status only", `{"status":"only status","is_online":true}`, "status",
			map[string]string{"status": "only status", "is_online": "true"}},
		{"empty about falls back", `{"about":"","status":"fallback"}`, "status", map[string]string{"status": "fallback"}},
		{"empty status text", `{"about":""}`, "status", nil},
		{"unrecognised", `{"hello":"world"}`, "raw", nil},
		{"not an object", `"just a string"`, "raw", nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := newWAServer(t, 200, "application/json", tc.body)
			c, err := waAbout(context.Background(), srv.opts(), "491512345678")
			if err != nil {
				t.Fatal(err)
			}
			if c.Kind != tc.kind {
				t.Fatalf("kind = %q: %+v", c.Kind, c)
			}
			if tc.kind == "raw" {
				if string(c.Raw) != tc.body {
					t.Fatalf("Raw = %s", c.Raw)
				}
				return
			}
			if len(c.Fields) != len(tc.fields) {
				t.Fatalf("fields %v, want %v", c.Fields, tc.fields)
			}
			for k, v := range tc.fields {
				if c.Fields[k] != v {
					t.Errorf("Fields[%q] = %q, want %q", k, c.Fields[k], v)
				}
			}
		})
	}
}

func TestWhatsAppBusinessBothShapes(t *testing.T) {
	tests := []struct {
		name, body, summaryHas string
		fields                 map[string]string
	}{
		{"object business", `{"is_business":true,"business_name":"Acme GmbH","verification_status":"verified","business_category":"Retail"}`,
			"Acme GmbH", map[string]string{"is_business": "true", "business_name": "Acme GmbH", "verification_status": "verified", "business_category": "Retail"}},
		{"object not business", `{"is_business":false}`, "not a business", map[string]string{"is_business": "false"}},
		{"array business", `[{"isBusiness":true,"verifiedName":"Acme GmbH","query":"491512345678"}]`,
			"Acme GmbH", map[string]string{"is_business": "true", "business_name": "Acme GmbH", "query": "491512345678"}},
		{"array not business", `[{"isBusiness":false,"query":"491512345678"}]`, "not a business",
			map[string]string{"is_business": "false", "query": "491512345678"}},
		{"array two entries", `[{"isBusiness":true,"verifiedName":"One"},{"isBusiness":true,"verifiedName":"Two"}]`,
			"One", map[string]string{"is_business": "true", "business_name": "One", "entries": "2"}},
		// The UI folds a graph account only on is_business "true" or a
		// business_name; this shape carries neither key.
		{"array query only", `[{"query":"491512345678"}]`, "without a business flag",
			map[string]string{"query": "491512345678"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := newWAServer(t, 200, "application/json", tc.body)
			c, err := waBusiness(context.Background(), srv.opts(), "491512345678")
			if err != nil {
				t.Fatal(err)
			}
			if c.Kind != "business" || !strings.Contains(c.Summary, tc.summaryHas) {
				t.Fatalf("claim %+v", c)
			}
			if len(c.Fields) != len(tc.fields) {
				t.Fatalf("fields %v, want %v", c.Fields, tc.fields)
			}
			for k, v := range tc.fields {
				if c.Fields[k] != v {
					t.Errorf("Fields[%q] = %q, want %q", k, c.Fields[k], v)
				}
			}
		})
	}
	for _, body := range []string{`[]`, `{"x":1}`, `[1,2]`, `[{"other":1}]`, `7`} {
		srv := newWAServer(t, 200, "application/json", body)
		c, err := waBusiness(context.Background(), srv.opts(), "491512345678")
		if err != nil || c.Kind != "raw" || string(c.Raw) != body {
			t.Errorf("body %s: claim %+v err %v", body, c, err)
		}
	}
}

func TestWhatsAppDevicesBothShapes(t *testing.T) {
	tests := []struct {
		name, body string
		fields     map[string]string
		kind       string
	}{
		{"array", `{"devices":["phone","web"],"total_devices":2,"message":"ok"}`, map[string]string{
			"count": "2", "device_1": "phone", "device_2": "web", "total_devices": "2", "message": "ok"}, "devices"},
		{"array of objects", `{"devices":[{"id":1},{"id":2},{"id":3}]}`, map[string]string{
			"count": "3", "device_1": `{"id":1}`, "device_2": `{"id":2}`, "device_3": `{"id":3}`}, "devices"},
		{"integer", `{"devices":3,"message":"three"}`, map[string]string{"count": "3", "message": "three"}, "devices"},
		{"numeric string", `{"devices":"4"}`, map[string]string{"count": "4"}, "devices"},
		{"empty array", `{"devices":[]}`, map[string]string{"count": "0"}, "devices"},
		{"total only", `{"total_devices":5}`, map[string]string{"count": "5", "total_devices": "5"}, "devices"},
		{"message only", `{"message":"no devices found"}`, map[string]string{"message": "no devices found"}, "devices"},
		{"unrecognised", `{"x":1}`, nil, "raw"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := newWAServer(t, 200, "application/json", tc.body)
			c, err := waDevices(context.Background(), srv.opts(), "491512345678")
			if err != nil {
				t.Fatal(err)
			}
			if c.Kind != tc.kind {
				t.Fatalf("kind = %q: %+v", c.Kind, c)
			}
			if tc.kind == "raw" {
				return
			}
			if len(c.Fields) != len(tc.fields) {
				t.Fatalf("fields %v, want %v", c.Fields, tc.fields)
			}
			for k, v := range tc.fields {
				if c.Fields[k] != v {
					t.Errorf("Fields[%q] = %q, want %q", k, c.Fields[k], v)
				}
			}
		})
	}
}

func TestWhatsAppPrivacyFlatAndNested(t *testing.T) {
	flat := `{"profile_visibility":"contacts","last_seen":"nobody","read_receipts":true,"status_visibility":"everyone","profile_picture":"contacts","noise":"x"}`
	srv := newWAServer(t, 200, "application/json", flat)
	c, err := waPrivacy(context.Background(), srv.opts(), "491512345678")
	if err != nil || c.Kind != "privacy" || len(c.Fields) != 5 ||
		c.Fields["read_receipts"] != "true" || c.Fields["profile_visibility"] != "contacts" {
		t.Fatalf("flat: %+v err %v", c, err)
	}

	srv = newWAServer(t, 200, "application/json", `{"privacy":{"last_seen":"nobody","profile_picture":"everyone","deep":{"a":1}}}`)
	c, err = waPrivacy(context.Background(), srv.opts(), "491512345678")
	if err != nil || c.Kind != "privacy" || len(c.Fields) != 2 || c.Fields["last_seen"] != "nobody" {
		t.Fatalf("nested: %+v err %v", c, err)
	}

	srv = newWAServer(t, 200, "application/json", `{"privacy":"public"}`)
	c, err = waPrivacy(context.Background(), srv.opts(), "491512345678")
	if err != nil || c.Kind != "privacy" || c.Fields["privacy"] != "public" {
		t.Fatalf("string: %+v err %v", c, err)
	}

	srv = newWAServer(t, 200, "application/json", `{"unrelated":true}`)
	c, err = waPrivacy(context.Background(), srv.opts(), "491512345678")
	if err != nil || c.Kind != "raw" || string(c.Raw) != `{"unrelated":true}` {
		t.Fatalf("raw: %+v err %v", c, err)
	}
}

func TestWhatsAppPhotoShapes(t *testing.T) {
	pngBytes := testPNG(t)
	b64 := base64.StdEncoding.EncodeToString(pngBytes)
	wrapped := b64[:20] + "\n" + b64[20:]
	tests := []struct {
		name, ctype, body string
		present           bool
		noteHas           string
	}{
		{"json data", "application/json", `{"data":"` + b64 + `"}`, true, ""},
		{"json image", "application/json; charset=utf-8", `{"image":"` + b64 + `"}`, true, ""},
		{"json base64", "application/json", `{"base64":"` + b64 + `"}`, true, ""},
		{"json bare string", "application/json", `"` + b64 + `"`, true, ""},
		{"json under text/plain", "text/plain", `{"data":"` + b64 + `"}`, true, ""},
		{"json data url", "application/json", `{"data":"data:image/png;base64,` + b64 + `"}`, true, ""},
		{"text/plain bare", "text/plain; charset=utf-8", b64, true, ""},
		{"text/plain trailing newline", "text/plain", b64 + "\n", true, ""},
		{"text/plain wrapped", "text/plain", wrapped, true, ""},
		{"text/plain data url", "text/plain", "data:image/png;base64," + b64, true, ""},
		{"no content type", "", b64, true, ""},
		{"prose", "text/plain", "no profile picture", false, "text instead of an image"},
		{"prose json string", "application/json", `"no profile picture"`, false, "text instead of an image"},
		{"prose in data", "application/json", `{"data":"no profile picture"}`, false, "text instead of an image"},
		{"empty", "text/plain", "", false, "empty"},
		{"base64 of non-image", "text/plain", base64.StdEncoding.EncodeToString([]byte("just some words, not a picture")), false, "not an image"},
		{"svg is not accepted", "text/plain", base64.StdEncoding.EncodeToString([]byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>1</script></svg>`)), false, "not an image"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := newWAServer(t, 200, tc.ctype, tc.body)
			c, p, err := waPhoto(context.Background(), srv.opts(), "491512345678")
			if err != nil {
				t.Fatal(err)
			}
			if p == nil || c.Kind != "photo" || c.Endpoint != "photo" || c.Verified {
				t.Fatalf("claim %+v photo %+v", c, p)
			}
			if p.Present != tc.present {
				t.Fatalf("Present = %v, photo %+v", p.Present, p)
			}
			if len(c.Raw) != 0 || strings.Contains(c.Summary, b64[:30]) {
				t.Fatalf("claim carries the picture: %+v", c)
			}
			if !tc.present {
				if p.DataURL != "" || !strings.Contains(p.Note, tc.noteHas) {
					t.Fatalf("absent photo %+v, want note containing %q", p, tc.noteHas)
				}
				return
			}
			if p.MIME != "image/png" || p.Bytes != len(pngBytes) {
				t.Fatalf("photo %+v", p)
			}
			if p.DataURL != "data:image/png;base64,"+b64 {
				t.Fatalf("DataURL = %.60s…", p.DataURL)
			}
		})
	}
}

func TestWhatsAppPhotoMIMEIsMeasured(t *testing.T) {
	// A JPEG header served under a ".png"-style claim is reported as JPEG.
	jpeg := []byte{0xFF, 0xD8, 0xFF, 0xE0, 0, 0x10, 'J', 'F', 'I', 'F', 0, 1, 1, 0, 0, 1, 0, 1, 0, 0, 0xFF, 0xD9}
	srv := newWAServer(t, 200, "text/plain", base64.StdEncoding.EncodeToString(jpeg))
	_, p, err := waPhoto(context.Background(), srv.opts(), "491512345678")
	if err != nil || !p.Present || p.MIME != "image/jpeg" || !strings.HasPrefix(p.DataURL, "data:image/jpeg;base64,") {
		t.Fatalf("photo %+v err %v", p, err)
	}
}

func TestWhatsAppPhotoJSONWithoutImageIsRaw(t *testing.T) {
	body := `{"message":"nothing here"}`
	srv := newWAServer(t, 200, "application/json", body)
	c, p, err := waPhoto(context.Background(), srv.opts(), "491512345678")
	if err != nil || c.Kind != "raw" || string(c.Raw) != body || p == nil || p.Present {
		t.Fatalf("claim %+v photo %+v err %v", c, p, err)
	}
}

func TestWhatsAppMalformedJSONIsAnError(t *testing.T) {
	for _, ep := range waAllEndpoints {
		t.Run(ep, func(t *testing.T) {
			srv := newWAServer(t, 200, "application/json", `{"truncated": `)
			c, err := waCall(ep, srv.opts(), "491512345678")
			if err == nil {
				t.Fatalf("expected an error, got claim %+v", c)
			}
			if c.Source != "" || len(c.Raw) != 0 {
				t.Fatalf("an errored call returned a claim: %+v", c)
			}
			if !strings.HasPrefix(err.Error(), "whatsapp-osint "+ep+": ") || strings.Contains(err.Error(), "truncated") {
				t.Fatalf("error text %q", err)
			}
		})
	}
}

func TestWhatsAppUnrecognisedJSONIsRawClaim(t *testing.T) {
	body := `{"surprise":{"nested":[1,2,3]}}`
	for _, ep := range waAllEndpoints {
		t.Run(ep, func(t *testing.T) {
			srv := newWAServer(t, 200, "application/json", body)
			c, err := waCall(ep, srv.opts(), "491512345678")
			if err != nil {
				t.Fatal(err)
			}
			if c.Kind != "raw" || string(c.Raw) != body || c.Endpoint != ep || c.Verified {
				t.Fatalf("claim %+v", c)
			}
			if _, err := json.Marshal(c); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestWhatsAppStatusErrors(t *testing.T) {
	tests := []struct {
		status int
		want   string
	}{
		{401, "whatsapp-osint ENDPOINT: the provider rejected the API key (401)"},
		{404, "whatsapp-osint ENDPOINT: no data (404)"},
		{429, "whatsapp-osint: rate limited (429)"},
		{500, "whatsapp-osint ENDPOINT: HTTP 500"},
	}
	for _, ep := range waAllEndpoints {
		for _, tc := range tests {
			srv := newWAServer(t, tc.status, "application/json", `{"message":"BODY-SECRET-TEXT"}`)
			c, err := waCall(ep, srv.opts(), "491512345678")
			want := strings.ReplaceAll(tc.want, "ENDPOINT", ep)
			if err == nil || err.Error() != want {
				t.Errorf("%s %d: err = %v, want %q", ep, tc.status, err, want)
				continue
			}
			if waStatus(err) != tc.status || c.Source != "" {
				t.Errorf("%s %d: status %d claim %+v", ep, tc.status, waStatus(err), c)
			}
			if strings.Contains(err.Error(), "BODY-SECRET-TEXT") {
				t.Errorf("%s %d: error carries body text", ep, tc.status)
			}
		}
	}
}

func TestWhatsAppPresenceErrorsAreIndeterminate(t *testing.T) {
	for _, status := range []int{401, 404, 429, 500} {
		srv := newWAServer(t, status, "application/json", `{"registered":false}`)
		_, v, err := waPresence(context.Background(), srv.opts(), "491512345678")
		if err == nil || v != phoneIndeterminate || waStatus(err) != status {
			t.Errorf("status %d: verdict %d err %v", status, v, err)
		}
	}
}

func TestWhatsAppMissingKeyMakesNoRequest(t *testing.T) {
	srv := newWAServer(t, 200, "application/json", `{}`)
	o := srv.opts()
	o.WhatsAppKey = "  "
	for _, ep := range waAllEndpoints {
		if _, err := waCall(ep, o, "491512345678"); err == nil {
			t.Errorf("%s: expected an error", ep)
		}
	}
	if len(srv.seen) != 0 {
		t.Fatalf("%d requests were sent without a key", len(srv.seen))
	}
}

func TestWhatsAppTimeoutOption(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
		}
	}))
	defer srv.Close()
	o := PhoneOptions{HTTPClient: srv.Client(), WhatsAppKey: waTestKey, BaseURL: srv.URL, Timeout: 50 * time.Millisecond}
	start := time.Now()
	_, err := waAbout(context.Background(), o, "491512345678")
	if err == nil || !strings.Contains(err.Error(), "timed out") || time.Since(start) > 2*time.Second {
		t.Fatalf("err %v after %v", err, time.Since(start))
	}
	if strings.Contains(err.Error(), "491512345678") {
		t.Fatalf("transport error repeats the number: %v", err)
	}
}

func TestWhatsAppKeyNeverLeaks(t *testing.T) {
	var logBuf bytes.Buffer
	prev := log.Writer()
	prevFlags := log.Flags()
	log.SetOutput(&logBuf)
	t.Cleanup(func() { log.SetOutput(prev); log.SetFlags(prevFlags) })

	okBody := map[string]string{
		waEPPresence: `{"verification_status":"verified"}`,
		waEPAbout:    `{"about":"hi"}`,
		waEPPhoto:    `{"data":"` + base64.StdEncoding.EncodeToString(testPNG(t)) + `"}`,
		waEPBusiness: `{"is_business":false}`,
		waEPDevices:  `{"devices":1}`,
		waEPPrivacy:  `{"last_seen":"x"}`,
	}
	check := func(label string, c PhoneClaim, err error) {
		t.Helper()
		if err != nil && strings.Contains(err.Error(), waTestKey) {
			t.Errorf("%s: error contains the key: %v", label, err)
		}
		if b, _ := json.Marshal(c); strings.Contains(string(b), waTestKey) {
			t.Errorf("%s: claim contains the key", label)
		}
	}

	for _, ep := range waAllEndpoints {
		srv := newWAServer(t, 200, "application/json", okBody[ep])
		c, err := waCall(ep, srv.opts(), "491512345678")
		check(ep+" 200", c, err)
	}
	for _, status := range []int{401, 429, 500} {
		for _, ep := range waAllEndpoints {
			// A server that echoes the key back in its body must not get it into an error.
			srv := newWAServer(t, status, "application/json", `{"echo":"`+waTestKey+`"}`)
			c, err := waCall(ep, srv.opts(), "491512345678")
			check(ep+" error", c, err)
		}
	}
	for _, ep := range waAllEndpoints {
		srv := newWAServer(t, 200, "application/json", `{}`)
		o := srv.opts()
		srv.Close() // connection refused
		c, err := waCall(ep, o, "491512345678")
		if err == nil {
			t.Errorf("%s: expected a connection error", ep)
		}
		check(ep+" refused", c, err)
	}

	if strings.Contains(logBuf.String(), waTestKey) {
		t.Fatalf("the key appears in log output: %q", logBuf.String())
	}
}

func TestWhatsAppClaimsMarshal(t *testing.T) {
	srv := newWAServer(t, 200, "application/json", `{"registered":true}`)
	c, _, err := waPresence(context.Background(), srv.opts(), "491512345678")
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(PhoneReport{Claims: []PhoneClaim{c}})
	if err != nil || !strings.Contains(string(b), `"verified":false`) {
		t.Fatalf("marshal: %s %v", b, err)
	}
}

func TestDoRawReqKeepsDoJSONReqStrings(t *testing.T) {
	for _, tc := range []struct {
		status int
		want   string
	}{{404, "no data (404)"}, {500, "HTTP 500"}, {401, "HTTP 401"}, {429, "HTTP 429"}} {
		srv := newWAServer(t, tc.status, "", "x")
		req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
		var v interface{}
		err := doJSONReq(context.Background(), srv.Client(), req, &v)
		if err == nil || err.Error() != tc.want {
			t.Errorf("status %d: err %v, want %q", tc.status, err, tc.want)
		}
	}
	srv := newWAServer(t, 200, "text/plain", "not json")
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	var v interface{}
	if err := doJSONReq(context.Background(), srv.Client(), req, &v); err == nil {
		t.Error("invalid JSON must still be an error")
	}
	req, _ = http.NewRequest(http.MethodGet, srv.URL, nil)
	if err := doJSONReq(context.Background(), srv.Client(), req, nil); err != nil {
		t.Errorf("nil target: %v", err)
	}
}
