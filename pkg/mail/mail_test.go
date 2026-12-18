package mail

import (
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestRenderTemplate(t *testing.T) {
	tpl := `<!-- Meta: subject=Hallo {{.FirstName}} -->
<!-- Meta: vars=FirstName,ResetLink -->
<html><body>Hi {{.FirstName}}, <a href="{{.ResetLink}}">reset</a></body></html>`
	subj, body, err := RenderTemplate(tpl, map[string]string{
		"FirstName": "Max",
		"ResetLink": "https://auth.corp.de/reset?t=abc&u=1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if subj != "Hallo Max" {
		t.Errorf("subject = %q", subj)
	}
	if !strings.Contains(body, "Hi Max,") {
		t.Errorf("body missing name: %q", body)
	}
	// URL var keeps & and = intact for a working href.
	if !strings.Contains(body, "reset?t=abc&u=1") {
		t.Errorf("URL var mangled: %q", body)
	}
}

func TestRenderTemplateEscapesHTML(t *testing.T) {
	tpl := `<!-- Meta: subject=x -->
<p>{{.Name}}</p>`
	_, body, err := RenderTemplate(tpl, map[string]string{"Name": "<script>alert(1)</script>"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(body, "<script>") {
		t.Errorf("HTML not escaped: %q", body)
	}
}

func TestRenderTemplateNoSubject(t *testing.T) {
	if _, _, err := RenderTemplate("<p>no meta</p>", nil); err == nil {
		t.Fatal("expected error for template without subject")
	}
}

func TestTemplateVars(t *testing.T) {
	vars := TemplateVars(`{{.A}} {{.B}} {{.A}} {{.C}}`)
	if len(vars) != 3 {
		t.Fatalf("want 3 unique vars, got %v", vars)
	}
}

func TestParseMeta(t *testing.T) {
	m := ParseMeta("<!-- Meta: subject=Test Betreff -->\n<!-- Meta: vars=A, B ,C -->")
	if m.Subject != "Test Betreff" {
		t.Errorf("subject %q", m.Subject)
	}
	if len(m.Vars) != 3 || m.Vars[2] != "C" {
		t.Errorf("vars %v", m.Vars)
	}
}

func TestDomainOf(t *testing.T) {
	for in, want := range map[string]string{
		"max@corp.de":                 "corp.de",
		"Max Mustermann <m@sub.corp>": "sub.corp",
		"nodomain":                    "",
	} {
		if got := DomainOf(in); got != want {
			t.Errorf("DomainOf(%q)=%q want %q", in, got, want)
		}
	}
}

func TestParseRelay(t *testing.T) {
	r, err := ParseRelay("mail.corp.de")
	if err != nil || r.Port != 25 {
		t.Fatalf("default port: %v %+v", err, r)
	}
	r, err = ParseRelay("mail.corp.de:587")
	if err != nil || r.Port != 587 || !r.StartTLS {
		t.Fatalf("587 startTLS: %v %+v", err, r)
	}
	if _, err := ParseRelay("mail.corp.de:notaport"); err == nil {
		t.Fatal("expected bad-port error")
	}
}

// TestDiscoverRelayFallsThrough drives the full three-strategy cascade with a
// fake probe: autodiscover 404s, MX yields nothing, and the exchange. default
// answers on 25.
func TestDiscoverRelayFallsThrough(t *testing.T) {
	p := &netProbe{
		httpGet:  func(url string) (int, []byte, error) { return http.StatusNotFound, nil, nil },
		lookupMX: func(domain string) ([]*net.MX, error) { return nil, nil },
		dial: func(host string, port int) bool {
			return host == "exchange.corp.de" && port == 25
		},
	}
	r, err := discoverRelay("corp.de", p)
	if err != nil {
		t.Fatal(err)
	}
	if r.Host != "exchange.corp.de" || r.Port != 25 || r.Source != "default:exchange" {
		t.Errorf("relay = %+v", r)
	}
}

func TestDiscoverRelayPrefersMX(t *testing.T) {
	p := &netProbe{
		httpGet: func(url string) (int, []byte, error) { return http.StatusNotFound, nil, nil },
		lookupMX: func(domain string) ([]*net.MX, error) {
			return []*net.MX{{Host: "mx2.corp.de.", Pref: 20}, {Host: "mx1.corp.de.", Pref: 10}}, nil
		},
	}
	r, err := discoverRelay("corp.de", p)
	if err != nil {
		t.Fatal(err)
	}
	if r.Host != "mx1.corp.de" || r.Source != "mx" {
		t.Errorf("relay = %+v (want lowest-pref mx1)", r)
	}
}

func TestDiscoverRelayAllFail(t *testing.T) {
	p := &netProbe{
		httpGet:  func(url string) (int, []byte, error) { return http.StatusNotFound, nil, nil },
		lookupMX: func(domain string) ([]*net.MX, error) { return nil, nil },
		dial:     func(host string, port int) bool { return false },
	}
	if _, err := discoverRelay("corp.de", p); err == nil {
		t.Fatal("expected discovery failure naming all strategies")
	}
}

// TestWriteMessagePlain verifies a no-attachment message renders sane headers.
func TestWriteMessagePlain(t *testing.T) {
	var b strings.Builder
	msg := &Message{
		From: "max.mustermann@corp.de", To: []string{"cfo@corp.de"},
		Subject: "Übergabe Q3", Body: "<p>hi</p>", ContentType: "text/html",
	}
	if err := writeMessage(&b, msg, time.Unix(0, 0).UTC()); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{"From: max.mustermann@corp.de", "To: cfo@corp.de", "MIME-Version: 1.0", "text/html; charset=UTF-8", "<p>hi</p>"} {
		if !strings.Contains(out, want) {
			t.Errorf("message missing %q:\n%s", want, out)
		}
	}
	// Non-ASCII subject must be RFC 2047 encoded.
	if !strings.Contains(out, "Subject: =?utf-8?") {
		t.Errorf("subject not encoded:\n%s", out)
	}
}

// TestWriteMessageMultipart verifies attachments produce a multipart/mixed body.
func TestWriteMessageMultipart(t *testing.T) {
	var b strings.Builder
	msg := &Message{
		From: "a@corp.de", To: []string{"b@corp.de"}, Subject: "x", Body: "body",
		Attachments: []Attachment{{Name: "Q3.pdf", Data: []byte("PDFDATA"), MimeType: "application/pdf"}},
	}
	if err := writeMessage(&b, msg, time.Unix(0, 0).UTC()); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{"multipart/mixed; boundary=", `filename="Q3.pdf"`, "Content-Transfer-Encoding: base64", "application/pdf"} {
		if !strings.Contains(out, want) {
			t.Errorf("multipart missing %q:\n%s", want, out)
		}
	}
}

func TestReservedHeaderGuard(t *testing.T) {
	var b strings.Builder
	msg := &Message{
		From: "a@corp.de", To: []string{"b@corp.de"}, Subject: "x", Body: "y",
		Headers: map[string]string{"From": "attacker@evil.com", "X-Mailer": "Outlook 16.0"},
	}
	_ = writeMessage(&b, msg, time.Unix(0, 0).UTC())
	out := b.String()
	if strings.Contains(out, "attacker@evil.com") {
		t.Error("reserved From header was clobbered by custom Headers")
	}
	if !strings.Contains(out, "X-Mailer: Outlook 16.0") {
		t.Error("non-reserved custom header dropped")
	}
}

func TestRecipientsDedup(t *testing.T) {
	msg := &Message{To: []string{"a@x", "B@x"}, CC: []string{"a@x", "c@x"}}
	got := msg.recipients()
	if len(got) != 3 {
		t.Errorf("dedup failed: %v", got)
	}
}
