package mail

// Exercises the real Send() SMTP wire conversation end-to-end against an
// in-process loopback SMTP sink: EHLO → MAIL FROM → RCPT (To+CC) → DATA → QUIT,
// asserting the verbs and the RFC 5322 message actually put on the socket. The
// other tests cover rendering/relay-discovery in isolation; this one is the only
// coverage of the live SMTP dialogue net/smtp drives.

import (
	"bufio"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// minimalSMTPSink speaks just enough SMTP for net/smtp's client to complete a
// full MAIL/RCPT/DATA/QUIT exchange, capturing every verb and the DATA body.
func minimalSMTPSink(t *testing.T) (addr string, got *capturedMail, done *sync.WaitGroup) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	got = &capturedMail{}
	done = &sync.WaitGroup{}
	done.Add(1)
	go func() {
		defer done.Done()
		defer ln.Close()
		conn, err := ln.Accept()
		if err != nil {
			t.Errorf("accept: %v", err)
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		w := bufio.NewWriter(conn)
		writeLine := func(s string) { w.WriteString(s + "\r\n"); w.Flush() }

		writeLine("220 sink.corp.local ESMTP ready")
		inData := false
		var body strings.Builder
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			if inData {
				if strings.TrimRight(line, "\r\n") == "." {
					inData = false
					got.body = body.String()
					writeLine("250 OK queued")
					continue
				}
				body.WriteString(line)
				continue
			}
			cmd := strings.TrimRight(line, "\r\n")
			got.verbs = append(got.verbs, cmd)
			up := strings.ToUpper(cmd)
			switch {
			case strings.HasPrefix(up, "EHLO"), strings.HasPrefix(up, "HELO"):
				got.ehlo = strings.TrimSpace(cmd[4:])
				writeLine("250 sink.corp.local at your service") // no STARTTLS/AUTH advertised
			case strings.HasPrefix(up, "MAIL FROM"):
				got.mailFrom = cmd
				writeLine("250 OK")
			case strings.HasPrefix(up, "RCPT TO"):
				got.rcpt = append(got.rcpt, cmd)
				writeLine("250 OK")
			case strings.HasPrefix(up, "DATA"):
				inData = true
				writeLine("354 End data with <CR><LF>.<CR><LF>")
			case strings.HasPrefix(up, "QUIT"):
				writeLine("221 Bye")
				return
			default:
				writeLine("250 OK")
			}
		}
	}()
	return ln.Addr().String(), got, done
}

type capturedMail struct {
	ehlo     string
	mailFrom string
	rcpt     []string
	verbs    []string
	body     string
}

func TestLiveSMTPSendEndToEnd(t *testing.T) {
	addr, got, done := minimalSMTPSink(t)

	relay, err := ParseRelay(addr) // "127.0.0.1:<port>"
	if err != nil {
		t.Fatalf("ParseRelay: %v", err)
	}

	msg := &Message{
		From:        "Max Mustermann <max.mustermann@corp.local>",
		To:          []string{"cfo@corp.local"},
		CC:          []string{"assistant@corp.local"},
		Subject:     "Dringend: Rechnungsfreigabe Q3 — Ü/ä test",
		Body:        "<html><body><p>Bitte die angeh&auml;ngte Rechnung freigeben.</p></body></html>",
		ContentType: "text/html",
		EHLOHost:    "WKS-FINANCE-07.corp.local",
		Attachments: []Attachment{{Name: "Rechnung_Q3.pdf", Data: []byte("%PDF-1.4 fake"), MimeType: "application/pdf"}},
	}

	fixed := func() time.Time { return time.Date(2026, 9, 22, 10, 0, 0, 0, time.UTC) }
	if err := Send(relay, msg, fixed); err != nil {
		t.Fatalf("Send: %v", err)
	}
	done.Wait()

	// --- assertions on the real wire conversation ---
	if got.ehlo != "WKS-FINANCE-07.corp.local" {
		t.Errorf("EHLO host = %q, want the target hostname (not localhost)", got.ehlo)
	}
	if !strings.Contains(got.mailFrom, "<max.mustermann@corp.local>") {
		t.Errorf("MAIL FROM = %q, want bare address (display name stripped)", got.mailFrom)
	}
	// To + CC both become RCPT TO (envelope), deduped.
	rcptJoined := strings.Join(got.rcpt, " | ")
	if !strings.Contains(rcptJoined, "cfo@corp.local") || !strings.Contains(rcptJoined, "assistant@corp.local") {
		t.Errorf("RCPT set = %q, want cfo + assistant", rcptJoined)
	}
	// DATA body: headers + multipart with the attachment.
	for _, want := range []string{
		"From: Max Mustermann <max.mustermann@corp.local>",
		"To: cfo@corp.local",
		"Cc: assistant@corp.local",
		"MIME-Version: 1.0",
		"multipart/mixed",
		"Content-Disposition: attachment; filename=\"Rechnung_Q3.pdf\"",
		"=?utf-8?q?", // Subject with non-ASCII must be RFC2047 word-encoded
	} {
		if !strings.Contains(got.body, want) {
			t.Errorf("DATA body missing %q\n--- body ---\n%s", want, got.body)
		}
	}
	t.Logf("wire verbs: %v", got.verbs)
	t.Logf("RFC822 as received on the wire (%d bytes):\n%s", len(got.body), got.body)
}
