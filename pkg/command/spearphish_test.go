//go:build !nocap_mail

package command

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func encodeSpear(t *testing.T, p spearphishPayload) string {
	t.Helper()
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func TestSpearphishRejectsEmpty(t *testing.T) {
	c := NewSpearphishCommand()
	if _, err := c.Execute(context.Background(), ""); err == nil {
		t.Fatal("expected usage error on empty args")
	}
	if _, err := c.Execute(context.Background(), "!!not-base64!!"); err == nil {
		t.Fatal("expected decode error")
	}
}

func TestSpearphishScopeGuardCapsRecipients(t *testing.T) {
	c := NewSpearphishCommand()
	to := make([]string, maxSpearphishRecipients+1)
	for i := range to {
		to[i] = "u@corp.de"
	}
	p := spearphishPayload{From: "a@corp.de", To: to, Subject: "s", Body: "b"}
	_, err := c.Execute(context.Background(), encodeSpear(t, p))
	if err == nil || !strings.Contains(err.Error(), "cap") {
		t.Fatalf("expected recipient-cap refusal, got %v", err)
	}
}

func TestSpearphishRejectsNoRecipients(t *testing.T) {
	c := NewSpearphishCommand()
	p := spearphishPayload{From: "a@corp.de", Subject: "s", Body: "b"}
	if _, err := c.Execute(context.Background(), encodeSpear(t, p)); err == nil {
		t.Fatal("expected no-recipients error")
	}
}

func TestSpearphishRejectsEmptySubjectBody(t *testing.T) {
	c := NewSpearphishCommand()
	p := spearphishPayload{From: "a@corp.de", To: []string{"b@corp.de"}, Subject: "", Body: "b"}
	if _, err := c.Execute(context.Background(), encodeSpear(t, p)); err == nil {
		t.Fatal("expected empty-subject error")
	}
}

func TestDeriveFromNeedsDomain(t *testing.T) {
	// No domain derivable anywhere → empty (caller then errors).
	addr, _ := deriveFrom(spearphishPayload{})
	if addr != "" {
		t.Errorf("expected empty derived From, got %q", addr)
	}
	// With a To domain, derivation should produce <login>@corp.de + a warning.
	addr, note := deriveFrom(spearphishPayload{To: []string{"cfo@corp.de"}})
	if addr != "" {
		if !strings.HasSuffix(addr, "@corp.de") {
			t.Errorf("derived From %q should use the To domain", addr)
		}
		if note == "" {
			t.Error("derivation must warn that the login-derived From is unreliable")
		}
	}
}
