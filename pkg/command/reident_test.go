package command

import (
	"context"
	"strings"
	"testing"
)

// withReidentHook installs a capturing hook for the duration of a test and
// restores the previous one afterwards (the hook is package-global).
func withReidentHook(t *testing.T, fn func(IdentityUpdate) (string, error)) {
	t.Helper()
	reidentMu.Lock()
	prev := reidentHook
	reidentHook = fn
	reidentMu.Unlock()
	t.Cleanup(func() {
		reidentMu.Lock()
		reidentHook = prev
		reidentMu.Unlock()
	})
}

func TestReident_ParsesOnlySetFlags(t *testing.T) {
	var got IdentityUpdate
	withReidentHook(t, func(u IdentityUpdate) (string, error) { got = u; return "ok", nil })

	out, err := (&ReidentCommand{}).Execute(context.Background(),
		`--user-agent "Mozilla/5.0 (X11; Linux x86_64) Chrome/133" --tls-hello firefox --header "X-Trace: abc 123" --header "X-Env: prod"`)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if out != "ok" {
		t.Fatalf("got %q, want the hook's return", out)
	}
	if got.UserAgent == nil || !strings.HasPrefix(*got.UserAgent, "Mozilla/5.0") ||
		!strings.Contains(*got.UserAgent, "Chrome/133") {
		t.Errorf("UserAgent = %v, want the full quoted UA", got.UserAgent)
	}
	if got.TLSHello == nil || *got.TLSHello != "firefox" {
		t.Errorf("TLSHello = %v, want firefox", got.TLSHello)
	}
	if got.Headers["X-Trace"] != "abc 123" {
		t.Errorf("header X-Trace = %q, want %q (spaces preserved)", got.Headers["X-Trace"], "abc 123")
	}
	if got.Headers["X-Env"] != "prod" {
		t.Errorf("header X-Env = %q, want prod", got.Headers["X-Env"])
	}
	if got.ClearHeaders {
		t.Error("ClearHeaders should be false when not set")
	}
	if got.Empty() {
		t.Error("Empty() should be false when flags were set")
	}
}

func TestReident_BareReportsCurrent(t *testing.T) {
	var got IdentityUpdate
	called := false
	withReidentHook(t, func(u IdentityUpdate) (string, error) { got = u; called = true; return "current", nil })

	out, err := (&ReidentCommand{}).Execute(context.Background(), "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !called || out != "current" {
		t.Fatalf("hook not invoked for bare reident (out=%q)", out)
	}
	if !got.Empty() {
		t.Errorf("bare reident should yield an empty update, got %+v", got)
	}
}

func TestReident_EmptyHeaderValueDeletes(t *testing.T) {
	var got IdentityUpdate
	withReidentHook(t, func(u IdentityUpdate) (string, error) { got = u; return "ok", nil })

	if _, err := (&ReidentCommand{}).Execute(context.Background(), `--header "X-Gone:"`); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	v, ok := got.Headers["X-Gone"]
	if !ok || v != "" {
		t.Errorf("X-Gone = %q,%v want \"\",true (empty value = delete marker)", v, ok)
	}
	if got.Empty() {
		t.Error("a header edit is a non-empty update")
	}
}

func TestReident_ClearHeaders(t *testing.T) {
	var got IdentityUpdate
	withReidentHook(t, func(u IdentityUpdate) (string, error) { got = u; return "ok", nil })
	if _, err := (&ReidentCommand{}).Execute(context.Background(), "--clear-headers"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !got.ClearHeaders {
		t.Error("ClearHeaders should be true")
	}
	if got.Empty() {
		t.Error("--clear-headers is a non-empty update")
	}
}

func TestReident_NoHookIsHonest(t *testing.T) {
	withReidentHook(t, nil) // simulate a rascal launched without a polling beacon
	_, err := (&ReidentCommand{}).Execute(context.Background(), "--tls-hello chrome")
	if err == nil || !strings.Contains(err.Error(), "no HTTPS-polling beacon") {
		t.Fatalf("want an unavailable-beacon error, got %v", err)
	}
}

func TestReident_RejectsBadValues(t *testing.T) {
	withReidentHook(t, func(u IdentityUpdate) (string, error) { return "ok", nil })
	cases := []string{
		`--tls-hello netscape`, // not a known hello family
		`--header noseparator`, // missing : or =
		`--header ": value"`,   // empty header name
		`--user-agent "unclosed`,
	}
	for _, args := range cases {
		if _, err := (&ReidentCommand{}).Execute(context.Background(), args); err == nil {
			t.Errorf("reident %q: expected an error, got nil", args)
		}
	}
}

func TestSplitArgs_Quoting(t *testing.T) {
	got, err := splitArgs(`--user-agent "one two"  --header 'a: b c'`)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []string{"--user-agent", "one two", "--header", "a: b c"}
	if len(got) != len(want) {
		t.Fatalf("got %d tokens %q, want %d %q", len(got), got, len(want), want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("token %d = %q, want %q", i, got[i], want[i])
		}
	}
	if _, err := splitArgs(`--x "unterminated`); err == nil {
		t.Error("unterminated quote should error")
	}
}

func TestParseHeader(t *testing.T) {
	for _, tc := range []struct{ in, k, v string }{
		{"X-A: b", "X-A", "b"},
		{"X-A=b", "X-A", "b"},
		{"X-Gone:", "X-Gone", ""},
		{"  X-Trim : v ", "X-Trim", "v"},
	} {
		k, v, err := parseHeader(tc.in)
		if err != nil || k != tc.k || v != tc.v {
			t.Errorf("parseHeader(%q) = %q,%q,%v want %q,%q,nil", tc.in, k, v, err, tc.k, tc.v)
		}
	}
	for _, bad := range []string{"noseparator", ": v", "  =v"} {
		if _, _, err := parseHeader(bad); err == nil {
			t.Errorf("parseHeader(%q) should error", bad)
		}
	}
}
