package static

// pcEncode (graph.gohtml) is the JavaScript mirror of
// controller/persist_encode.go's persistEncodeFlagValue — Task 10 / Review
// round 2, Finding 8. Nothing in this package can import controller to
// call the Go function directly: controller is `package main`, which Go
// does not allow another package to import. So the golden values below are
// computed with the IDENTICAL algorithm the Go side defines — "b64:" +
// base64.RawURLEncoding — straight from the standard library, which is the
// real definition of the convention, not a hand-typed guess at its output.
//
// This runs pcEncode in a REAL browser, following dock_browser_test.go's
// own reasoning for why this package's tests cannot stop at reading the
// template as text: a hand-rolled JS evaluator (or a regex over the
// function body) cannot observe btoa() throwing on a non-ASCII code point,
// or a stray '+'/'/' surviving the standard-to-raw-URL alphabet
// translation — only running the shipped function does. It skips, with a
// reason, under -short and when no Chrome/Chromium is installed, exactly
// as dock_browser_test.go does: a test that silently passes when it could
// not run is worse than no test.

import (
	"encoding/base64"
	"encoding/json"
	"testing"
)

// pcGolden computes the Go-side output of the SAME convention
// persistEncodeFlagValue defines (controller/persist_encode.go), so a
// drift in either half's algorithm shows up here as a mismatch against a
// REAL browser's pcEncode, rather than only at runtime against a live
// controller.
func pcGolden(v string) string {
	return "b64:" + base64.RawURLEncoding.EncodeToString([]byte(v))
}

// TestPCEncodeMatchesTheGoSideConvention is the cross-language pin
// Finding 8 asks for: nothing else in this tree would catch pcEncode and
// persistEncodeFlagValue desynchronising, because the Go test suite
// cannot execute pcEncode, and this package's other tests only read
// graph.gohtml as text.
func TestPCEncodeMatchesTheGoSideConvention(t *testing.T) {
	b := newDockBrowser(t)

	cases := []string{
		"/home/u/My Documents/agent", // Review Focus 1: a space
		"/opt/x=y/agent",             // Review Focus 1: an embedded '='
		"/home/benutzer/Büro/agent",  // non-ASCII: the btoa byte problem
		"",                           // the empty-string edge case
		// Alphabet-translation coverage: neither of the four cases above
		// happens to contain a standard-base64 '+' or '/' at all (checked
		// against base64.b64encode — none of their paths land on either
		// byte pattern), so a JS bug that dropped the '/'→'_' translation
		// entirely would still have passed every one of them. This
		// six-byte sequence's standard base64 is "ICA/ICA+" — both
		// characters RawURLEncoding's alphabet does not have, in one
		// string — so a dropped translation is caught here specifically.
		"  ?  >",
	}
	for _, v := range cases {
		want := pcGolden(v)
		// json.Marshal produces a JSON string literal, which is also a
		// valid JS string literal — the safe way to embed an arbitrary Go
		// string (quotes, backslashes, non-ASCII and all) into the JS this
		// test hands to the real browser.
		lit, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("marshal %q: %v", v, err)
		}
		var got string
		b.eval(`JSON.stringify(pcEncode(`+string(lit)+`))`, &got)
		if got != want {
			t.Errorf("pcEncode(%q) = %q, want %q (base64.RawURLEncoding, the Go side's own convention)",
				v, got, want)
		}
	}
}
