package rdpview

// The viewer's server→client messages have to be HANDLED by the viewer, and the
// element a handler writes into has to EXIST. Both halves are here because both
// halves failed during this change:
//
//  1. the input-path notice was first sent as type "status", which the viewer
//     handles — by pushing the connection pill back to "connecting" and
//     rewriting the overlay. On a live session that reads as "reconnecting".
//     Handled is not the same as handled CORRECTLY.
//  2. a branch that writes to document.getElementById(id + '_input') is silent
//     if no element carries that id. Nothing throws; the message just lands
//     nowhere, which is the one failure mode a status display must not have.
//
// The checks are textual because the alternative is a browser, and an operator
// cannot see from a screenshot that a message was dropped — the page looks fine.

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// jsFunc returns the BODY of a top-level JS function from graph.gohtml, brace
// matched.
//
// NOT "up to the first } in column 0": that works today and would silently
// truncate the moment a nested block closed at column 0, leaving a test that
// examines half a function and passes. The extractor that feeds the node tests
// has to fail loudly or it is worse than no test.
func jsFunc(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("../../static/graph.gohtml")
	if err != nil {
		t.Fatalf("the viewer's page is not readable: %v", err)
	}
	src := string(b)
	start := "function " + name + "("
	i := strings.Index(src, start)
	if i < 0 {
		t.Fatalf("%s is gone from graph.gohtml; this test can no longer see the code "+
			"it is about", start)
	}
	rest := src[i:]
	open := strings.IndexByte(rest, '{')
	if open < 0 {
		t.Fatalf("%s has no body", start)
	}
	depth := 0
	for k := open; k < len(rest); k++ {
		switch rest[k] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return rest[open+1 : k]
			}
		}
	}
	t.Fatalf("%s is never closed; the page is truncated or this extractor is confused",
		start)
	return ""
}

// frontend returns the body of the JS function that owns the /ws/screen socket.
// Scoped to that function on purpose: graph.gohtml contains several unrelated
// websocket handlers, and a `msg.type === 'input'` belonging to one of those
// would otherwise satisfy this test while the viewer dropped the message.
func frontend(t *testing.T) string {
	t.Helper()
	return jsFunc(t, "rdpViewerConnect")
}

// card returns the body of the function that builds the viewer card, where the
// status bar's elements are created.
func card(t *testing.T) string {
	t.Helper()
	return jsFunc(t, "openRdpViewer")
}

// serverMsgTypeRe finds the Type of a serverMsg literal. The literal is written
// both on one line and spread over several, so the type is looked for within a
// window after the opening brace rather than on the same line.
var serverMsgTypeRe = regexp.MustCompile(`(?s)serverMsg\{.{0,200}?Type:\s*"(\w+)"`)

// emittedTypes reads the message types this package actually sends.
func emittedTypes(t *testing.T) []string {
	t.Helper()
	var out []string
	seen := map[string]bool{}
	for _, f := range []string{"handler.go", "input.go"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		for _, m := range serverMsgTypeRe.FindAllStringSubmatch(string(b), -1) {
			if !seen[m[1]] {
				seen[m[1]] = true
				out = append(out, m[1])
			}
		}
	}
	if len(out) == 0 {
		t.Fatal("no serverMsg types found; the regex no longer matches the code " +
			"it is supposed to police, so this test proves nothing")
	}
	return out
}

// Every type the server sends must have a branch in the viewer. The reverse is
// NOT asserted: graph.gohtml carries a 'status' branch with no sender left,
// which is dead but harmless, while an unhandled SENT type is a message the
// operator never sees.
func TestEveryServerMessageTypeIsHandledByTheViewer(t *testing.T) {
	js := frontend(t)
	for _, typ := range emittedTypes(t) {
		if !strings.Contains(js, "msg.type === '"+typ+"'") {
			t.Errorf("the server sends type %q but rdpViewerConnect has no branch "+
				"for it — the message is parsed and discarded, and the viewer "+
				"looks perfectly healthy while doing it", typ)
		}
	}
}

// noticeType reads the message type the INPUT SENDER's notice is actually sent
// with, out of handler.go. The test follows the real wiring rather than assuming
// the type is "input": the fault this pins was sending the notice as "status",
// and a test that hardcoded "input" stayed green through exactly that.
func noticeType(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("handler.go")
	if err != nil {
		t.Fatalf("read handler.go: %v", err)
	}
	src := string(b)
	i := strings.Index(src, "newInputSender(")
	if i < 0 {
		t.Fatal("handler.go no longer creates an inputSender; this test can no " +
			"longer see the wiring it is about")
	}
	window := src[i:]
	if len(window) > 1200 {
		window = window[:1200]
	}
	m := serverMsgTypeRe.FindStringSubmatch(window)
	if m == nil {
		t.Fatal("the inputSender's notice does not send a serverMsg with a literal " +
			"Type; this test proves nothing until it can read the type back")
	}
	return m[1]
}

// The input notice must not be treated as connection state, and must land in an
// element that exists. This is the fault that actually happened, pinned both
// ways round — and pinned against the type the CODE uses, so that moving the
// notice back onto the "status" message fails here.
func TestTheInputNoticeHasItsOwnFieldAndDoesNotTouchTheConnectionState(t *testing.T) {
	typ := noticeType(t)
	js := frontend(t)

	i := strings.Index(js, "msg.type === '"+typ+"'")
	if i < 0 {
		t.Fatalf("the input notice is sent as type %q and rdpViewerConnect has no "+
			"branch for it", typ)
	}
	// The branch runs until the next `else if`.
	branch := js[i:]
	if j := strings.Index(branch[1:], "} else if "); j >= 0 {
		branch = branch[:j+1]
	}

	if !strings.Contains(branch, "_input") {
		t.Errorf("the notice is sent as type %q, whose branch does not write to the "+
			"'_input' field", typ)
	}
	if strings.Contains(branch, "rdpViewerSetStatus") {
		t.Errorf("the notice is sent as type %q, whose branch calls "+
			"rdpViewerSetStatus; this message arrives AFTER 'ready', so it would "+
			"push a live session's pill back to \"connecting\" every time the "+
			"input path is decided", typ)
	}
	if strings.Contains(branch, "_overlay") {
		t.Errorf("the notice is sent as type %q, whose branch touches the connecting "+
			"overlay; that overlay belongs to session setup, not to the input path",
			typ)
	}

	// And the field it writes to has to be built, or the branch is a no-op that
	// throws nothing and reports nothing.
	html := card(t)
	if !strings.Contains(html, `+ '_input">`) {
		t.Error("the viewer's status bar has no element with the '_input' id; the " +
			"branch writes into nothing and the notice is silently lost")
	}
}
