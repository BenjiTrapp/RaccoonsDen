package main

// AUTO SIGN-IN, AND THE REPLY THAT LOOKS LIKE SUCCESS.
//
// The web console's signed-in state is the rascal's, not the browser's:
// /api/auth-status asks the daemon whether it holds an operator key. So one
// `sign` at controller startup brings the console up authenticated, and
// -key-file / $APP_SYNC_KEY already had the key in hand — it just never used it
// outside -mcp mode.
//
// The trap this file exists for: the daemon answers `sign` with the string
// "signed" on success and with a VALIDATION MESSAGE on a bad key. Both come
// back over a healthy socket, so err is nil either way. Reading "no error" as
// "logged in" would print a login that did not happen, and the operator would
// discover it later from an OpSec-gated action that quietly does nothing.

import (
	"errors"
	"strings"
	"testing"
)

func TestNoKeyMeansNothingIsAttempted(t *testing.T) {
	called := false
	send := func(string, ...string) (string, error) {
		called = true
		return "signed", nil
	}

	for _, key := range []string{"", "   ", "\n"} {
		msg, ok := autoSignIn(send, key)
		if called {
			t.Fatalf("a %q key still sent a sign command", key)
		}
		if ok {
			t.Errorf("a %q key reported a successful sign-in", key)
		}
		if msg != "" {
			t.Errorf("a %q key produced the line %q; silence is right when there "+
				"was no key, or every keyless run gains a confusing message", key, msg)
		}
	}
}

func TestAKeyIsSentAsTheSignCommandAndNowhereElse(t *testing.T) {
	var gotCmd string
	var gotArgs []string
	send := func(cmd string, args ...string) (string, error) {
		gotCmd, gotArgs = cmd, args
		return "signed", nil
	}

	msg, ok := autoSignIn(send, "  a-key-with-surrounding-space  ")
	if !ok {
		t.Fatalf("a daemon that answered \"signed\" was not treated as signed in: %q", msg)
	}
	if gotCmd != "sign" {
		t.Errorf("sent %q, want \"sign\"", gotCmd)
	}
	if len(gotArgs) != 1 {
		t.Fatalf("sent %d argument(s), want 1", len(gotArgs))
	}
	// The key goes through verbatim. Trimming it here would silently change the
	// bytes the daemon validates, and resolveKey already trimmed the file.
	if gotArgs[0] != "  a-key-with-surrounding-space  " {
		t.Errorf("the key was altered on the way to the daemon: %q", gotArgs[0])
	}
	if msg == "" {
		t.Error("a successful sign-in says nothing, so the operator cannot tell it happened")
	}
}

// The reason this file exists.
func TestARefusalIsNotReportedAsASignIn(t *testing.T) {
	// What the daemon really says for a key of the wrong length — a plain
	// string over a working socket, with no error.
	const refusal = "invalid operator key: expected 64 bytes, got 31"

	send := func(string, ...string) (string, error) { return refusal, nil }

	msg, ok := autoSignIn(send, "too-short")
	if ok {
		t.Fatal("a refusal came back as a successful sign-in — this is the bug: the " +
			"daemon returns a MESSAGE, not an error, for a bad key")
	}
	if msg == "" {
		t.Fatal("the refusal was swallowed; the operator would see nothing at all")
	}
	// And the daemon's own words have to survive, or the operator is told that
	// something failed without being told what.
	if !strings.Contains(msg, refusal) {
		t.Errorf("the line %q does not carry the daemon's reason %q", msg, refusal)
	}
}

func TestAnythingOtherThanSignedIsARefusal(t *testing.T) {
	// Only the exact word counts. "usage: sign <private_key_base64>" is what an
	// argument-less call gets, and it must not read as success either.
	for _, reply := range []string{
		"usage: sign <private_key_base64>",
		"unsigned",
		"",
		"signed in", // close, but not the daemon's word
	} {
		send := func(string, ...string) (string, error) { return reply, nil }
		if _, ok := autoSignIn(send, "a-key"); ok {
			t.Errorf("the reply %q was treated as a successful sign-in", reply)
		}
	}
	// Surrounding whitespace on the real answer must still pass: the daemon's
	// replies travel through a line-based socket.
	for _, reply := range []string{"signed", "signed\n", " signed ", "signed\r\n"} {
		send := func(string, ...string) (string, error) { return reply, nil }
		if _, ok := autoSignIn(send, "a-key"); !ok {
			t.Errorf("the reply %q should be a successful sign-in", reply)
		}
	}
}

func TestATransportFailureIsReportedAndNotFatal(t *testing.T) {
	send := func(string, ...string) (string, error) {
		return "", errors.New("socket closed")
	}

	msg, ok := autoSignIn(send, "a-key")
	if ok {
		t.Fatal("a dead socket reported a successful sign-in")
	}
	if !strings.Contains(msg, "socket closed") {
		t.Errorf("the line %q does not carry the transport error", msg)
	}
	// autoSignIn returns rather than exiting: the REPL and the web sign-in are
	// both still available. Only -mcp exits, because it has no operator to ask.
}
