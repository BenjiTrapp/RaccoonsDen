package main

import "testing"

func TestTeamsResolveChat_ExplicitChatWins(t *testing.T) {
	// --chat present: all positionals are payload, no peer binding consulted.
	chat, payload, err := teamsResolveChat([]string{"--chat", "19:abc@thread.v2", "hello", "world"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if chat != "19:abc@thread.v2" {
		t.Fatalf("chat = %q", chat)
	}
	if len(payload) != 2 || payload[0] != "hello" || payload[1] != "world" {
		t.Fatalf("payload = %v", payload)
	}
}

func TestTeamsResolveChat_PeerBinding(t *testing.T) {
	teamsSetChat("12D3KooWpeer", "19:bound@thread.v2")
	defer func() {
		teamsChatMu.Lock()
		delete(teamsChats, "12D3KooWpeer")
		teamsChatMu.Unlock()
	}()

	chat, payload, err := teamsResolveChat([]string{"12D3KooWpeer", "some", "text"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if chat != "19:bound@thread.v2" {
		t.Fatalf("chat = %q, want bound chat", chat)
	}
	if len(payload) != 2 || payload[0] != "some" {
		t.Fatalf("payload = %v", payload)
	}
}

func TestTeamsResolveChat_UnboundPeer(t *testing.T) {
	_, _, err := teamsResolveChat([]string{"12D3KooWunbound", "x"})
	if err == nil {
		t.Fatal("expected error for unbound peer")
	}
}

func TestTeamsResolveChat_Empty(t *testing.T) {
	if _, _, err := teamsResolveChat(nil); err == nil {
		t.Fatal("expected error when neither peer nor --chat given")
	}
	if _, _, err := teamsResolveChat([]string{"--chat"}); err == nil {
		t.Fatal("expected error for dangling --chat")
	}
}

func TestTeamsStripHTML(t *testing.T) {
	cases := map[string]string{
		"<p>hi &amp; bye</p>": "hi & bye",
		// Simple tag-strip: adjacent block tags collapse without inserting a
		// space (fine for Teams bodies, which are typically a single <p>/span).
		"<div>a</div><div>b</div>":            "ab",
		"  spaced   out\n\ttext ":             "spaced out text",
		"plain":                               "plain",
		`<span aria-label="x">v</span>isible`: "visible",
	}
	for in, want := range cases {
		if got := teamsStripHTML(in); got != want {
			t.Errorf("teamsStripHTML(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRunTeams_UnknownSub(t *testing.T) {
	if _, err := runTeams([]string{"frobnicate"}); err == nil {
		t.Fatal("expected error for unknown subcommand")
	}
}

func TestRunTeams_UsageOnEmpty(t *testing.T) {
	out, err := runTeams(nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if out == "" {
		t.Fatal("expected usage text")
	}
}
