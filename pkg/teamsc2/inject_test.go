package teamsc2

import (
	"context"
	"errors"
	"strings"
	"testing"
)

type fakePoster struct {
	chatID string
	html   string
	err    error
	calls  int
}

func (f *fakePoster) PostChatMessage(_ context.Context, chatID, html string) error {
	f.calls++
	f.chatID = chatID
	f.html = html
	return f.err
}

func TestBuildMessageHTML(t *testing.T) {
	html := BuildMessageHTML(`hi <b>there</b> & "you"`, "SEALED==")
	if !strings.Contains(html, `aria-label="SEALED=="`) {
		t.Fatalf("missing sealed span: %s", html)
	}
	if !strings.Contains(html, "display:none") {
		t.Fatalf("span not hidden: %s", html)
	}
	// Cover text must be escaped so it cannot break out of the markup.
	if strings.Contains(html, "<b>there</b>") || strings.Contains(html, `"you"`) {
		t.Fatalf("cover text not HTML-escaped: %s", html)
	}
}

func TestInjectSealsAndPosts(t *testing.T) {
	fp := &fakePoster{}
	cmd := Command{OpID: "op", CmdID: "id42", Cmd: "whoami"}

	if err := Inject(context.Background(), fp, "19:chat@thread.v2", "notes", cmd, testPSK); err != nil {
		t.Fatalf("Inject: %v", err)
	}
	if fp.calls != 1 || fp.chatID != "19:chat@thread.v2" {
		t.Fatalf("poster not called correctly: %+v", fp)
	}
	if strings.Contains(fp.html, "whoami") {
		t.Fatal("command leaked in plaintext into the message HTML")
	}

	// The rascal reader must be able to recover the command from the posted HTML.
	r := newReader(testPSK, 0, nil)
	var recovered []Command
	for _, m := range r.marker.FindAllStringSubmatch(fp.html, -1) {
		c, err := DecodeCommand(m[1], testPSK)
		if err == nil {
			recovered = append(recovered, c)
		}
	}
	if len(recovered) != 1 || recovered[0] != cmd {
		t.Fatalf("round-trip through message HTML failed: %+v", recovered)
	}
}

func TestInjectEmptyCoverUsesRandom(t *testing.T) {
	fp := &fakePoster{}
	if err := Inject(context.Background(), fp, "chat", "", Command{CmdID: "x", Cmd: "y"}, testPSK); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(fp.html, "<p>") {
		t.Fatalf("expected a cover paragraph: %s", fp.html)
	}
}

func TestInjectRequiresChatID(t *testing.T) {
	fp := &fakePoster{}
	if err := Inject(context.Background(), fp, "", "cover", Command{CmdID: "x", Cmd: "y"}, testPSK); err == nil {
		t.Fatal("expected error for empty chat id")
	}
	if fp.calls != 0 {
		t.Fatal("poster should not be called without a chat id")
	}
}

func TestInjectPropagatesPosterError(t *testing.T) {
	fp := &fakePoster{err: errors.New("graph 403")}
	err := Inject(context.Background(), fp, "chat", "cover", Command{CmdID: "x", Cmd: "y"}, testPSK)
	if err == nil || !strings.Contains(err.Error(), "graph 403") {
		t.Fatalf("expected wrapped poster error, got %v", err)
	}
}

func TestRandomCoverTextNonEmpty(t *testing.T) {
	if RandomCoverText() == "" {
		t.Fatal("RandomCoverText returned empty")
	}
}
