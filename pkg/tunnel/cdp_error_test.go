package tunnel

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/net/websocket"
)

// fakeCDP answers every command with the frame built by reply(method).
func fakeCDP(t *testing.T, reply func(id int64, method string) map[string]any) *CDPClient {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/json/list", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode([]map[string]string{{
			"id": "T1", "type": "page", "url": "about:blank",
			"webSocketDebuggerUrl": "ws://" + r.Host + "/ws",
		}})
	})
	mux.Handle("/ws", websocket.Handler(func(ws *websocket.Conn) {
		for {
			var data []byte
			if err := websocket.Message.Receive(ws, &data); err != nil {
				return
			}
			var m struct {
				ID     int64
				Method string
			}
			json.Unmarshal(data, &m)
			out, _ := json.Marshal(reply(m.ID, m.Method))
			websocket.Message.Send(ws, string(out))
		}
	}))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	_, p, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(p)
	c := NewCDPClient(port)
	if err := c.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func errorFrame(msg string) func(int64, string) map[string]any {
	return func(id int64, _ string) map[string]any {
		return map[string]any{"id": id, "error": map[string]any{"code": -32000, "message": msg}}
	}
}

func TestACDPErrorFrameIsAGoErrorNotAReply(t *testing.T) {
	c := fakeCDP(t, errorFrame("Not allowed"))
	raw, err := c.Call(context.Background(), "Page.captureScreenshot", nil)
	if err == nil {
		t.Fatalf("a CDP error frame came back as a successful reply: %s", raw)
	}
	if raw != nil {
		t.Errorf("an errored call also returned a body: %s", raw)
	}
	if !strings.Contains(err.Error(), "Not allowed") {
		t.Errorf("the error does not keep Chrome's message: %v", err)
	}
	if !strings.Contains(err.Error(), "Page.captureScreenshot") {
		t.Errorf("the error does not name the failed method: %v", err)
	}
}

func TestACDPErrorMessageWithAQuoteKeepsItsText(t *testing.T) {
	msg := `Invalid parameters: "url" must be a string, got \ and "x"`
	c := fakeCDP(t, errorFrame(msg))
	_, err := c.Call(context.Background(), "Page.navigate", map[string]any{"url": 1})
	if err == nil || !strings.Contains(err.Error(), msg) {
		t.Errorf("a message containing quotes was mangled or lost: %v", err)
	}
}

func TestExecuteAndNavigateReportACDPErrorToo(t *testing.T) {
	c := fakeCDP(t, errorFrame("Cannot navigate to invalid URL"))
	if s, err := c.Execute(context.Background(), "1+1"); err == nil {
		t.Errorf("Execute reported success (%q) for a CDP error", s)
	}
	if err := c.NavigateTo(context.Background(), "nope"); err == nil {
		t.Error("NavigateTo reported success for a CDP error")
	} else if !strings.Contains(err.Error(), "Cannot navigate to invalid URL") {
		t.Errorf("NavigateTo dropped Chrome's message: %v", err)
	}
}

func TestASuccessfulResultIsStillReturned(t *testing.T) {
	c := fakeCDP(t, func(id int64, _ string) map[string]any {
		return map[string]any{"id": id, "result": map[string]any{"data": "AAAA"}}
	})
	raw, err := c.Call(context.Background(), "Page.captureScreenshot", nil)
	if err != nil || !strings.Contains(string(raw), "AAAA") {
		t.Fatalf("a normal reply was lost: %s %v", raw, err)
	}
}

// Chrome answers Page.navigate with a result, not an error frame, when the load
// itself fails; the reason is in errorText.
func TestAFailedNavigationIsAnErrorNamingTheURL(t *testing.T) {
	c := fakeCDP(t, func(id int64, _ string) map[string]any {
		return map[string]any{"id": id, "result": map[string]any{
			"frameId": "F1", "loaderId": "L1", "errorText": "net::ERR_NAME_NOT_RESOLVED"}}
	})
	err := c.NavigateTo(context.Background(), "http://nowhere.invalid/")
	if err == nil {
		t.Fatal("a navigation Chrome reported as failed came back as a success")
	}
	for _, want := range []string{"net::ERR_NAME_NOT_RESOLVED", "http://nowhere.invalid/"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error does not carry %q: %v", want, err)
		}
	}
}

func TestANavigationWithoutErrorTextSucceeds(t *testing.T) {
	c := fakeCDP(t, func(id int64, _ string) map[string]any {
		return map[string]any{"id": id, "result": map[string]any{"frameId": "F1", "loaderId": "L1"}}
	})
	if err := c.NavigateTo(context.Background(), "http://ok.test/"); err != nil {
		t.Errorf("a clean navigation was reported as failed: %v", err)
	}
}
