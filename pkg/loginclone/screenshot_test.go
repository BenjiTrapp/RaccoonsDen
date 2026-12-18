package loginclone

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

	"internal/sync-mesh/pkg/tunnel"
)

// layoutFailsCDP is a DevTools endpoint that refuses Page.getLayoutMetrics and
// answers Page.captureScreenshot with a one-pixel-sized payload.
func layoutFailsCDP(t *testing.T) *tunnel.CDPClient {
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
			frame := map[string]any{"id": m.ID, "result": map[string]any{"data": "iVBORw=="}}
			if m.Method == "Page.getLayoutMetrics" {
				frame = map[string]any{"id": m.ID, "error": map[string]any{"code": -32000, "message": "no layout"}}
			}
			out, _ := json.Marshal(frame)
			websocket.Message.Send(ws, string(out))
		}
	}))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	_, p, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(p)
	c := tunnel.NewCDPClient(port)
	if err := c.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func TestAFullPageScreenshotThatFellBackToTheViewportSaysSo(t *testing.T) {
	png, warn, err := captureScreenshot(context.Background(), layoutFailsCDP(t), true)
	if err != nil || len(png) == 0 {
		t.Fatalf("the viewport fallback should still produce an image: %d bytes, %v", len(png), err)
	}
	if !strings.Contains(warn, "viewport") || !strings.Contains(warn, "no layout") {
		t.Errorf("a full-page request that got only the viewport was not reported with its cause: %q", warn)
	}

	if _, warn, _ := captureScreenshot(context.Background(), layoutFailsCDP(t), false); warn != "" {
		t.Errorf("a viewport screenshot that was asked for as one carries a warning: %q", warn)
	}
}
