package tunnel

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/websocket"
)

// silent never answers a command.
func silent(int64, string) map[string]any { return nil }

func waitPending(t *testing.T, c *CDPClient, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		c.mu.Lock()
		got := len(c.pending)
		c.mu.Unlock()
		if got >= n {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("fewer than %d calls ever waited for a reply", n)
}

// The review measured 59 of 120 calls in flight when a ride ended hanging for
// 2, 10 or 30 seconds: their deadlines. Closing has to answer them.
func TestClosingFailsEveryCallStillWaitingAtOnceWithTheCause(t *testing.T) {
	c := fakeCDP(t, silent)
	const n = 120
	errs := make(chan error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			_, err := c.Call(ctx, "Browser.getVersion", nil)
			errs <- err
		}()
	}
	waitPending(t, c, n)
	start := time.Now()
	c.CloseWithCause(errors.New("ride session r1 ended"))
	wg.Wait()
	if took := time.Since(start); took > time.Second {
		t.Errorf("the calls waiting when the client closed took %v to return", took)
	}
	close(errs)
	for err := range errs {
		if err == nil || !errors.Is(err, ErrClosed) || !strings.Contains(err.Error(), "ride session r1 ended") ||
			!strings.Contains(err.Error(), "Browser.getVersion") {
			t.Fatalf("a call waiting at close was not told why: %v", err)
		}
		if errors.Is(err, ErrNotSent) {
			t.Fatalf("a call that was written is reported as not sent: %v", err)
		}
	}
}

func TestACallAfterCloseFailsWithoutBeingSent(t *testing.T) {
	c := fakeCDP(t, silent)
	c.CloseWithCause(errors.New("ride session r2 ended"))
	start := time.Now()
	_, err := c.Call(context.Background(), "DOMStorage.setDOMStorageItem", nil)
	if err == nil || !errors.Is(err, ErrNotSent) || !errors.Is(err, ErrClosed) ||
		!strings.Contains(err.Error(), "ride session r2 ended") {
		t.Errorf("a call on a closed client: %v", err)
	}
	if time.Since(start) > time.Second {
		t.Error("a call on a closed client waited")
	}
	// A second close keeps the first cause.
	c.CloseWithCause(errors.New("something else"))
	if _, err := c.Call(context.Background(), "X", nil); err == nil || !strings.Contains(err.Error(), "r2 ended") {
		t.Errorf("a later close replaced the cause: %v", err)
	}
	if err := c.Close(); err != nil && !strings.Contains(err.Error(), "closed") {
		t.Errorf("closing twice: %v", err)
	}
}

// A browser that drops the connection on its own is the same case without a
// Close: nothing waiting can be answered any more.
func TestABrowserThatGoesAwayFailsTheCallsWaitingOnIt(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/json/list", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode([]map[string]string{{
			"id": "T1", "type": "page", "url": "about:blank", "webSocketDebuggerUrl": "ws://" + r.Host + "/ws",
		}})
	})
	mux.Handle("/ws", websocket.Handler(func(ws *websocket.Conn) {
		var data []byte
		websocket.Message.Receive(ws, &data)
		// returns without answering: the connection closes
	}))
	srv := httptest.NewServer(mux)
	defer srv.Close()
	_, p, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(p)
	c := NewCDPClient(port)
	if err := c.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	start := time.Now()
	_, err := c.Call(ctx, "Page.navigate", nil)
	if err == nil || !errors.Is(err, ErrClosed) || !strings.Contains(err.Error(), "DevTools connection ended") {
		t.Errorf("a call whose browser went away: %v", err)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("it took %v", took)
	}
}
