package lots

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// roundTrip posts a payload through a Channel over the given backend and reads
// it back, asserting the marker/encryption layer survives the real REST shape.
func roundTrip(t *testing.T, be Backend) {
	t.Helper()
	ch := NewChannel(be, testPSK)
	if err := ch.Send(context.Background(), []byte("payload-42")); err != nil {
		t.Fatalf("Send: %v", err)
	}
	got, err := ch.Recv(context.Background())
	if err != nil {
		t.Fatalf("Recv: %v", err)
	}
	if len(got) != 1 || string(got[0]) != "payload-42" {
		t.Fatalf("Recv = %q, want [payload-42]", got)
	}
}

func requireBearer(t *testing.T, r *http.Request, want string) {
	t.Helper()
	if got := r.Header.Get("Authorization"); got != "Bearer "+want {
		t.Errorf("Authorization = %q, want Bearer %s", got, want)
	}
}

func TestSlackBackend_RoundTrip(t *testing.T) {
	var mu sync.Mutex
	var texts []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requireBearer(t, r, "xoxb-test")
		switch {
		case strings.HasSuffix(r.URL.Path, "/chat.postMessage"):
			var body struct {
				Text string `json:"text"`
			}
			json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			texts = append(texts, body.Text)
			mu.Unlock()
			io.WriteString(w, `{"ok":true}`)
		case strings.HasSuffix(r.URL.Path, "/conversations.history"):
			mu.Lock()
			msgs := make([]map[string]string, 0, len(texts))
			for _, tx := range texts {
				msgs = append(msgs, map[string]string{"text": tx})
			}
			mu.Unlock()
			json.NewEncoder(w).Encode(map[string]any{"ok": true, "messages": msgs})
		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	}))
	defer ts.Close()

	roundTrip(t, &SlackBackend{Token: "xoxb-test", Channel: "C123", BaseURL: ts.URL})
}

func TestSlackBackend_APIError(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"ok":false,"error":"channel_not_found"}`)
	}))
	defer ts.Close()
	be := &SlackBackend{Token: "t", Channel: "bad", BaseURL: ts.URL}
	if err := be.Post(context.Background(), "x"); err == nil {
		t.Error("expected error when Slack returns ok:false")
	}
}

func TestSheetsBackend_RoundTrip(t *testing.T) {
	var mu sync.Mutex
	var cells []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requireBearer(t, r, "ya29-test")
		if strings.HasSuffix(r.URL.Path, ":append") {
			var body struct {
				Values [][]string `json:"values"`
			}
			json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			for _, row := range body.Values {
				cells = append(cells, row...)
			}
			mu.Unlock()
			io.WriteString(w, `{}`)
			return
		}
		// values:get
		mu.Lock()
		rows := make([][]string, 0, len(cells))
		for _, c := range cells {
			rows = append(rows, []string{c})
		}
		mu.Unlock()
		json.NewEncoder(w).Encode(map[string]any{"values": rows})
	}))
	defer ts.Close()

	roundTrip(t, &SheetsBackend{Token: "ya29-test", SpreadsheetID: "sheet1", Range: "A:A", BaseURL: ts.URL})
}

func TestNotionBackend_RoundTrip(t *testing.T) {
	var mu sync.Mutex
	var blocks []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requireBearer(t, r, "secret-test")
		if r.Header.Get("Notion-Version") == "" {
			t.Error("missing Notion-Version header")
		}
		if r.Method == http.MethodPatch {
			var body struct {
				Children []struct {
					Paragraph struct {
						RichText []struct {
							Text struct {
								Content string `json:"content"`
							} `json:"text"`
						} `json:"rich_text"`
					} `json:"paragraph"`
				} `json:"children"`
			}
			json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			for _, c := range body.Children {
				for _, rt := range c.Paragraph.RichText {
					blocks = append(blocks, rt.Text.Content)
				}
			}
			mu.Unlock()
			io.WriteString(w, `{}`)
			return
		}
		// GET children
		mu.Lock()
		results := make([]map[string]any, 0, len(blocks))
		for _, b := range blocks {
			results = append(results, map[string]any{
				"type": "paragraph",
				"paragraph": map[string]any{
					"rich_text": []map[string]any{{"plain_text": b}},
				},
			})
		}
		mu.Unlock()
		json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	defer ts.Close()

	roundTrip(t, &NotionBackend{Token: "secret-test", BlockID: "block1", BaseURL: ts.URL})
}

func TestMSGraphBackend_RoundTrip(t *testing.T) {
	var mu sync.Mutex
	var files []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requireBearer(t, r, "graph-test")
		switch {
		case r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, ":/content"):
			data, _ := io.ReadAll(r.Body)
			mu.Lock()
			files = append(files, string(data))
			mu.Unlock()
			io.WriteString(w, `{}`)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, ":/children"):
			mu.Lock()
			items := make([]map[string]string, 0, len(files))
			for i := range files {
				items = append(items, map[string]string{"id": strconv.Itoa(i), "name": strconv.Itoa(i) + ".txt"})
			}
			mu.Unlock()
			json.NewEncoder(w).Encode(map[string]any{"value": items})
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/items/") && strings.HasSuffix(r.URL.Path, "/content"):
			seg := strings.TrimPrefix(r.URL.Path, "/me/drive/items/")
			id := strings.TrimSuffix(seg, "/content")
			i, err := strconv.Atoi(id)
			mu.Lock()
			ok := err == nil && i >= 0 && i < len(files)
			var content string
			if ok {
				content = files[i]
			}
			mu.Unlock()
			if !ok {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			io.WriteString(w, content)
		default:
			http.Error(w, "not found: "+r.Method+" "+r.URL.Path, http.StatusNotFound)
		}
	}))
	defer ts.Close()

	roundTrip(t, &MSGraphBackend{Token: "graph-test", Folder: "rd", BaseURL: ts.URL})
}

func TestMSGraphBackend_PostChatMessage(t *testing.T) {
	var gotPath, gotBody, gotCT string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requireBearer(t, r, "graph-test")
		gotPath = r.URL.Path
		var payload struct {
			Body struct {
				ContentType string `json:"contentType"`
				Content     string `json:"content"`
			} `json:"body"`
		}
		data, _ := io.ReadAll(r.Body)
		json.Unmarshal(data, &payload)
		gotBody = payload.Body.Content
		gotCT = payload.Body.ContentType
		io.WriteString(w, `{"id":"1"}`)
	}))
	defer ts.Close()

	be := &MSGraphBackend{Token: "graph-test", BaseURL: ts.URL}
	html := `<p>cover</p><span aria-label="SEALED==" style="display:none"></span>`
	if err := be.PostChatMessage(context.Background(), "19:abc@thread.v2", html); err != nil {
		t.Fatalf("PostChatMessage: %v", err)
	}
	if gotPath != "/chats/19:abc@thread.v2/messages" {
		t.Fatalf("unexpected path: %s", gotPath)
	}
	if gotCT != "html" || gotBody != html {
		t.Fatalf("unexpected body: contentType=%q content=%q", gotCT, gotBody)
	}
}

func TestMSGraphBackend_PostChatMessageError(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "forbidden", http.StatusForbidden)
	}))
	defer ts.Close()

	be := &MSGraphBackend{Token: "graph-test", BaseURL: ts.URL}
	if err := be.PostChatMessage(context.Background(), "chat", "<p>x</p>"); err == nil {
		t.Fatal("expected error on 403")
	}
}

func TestMSGraphBackend_ReadChatMessages(t *testing.T) {
	var gotPath, gotQuery string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requireBearer(t, r, "graph-test")
		gotPath = r.URL.Path
		gotQuery = r.URL.RawQuery
		io.WriteString(w, `{"value":[
			{"id":"m1","createdDateTime":"2026-09-07T10:00:00Z","from":{"user":{"displayName":"Alice"}},"body":{"contentType":"html","content":"<p>hi &amp; bye</p>"}},
			{"id":"m2","createdDateTime":"2026-09-07T10:01:00Z","from":{"user":{"displayName":""}},"body":{"contentType":"text","content":"system note"}}
		]}`)
	}))
	defer ts.Close()

	be := &MSGraphBackend{Token: "graph-test", BaseURL: ts.URL}
	msgs, err := be.ReadChatMessages(context.Background(), "19:abc@thread.v2", 5)
	if err != nil {
		t.Fatalf("ReadChatMessages: %v", err)
	}
	if gotPath != "/chats/19:abc@thread.v2/messages" {
		t.Fatalf("unexpected path: %s", gotPath)
	}
	if !strings.Contains(gotQuery, "%24top=5") && !strings.Contains(gotQuery, "$top=5") {
		t.Fatalf("expected $top=5 in query, got %q", gotQuery)
	}
	if len(msgs) != 2 {
		t.Fatalf("expected 2 messages, got %d", len(msgs))
	}
	if msgs[0].From != "Alice" || !msgs[0].HTML || msgs[0].Content != "<p>hi &amp; bye</p>" {
		t.Fatalf("msg0 mismatch: %+v", msgs[0])
	}
	if msgs[1].From != "" || msgs[1].HTML {
		t.Fatalf("msg1 should be a text/system message: %+v", msgs[1])
	}
}

func TestMSGraphBackend_ReadChatMessagesDefaultTop(t *testing.T) {
	var gotQuery string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		io.WriteString(w, `{"value":[]}`)
	}))
	defer ts.Close()

	be := &MSGraphBackend{Token: "graph-test", BaseURL: ts.URL}
	if _, err := be.ReadChatMessages(context.Background(), "chat", 0); err != nil {
		t.Fatalf("ReadChatMessages: %v", err)
	}
	// top<=0 must default to 20, not emit $top=0.
	if !strings.Contains(gotQuery, "20") {
		t.Fatalf("expected default top=20, got query %q", gotQuery)
	}
}
