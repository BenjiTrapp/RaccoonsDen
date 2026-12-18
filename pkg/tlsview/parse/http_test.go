package parse

import (
	"strings"
	"testing"
	"time"
)

// A request and its response must pair up even when the response arrives in
// several records, which is the normal case for anything larger than a few KB.
func TestHTTPSplitAcrossRecordsAndPairing(t *testing.T) {
	c := NewConn(1, "10.0.0.1:443", "mail.example.test")
	now := time.Now()

	req := "POST /api/items HTTP/1.1\r\nHost: mail.example.test\r\n" +
		"Content-Type: application/json\r\nContent-Length: 17\r\n\r\n" +
		`{"name":"widget"}`
	got := c.Feed(true, []byte(req), now)
	if len(got) != 1 {
		t.Fatalf("expected one request row, got %d", len(got))
	}
	hm := got[0].Detail.(*HTTPMessage)
	if hm.Method != "POST" || hm.Path != "/api/items" {
		t.Errorf("request line parsed as %s %s", hm.Method, hm.Path)
	}
	if string(hm.Body) != `{"name":"widget"}` {
		t.Errorf("body = %q", hm.Body)
	}
	if got[0].Host != "mail.example.test" {
		t.Errorf("Host = %q", got[0].Host)
	}
	reqPair := got[0].PairID
	if reqPair == 0 {
		t.Fatal("request did not get a pair id")
	}

	// Response split mid-header, then mid-body.
	resp := "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\n" +
		"Content-Length: 20\r\n\r\n" + `{"id":7,"ok":true}` + "\r\n"

	if rows := c.Feed(false, []byte(resp[:30]), now); len(rows) != 0 {
		t.Fatalf("incomplete headers produced %d rows", len(rows))
	}
	if rows := c.Feed(false, []byte(resp[30:70]), now); len(rows) != 0 {
		t.Fatalf("incomplete body produced %d rows", len(rows))
	}
	rows := c.Feed(false, []byte(resp[70:]), now)
	if len(rows) != 1 {
		t.Fatalf("expected one response row, got %d", len(rows))
	}
	rhm := rows[0].Detail.(*HTTPMessage)
	if rhm.Status != 201 {
		t.Errorf("status = %d, want 201", rhm.Status)
	}
	if rows[0].PairID != reqPair {
		t.Errorf("response paired to %d, want %d", rows[0].PairID, reqPair)
	}
	if !strings.Contains(rows[0].Summary, "201") ||
		!strings.Contains(rows[0].Summary, "application/json") {
		t.Errorf("summary = %q", rows[0].Summary)
	}
}

func TestHTTPChunkedBody(t *testing.T) {
	c := NewConn(2, "10.0.0.1:443", "")
	now := time.Now()
	c.Feed(true, []byte("GET /stream HTTP/1.1\r\nHost: h\r\n\r\n"), now)

	resp := "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" +
		"5\r\nhello\r\n" +
		"7\r\n, world\r\n" +
		"0\r\n\r\n"
	rows := c.Feed(false, []byte(resp), now)
	if len(rows) != 1 {
		t.Fatalf("expected one row, got %d", len(rows))
	}
	hm := rows[0].Detail.(*HTTPMessage)
	if !hm.Chunked {
		t.Error("Chunked flag not set")
	}
	if string(hm.Body) != "hello, world" {
		t.Errorf("body = %q, want %q", hm.Body, "hello, world")
	}
}

// Two responses in one record must become two rows, not one merged blob.
func TestHTTPPipelinedResponses(t *testing.T) {
	c := NewConn(3, "10.0.0.1:443", "")
	now := time.Now()
	c.Feed(true, []byte("GET /a HTTP/1.1\r\nHost: h\r\n\r\n"), now)
	c.Feed(true, []byte("GET /b HTTP/1.1\r\nHost: h\r\n\r\n"), now)

	both := "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nAA" +
		"HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\n\r\nBB"
	rows := c.Feed(false, []byte(both), now)
	if len(rows) != 2 {
		t.Fatalf("expected two rows, got %d", len(rows))
	}
	if rows[0].Detail.(*HTTPMessage).Status != 200 {
		t.Errorf("first status = %d", rows[0].Detail.(*HTTPMessage).Status)
	}
	if rows[1].Detail.(*HTTPMessage).Status != 404 {
		t.Errorf("second status = %d", rows[1].Detail.(*HTTPMessage).Status)
	}
	if rows[0].PairID == rows[1].PairID {
		t.Error("pipelined responses must not share a pair id")
	}
}

// A response with neither Content-Length nor chunked ends at connection close.
func TestHTTPBodyUntilClose(t *testing.T) {
	c := NewConn(4, "10.0.0.1:443", "")
	now := time.Now()
	c.Feed(true, []byte("GET / HTTP/1.0\r\nHost: h\r\n\r\n"), now)

	rows := c.Feed(false, []byte("HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\npartial"), now)
	if len(rows) != 1 {
		t.Fatalf("expected one row, got %d", len(rows))
	}
	if b := string(rows[0].Detail.(*HTTPMessage).Body); b != "partial" {
		t.Errorf("body = %q", b)
	}
}

// A connection cut mid-body must still surface as an HTTP message flagged as
// incomplete. Falling back to an unlabelled byte dump hides a 404 or a 500 that
// the operator needs to see.
func TestHTTPIncompleteBodyOnClose(t *testing.T) {
	c := NewConn(7, "10.0.0.1:443", "")
	now := time.Now()
	c.Feed(true, []byte("GET /big HTTP/1.1\r\nHost: h\r\n\r\n"), now)

	// Declares 500 bytes, delivers 5, then the connection dies.
	if rows := c.Feed(false, []byte("HTTP/1.1 500 Internal Server Error\r\n"+
		"Content-Type: text/plain\r\nContent-Length: 500\r\n\r\noops!"), now); len(rows) != 0 {
		t.Fatalf("an incomplete body should not be emitted while the connection lives, got %d rows", len(rows))
	}

	rows := c.Flush(now)
	if len(rows) != 1 {
		t.Fatalf("expected one row from Flush, got %d", len(rows))
	}
	if rows[0].Proto != ProtoHTTP {
		t.Fatalf("proto = %q, want http rather than an opaque blob", rows[0].Proto)
	}
	hm := rows[0].Detail.(*HTTPMessage)
	if hm.Status != 500 {
		t.Errorf("status = %d, want 500", hm.Status)
	}
	if !hm.BodyIncomplete {
		t.Error("BodyIncomplete was not set")
	}
	if hm.DeclaredLength != 500 {
		t.Errorf("DeclaredLength = %d, want 500", hm.DeclaredLength)
	}
	if string(hm.Body) != "oops!" {
		t.Errorf("body = %q, want the bytes that did arrive", hm.Body)
	}
	if !strings.Contains(rows[0].Summary, "cut short") {
		t.Errorf("summary = %q, want a truncation marker", rows[0].Summary)
	}
}
