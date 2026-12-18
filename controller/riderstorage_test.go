package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/websocket"

	"internal/sync-mesh/pkg/tunnel"
)

// The two tests the brief asks for, first.

func TestStorageReadsNameTheOriginAndTheKindSeparately(t *testing.T) {
	if _, err := riderStorageRead(context.Background(), nil, "", false); err == nil {
		t.Error("an empty origin was accepted; DOMStorage is keyed by security " +
			"origin and a blank one reads nothing while looking like an empty store")
	} else if !strings.Contains(err.Error(), "origin") {
		t.Errorf("the refusal does not name the missing field: %v", err)
	}
}

func TestLocalAndSessionStorageAreNotTheSameStore(t *testing.T) {
	b, err := os.ReadFile("riderstorage.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	if !strings.Contains(src, "isLocalStorage") {
		t.Error("the CDP storageId does not carry isLocalStorage, so local and " +
			"session storage would be read from the same place and one of them " +
			"would silently be the other")
	}
}

// ---- a fake DevTools server that answers DOMStorage -------------------------
//
// A grep for "isLocalStorage" (above) proves the string is in the source, not
// that the flag is built from the `session` argument. This fake keeps the two
// stores APART and selects between them strictly by the flag it was sent, so
// inverting the flag, pinning it to a literal, or dropping it makes the reads
// below return the other store's contents and the tests fail on the values.

type storageCall struct {
	method string
	origin string
	// isLocal is the raw isLocalStorage as it arrived, so an absent flag is
	// distinguishable from false.
	isLocal    any
	key, value string
}

type storageCDP struct {
	srv *httptest.Server
	mu  sync.Mutex
	// local and session are the two stores, each origin -> key -> value.
	local, session map[string]map[string]string
	calls          []storageCall
	// origin is what location.origin answers; evals counts those reads.
	origin string
	evals  int
	// entriesReply replaces the getDOMStorageItems result body when set.
	entriesReply string
	// protoErr answers every DOMStorage call with a CDP error frame.
	protoErr string
	// swallowWrites accepts setDOMStorageItem without storing anything, the way
	// a Chrome that applied a rule of its own would.
	swallowWrites bool
	// hangOn names methods that are recorded and never answered.
	hangOn map[string]bool
}

func newStorageCDP(t *testing.T) *storageCDP {
	t.Helper()
	f := &storageCDP{
		local:   map[string]map[string]string{},
		session: map[string]map[string]string{},
		origin:  "https://app.x.test",
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/json/list", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode([]map[string]string{{
			"id": "T1", "type": "page", "url": "https://app.x.test/",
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
				Params map[string]any
			}
			json.Unmarshal(data, &m)
			a := f.answer(m.ID, m.Method, m.Params)
			if a == nil {
				continue
			}
			out, _ := json.Marshal(a)
			websocket.Message.Send(ws, string(out))
		}
	}))
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *storageCDP) answer(id int64, method string, params map[string]any) map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	fail := func(msg string) map[string]any {
		return map[string]any{"id": id, "error": map[string]any{"code": -32000, "message": msg}}
	}
	ok := func(result any) map[string]any {
		return map[string]any{"id": id, "result": result}
	}
	switch method {
	case "Runtime.evaluate":
		f.evals++
		return ok(map[string]any{"result": map[string]any{"type": "string", "value": f.origin}})
	case "DOMStorage.getDOMStorageItems", "DOMStorage.setDOMStorageItem":
	default:
		return ok(map[string]any{})
	}
	sid, _ := params["storageId"].(map[string]any)
	origin, _ := sid["securityOrigin"].(string)
	key, _ := params["key"].(string)
	value, _ := params["value"].(string)
	raw, hasFlag := sid["isLocalStorage"]
	f.calls = append(f.calls, storageCall{method: method, origin: origin, isLocal: raw, key: key, value: value})
	if f.hangOn[method] {
		return nil
	}
	if f.protoErr != "" {
		return fail(f.protoErr)
	}
	if !hasFlag {
		// Chrome itself defaults a missing flag to session storage; the fake
		// refuses so that "which store" is never left to a default.
		return fail("the storageId carries no isLocalStorage, so which of the two stores was meant is unsaid")
	}
	isLocal, isBool := raw.(bool)
	if !isBool {
		return fail("isLocalStorage is not a boolean")
	}
	store := f.session
	if isLocal {
		store = f.local
	}
	// Chrome answers an origin it has no frame for with an error, never with an
	// empty store; the fake does the same so a mistaken origin cannot look like
	// a page that keeps nothing.
	if _, known := store[origin]; !known {
		return fail("Frame not found for the given storage id")
	}
	if method == "DOMStorage.setDOMStorageItem" {
		if !f.swallowWrites {
			store[origin][key] = value
		}
		return ok(map[string]any{})
	}
	if f.entriesReply != "" {
		return ok(json.RawMessage(f.entriesReply))
	}
	keys := make([]string, 0, len(store[origin]))
	for k := range store[origin] {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	entries := make([][]string, 0, len(keys))
	for _, k := range keys {
		entries = append(entries, []string{k, store[origin][k]})
	}
	return ok(map[string]any{"entries": entries})
}

func (f *storageCDP) client(t *testing.T) *tunnel.CDPClient {
	t.Helper()
	_, p, _ := net.SplitHostPort(f.srv.Listener.Addr().String())
	port, _ := strconv.Atoi(p)
	c, err := riderConnect(context.Background(), port)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// seed gives an origin a store in both areas; a nil map still marks the origin
// as one the browser has a frame for.
func (f *storageCDP) seed(origin string, local, session map[string]string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if local == nil {
		local = map[string]string{}
	}
	if session == nil {
		session = map[string]string{}
	}
	f.local[origin], f.session[origin] = local, session
}

func (f *storageCDP) storageCalls() []storageCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]storageCall(nil), f.calls...)
}

func (f *storageCDP) value(local bool, origin, key string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if local {
		return f.local[origin][key]
	}
	return f.session[origin][key]
}

func (f *storageCDP) setOrigin(o string) {
	f.mu.Lock()
	f.origin = o
	f.mu.Unlock()
}

func verifiedStorageSession(t *testing.T, id string, f *storageCDP) {
	t.Helper()
	registerForTest(t, &riderSession{ID: id, Client: f.client(t),
		Egress: newRiderEgressReport(Egress{Mode: "direct"}, "203.0.113.9", nil, "", nil)})
}

func leakingStorageSession(t *testing.T, id string, f *storageCDP) {
	t.Helper()
	registerForTest(t, &riderSession{ID: id, Client: f.client(t),
		Egress: newRiderEgressReport(Egress{Mode: "peer", Peer: "p", ProxyAddr: "127.0.0.1:1080"},
			"203.0.113.9", nil, "203.0.113.9", nil)})
}

// ---- the flag, behaviourally -------------------------------------------------

const storageOrigin = "https://app.x.test"

func TestReadingOneStoreNeverReturnsTheOther(t *testing.T) {
	f := newStorageCDP(t)
	f.seed(storageOrigin,
		map[string]string{"L_TOKEN": "local-value"},
		map[string]string{"S_TOKEN": "session-value"})
	c := f.client(t)

	local, err := riderStorageRead(context.Background(), c, storageOrigin, false)
	if err != nil {
		t.Fatalf("reading local storage: %v", err)
	}
	if len(local) != 1 || local[0].Key != "L_TOKEN" || local[0].Value != "local-value" {
		t.Errorf("session=false did not read LOCAL storage: %+v", local)
	}
	sess, err := riderStorageRead(context.Background(), c, storageOrigin, true)
	if err != nil {
		t.Fatalf("reading session storage: %v", err)
	}
	if len(sess) != 1 || sess[0].Key != "S_TOKEN" || sess[0].Value != "session-value" {
		t.Errorf("session=true did not read SESSION storage: %+v", sess)
	}
	calls := f.storageCalls()
	if len(calls) != 2 {
		t.Fatalf("%d DOMStorage calls for two reads: %+v", len(calls), calls)
	}
	if calls[0].isLocal != true {
		t.Errorf("a read of local storage sent isLocalStorage=%v; local and session storage would be the "+
			"same store and one of them would silently be the other", calls[0].isLocal)
	}
	if calls[1].isLocal != false {
		t.Errorf("a read of session storage sent isLocalStorage=%v", calls[1].isLocal)
	}
	if calls[0].origin != storageOrigin {
		t.Errorf("the storageId carried origin %q, not the one asked for", calls[0].origin)
	}
}

func TestWritingSetsOneKeyInOneStoreAndNotAWholeBlob(t *testing.T) {
	f := newStorageCDP(t)
	f.seed(storageOrigin,
		map[string]string{"KEEP": "untouched", "EDIT": "old"},
		map[string]string{"KEEP": "session-untouched"})
	c := f.client(t)

	if err := riderStorageWrite(context.Background(), c, storageOrigin, false,
		StorageItem{Key: "EDIT", Value: "new"}); err != nil {
		t.Fatalf("writing one key: %v", err)
	}
	calls := f.storageCalls()
	if len(calls) != 1 {
		t.Fatalf("%d calls for one key; a store is edited per key, never rewritten: %+v", len(calls), calls)
	}
	w := calls[0]
	if w.method != "DOMStorage.setDOMStorageItem" || w.key != "EDIT" || w.value != "new" || w.isLocal != true {
		t.Errorf("the write did not carry the one key and the local flag: %+v", w)
	}
	if strings.Contains(w.value, "KEEP") || strings.Contains(w.value, "{") {
		t.Errorf("the value looks like a serialised store (%q); a blob turns a one-character "+
			"correction into a whole-store rewrite", w.value)
	}
	if got := f.value(true, storageOrigin, "KEEP"); got != "untouched" {
		t.Errorf("a neighbouring key in the same store changed to %q", got)
	}
	if got := f.value(false, storageOrigin, "KEEP"); got != "session-untouched" {
		t.Errorf("writing local storage changed session storage (%q)", got)
	}
	if got := f.value(false, storageOrigin, "EDIT"); got != "" {
		t.Errorf("the key was written into session storage as well: %q", got)
	}

	if err := riderStorageWrite(context.Background(), c, storageOrigin, true,
		StorageItem{Key: "EDIT", Value: "in-session"}); err != nil {
		t.Fatalf("writing session storage: %v", err)
	}
	if got := f.value(false, storageOrigin, "EDIT"); got != "in-session" {
		t.Errorf("session=true did not write SESSION storage: %q", got)
	}
	if got := f.value(true, storageOrigin, "EDIT"); got != "new" {
		t.Errorf("session=true overwrote LOCAL storage: %q", got)
	}
}

// A write to a key that was not there creates it: decision 3. The restore case
// needs it — the looted token is not in a fresh ride's store yet.
func TestAWriteToAKeyThatDoesNotExistCreatesIt(t *testing.T) {
	f := newStorageCDP(t)
	f.seed(storageOrigin, nil, nil)
	if err := riderStorageWrite(context.Background(), f.client(t), storageOrigin, false,
		StorageItem{Key: "NEW", Value: "v"}); err != nil {
		t.Fatalf("writing a new key: %v", err)
	}
	if got := f.value(true, storageOrigin, "NEW"); got != "v" {
		t.Errorf("the key was not created: %q", got)
	}
}

func TestAnEmptyOriginIsRefusedBeforeTheBrowserIsTouchedOnBothPaths(t *testing.T) {
	f := newStorageCDP(t)
	f.seed(storageOrigin, map[string]string{"K": "v"}, nil)
	c := f.client(t)
	for _, origin := range []string{"", "   "} {
		if _, err := riderStorageRead(context.Background(), c, origin, false); err == nil ||
			!strings.Contains(err.Error(), "origin") {
			t.Errorf("reading with origin %q: %v; want a refusal naming origin", origin, err)
		}
		if err := riderStorageWrite(context.Background(), c, origin, false, StorageItem{Key: "K", Value: "v"}); err == nil ||
			!strings.Contains(err.Error(), "origin") {
			t.Errorf("writing with origin %q: %v; want a refusal naming origin", origin, err)
		}
	}
	if n := len(f.storageCalls()); n != 0 {
		t.Errorf("%d DOMStorage calls were made for requests with no origin", n)
	}
	if err := riderStorageWrite(context.Background(), c, storageOrigin, false, StorageItem{Value: "v"}); err == nil ||
		!strings.Contains(err.Error(), "key") {
		t.Errorf("writing with no key: %v; want a refusal naming key", err)
	}
}

func TestWhatTheCallerGivesAsAnOriginIsReducedToTheOneChromeMatches(t *testing.T) {
	// Measured on headless Chrome 156: securityOrigin is matched against a
	// frame's origin exactly, and every form in the second half of this table
	// answers "Frame not found for the given storage id" when passed through.
	good := map[string]string{
		"https://app.x.test":        "https://app.x.test",
		"https://app.x.test/":       "https://app.x.test",
		"https://app.x.test/a/b?c=": "https://app.x.test",
		"HTTPS://APP.X.TEST":        "https://app.x.test",
		"  https://app.x.test  ":    "https://app.x.test",
		"http://127.0.0.1:8080/x":   "http://127.0.0.1:8080",
		"https://u:p@app.x.test/":   "https://app.x.test",
	}
	for in, want := range good {
		got, err := riderStorageOrigin(in)
		if err != nil || got != want {
			t.Errorf("riderStorageOrigin(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	bad := map[string]string{
		"":                "origin",
		"null":            "opaque",
		"app.x.test":      "scheme://host",
		"app.x.test:8080": "scheme://host",
		"https://":        "scheme://host",
	}
	for in, want := range bad {
		err := func() error {
			_, err := riderStorageOrigin(in)
			return err
		}()
		if err == nil {
			t.Errorf("riderStorageOrigin(%q) was accepted; Chrome answers it with \"Frame not found\"", in)
			continue
		}
		if !strings.Contains(err.Error(), want) {
			t.Errorf("riderStorageOrigin(%q) = %v; the refusal does not carry %q", in, err, want)
		}
	}
}

func TestAStoreReplyWithNoEntriesFieldIsAnErrorNotAnEmptyStore(t *testing.T) {
	f := newStorageCDP(t)
	f.seed(storageOrigin, nil, nil)
	f.entriesReply = `{"other":[]}`
	_, err := riderStorageRead(context.Background(), f.client(t), storageOrigin, false)
	if err == nil || !strings.Contains(err.Error(), "no entries field") {
		t.Errorf("a reply without entries was not reported as unreadable: %v", err)
	}
	// An empty store is a real answer and must NOT be an error.
	f.entriesReply = ""
	items, err := riderStorageRead(context.Background(), f.client(t), storageOrigin, false)
	if err != nil || len(items) != 0 {
		t.Errorf("an empty store came back as %v, %v; want no items and no error", items, err)
	}
}

func TestAFailedStorageCallNamesTheCallThatFailed(t *testing.T) {
	f := newStorageCDP(t)
	f.seed(storageOrigin, nil, nil)
	f.protoErr = "Frame not found for the given storage id"
	c := f.client(t)
	_, err := riderStorageRead(context.Background(), c, storageOrigin, false)
	if err == nil || !strings.Contains(err.Error(), "DOMStorage.getDOMStorageItems") ||
		!strings.Contains(err.Error(), "Frame not found") {
		t.Errorf("the read's failure does not name the call and the cause: %v", err)
	}
	err = riderStorageWrite(context.Background(), c, storageOrigin, false, StorageItem{Key: "K", Value: "v"})
	if err == nil || !strings.Contains(err.Error(), "DOMStorage.setDOMStorageItem") {
		t.Errorf("the write's failure does not name the call: %v", err)
	}
	// A dead transport carries no method name of its own, so one is added.
	c2 := f.client(t)
	c2.Close()
	if _, err := riderStorageRead(context.Background(), c2, storageOrigin, false); err == nil ||
		!strings.Contains(err.Error(), "DOMStorage.getDOMStorageItems") {
		t.Errorf("a transport failure does not say which call failed: %v", err)
	}
}

func TestTheKindIsRefusedRatherThanDefaultedToEitherStore(t *testing.T) {
	if _, err := riderStorageKind(""); err == nil || !strings.Contains(err.Error(), "kind is empty") {
		t.Errorf("an absent kind was defaulted instead of refused: %v", err)
	}
	for _, k := range []string{"localstorage", "sess", "true", "1"} {
		if _, err := riderStorageKind(k); err == nil {
			t.Errorf("kind %q was accepted; it is neither store", k)
		} else if !strings.Contains(err.Error(), "local") || !strings.Contains(err.Error(), "session") {
			t.Errorf("the refusal of kind %q does not name both stores: %v", k, err)
		}
	}
	if s, err := riderStorageKind("local"); err != nil || s {
		t.Errorf(`"local" = %v, %v; want session=false`, s, err)
	}
	if s, err := riderStorageKind("SESSION"); err != nil || !s {
		t.Errorf(`"SESSION" = %v, %v; want session=true`, s, err)
	}
}

// ---- the route ---------------------------------------------------------------

func storageGet(t *testing.T, query string) map[string]any {
	t.Helper()
	return riderServe(t, http.MethodGet, "/api/rider/storage?"+query, "")
}

func storagePost(t *testing.T, body string) map[string]any {
	t.Helper()
	return riderServe(t, http.MethodPost, "/api/rider/storage", body)
}

func storageItems(t *testing.T, out map[string]any) map[string]string {
	t.Helper()
	rows, _ := out["items"].([]any)
	got := map[string]string{}
	for _, r := range rows {
		m, ok := r.(map[string]any)
		if !ok {
			t.Fatalf("an item is not an object: %v", r)
		}
		k, _ := m["key"].(string)
		v, _ := m["value"].(string)
		if _, has := m["key"]; !has {
			t.Errorf("an item has no key field, which the card reads: %v", m)
		}
		got[k] = v
	}
	return got
}

func TestTheStorageRouteReadsTheStoreTheKindNames(t *testing.T) {
	f := newStorageCDP(t)
	f.seed(storageOrigin, map[string]string{"L": "lv"}, map[string]string{"S": "sv"})
	verifiedStorageSession(t, "st1", f)

	out := storageGet(t, "session=st1&kind=local&origin="+storageOrigin)
	if e, has := out["error"]; has {
		t.Fatalf("a verified session's store was refused: %v", e)
	}
	if got := storageItems(t, out); len(got) != 1 || got["L"] != "lv" {
		t.Errorf("kind=local returned %v", got)
	}
	if out["kind"] != "local" || out["origin"] != storageOrigin || out["origin_from"] != "request" ||
		out["session"] != "st1" {
		t.Errorf("the answer does not say what was read: %v", out)
	}
	out = storageGet(t, "session=st1&kind=session&origin="+storageOrigin)
	if got := storageItems(t, out); len(got) != 1 || got["S"] != "sv" {
		t.Errorf("kind=session returned %v", got)
	}
	if out["kind"] != "session" {
		t.Errorf("the answer names the wrong store: %v", out)
	}
}

func TestTheStorageRouteWritesOneKeyAndConfirmsItByReadingBack(t *testing.T) {
	f := newStorageCDP(t)
	f.seed(storageOrigin, map[string]string{"KEEP": "k"}, nil)
	verifiedStorageSession(t, "st2", f)

	out := storagePost(t, `{"session":"st2","kind":"local","origin":"`+storageOrigin+
		`","key":"SID","value":"TOKENVALUE"}`)
	if e, has := out["error"]; has {
		t.Fatalf("a write to a verified session was refused: %v", e)
	}
	if out["key"] != "SID" || out["sent"] != true || out["stored"] != true {
		t.Errorf("the write was not reported as sent and stored: %v", out)
	}
	if _, has := out["why"]; has {
		t.Errorf("a confirmed write carries a why: %v", out["why"])
	}
	got := storageItems(t, out)
	if got["SID"] != "TOKENVALUE" || got["KEEP"] != "k" {
		t.Errorf("the answer does not carry the store as it now stands: %v", got)
	}
	if v := f.value(true, storageOrigin, "SID"); v != "TOKENVALUE" {
		t.Errorf("the browser's local store holds %q", v)
	}
	writes := 0
	for _, c := range f.storageCalls() {
		if c.method == "DOMStorage.setDOMStorageItem" {
			writes++
		}
	}
	if writes != 1 {
		t.Errorf("%d setDOMStorageItem calls for one key", writes)
	}
}

func TestAWriteChromeDoesNotConfirmIsNotReportedStored(t *testing.T) {
	f := newStorageCDP(t)
	f.seed(storageOrigin, nil, nil)
	f.swallowWrites = true
	verifiedStorageSession(t, "st3", f)
	out := storagePost(t, `{"session":"st3","kind":"local","origin":"`+storageOrigin+`","key":"SID","value":"v"}`)
	if out["sent"] != true {
		t.Errorf("the value was handed to Chrome and the answer does not say so: %v", out)
	}
	if out["stored"] != false {
		t.Errorf("a value that is not in the store was reported stored: %v", out)
	}
	if why, _ := out["why"].(string); why == "" {
		t.Error("an unconfirmed write gives no reason")
	}
}

func TestTheStorageRouteFillsAnAbsentOriginFromThePageAndSaysWhereItCameFrom(t *testing.T) {
	f := newStorageCDP(t)
	f.seed(storageOrigin, map[string]string{"L": "lv"}, nil)
	verifiedStorageSession(t, "st4", f)

	out := storageGet(t, "session=st4&kind=local")
	if e, has := out["error"]; has {
		t.Fatalf("a request without an origin was refused instead of using the page's: %v", e)
	}
	if out["origin"] != storageOrigin || out["origin_from"] != "page" {
		t.Errorf("the origin was not derived from the page, or the answer does not say so: %v", out)
	}
	if got := storageItems(t, out); got["L"] != "lv" {
		t.Errorf("the derived origin read nothing: %v", got)
	}

	// An origin that is not the page's is answered, with a note: Chrome keeps
	// one store per origin, and without the note an empty or failing answer
	// reads as a broken route.
	f.seed("https://other.x.test", map[string]string{"O": "ov"}, nil)
	out = storageGet(t, "session=st4&kind=local&origin=https://other.x.test")
	if out["origin"] != "https://other.x.test" || out["origin_from"] != "request" {
		t.Errorf("a caller-supplied origin was not used: %v", out)
	}
	note, _ := out["note"].(string)
	if !strings.Contains(note, storageOrigin) {
		t.Errorf("no note says the ride is on another origin: %q", note)
	}
	if got := storageItems(t, out); got["O"] != "ov" {
		t.Errorf("the other origin's store was not read: %v", got)
	}

	// An origin that matches the page carries no note.
	out = storageGet(t, "session=st4&kind=local&origin="+storageOrigin)
	if n, has := out["note"]; has {
		t.Errorf("a matching origin produced a note: %v", n)
	}

	// A ride that has not opened a page has no origin to derive.
	f.setOrigin("null")
	out = storageGet(t, "session=st4&kind=local")
	if msg, _ := out["error"].(string); !strings.Contains(msg, "opaque") {
		t.Errorf("a ride on about:blank was not refused with the reason: %v", out)
	}
}

func TestTheStorageRouteIsRefusedByTheLeakGateBeforeAnythingIsRead(t *testing.T) {
	f := newStorageCDP(t)
	f.seed(storageOrigin, map[string]string{"L": "lv"}, nil)
	leakingStorageSession(t, "st5", f)
	out := storageGet(t, "session=st5&kind=local&origin="+storageOrigin)
	if msg, _ := out["error"].(string); !strings.Contains(msg, "203.0.113.9") {
		t.Errorf("a leaking session's store was not refused by its address: %v", out)
	}
	if _, has := out["items"]; has {
		t.Error("a leaking session returned a store")
	}
	out = storagePost(t, `{"session":"st5","kind":"local","origin":"`+storageOrigin+`","key":"SID","value":"v"}`)
	if msg, _ := out["error"].(string); !strings.Contains(msg, "203.0.113.9") {
		t.Errorf("a write to a leaking session was not refused: %v", out)
	}
	if n := len(f.storageCalls()); n != 0 {
		t.Errorf("%d DOMStorage calls reached a browser that leaks", n)
	}
}

func TestTheStorageRouteRefusesAnUnknownSessionAnEndedOneAndAWrongMethod(t *testing.T) {
	f := newStorageCDP(t)
	f.seed(storageOrigin, nil, nil)
	verifiedStorageSession(t, "st6", f)
	registerForTest(t, &riderSession{ID: "st7",
		Egress: newRiderEgressReport(Egress{Mode: "direct"}, "203.0.113.9", nil, "", nil)})

	if msg, _ := storageGet(t, "session=nope&kind=local")["error"].(string); !strings.Contains(msg, `no ride session "nope"`) {
		t.Errorf("an unknown session was not refused by name: %q", msg)
	}
	if msg, _ := storageGet(t, "session=st7&kind=local")["error"].(string); !strings.Contains(msg, "has ended") {
		t.Errorf("an ended session was not refused as ended: %q", msg)
	}
	if msg, _ := storageGet(t, "session=st6")["error"].(string); !strings.Contains(msg, "kind is empty") {
		t.Errorf("a request with no kind was not refused: %q", msg)
	}
	out := riderServe(t, http.MethodDelete, "/api/rider/storage?session=st6&kind=local", "")
	if msg, _ := out["error"].(string); !strings.Contains(msg, "GET") || !strings.Contains(msg, "POST") {
		t.Errorf("a DELETE was not refused with what the route does accept: %q", msg)
	}
	if msg, _ := storagePost(t, `{"sess`)["error"].(string); !strings.Contains(msg, "invalid request body") {
		t.Errorf("a broken body was not refused: %q", msg)
	}
}

// ---- the audit trail ---------------------------------------------------------

func storageAuditLines(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if strings.Contains(l, "rider storage") {
			out = append(out, l)
		}
	}
	return out
}

func TestReadingAndWritingAStoredValueIsAuditedAndNoValueIsLogged(t *testing.T) {
	path := withAuditFile(t)
	f := newStorageCDP(t)
	f.seed(storageOrigin, map[string]string{"L_TOKEN": "TOPSECRETVALUE"}, nil)
	verifiedStorageSession(t, "st8", f)

	storageGet(t, "session=st8&kind=local&origin="+storageOrigin)
	lines := storageAuditLines(t, path)
	if len(lines) != 1 {
		t.Fatalf("%d audit entries for one read:\n%s", len(lines), strings.Join(lines, "\n"))
	}
	for _, w := range []string{"1 key(s) read", "local storage", storageOrigin, "st8", "L_TOKEN"} {
		if !strings.Contains(lines[0], w) {
			t.Errorf("the read entry does not carry %q: %s", w, lines[0])
		}
	}

	storagePost(t, `{"session":"st8","kind":"session","origin":"`+storageOrigin+
		`","key":"S_TOKEN","value":"ANOTHERSECRET"}`)
	lines = storageAuditLines(t, path)
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "key S_TOKEN written in session storage") {
		t.Errorf("the write was not audited:\n%s", joined)
	}
	if strings.Contains(joined, "TOPSECRETVALUE") || strings.Contains(joined, "ANOTHERSECRET") {
		t.Errorf("a stored value reached the audit trail:\n%s", joined)
	}
}

func TestAWriteSentButNotConfirmedIsAuditedAsSentAndARefusalNotAtAll(t *testing.T) {
	path := withAuditFile(t)
	f := newStorageCDP(t)
	f.seed(storageOrigin, nil, nil)
	f.protoErr = "Frame not found for the given storage id"
	c := f.client(t)
	if err := riderStorageWriteToRide(context.Background(), c, "st9", storageOrigin, false,
		StorageItem{Key: "SID", Value: "v"}); err == nil {
		t.Fatal("setup: the failing write succeeded")
	}
	lines := storageAuditLines(t, path)
	if len(lines) != 1 || !strings.Contains(lines[0], "sent, unconfirmed") {
		t.Errorf("a value that reached Chrome without confirmation was not audited as sent:\n%s",
			strings.Join(lines, "\n"))
	}
	// A request refused before anything left the console is not a write.
	if err := riderStorageWriteToRide(context.Background(), c, "st9", "", false,
		StorageItem{Key: "SID", Value: "v"}); err == nil {
		t.Fatal("setup: a write with no origin succeeded")
	}
	if n := len(storageAuditLines(t, path)); n != 1 {
		t.Errorf("a refusal that never reached the browser was audited: %d entries", n)
	}
}

// The review's other half of "sent, unconfirmed": a write that never left the
// console must not be recorded as one. Two ways that happened: the ride ended
// between Browser() and the call (the client refuses to send, and the error
// used to read as a failed protocol call), and a refusal whose text happened
// to hold the method name, because the audit decided on the error's text.
func TestAWriteThatNeverLeftTheConsoleIsNotAuditedAsSent(t *testing.T) {
	path := withAuditFile(t)
	f := newStorageCDP(t)
	f.seed(storageOrigin, nil, nil)
	c := f.client(t)
	c.CloseWithCause(errors.New("ride session st10 ended"))
	err := riderStorageWriteToRide(context.Background(), c, "st10", storageOrigin, false, StorageItem{Key: "SID", Value: "v"})
	if err == nil || !strings.Contains(err.Error(), "st10 ended") {
		t.Errorf("a write on an ended ride was not refused with the reason: %v", err)
	}
	if err := riderStorageWriteToRide(context.Background(), f.client(t), "st10", "DOMStorage.setDOMStorageItem", false,
		StorageItem{Key: "SID", Value: "v"}); err == nil {
		t.Fatal("setup: an origin that is not one was accepted")
	}
	if lines := storageAuditLines(t, path); len(lines) != 0 {
		t.Errorf("a write that never reached the browser was audited:\n%s", strings.Join(lines, "\n"))
	}
	if n := len(f.storageCalls()); n != 0 {
		t.Errorf("%d DOMStorage calls reached the browser", n)
	}
}

// A request still waiting on the browser when the ride ends is told so at
// once, rather than waiting out riderStorageTimeout. The value WAS written to
// the browser, so this one is audited as sent.
func TestAStorageWriteInFlightWhenTheRideEndsReturnsAtOnce(t *testing.T) {
	path := withAuditFile(t)
	f := newStorageCDP(t)
	f.seed(storageOrigin, nil, nil)
	f.hangOn = map[string]bool{"DOMStorage.setDOMStorageItem": true}
	verifiedStorageSession(t, "st11", f)
	done := make(chan map[string]any, 1)
	go func() {
		done <- storagePost(t, `{"session":"st11","kind":"local","origin":"`+storageOrigin+`","key":"SID","value":"v"}`)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for len(f.storageCalls()) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	start := time.Now()
	riderEnd("st11")
	select {
	case out := <-done:
		// The claim is "the write is released when the ride ends, instead of
		// hanging on toward its full timeout" — and riderStorageTimeout is 10s,
		// so anything well under it proves that. The budget was ONE second,
		// which is five times stricter than the claim and turns a loaded
		// scheduler into a failure; the select's own fallback below already
		// catches the real fault.
		if took := time.Since(start); took > 4*time.Second {
			t.Errorf("the write took %v to return after the ride ended, against a %v "+
				"timeout: it is waiting rather than being released", took, riderStorageTimeout)
		}
		if msg, _ := out["error"].(string); !strings.Contains(msg, "ride session st11 ended") {
			t.Errorf("the write was not told the ride ended: %v", out)
		}
	case <-time.After(riderStorageTimeout - time.Second):
		t.Fatal("a write in flight when the ride ended hung on toward its full timeout")
	}
	if lines := storageAuditLines(t, path); len(lines) != 1 || !strings.Contains(lines[0], "sent, unconfirmed") {
		t.Errorf("a write that reached the browser was not audited as sent:\n%s", strings.Join(lines, "\n"))
	}
}

func TestStorageWorksWithNoAuditLogAttached(t *testing.T) {
	prev := auditLog
	auditLog = nil
	t.Cleanup(func() { auditLog = prev })
	f := newStorageCDP(t)
	f.seed(storageOrigin, map[string]string{"K": "v"}, nil)
	items, err := riderStorageReadFromRide(context.Background(), f.client(t), "s", storageOrigin, false)
	if err != nil || len(items) != 1 {
		t.Errorf("a nil audit log stopped the read: %v %v", items, err)
	}
}

// ---- against the browser this will drive ------------------------------------

// What the fake cannot show: whether Chrome answers DOMStorage at all without
// DOMStorage.enable, whether it keeps the two stores apart, and whether a write
// reaches the page. Each of the three decisions in riderstorage.go was measured
// here; this test is that measurement, kept, so a Chrome that starts requiring
// enable fails loudly instead of returning empty stores in the card.
//
// It skips with a reason under -short and without Chrome.
func TestAgainstRealChromeStorageIsReadAndWrittenPerKeyWithNoDOMStorageEnable(t *testing.T) {
	if testing.Short() {
		t.Skip("needs a real browser; skipped under -short")
	}
	browser, kind, err := tunnel.FindBrowser()
	if err != nil {
		t.Skipf("no Chrome or Edge on this host: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<html><body>ride<script>
			localStorage.setItem('L_TOKEN','local-value');
			sessionStorage.setItem('S_TOKEN','session-value');
		</script></body></html>`))
	}))
	defer srv.Close()

	port, proc, exited, err := riderLaunch(browser, t.TempDir()+"/profile", nil)
	if err != nil {
		t.Fatalf("launch %s: %v", kind, err)
	}
	defer func() { _ = proc.Kill(); <-exited }()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	c, err := riderConnect(ctx, port)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	// A ride that has not opened a page: the origin cannot be derived, and the
	// refusal says why rather than showing an empty store.
	if err := c.NavigateTo(ctx, "about:blank"); err != nil {
		t.Fatal(err)
	}
	if _, err := riderStoragePageOrigin(ctx, c); err == nil {
		t.Error("about:blank was treated as a page with storage; its origin is opaque and the page " +
			"itself cannot read localStorage there")
	}

	if err := c.NavigateTo(ctx, srv.URL); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if v, err := c.Execute(ctx, "localStorage.getItem('L_TOKEN')"); err == nil && v == "local-value" {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	origin, err := riderStoragePageOrigin(ctx, c)
	if err != nil {
		t.Fatalf("the page's origin could not be read: %v", err)
	}
	if origin != srv.URL {
		t.Errorf("the derived origin is %q, not the server's %q", origin, srv.URL)
	}

	// NO DOMStorage.enable HAS BEEN CALLED ON THIS CLIENT, and nothing below
	// calls it: that is decision 2, measured rather than assumed.
	local, err := riderStorageRead(ctx, c, origin, false)
	if err != nil {
		t.Fatalf("local storage could not be read without DOMStorage.enable, which this file says is "+
			"not required: %v", err)
	}
	if len(local) != 1 || local[0].Key != "L_TOKEN" || local[0].Value != "local-value" {
		t.Errorf("local storage read as %+v", local)
	}
	sess, err := riderStorageRead(ctx, c, origin, true)
	if err != nil {
		t.Fatalf("session storage could not be read without DOMStorage.enable: %v", err)
	}
	if len(sess) != 1 || sess[0].Key != "S_TOKEN" || sess[0].Value != "session-value" {
		t.Errorf("session storage read as %+v; the two stores must not answer for each other", sess)
	}

	// A pasted page URL must work: Chrome matches the origin exactly, so the
	// normalisation is what stops "http://host:port/" reading as a site with no
	// storage.
	if items, err := riderStorageRead(ctx, c, srv.URL+"/a/b?c=d", false); err != nil || len(items) != 1 {
		t.Errorf("a pasted page URL did not reduce to the origin Chrome matches: %v %v", items, err)
	}

	// A write to a key that does not exist creates it, and the page sees it.
	if err := riderStorageWrite(ctx, c, origin, false, StorageItem{Key: "NEW_LOCAL", Value: "written"}); err != nil {
		t.Fatalf("writing local storage: %v", err)
	}
	if v, err := c.Execute(ctx, "localStorage.getItem('NEW_LOCAL')"); err != nil || v != "written" {
		t.Errorf("the page does not see the written key: %q %v", v, err)
	}
	if err := riderStorageWrite(ctx, c, origin, true, StorageItem{Key: "NEW_SESSION", Value: "written"}); err != nil {
		t.Fatalf("writing session storage: %v", err)
	}
	if v, _ := c.Execute(ctx, "sessionStorage.getItem('NEW_SESSION')"); v != "written" {
		t.Errorf("the page does not see the key written to session storage: %q", v)
	}
	if v, _ := c.Execute(ctx, "localStorage.getItem('NEW_SESSION')"); v != "null" {
		t.Errorf("a key written to SESSION storage turned up in LOCAL storage (%q); the two stores are "+
			"selected by isLocalStorage and one of them is answering for the other", v)
	}
	// An existing key is edited per key: its neighbour is untouched.
	if err := riderStorageWrite(ctx, c, origin, false, StorageItem{Key: "L_TOKEN", Value: "edited"}); err != nil {
		t.Fatal(err)
	}
	items, err := riderStorageRead(ctx, c, origin, false)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, it := range items {
		got[it.Key] = it.Value
	}
	if got["L_TOKEN"] != "edited" || got["NEW_LOCAL"] != "written" || len(got) != 2 {
		t.Errorf("editing one key did not leave the rest of the store alone: %v", got)
	}
}

// Finding 7 of the final review: a write whose read-back failed carried no
// items, which the card read as an empty store, and a write that was sent and
// then failed read as refused. "write" names the outcome and "read_back" says
// whether "items" is a reading of the store at all.
func TestAStorageWriteSaysWhatBecameOfItAndWhetherItemsIsAReading(t *testing.T) {
	f := newStorageCDP(t)
	f.seed(storageOrigin, map[string]string{"KEEP": "k"}, nil)
	verifiedStorageSession(t, "st20", f)
	body := `{"session":"st20","kind":"local","origin":"` + storageOrigin + `","key":"SID","value":"v"}`

	out := storagePost(t, body)
	if out["write"] != riderWriteStored || out["read_back"] != true {
		t.Errorf("a confirmed write: %v", out)
	}

	f.mu.Lock()
	f.entriesReply = `{"entries":"not a list"}`
	f.mu.Unlock()
	out = storagePost(t, body)
	if out["write"] != riderWriteUnconfirmed || out["read_back"] != false || out["sent"] != true {
		t.Errorf("a write whose read-back failed is not told apart from an empty store: %v", out)
	}
	if _, has := out["items"]; has {
		t.Errorf("an unread store was answered with items: %v", out)
	}

	f.mu.Lock()
	f.entriesReply, f.protoErr = "", "Storage is not available"
	f.mu.Unlock()
	out = storagePost(t, body)
	if out["write"] != riderWriteSentFailed || out["sent"] != true || out["error"] == nil || out["read_back"] != false {
		t.Errorf("a write that was sent and then failed is not told apart from a refusal: %v", out)
	}

	f.mu.Lock()
	f.protoErr = ""
	f.mu.Unlock()
	out = storagePost(t, `{"session":"st20","kind":"local","origin":"`+storageOrigin+`","key":"","value":"v"}`)
	if out["write"] != riderWriteRefused || out["sent"] != false {
		t.Errorf("a refused write: %v", out)
	}

	out = storageGet(t, "session=st20&kind=local&origin="+storageOrigin)
	if out["read_back"] != true {
		t.Errorf("a read does not say its items are a reading: %v", out)
	}
}
