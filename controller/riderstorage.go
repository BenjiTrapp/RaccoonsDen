package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"internal/sync-mesh/pkg/audit"
	"internal/sync-mesh/pkg/tunnel"
)

// Session Rider, web storage: what the ride browser holds in LocalStorage and
// SessionStorage, read and edited one key at a time.
//
// A session is not only cookies. Plenty of applications keep their token in web
// storage, so a card that carries cookies and not storage restores half a
// session and shows a login page with nothing saying why. This goes through
// Browser() like every other rider route, so a ride whose egress leaks or was
// never measured is refused before a stored value is read or written.
//
// LOCAL AND SESSION ARE TWO STORES. CDP's storageId is
// {securityOrigin, isLocalStorage}, and the flag is built from this file's
// `session` argument (riderStorageID). Inverting it or pinning it would make one
// store silently answer for the other: the read would succeed, the values would
// look plausible, and the operator would be editing the wrong store. Measured on
// headless Chrome 156: a key written with isLocalStorage=false is visible to the
// page as sessionStorage and NOT as localStorage.
//
// THREE DECISIONS, each measured rather than assumed (Chrome 156, headless,
// riderLaunch's flags; the numbers are in task-10-report.md):
//
//  1. THE ORIGIN COMES FROM THE CALLER, AND IS DERIVED FROM THE PAGE WHEN THE
//     CALLER SENDS NONE. An origin is required because an operator legitimately
//     wants another origin's store (the SSO host they passed through, a
//     sibling subdomain), and the ride's current URL cannot express that. But
//     the common case is "the page I am looking at", so an absent origin is
//     filled in from location.origin and the answer says which of the two
//     happened (origin_from). When a caller-supplied origin is NOT the page's,
//     the answer carries a note: Chrome answers an origin it has no frame for
//     with "Frame not found for the given storage id", and without the note
//     that reads like a broken route rather than "you asked about another site".
//
//  2. DOMStorage.enable IS NOT REQUIRED, and is deliberately not called.
//     Measured: with no DOMStorage.enable on the client at all,
//     getDOMStorageItems returned the page's entries and setDOMStorageItem
//     stored a value the page could then read. enable only starts the
//     domStorageItemAdded/Updated/Removed EVENTS, which nothing here consumes;
//     calling it would add a round trip per request and a stream of events the
//     read loop would hand to a handler that does not want them.
//
//  3. A WRITE TO A KEY THAT DOES NOT EXIST CREATES IT, and that is wanted.
//     Measured: setDOMStorageItem on an absent key added it, and the page read
//     it back. It is what a restore needs — the looted token is usually not in
//     the fresh ride's store yet — so there is no "create" flag. The cost is
//     that a typo in a key name silently adds a key instead of failing; the
//     answer therefore always returns the store as it now stands, so a mistyped
//     key is visible in the card rather than inferred.
//
// VALUES ARE EDITED PER KEY. riderStorageWrite takes one StorageItem and makes
// one setDOMStorageItem call. A whole-store blob would turn a one-character
// correction into a rewrite of every key, and a malformed blob would lose the
// store.

// StorageItem is one entry of a web storage area.
type StorageItem struct {
	Key   string
	Value string
}

// riderStorageRow is an entry as the console card reads it.
type riderStorageRow struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// The two stores, as the wire names them. A string, not a boolean: an absent
// boolean would be false and read one store while the operator asked for the
// other, and "which store" is the one thing this route must not guess.
const (
	riderStorageLocal   = "local"
	riderStorageSession = "session"
)

// Where the origin in an answer came from. The card shows it because a store
// read for an origin the operator did not name is a different claim from one
// read for the origin they typed.
const (
	riderStorageFromRequest = "request"
	riderStorageFromPage    = "page"
)

// riderStorageTimeout bounds one storage request. It is larger than
// riderLivenessTimeout because a request makes up to three calls of the browser
// (the page's origin, the edit, and the read-back that confirms it) and a page
// mid-load answers none of them instantly.
const riderStorageTimeout = 10 * time.Second

// riderStorageAuditKeys bounds how much of a store's key list reaches the audit
// trail. The names are what makes an entry useful; a store with hundreds of
// them would otherwise write a line nobody reads.
const riderStorageAuditKeys = 300

// riderStorageID is CDP's StorageId. isLocalStorage is the NEGATION of this
// file's `session` argument, and that is the whole point of the type: the
// callers say which store they mean in the vocabulary of the route ("session"),
// and exactly one place turns it into the vocabulary of the protocol.
func riderStorageID(origin string, session bool) map[string]any {
	return map[string]any{"securityOrigin": origin, "isLocalStorage": !session}
}

func riderStorageKindName(session bool) string {
	if session {
		return riderStorageSession
	}
	return riderStorageLocal
}

// riderStorageKind reads the wire's kind. An empty one is refused rather than
// defaulted: defaulting to local would read or, worse, write the wrong store on
// a request that simply forgot the field.
func riderStorageKind(kind string) (session bool, err error) {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case riderStorageLocal:
		return false, nil
	case riderStorageSession:
		return true, nil
	case "":
		return false, fmt.Errorf("kind is empty: say which store this is about, %q or %q; "+
			"they are two separate stores and neither is assumed", riderStorageLocal, riderStorageSession)
	default:
		return false, fmt.Errorf("kind %q is neither %q nor %q", kind, riderStorageLocal, riderStorageSession)
	}
}

// riderStorageOrigin reduces what the caller gave to the security origin CDP
// matches on, or refuses it naming the field.
//
// The normalisation is not cosmetic. Measured: Chrome matches securityOrigin
// against a frame's origin EXACTLY, and answers "http://host:port/" (a pasted
// page URL, with its trailing slash), "HTTP://host:port" and "host:port" all
// with the same "Frame not found for the given storage id" as a site that was
// never visited. The most likely operator mistake — pasting the URL out of the
// address bar — would otherwise look like a site with no web storage.
func riderStorageOrigin(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("origin is empty: DOMStorage is keyed by security origin, and a blank one " +
			"reads nothing while looking exactly like an empty store; give the page's origin " +
			"(https://app.example.com), or leave origin out of the request to use the page the ride is on")
	}
	// about:blank and any other opaque origin. A fresh ride sits on about:blank,
	// where the page itself cannot touch localStorage ("SecurityError: Access is
	// denied for this document"), so there is nothing to read and the reason is
	// worth saying once.
	if strings.EqualFold(s, "null") {
		return "", errors.New(`origin is "null": the ride is on about:blank or another opaque origin, which has ` +
			"no web storage at all (the page cannot read localStorage there either); open the target first")
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", fmt.Errorf("origin %q cannot be parsed: %v", s, err)
	}
	if u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("origin %q is not a security origin: write it as scheme://host[:port], e.g. "+
			"https://app.example.com — Chrome matches the origin against a frame's exactly and answers "+
			"anything else with \"Frame not found for the given storage id\"", s)
	}
	// Scheme and host are lower-cased and everything after the authority is
	// dropped, which is what turns a pasted page URL into an origin.
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host), nil
}

// riderStoragePageOrigin is the origin of the page the ride is on, for a request
// that did not name one.
func riderStoragePageOrigin(ctx context.Context, c *tunnel.CDPClient) (string, error) {
	if c == nil {
		return "", errors.New("no browser client, so the ride's own origin could not be read")
	}
	raw, err := c.Execute(ctx, "location.origin")
	if err != nil {
		return "", fmt.Errorf("the ride's current origin could not be read (%v); send origin in the request", err)
	}
	o, err := riderStorageOrigin(raw)
	if err != nil {
		return "", fmt.Errorf("the ride is not on a page whose storage can be read: %v", err)
	}
	return o, nil
}

// riderStorageRead returns every entry of one storage area. A reply without an
// entries field is an error, not an empty store: an empty store is a real
// answer (a page that keeps nothing), and reading a protocol change as one
// would tell the operator the token they set is gone.
func riderStorageRead(ctx context.Context, c *tunnel.CDPClient, origin string, session bool) ([]StorageItem, error) {
	// The origin is judged before the client is touched, so a refusal naming
	// the field comes back even with no browser attached.
	org, err := riderStorageOrigin(origin)
	if err != nil {
		return nil, err
	}
	if c == nil {
		return nil, errors.New("no browser client, so no storage was read")
	}
	raw, err := c.Call(ctx, "DOMStorage.getDOMStorageItems", map[string]any{"storageId": riderStorageID(org, session)})
	if err != nil {
		// A CDP error frame arrives already prefixed with the method; a timeout
		// or a dead transport does not, and without the prefix the reason would
		// not say which call failed. riderReadJar draws the same line.
		msg := err.Error()
		if !strings.Contains(msg, "DOMStorage.getDOMStorageItems") {
			msg = "DOMStorage.getDOMStorageItems failed: " + msg
		}
		return nil, errors.New(msg)
	}
	// CDP sends entries as an array of arrays: [["k","v"],…].
	var reply struct {
		Entries *[][]string `json:"entries"`
	}
	if err := json.Unmarshal(raw, &reply); err != nil {
		return nil, fmt.Errorf("DOMStorage.getDOMStorageItems returned a reply that could not be read: %v", err)
	}
	if reply.Entries == nil {
		return nil, errors.New("DOMStorage.getDOMStorageItems returned no entries field, so the store could not " +
			"be read; Chrome's protocol may have changed")
	}
	out := make([]StorageItem, 0, len(*reply.Entries))
	for _, e := range *reply.Entries {
		if len(e) == 0 {
			continue
		}
		it := StorageItem{Key: e[0]}
		if len(e) > 1 {
			it.Value = e[1]
		}
		out = append(out, it)
	}
	return out, nil
}

// riderStorageWrite sets ONE key in one storage area. One call, one key: see
// the file comment on why there is no blob.
func riderStorageWrite(ctx context.Context, c *tunnel.CDPClient, origin string, session bool, it StorageItem) error {
	_, err := riderStorageWriteSent(ctx, c, origin, session, it)
	return err
}

// riderStorageWriteSent is riderStorageWrite, also saying whether the value was
// handed to the browser. That is not the same as "no error": a refusal (no
// origin, no key, no browser) and a call the client never sent (the ride ended
// first, tunnel.ErrNotSent) sent nothing, while a call that was written and
// then failed or went unanswered did send the value.
func riderStorageWriteSent(ctx context.Context, c *tunnel.CDPClient, origin string, session bool, it StorageItem) (bool, error) {
	org, err := riderStorageOrigin(origin)
	if err != nil {
		return false, err
	}
	if it.Key == "" {
		return false, errors.New("key is empty: web storage is edited one key at a time, so the key to set must be " +
			"named (a blank key would add an entry under the empty string)")
	}
	if c == nil {
		return false, errors.New("no browser client, so nothing was written")
	}
	// Chrome answers setDOMStorageItem with {} — there is no success flag to
	// read, unlike Network.setCookie. The caller confirms by reading the store
	// back (handleRiderStorage does), which is why nothing here claims storage.
	if _, err := c.Call(ctx, "DOMStorage.setDOMStorageItem", map[string]any{
		"storageId": riderStorageID(org, session), "key": it.Key, "value": it.Value,
	}); err != nil {
		msg := err.Error()
		if !strings.Contains(msg, "DOMStorage.setDOMStorageItem") {
			msg = "DOMStorage.setDOMStorageItem failed: " + msg
		}
		return !errors.Is(err, tunnel.ErrNotSent), errors.New(msg)
	}
	return true, nil
}

// riderStorageReadFromRide is riderStorageRead plus the audit trail. The trail
// is here and not in riderStorageRead so the decision logic stays testable
// without a log, and here and not in the handler so no caller can read a store
// without one — the cookie routes are split the same way (riderApplyToRide).
// Keys are recorded, values never: the keys are what says which secrets were
// revealed, and pkg/loot exists so that a stored value leaves only by an
// audited reveal.
func riderStorageReadFromRide(ctx context.Context, c *tunnel.CDPClient, sessionID, origin string, session bool) ([]StorageItem, error) {
	items, err := riderStorageRead(ctx, c, origin, session)
	if err != nil {
		return nil, err
	}
	if auditLog != nil {
		keys := make([]string, 0, len(items))
		for _, it := range items {
			keys = append(keys, it.Key)
		}
		list := truncate(strings.Join(keys, ", "), riderStorageAuditKeys)
		if list != "" {
			list = " (" + list + ")"
		}
		auditLog.Log(audit.EventCommandSent, "",
			fmt.Sprintf("rider storage: %d key(s) read from %s storage for %s in session %s%s",
				len(items), riderStorageKindName(session), origin, sessionID, list),
			"loot")
	}
	return items, nil
}

// riderStorageWriteToRide is riderStorageWrite plus the audit trail. A failed
// call is audited too, as its own state, when the value was handed to Chrome:
// that is the line riderApplyToRide's "sent, unconfirmed" draws.
func riderStorageWriteToRide(ctx context.Context, c *tunnel.CDPClient, sessionID, origin string, session bool, it StorageItem) error {
	_, err := riderStorageWriteToRideSent(ctx, c, sessionID, origin, session, it)
	return err
}

// riderStorageWriteToRideSent is riderStorageWriteToRide, also saying whether
// the value was handed to the browser (riderStorageWriteSent).
func riderStorageWriteToRideSent(ctx context.Context, c *tunnel.CDPClient, sessionID, origin string, session bool, it StorageItem) (bool, error) {
	sent, err := riderStorageWriteSent(ctx, c, origin, session, it)
	if auditLog == nil {
		return sent, err
	}
	// Nothing left the console when the request was refused (no origin, no
	// key, no browser) or the client never sent the call (the ride had ended):
	// those are not audited as writes. Decided on whether the call was sent,
	// not on the error's text, which also carries the origin as given.
	if sent {
		state := "written"
		if err != nil {
			state = "sent, unconfirmed"
		}
		auditLog.Log(audit.EventCommandSent, "",
			fmt.Sprintf("rider storage: key %s %s in %s storage for %s in session %s",
				it.Key, state, riderStorageKindName(session), origin, sessionID),
			"loot")
	}
	return sent, err
}

// What became of a write, in the response's "write" field. Each is a different
// thing for the card to say, and "read_back" says separately whether "items" is
// a reading of the store: absent items after a write that could not be read
// back are not an empty store.
const (
	riderWriteRefused     = "refused"     // nothing was sent to the browser
	riderWriteSentFailed  = "sent_failed" // the value was sent and the call failed or went unanswered
	riderWriteUnconfirmed = "unconfirmed" // the call succeeded; the store could not be read back
	riderWriteStored      = "stored"      // read back holding the key with that value
	riderWriteNotStored   = "not_stored"  // read back without it
)

// handleRiderStorage serves the ride browser's web storage:
//
//	GET  /api/rider/storage?session=ID&kind=local|session[&origin=https://host]
//	POST /api/rider/storage {"session":ID,"kind":"local","origin":"…","key":"K","value":"V"}
//
// A POST sets exactly one key and then reads the store back, because
// setDOMStorageItem carries no confirmation of its own; both answers end with
// the store as it now stands, under the names the card reads.
func handleRiderStorage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	// Every request field is read in this function and not in a helper: the
	// field guard (riderfields_test.go) resolves what a handler reads from the
	// handler's own body, and fails rather than guess when a helper decodes.
	var req struct {
		Session string `json:"session"`
		Kind    string `json:"kind"`
		Origin  string `json:"origin"`
		Key     string `json:"key"`
		Value   string `json:"value"`
	}
	write := false
	switch r.Method {
	case http.MethodGet:
		q := r.URL.Query()
		req.Session, req.Kind, req.Origin = q.Get("session"), q.Get("kind"), q.Get("origin")
	case http.MethodPost:
		write = true
		if !riderBodyIsJSON(r, enc) {
			return
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			enc.Encode(map[string]any{"error": "invalid request body: " + err.Error()})
			return
		}
	default:
		enc.Encode(map[string]any{"error": "GET to read a store, POST to write one key"})
		return
	}
	s, c, err := riderSessionBrowser(req.Session, "read or write web storage in")
	if err != nil {
		enc.Encode(map[string]any{"error": err.Error()})
		return
	}
	session, err := riderStorageKind(req.Kind)
	if err != nil {
		enc.Encode(map[string]any{"error": err.Error()})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), riderStorageTimeout)
	defer cancel()

	// The origin: the caller's when they sent one, the page's when they did not,
	// and the answer says which. See decision 1 in the file comment.
	origin, from, note := "", riderStorageFromRequest, ""
	if strings.TrimSpace(req.Origin) == "" {
		from = riderStorageFromPage
		origin, err = riderStoragePageOrigin(ctx, c)
	} else if origin, err = riderStorageOrigin(req.Origin); err == nil {
		// An origin that is not the page's is a legitimate request and a
		// frequent mistake, so it is neither refused nor hidden.
		if page, perr := riderStoragePageOrigin(ctx, c); perr != nil {
			note = fmt.Sprintf("the ride's own origin could not be read (%v), so it is not known whether "+
				"%s is the page on screen", perr, origin)
		} else if page != origin {
			note = fmt.Sprintf("the ride is on %s, so this is another origin's store; Chrome keeps one store "+
				"per origin, and an empty answer here does not mean the page on screen has no storage", page)
		}
	}
	if err != nil {
		enc.Encode(map[string]any{"error": err.Error()})
		return
	}

	out := map[string]any{"session": s.ID, "kind": riderStorageKindName(session),
		"origin": origin, "origin_from": from}
	if note != "" {
		out["note"] = note
	}
	it := StorageItem{Key: req.Key, Value: req.Value}
	out["read_back"] = false
	if write {
		if sent, err := riderStorageWriteToRideSent(ctx, c, s.ID, origin, session, it); err != nil {
			out["error"] = err.Error()
			out["sent"] = sent
			out["write"] = riderWriteRefused
			if sent {
				// The value left the console; it may or may not be in the store.
				out["key"], out["write"] = it.Key, riderWriteSentFailed
			}
			enc.Encode(out)
			return
		}
		out["key"], out["sent"] = it.Key, true
	}
	items, err := riderStorageReadFromRide(ctx, c, s.ID, origin, session)
	if err != nil {
		if !write {
			out["error"] = err.Error()
			enc.Encode(out)
			return
		}
		// The value reached Chrome; only the confirmation is missing, and
		// "stored" must not be claimed from a call that carries no answer.
		out["stored"] = false
		out["write"] = riderWriteUnconfirmed
		out["why"] = "the value was sent, but the store could not be read back to confirm it: " + err.Error()
		enc.Encode(out)
		return
	}
	out["read_back"] = true
	rows := make([]riderStorageRow, 0, len(items))
	stored := false
	for _, x := range items {
		rows = append(rows, riderStorageRow{Key: x.Key, Value: x.Value})
		if write && x.Key == it.Key && x.Value == it.Value {
			stored = true
		}
	}
	out["items"] = rows
	if write {
		out["stored"] = stored
		out["write"] = riderWriteStored
		if !stored {
			out["write"] = riderWriteNotStored
			out["why"] = fmt.Sprintf("Chrome accepted the call but %s does not hold key %q with that value; "+
				"the store as it now stands is in items", riderStorageKindName(session)+" storage", it.Key)
		}
	}
	enc.Encode(out)
}
