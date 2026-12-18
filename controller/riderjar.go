package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strings"

	"internal/sync-mesh/pkg/audit"
	"internal/sync-mesh/pkg/ridersession"
	"internal/sync-mesh/pkg/tunnel"
)

// Session Rider, the jar: what the ride browser holds (cookies), which of it
// looks like a login session (finder), and an Evilginx auth_tokens block for
// stored cookies (authtokens). Each goes through Browser(), so a session whose
// egress leaks or was never measured is refused here exactly as apply refuses
// it; authtokens reads only the store, and is refused on the same ground so
// that one gate decides for every rider route rather than each route its own.

// riderCDPCookie is one entry of Network.getAllCookies, as CDP sends it.
// Expires is a float of Unix seconds, and -1 for a session cookie.
type riderCDPCookie struct {
	Name     string  `json:"name"`
	Value    string  `json:"value"`
	Domain   string  `json:"domain"`
	Path     string  `json:"path"`
	Expires  float64 `json:"expires"`
	HTTPOnly bool    `json:"httpOnly"`
	Secure   bool    `json:"secure"`
	Session  bool    `json:"session"`
	SameSite string  `json:"sameSite"`
}

// cookie converts to ridersession.Cookie. Expires becomes whole Unix seconds,
// the unit ridersession.Cookie and pkg/loot use; the fraction is dropped toward
// the past (math.Floor), so a cookie is never reported as living longer than
// Chrome will keep it. HostOnly is inferred from the leading dot, which is how
// Chrome reports a domain cookie, the same rule riderCookieFromLoot applies.
func (c riderCDPCookie) cookie() ridersession.Cookie {
	return ridersession.Cookie{
		Name: c.Name, Value: c.Value, Domain: c.Domain, Path: c.Path, SameSite: c.SameSite,
		Expires:  int64(math.Floor(c.Expires)),
		HostOnly: c.Domain != "" && !strings.HasPrefix(c.Domain, "."),
		Session:  c.Session, Secure: c.Secure, HTTPOnly: c.HTTPOnly,
	}
}

// riderJarRow is a cookie as the console card reads it. The names are CDP's,
// because the card was written against them; expires is integer Unix seconds.
type riderJarRow struct {
	Name     string `json:"name"`
	Value    string `json:"value"`
	Domain   string `json:"domain"`
	Path     string `json:"path"`
	HTTPOnly bool   `json:"httpOnly"`
	Secure   bool   `json:"secure"`
	Session  bool   `json:"session"`
	SameSite string `json:"sameSite"`
	Expires  int64  `json:"expires"`
}

func riderRowOf(c ridersession.Cookie) riderJarRow {
	return riderJarRow{Name: c.Name, Value: c.Value, Domain: c.Domain, Path: c.Path,
		HTTPOnly: c.HTTPOnly, Secure: c.Secure, Session: c.Session, SameSite: c.SameSite, Expires: c.Expires}
}

// riderReadJar returns every cookie the ride browser holds. A reply without a
// cookies field is an error, not an empty jar: an empty jar is a real answer
// (a fresh ride has none), and reading a protocol change as one would tell the
// operator the session they set is gone.
func riderReadJar(ctx context.Context, c *tunnel.CDPClient) ([]ridersession.Cookie, error) {
	raw, err := c.Call(ctx, "Network.getAllCookies", nil)
	if err != nil {
		msg := err.Error()
		if !strings.Contains(msg, "Network.getAllCookies") {
			msg = "Network.getAllCookies failed: " + msg
		}
		return nil, errors.New(msg)
	}
	var reply struct {
		Cookies *[]riderCDPCookie `json:"cookies"`
	}
	if err := json.Unmarshal(raw, &reply); err != nil {
		return nil, fmt.Errorf("Network.getAllCookies returned a reply that could not be read: %v", err)
	}
	if reply.Cookies == nil {
		return nil, errors.New("Network.getAllCookies returned no cookies field, so the jar could not be read; " +
			"Chrome's protocol may have changed")
	}
	out := make([]ridersession.Cookie, 0, len(*reply.Cookies))
	for _, ck := range *reply.Cookies {
		out = append(out, ck.cookie())
	}
	return out, nil
}

// riderSessionBrowser finds a session by id and its browser through the gate,
// or returns the refusal to show. doing finishes "there is no browser to ...".
func riderSessionBrowser(id, doing string) (*riderSession, *tunnel.CDPClient, error) {
	s, ok := riderLookup(id)
	if !ok {
		return nil, nil, fmt.Errorf("no ride session %q (already ended?)", id)
	}
	c, err := s.Browser()
	if err != nil {
		return nil, nil, err
	}
	if c == nil {
		return nil, nil, fmt.Errorf("ride session %q has ended, so there is no browser to %s", id, doing)
	}
	return s, c, nil
}

// handleRiderCookies serves GET /api/rider/cookies?session=ID: the ride
// browser's jar, one row per cookie.
func handleRiderCookies(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	if r.Method != http.MethodGet {
		enc.Encode(map[string]any{"error": "GET only"})
		return
	}
	_, c, err := riderSessionBrowser(r.URL.Query().Get("session"), "read cookies from")
	if err != nil {
		enc.Encode(map[string]any{"error": err.Error()})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), riderLivenessTimeout)
	defer cancel()
	jar, err := riderReadJar(ctx, c)
	if err != nil {
		enc.Encode(map[string]any{"error": err.Error()})
		return
	}
	rows := make([]riderJarRow, 0, len(jar))
	for _, ck := range jar {
		rows = append(rows, riderRowOf(ck))
	}
	enc.Encode(map[string]any{"cookies": rows})
}

// handleRiderFinder serves GET /api/rider/finder?session=ID: FindSession over
// the ride browser's jar. All three of its results are returned. skipped and
// honesty are not decoration: FindSession returns them so that a count of
// candidates is never read without the number not proposed, and a response
// that dropped them would turn its proposal back into a confident answer.
func handleRiderFinder(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	if r.Method != http.MethodGet {
		enc.Encode(map[string]any{"error": "GET only"})
		return
	}
	_, c, err := riderSessionBrowser(r.URL.Query().Get("session"), "read cookies from")
	if err != nil {
		enc.Encode(map[string]any{"error": err.Error()})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), riderLivenessTimeout)
	defer cancel()
	jar, err := riderReadJar(ctx, c)
	if err != nil {
		enc.Encode(map[string]any{"error": err.Error()})
		return
	}
	cands, skipped, honesty := ridersession.FindSession(jar)
	rows := make([]map[string]any, 0, len(cands))
	for _, cd := range cands {
		rows = append(rows, map[string]any{"cookie": riderRowOf(cd.Cookie), "score": cd.Score, "why": cd.Why})
	}
	if honesty == nil {
		honesty = []string{}
	}
	enc.Encode(map[string]any{"candidates": rows, "skipped": skipped, "honesty": honesty})
}

// handleRiderAuthTokens serves POST /api/rider/authtokens with
// {"session":ID,"indices":[…]}: an Evilginx auth_tokens block for the selected
// cookie loot. The block carries names and domains, not values, but the
// selection is read out of the store, and every read of the store is audited.
func handleRiderAuthTokens(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	if r.Method != http.MethodPost {
		enc.Encode(map[string]any{"error": "POST only"})
		return
	}
	if !riderBodyIsJSON(r, enc) {
		return
	}
	var req struct {
		Session string `json:"session"`
		Indices []int  `json:"indices"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		enc.Encode(map[string]any{"error": "invalid request body: " + err.Error()})
		return
	}
	s, _, err := riderSessionBrowser(req.Session, "export auth tokens for")
	if err != nil {
		enc.Encode(map[string]any{"error": err.Error()})
		return
	}
	if len(req.Indices) == 0 {
		enc.Encode(map[string]any{"error": "no cookies selected: indices is empty"})
		return
	}
	st, ok := storeOr409(w)
	if !ok {
		return
	}
	items, _, err := lootItemsFromStore(st)
	if err != nil {
		enc.Encode(map[string]any{"error": err.Error()})
		return
	}
	cookies, peers, err := riderLootCookies(items, req.Indices, "an auth_tokens key")
	if err != nil {
		enc.Encode(map[string]any{"error": err.Error()})
		return
	}
	if auditLog != nil {
		// Logged before AuthTokens runs: the records were read whether or not
		// a block comes out of them.
		for i, ck := range cookies {
			auditLog.Log(audit.EventCommandSent, peers[i],
				fmt.Sprintf("rider authtokens: cookie %s for %s read in session %s", ck.Name, ck.Domain, s.ID),
				"loot")
		}
		auditLog.Log(audit.EventCommandSent, "",
			fmt.Sprintf("rider authtokens: %d stored cookie record(s) read for an auth_tokens block in session %s",
				len(cookies), s.ID),
			"loot")
	}
	config, honesty, err := ridersession.AuthTokens(cookies)
	if err != nil {
		enc.Encode(map[string]any{"error": err.Error()})
		return
	}
	enc.Encode(map[string]any{"config": config, "honesty": honesty})
}
