package main

// LOOT — one place for every credential, session and cookie an engagement has
// collected, with the answer to "where did this come from" attached.
//
// IT IS A VIEW OVER THE EXISTING FINDING STORE, NOT A SECOND STORE. pkg/store
// already persists Findings with a Peer, a Collector, a Source and a Value, and
// two collectors already write to it (loginclone, logtap). A parallel
// credential table would mean two places to look, two places to export from,
// and a guaranteed divergence the first time somebody added to only one.
//
// WHAT THIS ADDS over the raw finding list:
//
//   - a KIND. A Kerberos ticket shown as a password sends an operator to type
//     it into a login form; a net-NTLMv2 response shown as an NT hash sends
//     them to pass something that can only be cracked.
//   - REDACTION. The list never carries a secret, so the console can be
//     screenshotted. The value is fetched by an explicit reveal, and the
//     reveal is audited.
//   - DEDUPLICATION that keeps every source, because two hosts leaking one
//     password is a different finding from one host leaking it twice.
//   - EXPORT in the layout a Chrome cookie importer consumes, so a captured
//     session can actually be ridden rather than admired.

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"internal/sync-mesh/pkg/audit"
	"internal/sync-mesh/pkg/loot"
	"internal/sync-mesh/pkg/store"
)

func registerLootHandlers(mux *http.ServeMux) {
	mux.HandleFunc("/api/loot", handleLootList)
	mux.HandleFunc("/api/loot/reveal", handleLootReveal)
	mux.HandleFunc("/api/loot/cookies", handleLootCookies)
	mux.HandleFunc("/api/loot/add", handleLootAdd)
	// CERTIFICATES. Parsed rather than stored opaquely, because "do we have a
	// certificate" is never the useful question — "what can this one do, as
	// whom, and for how long" is, and all four answers are in the DER.
	mux.HandleFunc("/api/loot/certs", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)

		// A certificate can be pasted in directly, which is how one arrives
		// from an AD CS enrolment outside this console.
		if r.Method == http.MethodPost {
			raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
			if err != nil {
				enc.Encode(map[string]any{"error": "read body: " + err.Error()})
				return
			}
			c, err := loot.ParseCertificate(raw)
			if err != nil {
				enc.Encode(map[string]any{"error": err.Error()})
				return
			}
			enc.Encode(map[string]any{
				"certs":   []loot.Certificate{c},
				"honesty": loot.CertificateHonesty(),
			})
			return
		}

		s, ok := storeOr409(w)
		if !ok {
			return
		}
		items, _, err := lootItemsFromStore(s)
		if err != nil {
			enc.Encode(map[string]any{"error": err.Error()})
			return
		}
		var certs []loot.Certificate
		var bad []string
		for _, it := range items {
			// A certificate in the store is a PEM or a base64 DER under a key
			// or unknown kind; it is identified by its content, not by a label
			// somebody remembered to set.
			if !looksLikeCertificate(it.Secret) {
				continue
			}
			c, perr := loot.ParseCertificate(certBytes(it.Secret))
			if perr != nil {
				bad = append(bad, (it.User+": ")+perr.Error())
				continue
			}
			certs = append(certs, c)
		}
		honesty := loot.CertificateHonesty()
		if len(bad) > 0 {
			honesty = append(honesty, fmt.Sprintf(
				"%d item(s) looked like a certificate and did not parse; they are "+
					"reported rather than dropped: %s", len(bad), strings.Join(bad, "; ")))
		}
		if len(certs) == 0 {
			honesty = append(honesty, "No certificate is in the loot store. One can be "+
				"pasted in above — a PEM with its private key is what makes it usable, "+
				"and a certificate without the key proves nothing.")
		}
		enc.Encode(map[string]any{"certs": certs, "honesty": honesty})
	})

	mux.HandleFunc("/api/loot/auto", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(autoLootStatus())
	})
}

// lootItemsFromStore reads the findings and turns them into loot.
//
// A finding whose Value is empty is skipped rather than listed: the collectors
// also record things that are not secrets (a path, a hit count), and a loot
// list padded with those is a loot list nobody scrolls to the bottom of.
func lootItemsFromStore(s *store.Store) ([]loot.Item, []string, error) {
	fs, err := s.Findings(store.FindingFilter{})
	if err != nil {
		return nil, nil, err
	}
	var items []loot.Item
	var skippedNoValue, skippedNoProvenance int

	for _, f := range fs {
		if strings.TrimSpace(f.Value) == "" {
			skippedNoValue++
			continue
		}
		it := loot.Item{
			Kind: loot.Classify(f.Type+" "+f.Path+" "+f.Preview, f.Value),
			User: f.Preview,
			// Detail IS THE COLLECTOR'S NOTE, and it was being dropped.
			//
			// MEASURED: the Entra forge writes "FORGED here from a PRT + session
			// key (not captured from a session)" into Detail, and the Loot list
			// showed an empty note. Every collector's Detail went the same way
			// — including the automatic collector's PATTERN-MATCHED marker,
			// which is the one thing separating a tool's assertion from a
			// regex's guess. A note nobody reads is a note nobody wrote.
			Note:   f.Detail,
			Secret: f.Value,
			Source: loot.Provenance{
				Peer:      f.Peer,
				Collector: f.Collector,
				Host:      f.Source,
				When:      f.Timestamp,
				Path:      f.Path,
			},
		}
		// A cookie needs a name and a domain to be injectable. The collectors
		// record the name in Preview and the domain in Source or Path; where
		// neither looks like a domain the item stays a cookie and the export
		// will skip it, saying how many it skipped.
		if it.Kind == loot.KindCookie {
			it.Domain = cookieDomainOf(f)
			if it.User == "" {
				it.User = f.Type
			}
			// Path, Secure, HttpOnly and expiry travel in Detail; an attribute
			// with no record is listed in Unrecorded, never defaulted. The
			// note is the collector's, with the encoded segment taken out.
			loot.ApplyCookieAttrs(&it, f.Detail)
		}
		if err := it.Validate(); err != nil {
			skippedNoProvenance++
			continue
		}
		items = append(items, it)
	}

	var honesty []string
	// THE SECOND SENTENCE IS CONDITIONAL, and for the same reason the reveal's
	// own claim is: it was an unconditional promise about a record that can stop
	// existing. revealAuditClaim() checks the log rather than assuming it.
	honesty = append(honesty,
		"THE LIST NEVER CARRIES A SECRET. Each row shows a shape and a length; the "+
			"value is fetched by an explicit reveal. "+revealAuditClaim())
	honesty = append(honesty,
		"This is a VIEW over the engagement's finding store, not a second store. "+
			"Anything a collector persisted as a finding with a value appears here.")
	if skippedNoValue > 0 {
		why := "a path, a count or a note from a collector, listed in the findings view " +
			"instead"
		if !s.PersistFull() {
			// THE LIKELIEST REASON, and without this the operator sees findings
			// in one view and nothing in this one with no explanation.
			why = "and the store is NOT persisting cleartext (SetPersistFull is off), " +
				"which is the likeliest reason: a finding can be recorded without its " +
				"value, and then there is nothing here to show or reveal"
		}
		honesty = append(honesty, fmt.Sprintf(
			"%d finding(s) carried no value and are not loot — %s.", skippedNoValue, why))
	}
	if skippedNoProvenance > 0 {
		honesty = append(honesty, fmt.Sprintf(
			"%d finding(s) were REFUSED for having no collector. Loot that cannot be "+
				"attributed cannot go in a report and cannot be handed over for "+
				"revocation.", skippedNoProvenance))
	}
	return loot.Dedup(items), honesty, nil
}

// cookieDomainOf digs a domain out of a finding.
//
// It looks in the fields a collector would plausibly have used and returns ""
// when none of them holds something domain-shaped — rather than, say, taking
// the first field that is non-empty. A cookie exported against the wrong domain
// is not sent where the session needs it, and nothing says so.
func cookieDomainOf(f store.Finding) string {
	for _, cand := range []string{f.Source, f.Path, f.Detail} {
		c := strings.TrimSpace(cand)
		if c == "" {
			continue
		}
		// Strip a scheme and a path if a URL was recorded.
		if i := strings.Index(c, "://"); i >= 0 {
			c = c[i+3:]
		}
		if i := strings.IndexAny(c, "/?#"); i >= 0 {
			c = c[:i]
		}
		if i := strings.LastIndex(c, ":"); i > 0 && !strings.Contains(c[i:], ".") {
			c = c[:i] // strip a port
		}
		if strings.Contains(c, ".") && !strings.Contains(c, " ") {
			return c
		}
	}
	return ""
}

func handleLootList(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	s, ok := storeOr409(w)
	if !ok {
		return
	}
	items, honesty, err := lootItemsFromStore(s)
	if err != nil {
		json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
		return
	}

	// REDACTED, with the index so a reveal can name one.
	type row struct {
		Index int `json:"index"`
		loot.Redacted
	}
	rows := make([]row, 0, len(items))
	counts := map[string]int{}
	for i, it := range items {
		rows = append(rows, row{Index: i, Redacted: loot.Redact(it)})
		counts[string(it.Kind)]++
	}
	json.NewEncoder(w).Encode(map[string]any{
		"items":   rows,
		"counts":  counts,
		"honesty": honesty,
	})
}

// handleLootReveal returns ONE secret, and writes that it did.
//
// THE AUDIT ENTRY IS THE POINT. A console that can show any credential without
// leaving a trace is a console whose logs cannot answer "who had that
// password", which is the first question after an incident on the engagement's
// own side.
func handleLootReveal(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodPost {
		json.NewEncoder(w).Encode(map[string]any{"error": "POST only"})
		return
	}
	s, ok := storeOr409(w)
	if !ok {
		return
	}
	var req struct {
		Index int `json:"index"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		json.NewEncoder(w).Encode(map[string]any{"error": "invalid body: " + err.Error()})
		return
	}
	items, _, err := lootItemsFromStore(s)
	if err != nil {
		json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
		return
	}
	if req.Index < 0 || req.Index >= len(items) {
		// The index is positional over a deduplicated list, which can change
		// between refreshes. Saying so beats revealing the wrong secret.
		json.NewEncoder(w).Encode(map[string]any{
			"error": fmt.Sprintf("no item %d — the list holds %d. It may have changed "+
				"since you loaded it; refresh and try again.", req.Index, len(items))})
		return
	}
	it := items[req.Index]
	if auditLog != nil {
		who := it.User
		if who == "" {
			who = "(no principal)"
		}
		auditLog.Log(audit.EventCommandSent, it.Source.Peer,
			fmt.Sprintf("loot reveal: %s for %s from %s", it.Kind, who, it.Source.Collector),
			"loot")
	}
	json.NewEncoder(w).Encode(map[string]any{
		"kind": it.Kind, "user": it.User, "realm": it.Realm,
		"secret": it.Secret, "source": it.Source, "note": it.Note,
		"honesty": []string{
			revealAuditClaim() + " A console that " +
				"could show any credential without leaving a trace could not answer " +
				"\"who had that password\" afterwards.",
		},
	})
}

// handleLootCookies exports the cookie loot in the layout a Chrome importer
// consumes.
func handleLootCookies(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	s, ok := storeOr409(w)
	if !ok {
		return
	}
	items, _, err := lootItemsFromStore(s)
	if err != nil {
		json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
		return
	}
	// A domain filter, because an export of every cookie from every target at
	// once is pasted into one browser profile and mixes sessions that should
	// not see each other.
	domain := strings.TrimSpace(r.URL.Query().Get("domain"))
	if domain != "" {
		var kept []loot.Item
		for _, it := range items {
			if it.Kind == loot.KindCookie &&
				strings.Contains(strings.ToLower(it.Domain), strings.ToLower(domain)) {
				kept = append(kept, it)
			}
		}
		items = kept
	}

	ex, err := loot.ExportCookies(items, time.Now())
	if err != nil {
		json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
		return
	}
	if auditLog != nil {
		auditLog.Log(audit.EventCommandSent, "",
			fmt.Sprintf("loot cookie export: %d cookie(s)%s", ex.Count,
				map[bool]string{true: " for " + domain, false: ""}[domain != ""]),
			"loot")
	}
	json.NewEncoder(w).Encode(ex)
}

// handleLootAdd lets a tool that is not a collector put something in.
//
// WHY THIS EXISTS. The AD Breaker reads a LAPS password or a group-managed
// service account password out of a directory query. That is loot, and it has
// a clear provenance — but it arrives as part of an LDAP result rather than
// through a collector, and without this it would be visible once in a table and
// then gone.
func handleLootAdd(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodPost {
		json.NewEncoder(w).Encode(map[string]any{"error": "POST only"})
		return
	}
	// THE REQUEST IS VALIDATED BEFORE THE STORE IS CHECKED. Both are fixable by
	// the caller, but reporting "no active engagement" first and "no collector"
	// only after they open one costs two round trips to learn two things that
	// were both knowable at once. A client error outranks a server-state error
	// when the client error is in the body we already have.
	var req struct {
		Kind      string `json:"kind"`
		User      string `json:"user"`
		Realm     string `json:"realm"`
		Secret    string `json:"secret"`
		Peer      string `json:"peer"`
		Collector string `json:"collector"`
		Host      string `json:"host"`
		Path      string `json:"path"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		json.NewEncoder(w).Encode(map[string]any{"error": "invalid body: " + err.Error()})
		return
	}
	if req.Collector == "" {
		json.NewEncoder(w).Encode(map[string]any{
			"error": loot.ErrNoProvenance{What: "no collector named in the request"}.Error()})
		return
	}
	s, ok := storeOr409(w)
	if !ok {
		return
	}
	kind := loot.Kind(req.Kind)
	if kind == "" {
		kind = loot.Classify(req.User+" "+req.Path, req.Secret)
	}
	it := loot.Item{
		Kind: kind, User: req.User, Realm: req.Realm, Secret: req.Secret,
		Source: loot.Provenance{
			Peer: req.Peer, Collector: req.Collector, Host: req.Host, Path: req.Path,
		},
	}
	// A COOKIE'S DOMAIN IS ITS Host. The read path already derives it that way;
	// the add path did not, so every cookie submitted through here was refused
	// for "no domain" while the caller had supplied one under another name.
	// Found by using it.
	if kind == loot.KindCookie {
		it.Domain = cookieDomainOf(store.Finding{Source: req.Host, Path: req.Path})
		it.Path = req.Path
	}
	if err := it.Validate(); err != nil {
		json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
		return
	}
	// Stored as a Finding so there is ONE store. The kind is not persisted:
	// it is derived on read, so improving the classifier improves every item
	// already stored rather than only the new ones.
	// THE STORE REFUSES CLEARTEXT UNLESS THE GATE IS OPEN, and that is the right
	// default — a disk full of plaintext domain credentials is a liability that
	// outlives the engagement.
	//
	// WHAT WAS WRONG HERE: this handler reported "ok" while AddFinding silently
	// dropped the value, so the loot list never showed the item and a reveal
	// would have shown nothing. The caller was told the opposite of what
	// happened. Measured by adding five credentials and finding all five with an
	// empty value.
	if !s.PersistFull() {
		json.NewEncoder(w).Encode(map[string]any{
			"error": "the engagement store is NOT persisting cleartext (SetPersistFull " +
				"is off), so the value would be dropped and this item would appear in " +
				"the list with nothing behind it. Refused rather than reported as " +
				"stored. Open the gate if the engagement is meant to keep credential " +
				"material on disk.",
			"stored": false,
		})
		return
	}
	if err := s.AddFinding(store.Finding{
		Peer:      req.Peer,
		Collector: req.Collector,
		Type:      req.Kind,
		Path:      req.Path,
		Preview:   req.User,
		Value:     req.Secret,
		Source:    req.Host,
		Detail:    lootAddDetail(it, req.Realm),
	}); err != nil {
		json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
		return
	}
	if auditLog != nil {
		auditLog.Log(audit.EventCommandSent, req.Peer,
			fmt.Sprintf("loot add: %s for %s", kind, req.User), req.Collector)
	}
	json.NewEncoder(w).Encode(map[string]any{"ok": true, "kind": kind})
}

// lootAddDetail is the Detail of a hand-added item. This route takes no cookie
// attributes, so a cookie is filed with all four marked unrecorded rather than
// with the zero values a later read would otherwise take as recorded.
func lootAddDetail(it loot.Item, realm string) string {
	if it.Kind != loot.KindCookie {
		return realm
	}
	it.Unrecorded = append([]string(nil), loot.CookieAttrNames...)
	return loot.WithCookieAttrs(realm, it)
}

// looksLikeCertificate recognises a certificate by its CONTENT rather than by a
// label somebody remembered to set. A collector that stored a .pfx under the
// type "file" would otherwise never be offered for parsing.
func looksLikeCertificate(v string) bool {
	t := strings.TrimSpace(v)
	if strings.Contains(t, "-----BEGIN CERTIFICATE-----") {
		return true
	}
	// A base64 DER certificate starts with the SEQUENCE header 0x30 0x82,
	// which base64s to "MII". Short values are not certificates.
	return len(t) > 200 && strings.HasPrefix(t, "MII")
}

// certBytes hands ParseCertificate what it expects: PEM straight through, and
// base64 DER decoded.
func certBytes(v string) []byte {
	t := strings.TrimSpace(v)
	if strings.Contains(t, "-----BEGIN") {
		return []byte(t)
	}
	if der, err := base64.StdEncoding.DecodeString(stripWhitespace(t)); err == nil {
		return der
	}
	return []byte(t)
}

func stripWhitespace(s string) string {
	var b strings.Builder
	for _, c := range s {
		if c != ' ' && c != '\n' && c != '\r' && c != '\t' {
			b.WriteRune(c)
		}
	}
	return b.String()
}

// revealAuditClaim states what is true about this reveal's audit record rather
// than what is usually true.
//
// THE CLAIM USED TO BE UNCONDITIONAL. It read "This reveal is in the audit log"
// whatever the log was doing — and audit.Logger discarded its write errors, so a
// full disk or a read-only mount silenced the file while the console went on
// making the promise. A promise about a record is worth exactly as much as the
// record, so it is checked here.
func revealAuditClaim() string {
	if auditLog == nil {
		return "THIS REVEAL IS NOT IN ANY AUDIT LOG: the controller was started " +
			"without --audit, so nothing records who read which credential."
	}
	if err, lost := auditLog.WriteFailure(); err != nil {
		return fmt.Sprintf("THIS REVEAL IS NOT IN THE DURABLE AUDIT LOG. Writing to "+
			"it failed (%v) and %d entry/entries have been lost; what you see in the "+
			"audit view comes from memory and goes when the controller exits.",
			err, lost)
	}
	return "This reveal is in the audit log, with the item it was for."
}
