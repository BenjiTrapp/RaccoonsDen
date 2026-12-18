package main

// AD EXPLORER — the controller half of the directory tool.
//
// WHERE THE WORK HAPPENS. The implant talks LDAP, because it is the thing in the
// right network position and it already can (pkg/recon/ldap*.go: NTLM bind with
// pass-the-hash, 23 curated presets, --via tunnelling). The controller's job is
// to turn one query per click into something a human can browse:
//
//	GET  /api/ad/presets   the curated library — LOCAL, no peer, no packets
//	POST /api/ad/browse    one scoped query through a peer, cached
//	POST /api/ad/preset     a named preset through a peer, cached
//
// WHY A CACHE AND NOT A SNAPSHOT. A tree browser asks a question per click. A
// full-subtree snapshot of a real domain is tens of thousands of objects and one
// enormous LDAP search; expanding lazily and caching each level keeps both the
// query and the audit footprint proportional to what the operator actually
// looked at. Re-expanding a node costs nothing and sends nothing.
//
// CREDENTIALS. They arrive in the POST body, are put in the command, and are
// kept NOWHERE: not in the cache key, not in the cache, not in the response.
// The queue and the audit log both redact the credential token for `ldap`
// already (see cmdqueue.go, secretArgCommands), so a browse is visible to the
// operator as an action without writing the password down. The browser holds
// them for the session, which is the same trust model as typing the command.
//
// EVERY QUERY IS AN ACTION. A browse click is a real LDAP search against a
// domain controller, with the same directory-access IOCs as any recon
// (detection/sigma/ldap_recon.yml). So it goes in the command queue and the
// audit log like any other dispatched command — a tool that quietly generates
// directory traffic the operator cannot see afterwards would be worse than no
// tool.

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"internal/sync-mesh/pkg/adgraph"
	"internal/sync-mesh/pkg/audit"
	"internal/sync-mesh/pkg/recon"
)

// ---------------------------------------------------------------- requests

// adQuery is what the card posts for a browse or a preset run.
type adQuery struct {
	Peer string `json:"peer"`

	// Target and bind. Secret is a password, LM:NT/NT hash or "-env" — exactly
	// what the command takes, so there is one credential grammar and not two.
	Host   string `json:"host"`
	User   string `json:"user"`
	Secret string `json:"secret"`
	Domain string `json:"domain,omitempty"`
	Port   int    `json:"port,omitempty"`

	LDAPS      bool `json:"ldaps,omitempty"`
	StartTLS   bool `json:"starttls,omitempty"`
	Insecure   bool `json:"insecure,omitempty"`
	SimpleBind bool `json:"simple_bind,omitempty"`

	// Browse
	BaseDN string   `json:"base_dn,omitempty"`
	Scope  string   `json:"scope,omitempty"` // base | one | sub
	Filter string   `json:"filter,omitempty"`
	Attrs  []string `json:"attrs,omitempty"`
	Limit  int      `json:"limit,omitempty"`

	// Preset run (hunt tabs). Mutually exclusive with Filter.
	Preset string `json:"preset,omitempty"`
	Group  string `json:"group,omitempty"`

	Via     string `json:"via,omitempty"`
	Refresh bool   `json:"refresh,omitempty"`
}

// adEntry is one directory object, normalised for a renderer: the DN it is at,
// a display name and a class to pick an icon by, and the raw attributes.
type adEntry struct {
	DN    string              `json:"dn"`
	Name  string              `json:"name"`
	Class string              `json:"class"`
	Attrs map[string][]string `json:"attrs,omitempty"`
	// Facts are what the attributes MEAN: the userAccountControl bits spelled
	// out, the delegation targets quoted, a readable LAPS password called what
	// it is. Derived here rather than in the browser so the rules have tests
	// (pkg/adgraph) instead of living in a template.
	Facts []adgraph.Fact `json:"facts,omitempty"`
	// Binary carries base64 for the values that are not text — chiefly
	// nTSecurityDescriptor. It is a separate field all the way through for the
	// reason measured in pkg/recon: a descriptor carried as a JSON string loses
	// its control-flags byte to U+FFFD and still parses into plausible ACEs.
	Binary map[string][]string `json:"binary,omitempty"`
}

type adResponse struct {
	BaseDN  string    `json:"base_dn,omitempty"`
	Scope   string    `json:"scope,omitempty"`
	Filter  string    `json:"filter,omitempty"`
	Preset  string    `json:"preset,omitempty"`
	Count   int       `json:"count"`
	Entries []adEntry `json:"entries,omitempty"`

	// Truncated is the server's SizeLimit having been hit: the result is
	// PARTIAL. Passed straight through, because a tree that silently shows the
	// first 1000 of 5000 children is a tree that lies.
	Truncated bool `json:"truncated,omitempty"`

	// How the answer was obtained, so the operator can tell a fresh query from
	// a replay and so the saving is measurable rather than asserted.
	Cached   bool  `json:"cached"`
	CacheAge int64 `json:"cache_age_ms,omitempty"`
	TookMs   int64 `json:"took_ms"`

	Error   string   `json:"error,omitempty"`
	Honesty []string `json:"honesty,omitempty"`
}

// ---------------------------------------------------------------- cache

const (
	adCacheMax = 512              // bounded: a deep browse must not grow without end
	adCacheTTL = 10 * time.Minute // a directory changes; a browser must not pretend otherwise
)

type adCacheItem struct {
	resp adResponse
	at   time.Time
}

var (
	adCacheMu sync.Mutex
	adCache   = map[string]adCacheItem{}
)

// adCacheKey deliberately contains NO credential: two operators with different
// binds see different objects, but caching per credential would mean keeping
// the credential. The peer and the target identify the vantage point, which is
// what the cache is really keyed on.
func adCacheKey(q adQuery) string {
	return strings.Join([]string{
		q.Peer, q.Host, fmt.Sprint(q.Port), q.BaseDN, q.Scope, q.Filter,
		q.Preset, q.Group, strings.Join(q.Attrs, ","), fmt.Sprint(q.Limit),
	}, "|")
}

func adCacheGet(key string) (adResponse, time.Duration, bool) {
	adCacheMu.Lock()
	defer adCacheMu.Unlock()
	it, ok := adCache[key]
	if !ok {
		return adResponse{}, 0, false
	}
	age := time.Since(it.at)
	if age > adCacheTTL {
		delete(adCache, key)
		return adResponse{}, 0, false
	}
	return it.resp, age, true
}

func adCachePut(key string, resp adResponse) {
	adCacheMu.Lock()
	defer adCacheMu.Unlock()
	if len(adCache) >= adCacheMax {
		// Evict the oldest. Crude on purpose: the alternative is an LRU with its
		// own bookkeeping for a cache whose whole job is to make a second click
		// free.
		var oldestKey string
		var oldest time.Time
		for k, v := range adCache {
			if oldest.IsZero() || v.at.Before(oldest) {
				oldestKey, oldest = k, v.at
			}
		}
		delete(adCache, oldestKey)
	}
	adCache[key] = adCacheItem{resp: resp, at: time.Now()}
}

// adCacheDrop forgets everything for one target, which is what a refresh of a
// subtree means.
func adCacheDrop(peer, host string) int {
	adCacheMu.Lock()
	defer adCacheMu.Unlock()
	n := 0
	prefix := peer + "|" + host + "|"
	for k := range adCache {
		if strings.HasPrefix(k, prefix) {
			delete(adCache, k)
			n++
		}
	}
	return n
}

// ---------------------------------------------------------------- command

// adQuote wraps a value in double quotes when it needs them. The `ldap` command
// is quote-aware (splitArgs), which is what makes `OU=Domain Controllers` usable
// at all — see pkg/command/ldap_quoting_test.go.
func adQuote(v string) string {
	if v == "" {
		return v
	}
	if !strings.ContainsAny(v, " \t\"'") {
		return v
	}
	// A value containing a double quote cannot be expressed; refusing is the
	// caller's job (adBuildCommand), so this only has to handle the normal case.
	return `"` + v + `"`
}

// adBuildCommand renders the `ldap` invocation for a query.
func adBuildCommand(q adQuery) (string, error) {
	if q.Host == "" || q.User == "" || q.Secret == "" {
		return "", fmt.Errorf("host, user and secret are all required")
	}
	for _, v := range []string{q.Host, q.User, q.BaseDN, q.Filter, q.Preset, q.Group, q.Domain} {
		if strings.Contains(v, `"`) {
			return "", fmt.Errorf("the value %q contains a double quote, which the "+
				"command grammar cannot express; refused rather than silently "+
				"truncated at the quote", v)
		}
	}
	if q.Filter != "" && q.Preset != "" {
		return "", fmt.Errorf("give either a filter or a preset, not both — they answer " +
			"different questions and silently preferring one would hide the other")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "ldap %s %s %s", adQuote(q.Host), adQuote(q.User), q.Secret)
	if q.Domain != "" {
		fmt.Fprintf(&b, " --domain %s", adQuote(q.Domain))
	}
	if q.Port > 0 {
		fmt.Fprintf(&b, " --port %d", q.Port)
	}
	if q.LDAPS {
		b.WriteString(" --ldaps")
	}
	if q.StartTLS {
		b.WriteString(" --starttls")
	}
	if q.Insecure {
		b.WriteString(" --insecure")
	}
	if q.SimpleBind {
		b.WriteString(" --simple-bind")
	}
	if q.BaseDN != "" {
		fmt.Fprintf(&b, " --base-dn %s", adQuote(q.BaseDN))
	}
	switch {
	case q.Preset != "":
		fmt.Fprintf(&b, " --preset %s", adQuote(q.Preset))
		if q.Group != "" {
			fmt.Fprintf(&b, " --group %s", adQuote(q.Group))
		}
	default:
		filter := q.Filter
		if filter == "" {
			filter = "(objectClass=*)"
		}
		fmt.Fprintf(&b, " --query %s", adQuote(filter))
	}
	if q.Scope != "" {
		if _, err := recon.ValidateScope(recon.Scope(strings.ToLower(q.Scope))); err != nil {
			return "", err
		}
		fmt.Fprintf(&b, " --scope %s", strings.ToLower(q.Scope))
	}
	if len(q.Attrs) > 0 {
		fmt.Fprintf(&b, " --attrs %s", adQuote(strings.Join(q.Attrs, ",")))
	}
	if q.Limit > 0 {
		fmt.Fprintf(&b, " --limit %d", q.Limit)
	}
	if q.Via != "" {
		fmt.Fprintf(&b, " --via %s", adQuote(q.Via))
	}
	b.WriteString(" --format json")
	return b.String(), nil
}

// ---------------------------------------------------------------- normalise

// adClassOf picks the most specific objectClass, which is what an icon is for.
// AD returns the whole chain (top, person, organizationalPerson, user), and the
// last one is the specific one.
func adClassOf(attrs map[string][]string) string {
	for _, k := range []string{"objectClass", "objectclass", "objectCategory"} {
		if v, ok := attrs[k]; ok && len(v) > 0 {
			return v[len(v)-1]
		}
	}
	return ""
}

// adNameOf is the label to show. The RDN is used as the fallback rather than the
// whole DN: a tree showing full DNs at every level is unreadable.
func adNameOf(dn string, attrs map[string][]string) string {
	for _, k := range []string{"name", "cn", "ou", "sAMAccountName", "samaccountname", "dc"} {
		if v, ok := attrs[k]; ok && len(v) > 0 && v[0] != "" {
			return v[0]
		}
	}
	if i := strings.Index(dn, ","); i > 0 {
		rdn := dn[:i]
		if j := strings.Index(rdn, "="); j >= 0 {
			return rdn[j+1:]
		}
		return rdn
	}
	return dn
}

// adNormalise converts the command's JSON into the card's shape.
func adNormalise(raw []byte) (adResponse, error) {
	var qr struct {
		Filter    string `json:"filter"`
		BaseDN    string `json:"base_dn"`
		Scope     string `json:"scope"`
		Count     int    `json:"count"`
		Truncated bool   `json:"truncated"`
		Entries   []struct {
			DN         string
			Attributes map[string][]string
			// LDAPEntry.Binary, base64. The field name has no json tag on the
			// implant side either, so it arrives capitalised.
			Binary map[string][]string
		} `json:"entries"`
	}
	if err := json.Unmarshal(raw, &qr); err != nil {
		return adResponse{}, err
	}
	out := adResponse{
		BaseDN: qr.BaseDN, Scope: qr.Scope, Filter: qr.Filter,
		Count: qr.Count, Truncated: qr.Truncated,
	}
	for _, e := range qr.Entries {
		out.Entries = append(out.Entries, adEntry{
			DN:     e.DN,
			Name:   adNameOf(e.DN, e.Attributes),
			Class:  adClassOf(e.Attributes),
			Attrs:  e.Attributes,
			Facts:  adgraph.Facts(e.Attributes),
			Binary: e.Binary,
		})
	}
	// Count comes from the server's own tally; if the two disagree the entries
	// are what the operator can actually see, so say so rather than trusting a
	// number nothing backs up.
	if out.Count != len(out.Entries) {
		out.Honesty = append(out.Honesty, fmt.Sprintf(
			"the directory reported %d entries and %d arrived; the list below is what "+
				"came back", out.Count, len(out.Entries)))
		out.Count = len(out.Entries)
	}
	if out.Truncated {
		out.Honesty = append(out.Honesty,
			"the server's size limit was reached: this is a PARTIAL answer, not the "+
				"whole container. Narrow the filter or raise --limit.")
	}
	return out, nil
}

// ---------------------------------------------------------------- dispatch

// adRun sends one query to a peer and returns the normalised answer. It is the
// single place a credential is put on a command line.
func adRun(q adQuery, timeout time.Duration) adResponse {
	start := time.Now()
	if client == nil {
		return adResponse{Error: "no controller client — is a rascal running on this host?"}
	}
	if q.Peer == "" {
		return adResponse{Error: "no peer selected: the LDAP connection is made FROM a " +
			"peer, which is the whole point — the controller has no route to a domain " +
			"controller of its own"}
	}
	cmd, err := adBuildCommand(q)
	if err != nil {
		return adResponse{Error: err.Error()}
	}

	// Visible as an action, with the credential masked by the same redaction the
	// queue and the audit log already apply to `ldap`.
	redacted := redactCommandForQueue(cmd)
	cmdID, serr := client.Send("send", q.Peer, cmd)
	if serr != nil {
		return adResponse{Error: serr.Error()}
	}
	if cmdID == "" {
		return adResponse{Error: "not signed in or command rejected"}
	}
	commandQueue.register(cmdID, redacted, q.Peer, "ad-explorer")
	if auditLog != nil {
		auditLog.Log(audit.EventCommandSent, q.Peer, redacted, "ad-explorer")
	}

	out, werr := client.WaitAsync(cmdID, timeout)
	if werr != nil {
		return adResponse{Error: fmt.Sprintf("the query did not come back within %s: %v "+
			"(it may still complete — see the command queue)", timeout, werr)}
	}
	out = strings.TrimSpace(out)
	if strings.HasPrefix(out, "error:") || !strings.HasPrefix(out, "{") {
		return adResponse{Error: strings.TrimPrefix(out, "error: ")}
	}
	resp, nerr := adNormalise([]byte(out))
	if nerr != nil {
		return adResponse{Error: "the peer's answer did not decode as an LDAP result: " +
			nerr.Error()}
	}
	resp.Preset = q.Preset
	resp.TookMs = time.Since(start).Milliseconds()
	return resp
}

// adServe is the shared handler body for browse and preset.
func adServe(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	if r.Method != http.MethodPost {
		enc.Encode(adResponse{Error: "POST only: a credential must not travel in a URL, " +
			"where every proxy and access log in the path records it"})
		return
	}
	var q adQuery
	if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
		enc.Encode(adResponse{Error: "invalid request body: " + err.Error()})
		return
	}
	key := adCacheKey(q)
	if q.Refresh {
		adCacheDrop(q.Peer, q.Host)
	} else if resp, age, ok := adCacheGet(key); ok {
		resp.Cached = true
		resp.CacheAge = age.Milliseconds()
		resp.TookMs = 0
		enc.Encode(resp)
		return
	}
	resp := adRun(q, 60*time.Second)
	if resp.Error == "" {
		adCachePut(key, resp)
	}
	enc.Encode(resp)
}

// registerADHandlers wires the directory tool's API.
func registerADHandlers(mux *http.ServeMux) {
	// The preset library, rendered locally. No peer, no credential, no packets:
	// the card needs it to draw its hunt tabs before anything is connected.
	mux.HandleFunc("/api/ad/presets", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		type presetInfo struct {
			Name   string   `json:"name"`
			Desc   string   `json:"desc"`
			Filter string   `json:"filter"`
			Attrs  []string `json:"attrs,omitempty"`
		}
		names := recon.PresetNames()
		sort.Strings(names)
		out := make([]presetInfo, 0, len(names))
		for _, n := range names {
			p := recon.LDAPPresets[n]
			out = append(out, presetInfo{Name: p.Name, Desc: p.Desc, Filter: p.Filter, Attrs: p.Attrs})
		}
		json.NewEncoder(w).Encode(map[string]any{"presets": out})
	})

	// THE BREAKER. The map says a segment is dark; this MEASURES whether a
	// chosen peer can see into it, because dark only ever meant "no peer's own
	// address is in it" and a peer one hop away may route there perfectly well.
	//
	// The measurement is a scan, which is the loud opposite of the quiet LDAP
	// read that produced the map — so the plan is bounded (pkg/adgraph.PlanProbe
	// refuses anything larger than a /22 and more than eight ports) and the
	// response carries the cost for the UI to state before the operator clicks.
	mux.HandleFunc("/api/ad/probe", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		if r.Method != http.MethodPost {
			enc.Encode(map[string]any{"error": "POST only"})
			return
		}
		var req struct {
			Peer  string `json:"peer"`
			CIDR  string `json:"cidr"`
			Ports string `json:"ports"`
			Plan  bool   `json:"plan_only"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			enc.Encode(map[string]any{"error": "invalid request body: " + err.Error()})
			return
		}
		plan := adgraph.PlanProbe(req.CIDR, req.Ports)
		if plan.Error != "" || req.Plan {
			enc.Encode(map[string]any{"plan": plan, "error": plan.Error})
			return
		}
		if req.Peer == "" {
			enc.Encode(map[string]any{"plan": plan,
				"error": "no peer chosen: the probe is run FROM a peer, and which peer " +
					"it is changes the answer completely"})
			return
		}
		if client == nil {
			enc.Encode(map[string]any{"plan": plan, "error": "no controller client"})
			return
		}
		start := time.Now()
		cmdID, serr := client.Send("send", req.Peer, plan.Command)
		if serr != nil || cmdID == "" {
			enc.Encode(map[string]any{"plan": plan, "error": "could not dispatch the probe"})
			return
		}
		commandQueue.register(cmdID, plan.Command, req.Peer, "ad-explorer")
		if auditLog != nil {
			auditLog.Log(audit.EventCommandSent, req.Peer, plan.Command, "ad-explorer")
		}
		out, werr := client.WaitAsync(cmdID, 180*time.Second)
		if werr != nil {
			enc.Encode(map[string]any{"plan": plan,
				"error": "the probe did not come back within 3 minutes: " + werr.Error() +
					" (it may still complete — see the command queue)"})
			return
		}

		// The scan's own JSON, passed through. A host list is evidence; a
		// summary alone would be a claim.
		var hosts []struct {
			IP        string `json:"ip"`
			Alive     bool   `json:"alive"`
			OpenPorts []int  `json:"open_ports"`
			Latency   int64  `json:"latency_ms"`
		}
		trimmed := strings.TrimSpace(out)
		if jerr := json.Unmarshal([]byte(trimmed), &hosts); jerr != nil {
			enc.Encode(map[string]any{"plan": plan, "raw": trimmed,
				"error": "the peer's answer did not decode as a scan result"})
			return
		}
		alive := 0
		for _, h := range hosts {
			if h.Alive || len(h.OpenPorts) > 0 {
				alive++
			}
		}
		honesty := []string{
			"This is what THIS peer saw in that range with those ports. Nothing found " +
				"means nothing answered here — not that the segment is empty.",
		}
		if alive > 0 {
			honesty = append(honesty, "The segment is reachable from this peer, which is a "+
				"measurement and not an inference. `socks start <peer>` puts a circuit "+
				"through it.")
		}
		enc.Encode(map[string]any{
			"plan": plan, "hosts": hosts, "alive": alive,
			"reachable": alive > 0, "took_ms": time.Since(start).Milliseconds(),
			"pivot": adgraph.PivotCommand(req.Peer), "honesty": honesty,
		})
	})

	// THE ACL HALF OF A DIRECTORY. The dangerous rights in Active Directory are
	// not attributes — they are ACEs inside nTSecurityDescriptor, a binary blob
	// that a filter-and-attribute browser cannot show at all. This runs one of
	// the acl-* presets, parses every descriptor that came back, and reports who
	// may do what to which object.
	//
	// It is the capability ADeleg exists for, done from the vantage point this
	// tool already has: no second credential, no .exe on the target, and the
	// analysis is a pure function over bytes (pkg/adgraph) so it can be tested
	// rather than demonstrated.
	mux.HandleFunc("/api/ad/acl", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		if r.Method != http.MethodPost {
			enc.Encode(map[string]any{"error": "POST only: a credential must not travel in a URL"})
			return
		}
		var q adQuery
		if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
			enc.Encode(map[string]any{"error": "invalid request body: " + err.Error()})
			return
		}
		// THE PRESET IS THE DEFAULT, NOT THE ONLY SOURCE — the same decision as
		// the segment map. The acl-* presets select the objects worth reading a
		// descriptor from in a real domain; an operator who wants a different
		// set names a filter, and the answer SAYS which source it used so a
		// preset result and a hand-written one cannot be mistaken for each
		// other.
		source := "preset " + q.Preset
		if q.Filter != "" {
			source = "filter " + q.Filter
			if q.BaseDN != "" {
				source += " under " + q.BaseDN
			}
			q.Preset = ""
			if len(q.Attrs) == 0 {
				// A hand-written filter still has to ask for the descriptor, or
				// the analysis finds nothing and that reads as "no dangerous
				// delegations".
				q.Attrs = []string{"cn", "distinguishedName", "nTSecurityDescriptor"}
			}
		} else if q.Preset == "" {
			q.Preset = "acl-admins"
			source = "preset acl-admins"
		}
		if q.Limit == 0 {
			q.Limit = 200
		}

		key := adCacheKey(q)
		var res adResponse
		if q.Refresh {
			adCacheDrop(q.Peer, q.Host)
		} else if cached, age, ok := adCacheGet(key); ok {
			cached.Cached = true
			cached.CacheAge = age.Milliseconds()
			res = cached
		}
		if res.Count == 0 && !res.Cached {
			res = adRun(q, 120*time.Second)
			if res.Error == "" {
				adCachePut(key, res)
			}
		}
		if res.Error != "" {
			enc.Encode(map[string]any{"error": res.Error})
			return
		}

		var (
			finds    []adgraph.Delegation
			escs     []adgraph.ESC
			parsed   int
			noSD     int
			parseErr []string
		)
		for _, e := range res.Entries {
			var b64 string
			for k, v := range e.Binary {
				if strings.EqualFold(k, "nTSecurityDescriptor") && len(v) > 0 {
					b64 = v[0]
				}
			}
			if b64 == "" {
				// COUNTED, NOT IGNORED. An object whose descriptor this bind
				// could not read produces no findings, and that is
				// indistinguishable from an object with no dangerous rights
				// unless the number is stated.
				noSD++
				continue
			}
			sd, err := adgraph.ParseSecurityDescriptorB64(b64)
			if err != nil {
				parseErr = append(parseErr, e.DN+": "+err.Error())
				continue
			}
			parsed++
			name := e.DN
			if e.Name != "" {
				name = e.Name
			}
			// AD CS OBJECTS GET CLASSIFIED, not just ACL-analysed.
			//
			// A certificate template's ESC classification needs both halves at
			// once: the flags say what the template allows, the descriptor says
			// who may enroll. Reporting only the ACL findings would say "Domain
			// Users may enroll" without saying that enrolling yields a
			// certificate for a domain admin.
			//
			// ESC4 is reached through AnalyseDACL inside ClassifyTemplate, so
			// the plain ACL pass is skipped for these objects to avoid
			// reporting the same ACE twice under two names.
			// DECIDED BY THE ATTRIBUTES THAT CAME BACK, not by objectClass.
			//
			// objectClass was the obvious choice and it was wrong: the acl-*
			// presets do not REQUEST it, so adClassOf would have returned ""
			// and the classification would never have fired — a successful
			// query producing no ESC findings, which reads as "no vulnerable
			// templates". The same failure as the missing userAccountControl.
			//
			// A template is self-evidencing: it carries msPKI-Certificate-
			// Name-Flag or msPKI-Enrollment-Flag. A CA carries
			// certificateTemplates. Those are the attributes the analysis
			// itself needs, so they cannot be absent while it still runs.
			switch {
			case adHasAttr(e.Attrs, "msPKI-Certificate-Name-Flag") ||
				adHasAttr(e.Attrs, "msPKI-Enrollment-Flag"):
				escs = append(escs, adgraph.ClassifyTemplate(name, e.Attrs, sd)...)
				continue
			case adHasAttr(e.Attrs, "certificateTemplates"):
				escs = append(escs, adgraph.ClassifyCA(name, e.Attrs, sd)...)
				continue
			}
			for _, d := range adgraph.AnalyseDACL(name, sd) {
				d.DN = e.DN
				finds = append(finds, d)
			}
		}

		// RESOLVE THE TRUSTEES. An ACE names its trustee by SID, and a SID is
		// not a finding: "ForceChangePassword held by
		// S-1-5-21-1751337665-…-1114" tells an operator nothing they can act
		// on. ONE extra query covers every unresolved SID at once — a dozen
		// round trips through whatever tunnel the implant is behind would be
		// slow and a dozen more lines in the directory's own audit log.
		//
		// A SID that does not resolve stays a SID. It is not guessed at and it
		// is not hidden: an ACE naming a trustee from another domain, or a
		// deleted account, is itself worth seeing.
		var unresolved []string
		for _, f := range finds {
			if f.Name == "" {
				unresolved = append(unresolved, f.Trustee)
			}
		}
		// THE ESC FINDINGS CARRY THEIR TRUSTEE INSIDE A SENTENCE, not in a
		// field: "S-1-5-21-…-1001 can WRITE the certification authority object".
		// Measured against GOAD's CA, that is what an operator was shown — a
		// SID and a verb, which is not actionable.
		//
		// They are collected from the text and substituted back into it. A
		// Trustee field on ESC would be tidier and is not worth restructuring
		// the sentences for: the SID appears verbatim, so the substitution is
		// exact rather than a guess.
		sidRe := regexp.MustCompile(`S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+`)
		for _, e := range escs {
			unresolved = append(unresolved, sidRe.FindAllString(e.Why, -1)...)
			for _, en := range e.Enrollees {
				if strings.HasPrefix(en, "S-1-") {
					unresolved = append(unresolved, en)
				}
			}
		}
		resolvedN := 0
		if len(unresolved) > 0 {
			if names := adResolveSIDs(q, unresolved); len(names) > 0 {
				for i := range finds {
					if finds[i].Name == "" {
						if n, ok := names[finds[i].Trustee]; ok {
							finds[i].Name = n
							resolvedN++
						}
					}
				}
				for i := range escs {
					for sid, name := range names {
						if strings.Contains(escs[i].Why, sid) {
							// The SID is kept in parentheses: the name is what
							// an operator acts on, the SID is what they can
							// check it against.
							escs[i].Why = strings.ReplaceAll(escs[i].Why, sid,
								name+" ("+sid+")")
							resolvedN++
						}
					}
					for j, en := range escs[i].Enrollees {
						if n, ok := names[en]; ok {
							escs[i].Enrollees[j] = n
							resolvedN++
						}
					}
				}
			}
		}

		honesty := append([]string{}, adgraph.ACLHonesty()...)
		honesty = append(honesty, res.Honesty...)
		if noSD > 0 {
			honesty = append(honesty, fmt.Sprintf(
				"%d of %d object(s) came back WITHOUT a security descriptor. Reading "+
					"nTSecurityDescriptor requires READ_CONTROL on the object; where "+
					"this bind does not have it the attribute is simply absent, and an "+
					"object with no findings for that reason looks exactly like one "+
					"with no dangerous rights.", noSD, res.Count))
		}
		if len(parseErr) > 0 {
			honesty = append(honesty, fmt.Sprintf(
				"%d descriptor(s) did not parse and are reported rather than dropped: %s",
				len(parseErr), strings.Join(parseErr, "; ")))
		}
		if parsed > 0 && len(finds) == 0 {
			honesty = append(honesty, fmt.Sprintf(
				"%d descriptor(s) parsed and NONE carried a dangerous delegation. That "+
					"is a result, not a failure — and it is only as good as the preset "+
					"that chose the objects.", parsed))
		}

		stillRaw := 0
		for _, f := range finds {
			if f.Name == "" {
				stillRaw++
			}
		}
		if stillRaw > 0 {
			honesty = append(honesty, fmt.Sprintf(
				"%d finding(s) still name their trustee by SID. The lookup asks this "+
					"domain only, so a trustee from a trusted domain, a deleted "+
					"account, or one this bind cannot read comes back unresolved — it "+
					"is left as a SID rather than guessed at.", stillRaw))
		}

		crit := 0
		for _, f := range finds {
			if f.Severity == "critical" {
				crit++
			}
		}
		for _, e := range escs {
			if e.Severity == "critical" {
				crit++
			}
		}
		if len(escs) > 0 {
			honesty = append(honesty, adgraph.ADCSHonesty()...)
		}
		honesty = append(honesty, "object source: "+source)
		enc.Encode(map[string]any{
			"source":        source,
			"objects":       res.Count,
			"parsed":        parsed,
			"no_descriptor": noSD,
			"findings":      finds,
			"esc":           escs,
			"resolved":      resolvedN,
			"critical":      crit,
			"cached":        res.Cached,
			"took_ms":       res.TookMs,
			"truncated":     res.Truncated,
			"honesty":       honesty,
		})
	})

	// DISCOVER. The one query that needs no credential at all: Active Directory
	// serves its RootDSE to an unauthenticated bind, and that single read names
	// the domain, its DN, the DC's own hostname and which SASL mechanisms are on
	// offer — everything the target form otherwise asks the operator to know
	// from memory.
	//
	// It is still registered in the queue and the audit log. "No credential"
	// does not mean "no footprint": a bind and a base-scope search land in the
	// directory's own log either way, and a tool that hid the quiet queries
	// would be lying about the loud ones too.
	mux.HandleFunc("/api/ad/rootdse", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		if r.Method != http.MethodPost {
			enc.Encode(map[string]any{"error": "POST only"})
			return
		}
		var q adQuery
		if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
			enc.Encode(map[string]any{"error": "invalid request body: " + err.Error()})
			return
		}
		if q.Peer == "" || q.Host == "" {
			enc.Encode(map[string]any{"error": "a peer and a DC host are needed; " +
				"nothing else is — this query uses no credential"})
			return
		}
		if client == nil {
			enc.Encode(map[string]any{"error": "no controller client"})
			return
		}

		cmd := "ldap " + q.Host + " --rootdse"
		if q.LDAPS {
			cmd += " --ldaps"
		}
		if q.StartTLS {
			cmd += " --starttls"
		}
		if q.Insecure {
			cmd += " --insecure"
		}
		if q.Port > 0 {
			cmd += " --port " + strconv.Itoa(q.Port)
		}

		start := time.Now()
		cmdID, serr := client.Send("send", q.Peer, cmd)
		if serr != nil || cmdID == "" {
			enc.Encode(map[string]any{"error": "could not dispatch the query"})
			return
		}
		commandQueue.register(cmdID, cmd, q.Peer, "ad-explorer")
		if auditLog != nil {
			auditLog.Log(audit.EventCommandSent, q.Peer, cmd, "ad-explorer")
		}
		out, werr := client.WaitAsync(cmdID, 90*time.Second)
		if werr != nil {
			enc.Encode(map[string]any{"error": "the peer did not answer within 90s: " +
				werr.Error()})
			return
		}
		trimmed := strings.TrimSpace(out)
		var res map[string]any
		if jerr := json.Unmarshal([]byte(trimmed), &res); jerr != nil {
			// The command's own error text is far more useful than "did not
			// decode": it says whether the host refused, whether TLS failed, or
			// whether the server refuses anonymous reads.
			enc.Encode(map[string]any{"error": trimmed, "took_ms": time.Since(start).Milliseconds()})
			return
		}
		res["took_ms"] = time.Since(start).Milliseconds()
		res["honesty"] = []string{
			"This used NO credential: an unauthenticated bind and one base-scope read " +
				"of the RootDSE. It is the quietest query this tool makes — and it is " +
				"still a bind and a search in the directory's own log.",
			"What it reports is what the SERVER says about itself. A DC behind a load " +
				"balancer or a tunnel may name a host you did not dial.",
		}
		enc.Encode(res)
	})

	// TRUSTS AND POSTURE. Four presets in one answer, because the questions
	// belong together and the objects do not: the domain object, the
	// Configuration partition's dSHeuristics, the krbtgt account and the
	// trustedDomain objects live in four places and no single filter reaches
	// them.
	//
	// EACH IS FETCHED SEPARATELY AND EACH MAY FAIL SEPARATELY. A check whose
	// object did not come back is reported as UNKNOWN rather than passing —
	// ms-DS-MachineAccountQuota defaults to 10, so silence there would invert
	// the most load-bearing default in Active Directory.
	mux.HandleFunc("/api/ad/posture", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		if r.Method != http.MethodPost {
			enc.Encode(map[string]any{"error": "POST only"})
			return
		}
		var q adQuery
		if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
			enc.Encode(map[string]any{"error": "invalid request body: " + err.Error()})
			return
		}

		start := time.Now()
		var errs []string
		one := func(preset string) map[string][]string {
			sub := q
			sub.Preset = preset
			sub.Filter = ""
			sub.Attrs = nil
			sub.Limit = 10
			res := adRun(sub, 90*time.Second)
			if res.Error != "" {
				errs = append(errs, preset+": "+res.Error)
				return nil
			}
			if len(res.Entries) == 0 {
				errs = append(errs, preset+": the query succeeded and returned no object")
				return nil
			}
			return res.Entries[0].Attrs
		}

		in := adgraph.PostureInput{
			Domain:     one("domain-policy"),
			Heuristics: one("ldap-heuristics"),
			Krbtgt:     one("krbtgt"),
		}
		checks := adgraph.DomainPosture(in)

		// The trusts are a list rather than one object.
		var trusts []adgraph.Trust
		tq := q
		tq.Preset = "trusts"
		tq.Filter = ""
		tq.Attrs = nil
		tq.Limit = 100
		tres := adRun(tq, 90*time.Second)
		if tres.Error != "" {
			errs = append(errs, "trusts: "+tres.Error)
		} else {
			for _, e := range tres.Entries {
				tr := adgraph.AnalyseTrust(e.Attrs)
				if tr.DN == "" {
					tr.DN = e.DN
				}
				if tr.Partner == "" {
					tr.Partner = e.Name
				}
				trusts = append(trusts, tr)
			}
		}

		honesty := append([]string{}, adgraph.PostureHonesty()...)
		if len(trusts) > 0 {
			honesty = append(honesty, adgraph.TrustHonesty()...)
		}
		if len(errs) > 0 {
			honesty = append(honesty, "SOME OBJECTS WERE NOT READ, and the checks that "+
				"needed them are marked unknown rather than passed: "+
				strings.Join(errs, "; "))
		}
		if len(trusts) == 0 && tres.Error == "" {
			honesty = append(honesty, "No trustedDomain object exists in this domain. "+
				"That is an answer: this domain trusts nothing and nothing trusts it — "+
				"within its own forest, intra-forest trusts have objects too.")
		}

		high := 0
		for _, c := range checks {
			if c.Severity == "high" {
				high++
			}
		}
		for _, tr := range trusts {
			for _, f := range tr.Findings {
				if f.Severity == "high" {
					high++
				}
			}
		}
		enc.Encode(map[string]any{
			"checks":  checks,
			"trusts":  trusts,
			"high":    high,
			"took_ms": time.Since(start).Milliseconds(),
			"honesty": honesty,
		})
	})

	mux.HandleFunc("/api/ad/browse", adServe)
	mux.HandleFunc("/api/ad/preset", adServe)

	// THE SEGMENTATION MAP. Two sources, neither of which is this console's own
	// knowledge: the subnets Active Directory DECLARES (Sites and Services, via
	// the `subnets` preset, asked of a peer) and the addresses the MESH reports
	// for its own peers. Where they overlap is a segment with a foothold in it;
	// where they do not is either a segment nobody can see from here, or a
	// place the directory does not describe. Both directions are findings and
	// both are shown.
	mux.HandleFunc("/api/ad/segments", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		if r.Method != http.MethodPost {
			enc.Encode(map[string]any{"error": "POST only: a credential must not travel in a URL"})
			return
		}
		var q adQuery
		if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
			enc.Encode(map[string]any{"error": "invalid request body: " + err.Error()})
			return
		}
		// THE PRESET IS THE DEFAULT, NOT THE ONLY SOURCE. `subnets` reads the
		// subnet objects out of AD's Configuration partition, which is where a
		// domain keeps them. An operator whose segments are described somewhere
		// else can name a filter and a base instead, and the answer SAYS which
		// source it used rather than letting the two look alike.
		source := "preset subnets"
		if q.Filter != "" {
			source = "filter " + q.Filter
			if q.BaseDN != "" {
				source += " under " + q.BaseDN
			}
			q.Preset = ""
		} else {
			q.Preset = "subnets"
		}
		if q.Limit == 0 {
			q.Limit = 2000
		}
		key := adCacheKey(q)
		var sub adResponse
		if q.Refresh {
			adCacheDrop(q.Peer, q.Host)
		} else if cached, age, ok := adCacheGet(key); ok {
			cached.Cached = true
			cached.CacheAge = age.Milliseconds()
			sub = cached
		}
		if sub.Count == 0 && !sub.Cached {
			sub = adRun(q, 60*time.Second)
			if sub.Error == "" {
				adCachePut(key, sub)
			}
		}
		if sub.Error != "" {
			enc.Encode(map[string]any{"error": sub.Error})
			return
		}

		subnets := adSubnetsFrom(sub.Entries)
		peers, perr := adMeshPeers()
		m := adgraph.MapSegments(subnets, peers)
		if perr != "" {
			m.Honesty = append(m.Honesty, "the mesh's own peer list could not be read ("+
				perr+"), so every segment below is shown without a vantage point — "+
				"dark here means UNKNOWN, not empty")
		}
		m.Honesty = append(m.Honesty, sub.Honesty...)
		m.Honesty = append(m.Honesty, "subnet source: "+source)
		enc.Encode(map[string]any{
			"map":     m,
			"graph":   adgraph.BuildGraph(m),
			"source":  source,
			"cached":  sub.Cached,
			"took_ms": sub.TookMs,
		})
	})
}

// adSubnetsFrom reads the `subnets` preset's entries into subnet declarations.
//
// The CIDR is the subnet object's own cn — that is how Sites and Services
// stores it ("10.1.10.0/24"), and the RDN is used as the fallback so a bind
// that cannot read cn still produces a usable row.
func adSubnetsFrom(entries []adEntry) []adgraph.Subnet {
	out := make([]adgraph.Subnet, 0, len(entries))
	pick := func(a map[string][]string, names ...string) string {
		for _, n := range names {
			for k, v := range a {
				if strings.EqualFold(k, n) && len(v) > 0 {
					return v[0]
				}
			}
		}
		return ""
	}
	for _, e := range entries {
		cidr := pick(e.Attrs, "cn", "name")
		if cidr == "" {
			cidr = e.Name
		}
		// siteObject is AD's own attribute; `site` is accepted too so a
		// directory that models sites differently is not silently flattened
		// into one anonymous group.
		site := pick(e.Attrs, "siteObject", "site")
		// siteObject is a DN; the site's name is its first RDN value, which is
		// what an operator recognises.
		if i := strings.Index(site, ","); i > 0 {
			site = site[:i]
		}
		if j := strings.Index(site, "="); j >= 0 {
			site = site[j+1:]
		}
		out = append(out, adgraph.Subnet{
			CIDR: cidr,
			Site: site,
			// `location` is AD's attribute; `l` is the standard LDAP one for
			// locality and means the same thing. Reading only the first would
			// drop the label on any directory that is not AD.
			Location: pick(e.Attrs, "location", "l"),
			Desc:     pick(e.Attrs, "description"),
		})
	}
	return out
}

// adMeshPeers asks the local rascal for the mesh's own view of itself. The
// error is returned as a STRING rather than swallowed, because a segment map
// drawn without any vantage point means something different from one drawn with
// them — and the difference has to reach the operator.
func adMeshPeers() ([]adgraph.Peer, string) {
	if client == nil {
		return nil, "no controller client"
	}
	raw, err := client.Send("topology")
	if err != nil {
		return nil, err.Error()
	}
	var topo struct {
		Nodes []struct {
			ID string `json:"id"`
			IP string `json:"ip"`
		} `json:"nodes"`
	}
	if jerr := json.Unmarshal([]byte(raw), &topo); jerr != nil {
		return nil, "the topology did not decode: " + jerr.Error()
	}
	out := make([]adgraph.Peer, 0, len(topo.Nodes))
	for _, n := range topo.Nodes {
		out = append(out, adgraph.Peer{ID: n.ID, IP: n.IP})
	}
	return out, ""
}

// adResolveSIDs turns trustee SIDs into account names with ONE directory query.
//
// It deliberately reuses the same vantage point and the same credential as the
// query that produced the findings: a second bind would be a second
// authentication event in the domain's logs for no gain. The result is a map;
// a SID that is absent from it stays a SID at the call site.
func adResolveSIDs(base adQuery, sids []string) map[string]string {
	filter, used, err := adgraph.SIDFilter(sids)
	if err != nil || len(used) == 0 {
		return nil
	}
	q := base
	q.Preset = ""
	q.Filter = filter
	q.Scope = "sub"
	q.Attrs = []string{"objectSid", "sAMAccountName", "cn"}
	q.Limit = len(used) + 5
	q.Refresh = true // the names are wanted for THIS answer, not a cached one

	res := adRun(q, 90*time.Second)
	if res.Error != "" {
		return nil
	}
	out := make(map[string]string, len(res.Entries))
	for _, e := range res.Entries {
		var sid string
		for k, v := range e.Binary {
			if strings.EqualFold(k, "objectSid") && len(v) > 0 {
				if raw, derr := base64.StdEncoding.DecodeString(v[0]); derr == nil {
					if s, _, perr := adgraph.ParseSID(raw); perr == nil {
						sid = s
					}
				}
			}
		}
		if sid == "" {
			continue
		}
		name := ""
		for _, want := range []string{"sAMAccountName", "cn"} {
			for k, v := range e.Attrs {
				if strings.EqualFold(k, want) && len(v) > 0 && name == "" {
					name = v[0]
				}
			}
		}
		if name == "" {
			name = e.Name
		}
		if name != "" {
			out[sid] = name
		}
	}
	return out
}

// adHasAttr reports whether an entry carries an attribute, case-insensitively.
// LDAP servers are free to echo an attribute name in whatever case they like,
// and Active Directory does not use the case the schema does.
func adHasAttr(attrs map[string][]string, name string) bool {
	for k, v := range attrs {
		if strings.EqualFold(k, name) && len(v) > 0 {
			return true
		}
	}
	return false
}
