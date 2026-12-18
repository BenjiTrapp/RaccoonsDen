package recon

// Free-query LDAP mode for the `ldap` command: run an arbitrary filter (or a
// named preset) and render the raw entries as JSON, an aligned table, or CSV.
//
// This complements EnumDomain (which runs the fixed offensive selectors). Here
// the operator supplies the filter/attrs, so correctness of the query is theirs
// — the presets in ldap_presets.go are the curated, honestly-described set. All
// searches are read-only and generate the same directory-access IOCs as any
// LDAP recon (see detection/sigma/ldap_recon.yml).

import (
	"context"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/go-ldap/ldap/v3"
)

// Scope names the LDAP search scope, in the spelling the protocol uses.
//
// WHY IT IS A PARAMETER AT ALL. SearchRaw used to hardcode whole-subtree, which
// is right for a hunting query ("every account with an SPN") and wrong for
// BROWSING a directory: an ADExplorer-style tree expands ONE LEVEL at a time,
// and a subtree search at every node pulls the whole domain for each click.
//
// An unrecognised scope is REFUSED rather than quietly treated as subtree. The
// difference between one level and a subtree is the difference between twelve
// objects and twelve thousand, and a typo must not decide that silently.
type Scope string

const (
	ScopeBase    Scope = "base" // the named object only
	ScopeOne     Scope = "one"  // its immediate children — what a tree browser needs
	ScopeSubtree Scope = "sub"  // the whole subtree (the historical behaviour)
)

// ldapScope maps the name onto go-ldap's constant.
func (s Scope) ldapScope() (int, error) {
	switch s {
	case "", ScopeSubtree, "subtree", "wholesubtree":
		return ldap.ScopeWholeSubtree, nil
	case ScopeOne, "onelevel", "single", "singlelevel":
		return ldap.ScopeSingleLevel, nil
	case ScopeBase, "baseobject", "self":
		return ldap.ScopeBaseObject, nil
	}
	return 0, fmt.Errorf("unknown LDAP scope %q (want base, one or sub)", string(s))
}

// ValidateScope reports whether a scope name is one this package understands,
// so a command can refuse a typo BEFORE it opens a connection to a domain
// controller — the refusal costs no packets and no audit-log entry.
func ValidateScope(s Scope) (Scope, error) {
	if _, err := s.ldapScope(); err != nil {
		return s, err
	}
	return s, nil
}

// QueryResult is the outcome of a free-query / preset search.
type QueryResult struct {
	Filter string `json:"filter"`
	BaseDN string `json:"base_dn"`
	// Scope is reported back, because the same filter over one level and over a
	// whole subtree are different questions and a result that does not say
	// which it answered cannot be read.
	Scope     Scope       `json:"scope,omitempty"`
	Attrs     []string    `json:"attrs,omitempty"`
	Count     int         `json:"count"`
	Truncated bool        `json:"truncated,omitempty"` // server SizeLimit hit; entries are partial
	Limit     int         `json:"limit,omitempty"`
	Entries   []LDAPEntry `json:"entries"`
}

// SearchRaw runs a single LDAP search. When limit>0 the server-side SizeLimit is
// set; go-ldap returns the partial result set together with
// LDAPResultSizeLimitExceeded, which we recover and surface via Truncated so the
// caller (and operator) knows the output was cut short rather than complete.
// When limit<=0 the search transparently pages (1000/page) for a full result.
func SearchRaw(ctx context.Context, conn *ldap.Conn, baseDN, filter string, attrs []string, limit int) (QueryResult, error) {
	return SearchScoped(ctx, conn, baseDN, filter, attrs, limit, ScopeSubtree)
}

// SearchScoped is SearchRaw with an explicit scope. See Scope: one level is what
// a directory BROWSER needs, a subtree is what a hunting query needs, and the
// two differ by orders of magnitude in what they return.
func SearchScoped(ctx context.Context, conn *ldap.Conn, baseDN, filter string, attrs []string, limit int, scope Scope) (QueryResult, error) {
	out := QueryResult{Filter: filter, BaseDN: baseDN, Attrs: attrs, Limit: limit, Scope: scope}
	sc, serr := scope.ldapScope()
	if serr != nil {
		return out, serr
	}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	req := buildSearchRequest(baseDN, filter, attrs, limit, sc)

	var res *ldap.SearchResult
	var err error
	if limit > 0 {
		res, err = conn.Search(req)
		if err != nil {
			if ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
				// Partial entries came back with the error; keep them.
				out.Truncated = true
				err = nil
			} else {
				return out, err
			}
		}
	} else {
		res, err = conn.SearchWithPaging(req, 1000)
		if err != nil {
			return out, err
		}
	}
	if res == nil {
		return out, nil
	}
	out.Entries = make([]LDAPEntry, 0, len(res.Entries))
	for _, e := range res.Entries {
		m := make(map[string][]string, len(e.Attributes))
		var bin map[string][]string
		for _, a := range e.Attributes {
			// SPLIT TEXT FROM BYTES HERE, where the bytes are still intact.
			// a.Values is []string built from the same wire bytes as
			// a.ByteValues; the moment this result is marshalled to JSON any
			// value that is not valid UTF-8 is rewritten with U+FFFD and the
			// original is gone. A security descriptor mangled that way still
			// parses into plausible ACEs, which is worse than refusing it.
			if binaryAttr(a.Name) || !allText(a.Values) {
				if bin == nil {
					bin = make(map[string][]string, 2)
				}
				vals := a.ByteValues
				if len(vals) == 0 {
					// Older servers and some controls populate only Values;
					// the bytes are the same bytes.
					for _, v := range a.Values {
						vals = append(vals, []byte(v))
					}
				}
				enc := make([]string, 0, len(vals))
				for _, v := range vals {
					enc = append(enc, base64.StdEncoding.EncodeToString(v))
				}
				bin[a.Name] = enc
				continue
			}
			m[a.Name] = a.Values
		}
		out.Entries = append(out.Entries, LDAPEntry{DN: e.DN, Attributes: m, Binary: bin})
	}
	out.Count = len(out.Entries)
	return out, nil
}

// Format renders a QueryResult in the requested format: "json" (default),
// "table", or "csv". The column order follows the requested attrs (falling back
// to the union of attributes actually present, sorted) with DN always first.
func (q QueryResult) Format(format string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "json":
		b, err := json.MarshalIndent(q, "", "  ")
		if err != nil {
			return "", err
		}
		return string(b), nil
	case "table":
		return q.formatTable(), nil
	case "csv":
		return q.formatCSV()
	default:
		return "", fmt.Errorf("unknown --format %q (use json|table|csv)", format)
	}
}

// columns picks the column order: DN first, then the requested attrs, else the
// sorted union of present attribute names.
func (q QueryResult) columns() []string {
	cols := []string{"dn"}
	if len(q.Attrs) > 0 {
		for _, a := range q.Attrs {
			if !strings.EqualFold(a, "dn") {
				cols = append(cols, a)
			}
		}
		return cols
	}
	seen := map[string]bool{}
	var names []string
	for _, e := range q.Entries {
		for k := range e.Attributes {
			lk := strings.ToLower(k)
			if !seen[lk] {
				seen[lk] = true
				names = append(names, k)
			}
		}
	}
	sort.Strings(names)
	return append(cols, names...)
}

// cell joins a possibly multi-valued attribute for a flat table/CSV cell.
func cell(e LDAPEntry, col string) string {
	if strings.EqualFold(col, "dn") {
		return e.DN
	}
	return strings.Join(e.values(col), "; ")
}

func (q QueryResult) formatTable() string {
	cols := q.columns()
	widths := make([]int, len(cols))
	for i, c := range cols {
		widths[i] = len(c)
	}
	rows := make([][]string, 0, len(q.Entries))
	for _, e := range q.Entries {
		row := make([]string, len(cols))
		for i, c := range cols {
			v := cell(e, c)
			row[i] = v
			if len(v) > widths[i] {
				widths[i] = len(v)
			}
		}
		rows = append(rows, row)
	}

	var b strings.Builder
	for i, c := range cols {
		fmt.Fprintf(&b, "%-*s", widths[i]+2, c)
	}
	b.WriteString("\n")
	for i := range cols {
		b.WriteString(strings.Repeat("-", widths[i]))
		b.WriteString("  ")
	}
	b.WriteString("\n")
	for _, row := range rows {
		for i, v := range row {
			fmt.Fprintf(&b, "%-*s", widths[i]+2, v)
		}
		b.WriteString("\n")
	}
	fmt.Fprintf(&b, "\n%d entries", q.Count)
	if q.Truncated {
		fmt.Fprintf(&b, " (TRUNCATED at server size limit %d — results are partial)", q.Limit)
	}
	b.WriteString("\n")
	return b.String()
}

func (q QueryResult) formatCSV() (string, error) {
	cols := q.columns()
	var b strings.Builder
	w := csv.NewWriter(&b)
	if err := w.Write(cols); err != nil {
		return "", err
	}
	for _, e := range q.Entries {
		row := make([]string, len(cols))
		for i, c := range cols {
			row[i] = cell(e, c)
		}
		if err := w.Write(row); err != nil {
			return "", err
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return "", err
	}
	return b.String(), nil
}

// binaryAttrs are the attributes that are ALWAYS carried as bytes, even when a
// particular value happens to be valid UTF-8 by accident.
//
// WHY A LIST AND NOT JUST THE UTF-8 CHECK. A short security descriptor can be
// accidentally valid UTF-8, and then the same attribute would arrive as text on
// one object and as base64 on the next. A consumer written against one of those
// two shapes breaks on the other, silently and only for some objects — which is
// the hardest kind of bug to see. One attribute, one shape, always.
var binaryAttrs = map[string]bool{
	"ntsecuritydescriptor":                     true,
	"msds-allowedtoactonbehalfofotheridentity": true,
	"msds-keycredentiallink":                   true,
	"objectsid":                                true,
	"objectguid":                               true,
	"sidhistory":                               true,
	"msds-generationid":                        true,
	"cacertificate":                            true,
	"usercertificate":                          true,
	"msds-trustforesttrustinfo":                true,
	"trustauthincoming":                        true,
	"trustauthoutgoing":                        true,
	"auditingpolicy":                           true,
	"dnsrecord":                                true,
	"logonhours":                               true,
	"userparameters":                           true,
	"msds-managedpassword":                     true,
	// A security descriptor in its own right: it names who may read the
	// managed password. Caught by a test that compared the preset library
	// against this list, not by review.
	"msds-groupmsamembership": true,
}

func binaryAttr(name string) bool {
	return binaryAttrs[strings.ToLower(strings.TrimSpace(name))]
}

// allText reports whether every value survives a round trip through JSON.
// utf8.ValidString is exactly the condition json.Marshal uses to decide whether
// to substitute U+FFFD, so this is the same question asked before the damage
// rather than after.
func allText(vals []string) bool {
	for _, v := range vals {
		if !utf8.ValidString(v) {
			return false
		}
	}
	return true
}

// buildSearchRequest assembles the request, controls included.
//
// IT IS A SEPARATE FUNCTION SO THE CONTROLS CAN BE ASSERTED. The first version
// appended the SD_FLAGS control inline inside SearchScoped, and a falsification
// that deleted those two lines compiled cleanly with every test still passing —
// the control was built correctly by a tested function and then simply not sent.
// Building the right thing and failing to attach it is exactly the kind of
// mistake that produces an empty finding list from a successful query.
func buildSearchRequest(baseDN, filter string, attrs []string, limit int, sc int) *ldap.SearchRequest {
	req := ldap.NewSearchRequest(baseDN, sc, ldap.NeverDerefAliases, limit, 0, false,
		filter, attrs, nil)
	if c := sdFlagsControl(attrs); c != nil {
		req.Controls = append(req.Controls, c)
	}
	return req
}

// sdFlagsControl asks Active Directory for the parts of a security descriptor
// the bind is actually allowed to read.
//
// THE TRAP THIS EXISTS FOR, measured against a live domain controller. Asking
// for nTSecurityDescriptor as an ordinary domain user returned the object with
// the attribute SILENTLY ABSENT — 14 of 14 objects, no error, no partial
// result. The reason is not READ_CONTROL: it is that a request with no
// LDAP_SERVER_SD_FLAGS_OID control implicitly asks for the WHOLE descriptor,
// SACL included, and reading a SACL needs SeSecurityPrivilege. Lacking it, the
// server does not trim the answer — it drops the attribute entirely.
//
// So the control names exactly OWNER|GROUP|DACL (0x7) and leaves the SACL out.
// This tool never reads the SACL anyway: it describes auditing, not access.
//
// The honest failure before this was worse than an error, because the tool
// reported "0 findings" with a plausible explanation attached. A reader would
// have concluded the domain was clean.
//
// The control is NOT marked critical. A directory that does not know this OID —
// anything that is not Active Directory — would refuse the whole search if it
// were, and this same code path serves OpenLDAP.
func sdFlagsControl(attrs []string) ldap.Control {
	var wanted bool
	for _, a := range attrs {
		if strings.EqualFold(strings.TrimSpace(a), "nTSecurityDescriptor") {
			wanted = true
			break
		}
	}
	if !wanted {
		return nil
	}
	// BER: SEQUENCE { INTEGER 7 } — 30 03 02 01 07.
	const ownerGroupDACL = "\x30\x03\x02\x01\x07"
	return ldap.NewControlString(ldapServerSDFlagsOID, false, ownerGroupDACL)
}

// ldapServerSDFlagsOID is LDAP_SERVER_SD_FLAGS_OID.
const ldapServerSDFlagsOID = "1.2.840.113556.1.4.801"
