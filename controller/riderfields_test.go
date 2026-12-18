package main

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/tools/go/packages"

	"internal/sync-mesh/pkg/ridersession"
)

// THE FIELD GUARD: every key the console card sends to an /api/rider/... route
// is one its handler reads, in the place it reads it, with a method it accepts,
// and every field a handler cannot do without is one the card sends.
//
// The second direction is the one that costs features. A key the server
// ignores is a dead letter; a missing required field is a route that refuses
// every call, and both such defects found so far (an export with no session,
// a cookie editor with no url) were invisible to every test, because the route
// guard (riderroutes_test.go) checks paths and nothing else.
//
// TWO SIDES, EACH READ FROM ITS SOURCE.
//
// The card: every fetch(…) and new WebSocket(…) in static/graph.gohtml whose
// first argument holds an /api/rider literal. From each it takes the query
// keys written in that argument's string literals ('?session=' + id, '&k=' …),
// the method from the options object (absent means GET; a WebSocket is a GET),
// and, when the body is JSON.stringify({ … }) with an object literal, that
// literal's top-level keys. A small scanner, not a JS parser: it skips
// strings, template literals and comments while matching brackets.
//
// The server: the controller package type-checked with go/packages (the
// loader the leak gate uses). Each route's handler is found where
// registerRiderHandlers passes it to HandleFunc, a named function or a closure.
// In its body, go/types resolves every (*json.Decoder).Decode(&x) to x's
// struct and reads the JSON names of its fields (tags, embedded structs
// promoted, "-" skipped), and every url.Values.Get("k") to a query key. Each
// read is filed under the methods it happens for: one inside a case of
// `switch r.Method` belongs to that case's methods, anything else to every
// method. BODY AND QUERY ARE KEPT APART: a key the card puts in the query of a
// POST whose handler decodes it from the body is a dead letter, and a required
// field must be sent where the handler reads it for that method.
//
// THE METHODS a handler accepts are derived, from `if r.Method != X { return }`
// and from a `switch r.Method` whose default returns (then the cases are the
// set). Names are matched case-insensitively, because encoding/json matches
// them that way.
//
// REQUIRED IS DERIVED FROM THE CODE, three ways, and the declared table is
// checked against the result in both directions, so deleting an entry fails
// and so does claiming one the code does not enforce:
//   - an `if` that returns when fields are empty (x.F == "", len(x.F) == 0,
//     x.F == nil, strings.TrimSpace(x.F) == ""): one field is required; an &&
//     of several is a one-of group; an || of several makes each required.
//   - a field handed to a refusing sink (riderSinks): a function that refuses
//     an empty value of that argument, called so that the handler returns on
//     the refusal (`x, err := f(…)` then `if err != nil { … return }`, `if !ok`,
//     `if !f(…)`). A sink is not trusted either: each one's probe calls it with
//     the value empty and with a usable value, and a sink that does not refuse
//     the empty one fails the guard.
//   - the session sinks (riderLookup, riderSessionBrowser, riderEnd) are
//     sinks like any other, probed the same way.
//
// WHAT IT CANNOT SEE, after all that (the full list is in
// .superpowers/sdd/2026-10-27-session-rider/review-fix-1-report.md): keys inside nested values (the fields of each
// cookie in apply's cookies array); a card body that is not an object literal
// at the fetch (declared in riderBodyNotChecked, failed if undeclared); a
// handler that decodes in a helper (failed loudly, not passed); a requirement
// enforced by a helper the field reaches through a composite literal or a
// local copy rather than as a sink argument (storage's key, which is refused
// by riderStorageWriteSent only on a POST); requirements that depend on another
// field's value (proxy_addr only when mode is "peer"); and whether a required
// field's VALUE is usable (an empty string sent under the right key passes).

// riderContract is what a route cannot do without, as declared. Every part of
// it is compared with what is derived from the handler.
type riderContract struct {
	mirrors  string     // the struct (or query read) the handler decodes into
	methods  []string   // the methods the handler accepts; nil means it does not insist
	required []string   // every field here must be sent
	oneOf    [][]string // at least one field of each group must be sent
}

var riderFieldContracts = map[string]riderContract{
	// Egress, refused by riderStart (riderProxyArgs) when mode is empty.
	// proxy_addr is required only when mode is "peer", which this table
	// cannot express; it is left optional rather than claimed.
	"/api/rider/start": {mirrors: "Egress", methods: []string{"POST"}, required: []string{"mode"}},
	"/api/rider/end": {mirrors: "the anonymous req struct in the /api/rider/end closure", methods: []string{"POST"},
		required: []string{"session"}},
	// The query read in handleRiderStream. A websocket upgrade is a GET, and
	// the handler does not insist.
	"/api/rider/stream": {mirrors: `r.URL.Query().Get("session") in handleRiderStream`, required: []string{"session"}},
	// riderClientMsg: riderInputCDP refuses an empty type or event.
	"/api/rider/input": {mirrors: "riderClientMsg", methods: []string{"POST"}, required: []string{"session", "type", "event"}},
	// The req struct in handleRiderNavigate: riderNavigateURL refuses "".
	"/api/rider/navigate": {mirrors: "the req struct in handleRiderNavigate", methods: []string{"POST"},
		required: []string{"session", "url"}},
	"/api/rider/cookies": {mirrors: `r.URL.Query().Get("session") in handleRiderCookies`, methods: []string{"GET"},
		required: []string{"session"}},
	"/api/rider/finder": {mirrors: `r.URL.Query().Get("session") in handleRiderFinder`, methods: []string{"GET"},
		required: []string{"session"}},
	// The req struct in handleRiderApply: riderApplyToRide refuses every
	// cookie when url is empty, so a call without it sets nothing.
	"/api/rider/apply": {mirrors: "the req struct in handleRiderApply", methods: []string{"POST"},
		required: []string{"session", "url"}, oneOf: [][]string{{"indices", "cookies"}}},
	"/api/rider/authtokens": {mirrors: "the req struct in handleRiderAuthTokens", methods: []string{"POST"},
		required: []string{"session", "indices"}},
	// The req struct in handleRiderStorage, read from the query on a GET and
	// decoded from the body on a POST. kind is required because local and
	// session storage are two stores and riderStorageKind refuses an empty
	// one rather than default to either; origin is optional by design — an
	// absent origin is filled in from the page the ride is on — and key is
	// required only on the POST, where it is refused through a StorageItem the
	// guard cannot follow, so it is left optional rather than claimed.
	"/api/rider/storage": {mirrors: "the req struct in handleRiderStorage", methods: []string{"GET", "POST"},
		required: []string{"session", "kind"}},
	// The full-page view the console's break-out opens with window.open, which
	// the card-call reader does not see; riderpage_test.go pins that the card
	// sends session to it.
	"/rider": {mirrors: `r.URL.Query().Get("session") in handleRiderPage`, methods: []string{"GET"},
		required: []string{"session"}},
}

// riderBodyNotChecked are the routes whose card body is not an object literal
// at the fetch, so the guard cannot read its keys, with where the body is
// built. A non-literal body on a route not listed here fails the guard; an
// entry no call needs any more fails it too.
var riderBodyNotChecked = map[string]string{
	"/api/rider/input": "riderPostInput(body): the body is assembled by riderSendInput (a var plus body.x/y/event/delta " +
		"assignments) and riderSendKey; its keys, including session, are NOT checked",
}

// riderSink is a function a handler hands a request field to, which refuses
// that field when it is empty.
type riderSink struct {
	arg int
	// field is the Go name of the struct field the refusal is about when the
	// argument is a whole decoded struct; "" when the argument is the value.
	field string
	// acted: the refusal is the call's error or ok result, so it counts only
	// where the handler returns on it. Otherwise the function does nothing with
	// an empty value whatever the handler does next.
	acted bool
	why   string
	// probe calls the function with the value empty and with a usable one. The
	// empty call must be refused, and the usable one must not be refused for
	// the same reason (nil, or a different error).
	probe func() (empty, usable error)
}

// riderProbeSession is registered for the length of one probe and is never a
// usable ride: no client, no egress.
func riderProbeSession(fn func(id string) error) error {
	const id = "rider-field-guard-probe"
	riderMu.Lock()
	riderSessions[id] = &riderSession{ID: id}
	riderMu.Unlock()
	defer func() {
		riderMu.Lock()
		delete(riderSessions, id)
		riderMu.Unlock()
	}()
	return fn(id)
}

func riderLookupErr(id string) error {
	if _, ok := riderLookup(id); !ok {
		return errors.New("no such session")
	}
	return nil
}

// riderProbeDeps fail every outside step, so a probe of the start path can
// never launch a browser: the first refusal it reaches is the answer.
var riderProbeDeps = riderDeps{
	engagement:  func() string { return "" },
	findBrowser: func() (string, string, error) { return "", "", errors.New("probe: no browser") },
}

func riderApplyProbe(rideURL string) error {
	res := riderApply(context.Background(), nil, rideURL,
		[]ridersession.Cookie{{Name: "c", Value: "v", Domain: ".x.test", Session: true}}, time.Now())
	if len(res) == 1 && strings.HasPrefix(res[0].Why, "validated only") {
		return nil
	}
	return errors.New(res[0].Why)
}

var riderSinks = map[string][]riderSink{
	"riderLookup": {{arg: 0, acted: true, why: "an empty id names no session",
		probe: func() (error, error) {
			return riderLookupErr(""), riderProbeSession(riderLookupErr)
		}}},
	"riderSessionBrowser": {{arg: 0, acted: true, why: "an empty id names no session",
		probe: func() (error, error) {
			_, _, empty := riderSessionBrowser("", "probe")
			return empty, riderProbeSession(func(id string) error { _, _, err := riderSessionBrowser(id, "probe"); return err })
		}}},
	"riderEnd": {{arg: 0, acted: true, why: "an empty id names no session",
		probe: func() (error, error) {
			end := func(id string) error {
				if !riderEnd(id) {
					return errors.New("no such session")
				}
				return nil
			}
			return end(""), riderProbeSession(end)
		}}},
	// Probed through riderStartWith with deps that refuse everything, because
	// riderStart is riderStartWith(e, riderProd) and a probe must not start a
	// browser if the mode check were ever lost.
	"riderStart": {{arg: 0, field: "Mode", acted: true, why: "riderProxyArgs refuses an unknown (empty) mode",
		probe: func() (error, error) {
			_, empty := riderStartWith(Egress{}, riderProbeDeps)
			_, usable := riderStartWith(Egress{Mode: "direct"}, riderProbeDeps)
			return empty, usable
		}}},
	"riderNavigateURL": {{arg: 0, acted: true, why: "it refuses an empty url",
		probe: func() (error, error) {
			_, empty := riderNavigateURL("", "direct")
			_, usable := riderNavigateURL("https://x.test/", "direct")
			return empty, usable
		}}},
	"riderStorageKind": {{arg: 0, acted: true, why: "it refuses an empty kind rather than default to either store",
		probe: func() (error, error) {
			_, empty := riderStorageKind("")
			_, usable := riderStorageKind("local")
			return empty, usable
		}}},
	"riderInputCDP": {
		{arg: 0, field: "Type", acted: true, why: "it refuses an empty type",
			probe: func() (error, error) {
				_, _, empty := riderInputCDP(riderClientMsg{Event: "move"})
				_, _, usable := riderInputCDP(riderClientMsg{Type: "mouse", Event: "move"})
				return empty, usable
			}},
		{arg: 0, field: "Event", acted: true, why: "it refuses an empty event",
			probe: func() (error, error) {
				_, _, empty := riderInputCDP(riderClientMsg{Type: "mouse"})
				_, _, usable := riderInputCDP(riderClientMsg{Type: "mouse", Event: "move"})
				return empty, usable
			}},
	},
	// Probed through riderApply, which riderApplyToRide is plus the audit.
	"riderApplyToRide": {{arg: 3, acted: false, why: "SetCookieParams refuses every cookie when the ride url is empty",
		probe: func() (error, error) { return riderApplyProbe(""), riderApplyProbe("https://x.test/") }}},
	// The same, with refusals decided beforehand for cookies whose attributes
	// were never recorded; the url argument is in the same place.
	"riderApplyToRideRefusing": {{arg: 3, acted: false, why: "SetCookieParams refuses every cookie when the ride url is empty",
		probe: func() (error, error) { return riderApplyProbe(""), riderApplyProbe("https://x.test/") }}},
}

// riderSinkProblems runs every sink's probe.
func riderSinkProblems(sinks map[string][]riderSink) []string {
	var out []string
	for name, list := range sinks {
		for _, s := range list {
			what := name
			if s.field != "" {
				what += "(…" + s.field + ")"
			}
			empty, usable := s.probe()
			switch {
			case empty == nil:
				out = append(out, fmt.Sprintf("riderSinks says %s refuses an empty value (%s), but called with one it "+
					"did not; every requirement derived through it is unfounded", what, s.why))
			case usable != nil && usable.Error() == empty.Error():
				out = append(out, fmt.Sprintf("riderSinks: %s refuses a usable value with the same error as an empty "+
					"one (%v), so the probe does not show the refusal is about emptiness", what, empty))
			}
		}
	}
	sort.Strings(out)
	return out
}

// ---- the server side ---------------------------------------------------------

// riderAnyMethod files a read that happens whatever the method.
const riderAnyMethod = "*"

type riderHandlerFacts struct {
	route string
	pos   string
	// allowed is the set of methods the handler accepts; nil when it does not
	// insist.
	allowed []string
	// body and query: method (riderAnyMethod for every method) -> lower-case
	// name -> name.
	body    map[string]map[string]string
	query   map[string]map[string]string
	decodes bool
	// required: lower-case name -> why; oneOf: groups of lower-case names.
	required map[string]string
	oneOf    [][]string
}

func newRiderHandlerFacts(route string) *riderHandlerFacts {
	return &riderHandlerFacts{route: route, body: map[string]map[string]string{},
		query: map[string]map[string]string{}, required: map[string]string{}}
}

func riderAdd(m map[string]map[string]string, method, name string) {
	if m[method] == nil {
		m[method] = map[string]string{}
	}
	m[method][strings.ToLower(name)] = name
}

// readsFor is what the handler reads for one method.
func riderReadsFor(m map[string]map[string]string, method string) map[string]string {
	out := map[string]string{}
	for _, k := range []string{riderAnyMethod, method} {
		for l, n := range m[k] {
			out[l] = n
		}
	}
	return out
}

func riderJSONNames(st *types.Struct, out map[string]string, byField map[*types.Var]string) {
	for i := 0; i < st.NumFields(); i++ {
		f := st.Field(i)
		tag := reflect.StructTag(st.Tag(i)).Get("json")
		name := strings.Split(tag, ",")[0]
		if name == "-" {
			continue
		}
		if f.Embedded() && name == "" {
			t := f.Type()
			if p, ok := t.(*types.Pointer); ok {
				t = p.Elem()
			}
			if inner, ok := t.Underlying().(*types.Struct); ok {
				riderJSONNames(inner, out, byField)
				continue
			}
		}
		if !f.Exported() {
			continue
		}
		if name == "" {
			name = f.Name()
		}
		out[strings.ToLower(name)] = name
		byField[f] = name
	}
}

// riderServerFacts reads, for every route registerRiderHandlers registers, what
// its handler decodes. It errors rather than guessing when a handler cannot be
// found or reads nothing it can resolve.
func riderServerFacts(pkg *packages.Package) (map[string]*riderHandlerFacts, error) {
	return riderServerFactsWith(pkg, riderSinks)
}

func riderServerFactsWith(pkg *packages.Package, sinks map[string][]riderSink) (map[string]*riderHandlerFacts, error) {
	decls := map[types.Object]*ast.FuncDecl{}
	var reg *ast.FuncDecl
	for _, f := range pkg.Syntax {
		for _, d := range f.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok {
				decls[pkg.TypesInfo.Defs[fd.Name]] = fd
				if fd.Name.Name == "registerRiderHandlers" && fd.Recv == nil {
					reg = fd
				}
			}
		}
	}
	if reg == nil {
		return nil, fmt.Errorf("no registerRiderHandlers in package %s", pkg.PkgPath)
	}
	out := map[string]*riderHandlerFacts{}
	var ferr error
	ast.Inspect(reg.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) != 2 {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "HandleFunc" {
			return true
		}
		lit, ok := call.Args[0].(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			ferr = fmt.Errorf("%s: a HandleFunc pattern is not a string literal", pkg.Fset.Position(call.Pos()))
			return false
		}
		route, _ := strconv.Unquote(lit.Value)
		var body *ast.BlockStmt
		switch h := call.Args[1].(type) {
		case *ast.FuncLit:
			body = h.Body
		case *ast.Ident:
			if fd := decls[pkg.TypesInfo.Uses[h]]; fd != nil {
				body = fd.Body
			}
		}
		if body == nil {
			ferr = fmt.Errorf("%s: the handler for %s is neither a closure nor a function declared in this package, "+
				"so its fields cannot be read", pkg.Fset.Position(call.Pos()), route)
			return false
		}
		out[route] = riderReadHandler(pkg, route, body, sinks)
		return false
	})
	if ferr != nil {
		return nil, ferr
	}
	for route, h := range out {
		if !h.decodes && len(h.query) == 0 {
			return nil, fmt.Errorf("%s: the handler for %s decodes no body and reads no query key that the guard can "+
				"resolve (it may decode in a helper); the field guard cannot check it, so it fails instead of passing",
				h.pos, route)
		}
	}
	return out, nil
}

func riderIsQueryGet(info *types.Info, e ast.Expr) (string, bool) {
	call, ok := e.(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return "", false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Get" {
		return "", false
	}
	if t := info.TypeOf(sel.X); t == nil || t.String() != "net/url.Values" {
		return "", false
	}
	lit, ok := call.Args[0].(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return "", false
	}
	k, _ := strconv.Unquote(lit.Value)
	return k, true
}

// riderIsMethod says whether e is r.Method on an *http.Request.
func riderIsMethod(info *types.Info, e ast.Expr) bool {
	s, ok := e.(*ast.SelectorExpr)
	if !ok || s.Sel.Name != "Method" {
		return false
	}
	t := info.TypeOf(s.X)
	return t != nil && t.String() == "*net/http.Request"
}

func riderConstString(info *types.Info, e ast.Expr) (string, bool) {
	if tv, ok := info.Types[e]; ok && tv.Value != nil && tv.Value.Kind() == constant.String {
		return constant.StringVal(tv.Value), true
	}
	return "", false
}

// riderReturns says whether a block returns at its own level.
func riderReturns(b *ast.BlockStmt) bool {
	if b == nil {
		return false
	}
	for _, s := range b.List {
		if _, ok := s.(*ast.ReturnStmt); ok {
			return true
		}
	}
	return false
}

// riderSinkCall names the sink e calls, if it calls one directly.
func riderSinkCall(e ast.Expr, sinks map[string][]riderSink) (*ast.CallExpr, string) {
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return nil, ""
	}
	id, ok := call.Fun.(*ast.Ident)
	if !ok || sinks[id.Name] == nil {
		return nil, ""
	}
	return call, id.Name
}

// riderGuardsOn says whether cond is the refusal test of the result named v:
// `v != nil` for an error, `!v` for an ok.
func riderGuardsOn(cond ast.Expr, v string) bool {
	switch c := cond.(type) {
	case *ast.BinaryExpr:
		id, ok := c.X.(*ast.Ident)
		nl, ok2 := c.Y.(*ast.Ident)
		return c.Op == token.NEQ && ok && ok2 && id.Name == v && nl.Name == "nil"
	case *ast.UnaryExpr:
		id, ok := c.X.(*ast.Ident)
		return c.Op == token.NOT && ok && id.Name == v
	}
	return false
}

// riderActedOnCalls are the sink calls in body whose refusal the handler
// returns on.
func riderActedOnCalls(body *ast.BlockStmt, sinks map[string][]riderSink) map[*ast.CallExpr]bool {
	acted := map[*ast.CallExpr]bool{}
	assigned := func(st ast.Stmt) (*ast.CallExpr, string) {
		as, ok := st.(*ast.AssignStmt)
		if !ok || len(as.Rhs) != 1 || len(as.Lhs) == 0 {
			return nil, ""
		}
		call, _ := riderSinkCall(as.Rhs[0], sinks)
		last, ok := as.Lhs[len(as.Lhs)-1].(*ast.Ident)
		if call == nil || !ok {
			return nil, ""
		}
		return call, last.Name
	}
	ast.Inspect(body, func(n ast.Node) bool {
		blk, ok := n.(*ast.BlockStmt)
		if !ok {
			if cc, ok := n.(*ast.CaseClause); ok {
				blk = &ast.BlockStmt{List: cc.Body}
			} else {
				return true
			}
		}
		for i, st := range blk.List {
			if ifs, ok := st.(*ast.IfStmt); ok {
				if ifs.Init != nil {
					if call, v := assigned(ifs.Init); call != nil && riderGuardsOn(ifs.Cond, v) && riderReturns(ifs.Body) {
						acted[call] = true
					}
				}
				if u, ok := ifs.Cond.(*ast.UnaryExpr); ok && u.Op == token.NOT && riderReturns(ifs.Body) {
					if call, _ := riderSinkCall(u.X, sinks); call != nil {
						acted[call] = true
					}
				}
				continue
			}
			call, v := assigned(st)
			if call == nil || i+1 >= len(blk.List) {
				continue
			}
			if ifs, ok := blk.List[i+1].(*ast.IfStmt); ok && ifs.Init == nil && riderGuardsOn(ifs.Cond, v) && riderReturns(ifs.Body) {
				acted[call] = true
			}
		}
		return true
	})
	return acted
}

func riderReadHandler(pkg *packages.Package, route string, body *ast.BlockStmt, sinks map[string][]riderSink) *riderHandlerFacts {
	info := pkg.TypesInfo
	h := newRiderHandlerFacts(route)
	h.pos = pkg.Fset.Position(body.Pos()).String()

	// The cases of every `switch r.Method`, so a read inside one is filed under
	// its methods.
	type span struct {
		from, to token.Pos
		methods  []string
	}
	var spans []span
	ast.Inspect(body, func(n ast.Node) bool {
		sw, ok := n.(*ast.SwitchStmt)
		if !ok || sw.Tag == nil || !riderIsMethod(info, sw.Tag) {
			return true
		}
		var all []string
		refusesOthers := false
		for _, st := range sw.Body.List {
			cc := st.(*ast.CaseClause)
			if cc.List == nil {
				refusesOthers = riderReturns(&ast.BlockStmt{List: cc.Body})
				continue
			}
			var ms []string
			for _, e := range cc.List {
				if m, ok := riderConstString(info, e); ok {
					ms = append(ms, m)
				}
			}
			all = append(all, ms...)
			spans = append(spans, span{cc.Pos(), cc.End(), ms})
		}
		if refusesOthers {
			h.allowed = all
		}
		return true
	})
	methodsAt := func(p token.Pos) []string {
		for _, s := range spans {
			if p >= s.from && p < s.to {
				return s.methods
			}
		}
		return []string{riderAnyMethod}
	}

	byField := map[*types.Var]string{}
	fromQuery := map[types.Object]string{}
	acted := riderActedOnCalls(body, sinks)
	// fieldOf resolves an expression to the request field it reads.
	fieldOf := func(e ast.Expr) (string, bool) {
		switch a := e.(type) {
		case *ast.SelectorExpr:
			if s := info.Selections[a]; s != nil {
				if v, ok := s.Obj().(*types.Var); ok {
					if name, ok := byField[v]; ok {
						return name, true
					}
				}
			}
		case *ast.Ident:
			if k, ok := fromQuery[info.Uses[a]]; ok {
				return k, true
			}
		case *ast.CallExpr:
			if k, ok := riderIsQueryGet(info, a); ok {
				return k, true
			}
			// strings.TrimSpace(x.F) is still x.F.
			if sel, ok := a.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "TrimSpace" && len(a.Args) == 1 {
				if x, ok := sel.X.(*ast.Ident); ok && x.Name == "strings" {
					return fieldOfInner(info, byField, fromQuery, a.Args[0])
				}
			}
		}
		return "", false
	}
	// emptyTest reads one "x.F is empty" comparison.
	emptyTest := func(e ast.Expr) (string, bool) {
		b, ok := e.(*ast.BinaryExpr)
		if !ok || b.Op != token.EQL {
			return "", false
		}
		if lc, ok := b.X.(*ast.CallExpr); ok {
			if id, ok := lc.Fun.(*ast.Ident); ok && id.Name == "len" && len(lc.Args) == 1 {
				if tv, ok := info.Types[b.Y]; ok && tv.Value != nil && constant.Sign(tv.Value) == 0 {
					return fieldOf(lc.Args[0])
				}
				return "", false
			}
		}
		if s, ok := riderConstString(info, b.Y); ok && s == "" {
			return fieldOf(b.X)
		}
		if id, ok := b.Y.(*ast.Ident); ok && id.Name == "nil" {
			return fieldOf(b.X)
		}
		return "", false
	}
	// chain splits a && or || chain into its terms.
	var chain func(e ast.Expr, op token.Token) []ast.Expr
	chain = func(e ast.Expr, op token.Token) []ast.Expr {
		if p, ok := e.(*ast.ParenExpr); ok {
			e = p.X
		}
		if b, ok := e.(*ast.BinaryExpr); ok && b.Op == op {
			return append(chain(b.X, op), chain(b.Y, op)...)
		}
		return []ast.Expr{e}
	}

	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			for i, rhs := range x.Rhs {
				if k, ok := riderIsQueryGet(info, rhs); ok && i < len(x.Lhs) {
					if id, ok := x.Lhs[i].(*ast.Ident); ok {
						if o := info.Defs[id]; o != nil {
							fromQuery[o] = k
						} else if o := info.Uses[id]; o != nil {
							fromQuery[o] = k
						}
					}
				}
			}
		case *ast.IfStmt:
			if b, ok := x.Cond.(*ast.BinaryExpr); ok && b.Op == token.NEQ && riderIsMethod(info, b.X) && riderReturns(x.Body) {
				if m, ok := riderConstString(info, b.Y); ok {
					h.allowed = []string{m}
				}
			}
			if !riderReturns(x.Body) {
				return true
			}
			for _, op := range []token.Token{token.LAND, token.LOR} {
				terms := chain(x.Cond, op)
				var names []string
				for _, t := range terms {
					if name, ok := emptyTest(t); ok {
						names = append(names, strings.ToLower(name))
					}
				}
				if len(names) != len(terms) {
					continue
				}
				if len(names) == 1 || op == token.LOR {
					for _, nm := range names {
						h.required[nm] = "refused by the if at " + pkg.Fset.Position(x.Pos()).String()
					}
				} else {
					sort.Strings(names)
					h.oneOf = append(h.oneOf, names)
				}
				break
			}
		case *ast.CallExpr:
			if k, ok := riderIsQueryGet(info, x); ok {
				for _, m := range methodsAt(x.Pos()) {
					riderAdd(h.query, m, k)
				}
			}
			if sel, ok := x.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Decode" && len(x.Args) == 1 {
				if s := info.Selections[sel]; s != nil && s.Recv().String() == "*encoding/json.Decoder" {
					t := info.TypeOf(x.Args[0])
					if p, ok := t.(*types.Pointer); ok {
						t = p.Elem()
					}
					if st, ok := t.Underlying().(*types.Struct); ok {
						h.decodes = true
						names := map[string]string{}
						riderJSONNames(st, names, byField)
						for _, m := range methodsAt(x.Pos()) {
							for _, nm := range names {
								riderAdd(h.body, m, nm)
							}
						}
					}
				}
			}
			call, name := riderSinkCall(x, sinks)
			if call == nil {
				return true
			}
			for _, s := range sinks[name] {
				if s.arg >= len(call.Args) || (s.acted && !acted[call]) {
					continue
				}
				arg := call.Args[s.arg]
				var field string
				var ok bool
				if s.field == "" {
					field, ok = fieldOf(arg)
				} else {
					field, ok = riderStructField(info, byField, arg, s.field)
				}
				if ok {
					h.required[strings.ToLower(field)] = "passed to " + name + ", and " + s.why
				}
			}
		}
		return true
	})
	return h
}

func fieldOfInner(info *types.Info, byField map[*types.Var]string, fromQuery map[types.Object]string, e ast.Expr) (string, bool) {
	if s, ok := e.(*ast.SelectorExpr); ok {
		if sel := info.Selections[s]; sel != nil {
			if v, ok := sel.Obj().(*types.Var); ok {
				name, ok := byField[v]
				return name, ok
			}
		}
	}
	if id, ok := e.(*ast.Ident); ok {
		k, ok := fromQuery[info.Uses[id]]
		return k, ok
	}
	return "", false
}

// riderStructField is the JSON name of field goName of the decoded struct arg
// (x or &x) holds.
func riderStructField(info *types.Info, byField map[*types.Var]string, arg ast.Expr, goName string) (string, bool) {
	if u, ok := arg.(*ast.UnaryExpr); ok && u.Op == token.AND {
		arg = u.X
	}
	t := info.TypeOf(arg)
	if t == nil {
		return "", false
	}
	if p, ok := t.(*types.Pointer); ok {
		t = p.Elem()
	}
	st, ok := t.Underlying().(*types.Struct)
	if !ok {
		return "", false
	}
	for i := 0; i < st.NumFields(); i++ {
		if f := st.Field(i); f.Name() == goName {
			name, ok := byField[f]
			return name, ok
		}
	}
	return "", false
}

// ---- the card side -------------------------------------------------------------

type riderCardCall struct {
	route    string
	line     int
	kind     string // "fetch" or "WebSocket"
	method   string
	query    []string
	body     []string
	bodyExpr string // set when the body is not an object literal
	hasBody  bool
}

// jsSkip returns the index just past the string, template literal or comment
// that starts at i, or i when nothing does.
func jsSkip(s string, i int) int {
	switch {
	case strings.HasPrefix(s[i:], "//"):
		if j := strings.IndexByte(s[i:], '\n'); j >= 0 {
			return i + j + 1
		}
		return len(s)
	case strings.HasPrefix(s[i:], "/*"):
		if j := strings.Index(s[i+2:], "*/"); j >= 0 {
			return i + 2 + j + 2
		}
		return len(s)
	case s[i] == '\'' || s[i] == '"' || s[i] == '`':
		q := s[i]
		for j := i + 1; j < len(s); j++ {
			if s[j] == '\\' {
				j++
				continue
			}
			if s[j] == q {
				return j + 1
			}
		}
		return len(s)
	}
	return i
}

// jsMatch returns the index of the bracket closing the one at open.
func jsMatch(s string, open int) (int, error) {
	depth := 0
	for i := open; i < len(s); {
		if j := jsSkip(s, i); j != i {
			i = j
			continue
		}
		switch s[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth == 0 {
				return i, nil
			}
		}
		i++
	}
	return 0, fmt.Errorf("unbalanced bracket from offset %d", open)
}

// jsSplitTop splits s on commas that are not inside brackets, strings or
// comments, and drops comments from each part.
func jsSplitTop(s string) []string {
	var parts []string
	var cur strings.Builder
	depth := 0
	for i := 0; i < len(s); {
		if j := jsSkip(s, i); j != i {
			if s[i] != '/' {
				cur.WriteString(s[i:j])
			}
			i = j
			continue
		}
		c := s[i]
		switch c {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				parts = append(parts, strings.TrimSpace(cur.String()))
				cur.Reset()
				i++
				continue
			}
		}
		cur.WriteByte(c)
		i++
	}
	if t := strings.TrimSpace(cur.String()); t != "" {
		parts = append(parts, t)
	}
	return parts
}

var jsIdent = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`)

// jsObject reads the top-level entries of an object literal "{ … }" as
// key -> value text. A spread or a computed key cannot be resolved and is an
// error, never a skip.
func jsObject(lit string) (map[string]string, []string, error) {
	lit = strings.TrimSpace(lit)
	if !strings.HasPrefix(lit, "{") || !strings.HasSuffix(lit, "}") {
		return nil, nil, fmt.Errorf("not an object literal: %.60s", lit)
	}
	vals := map[string]string{}
	var keys []string
	for _, e := range jsSplitTop(lit[1 : len(lit)-1]) {
		if e == "" {
			continue
		}
		if strings.HasPrefix(e, "...") || strings.HasPrefix(e, "[") {
			return nil, nil, fmt.Errorf("entry %q is a spread or a computed key, whose name cannot be read", e)
		}
		key, val := e, e
		if j := strings.IndexByte(e, ':'); j >= 0 {
			key, val = strings.TrimSpace(e[:j]), strings.TrimSpace(e[j+1:])
		}
		if uq, err := strconv.Unquote(strings.ReplaceAll(key, "'", `"`)); err == nil && (key[0] == '\'' || key[0] == '"') {
			key = uq
		}
		if !jsIdent.MatchString(key) {
			return nil, nil, fmt.Errorf("entry %q has a key the guard cannot read", e)
		}
		vals[key] = val
		keys = append(keys, key)
	}
	return vals, keys, nil
}

var (
	jsCallStart = regexp.MustCompile(`\bfetch\s*\(|\bnew\s+WebSocket\s*\(`)
	jsQueryKey  = regexp.MustCompile(`[?&]([A-Za-z0-9_]+)=`)
	jsStringify = regexp.MustCompile(`^JSON\.stringify\s*\(`)
)

// riderCardCalls returns every fetch / WebSocket call to an /api/rider route,
// and the number of /api/rider literals in the page, so a literal outside any
// call can be told apart from one inside.
func riderCardCalls(page string) ([]riderCardCall, int, error) {
	var calls []riderCardCall
	for _, m := range jsCallStart.FindAllStringIndex(page, -1) {
		open := m[1] - 1
		end, err := jsMatch(page, open)
		if err != nil {
			return nil, 0, err
		}
		args := jsSplitTop(page[open+1 : end])
		if len(args) == 0 {
			continue
		}
		urlLit := riderURLLiteral.FindStringSubmatch(args[0])
		if urlLit == nil {
			continue
		}
		c := riderCardCall{line: strings.Count(page[:m[0]], "\n") + 1, method: "GET", kind: "fetch"}
		if strings.Contains(page[m[0]:m[1]], "WebSocket") {
			c.kind = "WebSocket"
		}
		c.route = urlLit[1]
		if i := strings.IndexAny(c.route, "?#"); i >= 0 {
			c.route = c.route[:i]
		}
		for _, q := range jsQueryKey.FindAllStringSubmatch(args[0], -1) {
			c.query = append(c.query, q[1])
		}
		if c.kind == "fetch" && len(args) > 1 {
			opts, _, err := jsObject(args[1])
			if err != nil {
				return nil, 0, fmt.Errorf("line %d: the options of fetch(%s) cannot be read: %v", c.line, c.route, err)
			}
			if mt, ok := opts["method"]; ok {
				c.method = strings.ToUpper(strings.Trim(mt, `'"`+"`"))
			}
			if b, ok := opts["body"]; ok {
				c.hasBody = true
				loc := jsStringify.FindStringIndex(b)
				if loc == nil {
					c.bodyExpr = b
				} else {
					inner := b[loc[1]-1:]
					close, err := jsMatch(inner, 0)
					if err != nil {
						return nil, 0, fmt.Errorf("line %d: %v", c.line, err)
					}
					arg := strings.TrimSpace(inner[1:close])
					if strings.HasPrefix(arg, "{") {
						_, keys, err := jsObject(arg)
						if err != nil {
							return nil, 0, fmt.Errorf("line %d: the body of fetch(%s) cannot be read: %v", c.line, c.route, err)
						}
						c.body = keys
					} else {
						c.bodyExpr = arg
					}
				}
			}
		}
		calls = append(calls, c)
	}
	return calls, len(riderURLLiteral.FindAllString(page, -1)), nil
}

func riderHas(set map[string]string, k string) bool { _, ok := set[strings.ToLower(k)]; return ok }

// ---- the comparison ------------------------------------------------------------

func riderSetOf(xs []string) string {
	l := make([]string, 0, len(xs))
	for _, x := range xs {
		l = append(l, strings.ToLower(x))
	}
	sort.Strings(l)
	return strings.Join(l, ",")
}

func riderGroupsOf(gs [][]string) []string {
	var out []string
	for _, g := range gs {
		out = append(out, "{"+riderSetOf(g)+"}")
	}
	sort.Strings(out)
	return out
}

// riderFieldProblems compares the two sides against riderFieldContracts.
func riderFieldProblems(calls []riderCardCall, facts map[string]*riderHandlerFacts) []string {
	return riderFieldProblemsWith(calls, facts, riderFieldContracts, riderBodyNotChecked)
}

// riderFieldProblemsWith is the comparison with the table passed in, so the
// guard's own test can drive it with a table and facts written out by hand
// rather than built from the table it is checking.
func riderFieldProblemsWith(calls []riderCardCall, facts map[string]*riderHandlerFacts,
	contracts map[string]riderContract, bodyNotChecked map[string]string) []string {
	var out []string
	add := func(f string, a ...any) { out = append(out, fmt.Sprintf(f, a...)) }

	// The declared table against what the handlers are seen to do.
	for route, h := range facts {
		ct, ok := contracts[route]
		if !ok {
			add("%s is served (%s) but riderFieldContracts has no entry for it; declare what it requires, even if nothing", route, h.pos)
			continue
		}
		if riderSetOf(ct.methods) != riderSetOf(h.allowed) {
			add("riderFieldContracts says %s accepts %v, but its handler (%s) is seen accepting %v (nil: any method); "+
				"the table has drifted from the handler", route, ct.methods, h.pos, h.allowed)
		}
		for _, n := range ct.required {
			if _, ok := h.required[strings.ToLower(n)]; !ok {
				add("riderFieldContracts says %s requires %q, but nothing in its handler (%s) is seen refusing a "+
					"request without it; the table has drifted from %s", route, n, h.pos, ct.mirrors)
			}
		}
		for k, why := range h.required {
			found := false
			for _, n := range ct.required {
				found = found || strings.EqualFold(n, k)
			}
			if !found {
				add("the handler for %s requires %q (it is %s) but riderFieldContracts does not list it", route, k, why)
			}
		}
		if a, b := riderGroupsOf(ct.oneOf), riderGroupsOf(h.oneOf); strings.Join(a, " ") != strings.Join(b, " ") {
			add("riderFieldContracts says %s needs one of %v, but its handler (%s) is seen refusing a request "+
				"without one of %v", route, a, h.pos, b)
		}
	}
	for route := range contracts {
		if _, ok := facts[route]; !ok {
			add("riderFieldContracts has an entry for %s, which registerRiderHandlers does not serve", route)
		}
	}

	// The card against the handlers.
	nonLiteral := map[string]bool{}
	for _, c := range calls {
		h, ok := facts[c.route]
		if !ok {
			continue // the route guard reports an unserved URL
		}
		where := fmt.Sprintf("static/graph.gohtml:%d %s(%s)", c.line, c.kind, c.route)
		if h.allowed != nil {
			ok := false
			for _, m := range h.allowed {
				ok = ok || m == c.method
			}
			if !ok {
				add("%s is a %s, but the handler refuses anything but %v (with a JSON error and a 200, so it looks "+
					"like a refusal, not a wrong call)", where, c.method, h.allowed)
			}
		}
		body, query := riderReadsFor(h.body, c.method), riderReadsFor(h.query, c.method)
		if c.bodyExpr != "" {
			nonLiteral[c.route] = true
			if _, ok := bodyNotChecked[c.route]; !ok {
				add("%s sends a body that is not an object literal (%q), so its keys cannot be read; write the keys out "+
					"at the fetch, or declare the route in riderBodyNotChecked with where the body is built", where, c.bodyExpr)
			}
		}
		for _, k := range c.body {
			if !riderHas(body, k) {
				add("%s sends %q in its body, which the handler (%s) never reads from the body of a %s: a dead letter",
					where, k, h.pos, c.method)
			}
		}
		for _, k := range c.query {
			if !riderHas(query, k) {
				add("%s sends query key %q, which the handler (%s) never reads from the query of a %s: a dead letter",
					where, k, h.pos, c.method)
			}
		}
		if c.bodyExpr != "" {
			continue // keys unknown; declared in riderBodyNotChecked
		}
		ct := contracts[c.route]
		// A field is sent if it is where the handler reads it for this method.
		sentBody, sentQuery := map[string]string{}, map[string]string{}
		for _, k := range c.body {
			sentBody[strings.ToLower(k)] = k
		}
		for _, k := range c.query {
			sentQuery[strings.ToLower(k)] = k
		}
		sent := func(n string) bool {
			return (riderHas(body, n) && riderHas(sentBody, n)) || (riderHas(query, n) && riderHas(sentQuery, n))
		}
		for _, n := range ct.required {
			if !sent(n) {
				add("%s never sends %q where the handler reads it for a %s (%s), so EVERY call through it is refused",
					where, n, c.method, ct.mirrors)
			}
		}
		for _, g := range ct.oneOf {
			any := false
			for _, n := range g {
				any = any || sent(n)
			}
			if !any {
				add("%s sends none of %v where the handler reads them, one of which it requires, so every call through it is refused", where, g)
			}
		}
	}
	for route := range bodyNotChecked {
		if !nonLiteral[route] {
			add("riderBodyNotChecked declares %s, but no call to it sends a non-literal body any more; remove the entry so it is checked", route)
		}
	}
	sort.Strings(out)
	return out
}

func TestEveryFieldTheCardSendsIsReadAndEveryRequiredFieldIsSent(t *testing.T) {
	page, err := os.ReadFile("../static/graph.gohtml")
	if err != nil {
		t.Fatal(err)
	}
	calls, literals, err := riderCardCalls(string(page))
	if err != nil {
		t.Fatalf("the card's rider calls cannot be read, so the guard would check nothing: %v", err)
	}
	if len(calls) == 0 {
		t.Fatal("no fetch or WebSocket call to /api/rider was found in static/graph.gohtml; this guard is checking nothing")
	}
	if len(calls) != literals {
		t.Errorf("static/graph.gohtml holds %d /api/rider literals but only %d sit in a fetch(…) or new WebSocket(…) "+
			"the guard can read; a URL held in a variable or passed through a helper is not checked. Call fetch with the "+
			"literal so its fields can be compared", literals, len(calls))
	}
	for _, p := range riderSinkProblems(riderSinks) {
		t.Error(p)
	}
	facts, err := riderServerFacts(riderLoadController(t, ""))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range riderFieldProblems(calls, facts) {
		t.Error(p)
	}
	var seen []string
	for _, c := range calls {
		seen = append(seen, fmt.Sprintf("%s %s body=%v query=%v", c.method, c.route, c.body, c.query))
	}
	t.Logf("checked %d call(s):\n\t%s", len(calls), strings.Join(seen, "\n\t"))
	var routes []string
	for r := range facts {
		routes = append(routes, r)
	}
	sort.Strings(routes)
	for _, r := range routes {
		h := facts[r]
		t.Logf("server %s: methods=%v body=%v query=%v required=%v oneOf=%v", r, h.allowed, h.body, h.query, h.required, h.oneOf)
	}
}

// ---- the guard's own parts ----------------------------------------------------

func TestTheCardCallReaderSeesTheShapesItClaims(t *testing.T) {
	js := `
	fetch('/api/rider/a', {
		method: 'POST',
		// a comment holding ` + "`backticks`" + `, "quotes", (parens) and a, comma
		/* and { braces } */
		body: JSON.stringify({ session: RIDER.session, url: f(a, b), 'quoted': 1, short })
	});
	fetch('/api/rider/b?session=' + encodeURIComponent(s) + '&x=' + y).then(function (r) { return r.json(); });
	new WebSocket(proto + location.host + '/api/rider/c?session=' + id);
	fetch('/api/rider/d', { method: 'POST', body: JSON.stringify(body) });
	fetch('/api/loot');
	`
	calls, literals, err := riderCardCalls(js)
	if err != nil {
		t.Fatal(err)
	}
	if len(calls) != 4 || literals != 4 {
		t.Fatalf("%d calls / %d literals; want 4 / 4: %+v", len(calls), literals, calls)
	}
	a, b, c, d := calls[0], calls[1], calls[2], calls[3]
	if a.method != "POST" || strings.Join(a.body, ",") != "session,url,quoted,short" {
		t.Errorf("call a = %+v", a)
	}
	if b.method != "GET" || strings.Join(b.query, ",") != "session,x" || b.hasBody {
		t.Errorf("call b = %+v", b)
	}
	if c.kind != "WebSocket" || c.method != "GET" || strings.Join(c.query, ",") != "session" {
		t.Errorf("call c = %+v", c)
	}
	if d.bodyExpr != "body" || d.body != nil {
		t.Errorf("call d's non-literal body was not reported as such: %+v", d)
	}
	if _, _, err := riderCardCalls(`fetch('/api/rider/e', { method: 'POST', body: JSON.stringify({ ...rest }) });`); err == nil {
		t.Error("a spread in a body was read as if its keys were known")
	}
}

// The comparison, driven by a table and facts written out here, not built from
// riderFieldContracts: a fixture made from the table it checks agrees with it
// by construction.
func TestTheFieldChecksFireInBothDirections(t *testing.T) {
	contracts := map[string]riderContract{
		"/n": {mirrors: "n", methods: []string{"POST"}, required: []string{"session", "url"}},
		"/s": {mirrors: "s", methods: []string{"GET", "POST"}, required: []string{"session", "kind"}},
		"/a": {mirrors: "a", methods: []string{"POST"}, required: []string{"session"}, oneOf: [][]string{{"indices", "cookies"}}},
		"/i": {mirrors: "i", methods: []string{"POST"}, required: []string{"session"}},
	}
	notChecked := map[string]string{"/i": "built elsewhere"}
	facts := func() map[string]*riderHandlerFacts {
		n := newRiderHandlerFacts("/n")
		n.allowed = []string{"POST"}
		for _, k := range []string{"session", "url"} {
			riderAdd(n.body, riderAnyMethod, k)
			n.required[k] = "test"
		}
		s := newRiderHandlerFacts("/s")
		s.allowed = []string{"GET", "POST"}
		for _, k := range []string{"session", "kind", "origin"} {
			riderAdd(s.query, "GET", k)
			riderAdd(s.body, "POST", k)
		}
		riderAdd(s.body, "POST", "key")
		s.required["session"], s.required["kind"] = "test", "test"
		a := newRiderHandlerFacts("/a")
		a.allowed = []string{"POST"}
		for _, k := range []string{"session", "indices", "cookies"} {
			riderAdd(a.body, riderAnyMethod, k)
		}
		a.required["session"] = "test"
		a.oneOf = [][]string{{"cookies", "indices"}}
		i := newRiderHandlerFacts("/i")
		i.allowed = []string{"POST"}
		riderAdd(i.body, riderAnyMethod, "session")
		i.required["session"] = "test"
		return map[string]*riderHandlerFacts{"/n": n, "/s": s, "/a": a, "/i": i}
	}
	in := riderCardCall{route: "/i", method: "POST", bodyExpr: "body"}
	good := []riderCardCall{
		{route: "/n", method: "POST", body: []string{"session", "url"}},
		{route: "/s", method: "GET", query: []string{"session", "kind", "origin"}},
		{route: "/s", method: "POST", body: []string{"session", "kind", "key"}},
		{route: "/a", method: "POST", body: []string{"session", "cookies"}},
		in,
	}
	if p := riderFieldProblemsWith(good, facts(), contracts, notChecked); len(p) != 0 {
		t.Fatalf("matching calls were reported: %v", p)
	}
	cases := map[string]struct {
		call riderCardCall
		want string
	}{
		"missing required":            {riderCardCall{route: "/n", method: "POST", body: []string{"session"}}, `never sends "url"`},
		"unread key":                  {riderCardCall{route: "/n", method: "POST", body: []string{"session", "url", "target"}}, `sends "target"`},
		"wrong method":                {riderCardCall{route: "/n", method: "GET", body: []string{"session", "url"}}, "refuses anything but [POST]"},
		"wrong method, switch":        {riderCardCall{route: "/s", method: "DELETE", query: []string{"session", "kind"}}, "refuses anything but [GET POST]"},
		"oneOf unmet":                 {riderCardCall{route: "/a", method: "POST", body: []string{"session"}}, "sends none of"},
		"undeclared non-literal body": {riderCardCall{route: "/n", method: "POST", bodyExpr: "b"}, "not an object literal"},
		// The review's case: a POST that moves kind into the query string.
		"POST key in the query": {riderCardCall{route: "/s", method: "POST", body: []string{"session", "key"}, query: []string{"kind"}},
			`never sends "kind" where the handler reads it for a POST`},
		"GET key in the body": {riderCardCall{route: "/s", method: "GET", query: []string{"session"}, body: []string{"kind"}},
			`sends "kind" in its body, which the handler`},
	}
	for name, tc := range cases {
		p := strings.Join(riderFieldProblemsWith([]riderCardCall{tc.call, in}, facts(), contracts, notChecked), "\n")
		if !strings.Contains(p, tc.want) {
			t.Errorf("%s: want a problem containing %q, got:\n%s", name, tc.want, p)
		}
	}
	// The table against the handler, each way.
	drift := map[string]struct {
		mutate func(map[string]*riderHandlerFacts)
		want   string
	}{
		"declared, not enforced": {func(f map[string]*riderHandlerFacts) { delete(f["/n"].required, "url") },
			`says /n requires "url", but nothing in its handler`},
		"enforced, not declared": {func(f map[string]*riderHandlerFacts) { f["/n"].required["token"] = "passed to riderLookup" },
			`requires "token"`},
		"method drift": {func(f map[string]*riderHandlerFacts) { f["/s"].allowed = nil },
			"says /s accepts [GET POST], but its handler"},
		"oneOf drift": {func(f map[string]*riderHandlerFacts) { f["/a"].oneOf = nil },
			"says /a needs one of"},
		"unserved entry": {func(f map[string]*riderHandlerFacts) { delete(f, "/n") }, "which registerRiderHandlers does not serve"},
		"undeclared route": {func(f map[string]*riderHandlerFacts) { f["/new"] = newRiderHandlerFacts("/new") },
			"/new is served"},
	}
	for name, tc := range drift {
		f := facts()
		tc.mutate(f)
		if p := strings.Join(riderFieldProblemsWith([]riderCardCall{in}, f, contracts, notChecked), "\n"); !strings.Contains(p, tc.want) {
			t.Errorf("%s: want a problem containing %q, got:\n%s", name, tc.want, p)
		}
	}
	if p := strings.Join(riderFieldProblemsWith(nil, facts(), contracts, notChecked), "\n"); !strings.Contains(p, "riderBodyNotChecked declares /i") {
		t.Errorf("a stale riderBodyNotChecked entry was not reported:\n%s", p)
	}
}

// A sink whose probe shows it does not refuse an empty value fails the guard;
// so does one that refuses everything alike.
func TestASinkThatDoesNotRefuseTheEmptyValueFailsTheGuard(t *testing.T) {
	sinks := map[string][]riderSink{
		"lenient": {{probe: func() (error, error) { return nil, nil }}},
		"blanket": {{probe: func() (error, error) { return errors.New("no"), errors.New("no") }}},
		"honest":  {{probe: func() (error, error) { return errors.New("empty"), nil }}},
	}
	p := strings.Join(riderSinkProblems(sinks), "\n")
	if !strings.Contains(p, "lenient refuses an empty value") || !strings.Contains(p, "blanket refuses a usable value") ||
		strings.Contains(p, "honest") {
		t.Errorf("the sink probes were misjudged:\n%s", p)
	}
}

// What the reader derives from the real handlers, for the shapes the review
// found unread: a switch-shaped handler's methods, its reads filed per method,
// and requirements reached through each kind of derivation. Pinned by value so
// a reader that silently derives nothing cannot pass by agreeing with an empty
// table.
func TestTheServerReaderDerivesTheShapesTheHandlersUse(t *testing.T) {
	facts, err := riderServerFacts(riderLoadController(t, ""))
	if err != nil {
		t.Fatal(err)
	}
	st := facts["/api/rider/storage"]
	if riderSetOf(st.allowed) != "get,post" {
		t.Errorf("storage's switch on the method was not read: %v", st.allowed)
	}
	if riderHas(st.query["POST"], "kind") || riderHas(riderReadsFor(st.query, "POST"), "kind") {
		t.Errorf("storage's query reads were filed under POST: %v", st.query)
	}
	if !riderHas(riderReadsFor(st.query, "GET"), "kind") || !riderHas(riderReadsFor(st.body, "POST"), "kind") ||
		riderHas(riderReadsFor(st.body, "GET"), "kind") {
		t.Errorf("storage's reads are not filed by method: body=%v query=%v", st.body, st.query)
	}
	for route, want := range map[string]string{
		"/api/rider/storage":    "kind",    // riderStorageKind
		"/api/rider/start":      "mode",    // riderStart, a struct-field sink
		"/api/rider/navigate":   "url",     // riderNavigateURL
		"/api/rider/apply":      "url",     // riderApplyToRideRefusing, not acted on
		"/api/rider/authtokens": "indices", // an if that returns
		"/api/rider/input":      "event",   // riderInputCDP, a struct-field sink
		"/api/rider/stream":     "session", // riderLookup on a query local
	} {
		if _, ok := facts[route].required[want]; !ok {
			t.Errorf("%s: %q was not derived as required: %v", route, want, facts[route].required)
		}
	}
	if g := riderGroupsOf(facts["/api/rider/apply"].oneOf); strings.Join(g, " ") != "{cookies,indices}" {
		t.Errorf("apply's one-of was not derived from its if: %v", g)
	}
}
