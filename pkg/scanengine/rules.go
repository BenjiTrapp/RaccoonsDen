package scanengine

import (
	"bytes"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// A small rule engine, deliberately a SUBSET of YARA and honest about it. The
// vendor engine compiles real YARA through its own export (SetCustomYARARules);
// this is what Builtin can do with no third-party binary and no cgo, so a caller
// with rules can still use them on a host that cannot load the DLL.
//
// SUPPORTED
//
//	rule NAME [: tag ...] {
//	  meta:
//	    weight = 3.5            # contribution to the score (default 3.0)
//	  strings:
//	    $a = "text" nocase wide ascii fullword
//	    $b = { DE AD ?? EF }    # ?? is a wildcard byte
//	  condition:
//	    any of them | all of them | 2 of them
//	    $a and $b | $a or $b | not $a | ( ... )
//	    #a > 2 | #a >= 1 | #a == 4 | #a < 3 | #a <= 9
//	}
//
// NOT SUPPORTED (and therefore not silently approximated): module imports
// (pe.*, math.*), regex strings, `for` loops, `uint32()`, `defined`, external
// references, and `of (set)` beyond a literal list. A rule using these fails to
// compile with a message naming the token, rather than matching nothing or
// everything.

// ruleSet is a compiled set of rules.
type ruleSet struct {
	rules []*compiledRule
}

type compiledRule struct {
	name   string
	weight float64
	strs   []*compiledString
	cond   condNode
	allIDs []string
}

type compiledString struct {
	id  string
	mat func(data []byte) int
}

// RuleError is a compile failure with the rule name and a reason.
type RuleError struct{ Rule, Reason string }

func (e RuleError) Error() string {
	if e.Rule == "" {
		return "rule: " + e.Reason
	}
	return "rule " + e.Rule + ": " + e.Reason
}

// CompileRules parses the subset above. An empty input compiles to an empty set,
// which matches nothing (not everything).
func CompileRules(src []byte) (*ruleSet, error) {
	rs := &ruleSet{}
	text := string(src)
	for {
		i := findRuleKeyword(text)
		if i < 0 {
			break
		}
		rest := text[i:]
		body, name, consumed, err := extractRule(rest)
		if err != nil {
			return nil, err
		}
		r, err := compileOne(name, body)
		if err != nil {
			return nil, err
		}
		rs.rules = append(rs.rules, r)
		text = rest[consumed:]
	}
	return rs, nil
}

// findRuleKeyword returns the index of a top-level `rule` token, skipping
// comments so `// rule x` does not start a rule.
func findRuleKeyword(s string) int {
	i := 0
	for i < len(s) {
		// skip line comments
		if strings.HasPrefix(s[i:], "//") {
			nl := strings.IndexByte(s[i:], '\n')
			if nl < 0 {
				return -1
			}
			i += nl + 1
			continue
		}
		// skip block comments
		if strings.HasPrefix(s[i:], "/*") {
			end := strings.Index(s[i+2:], "*/")
			if end < 0 {
				return -1
			}
			i += 2 + end + 2
			continue
		}
		if isWordBoundary(s, i) && strings.HasPrefix(s[i:], "rule") && isSpace(s, i+4) {
			return i
		}
		i++
	}
	return -1
}

// extractRule reads `rule NAME { ... }` at the start of s, brace-balanced.
func extractRule(s string) (body, name string, consumed int, err error) {
	open := strings.IndexByte(s, '{')
	if open < 0 {
		return "", "", 0, RuleError{Reason: "expected '{' after rule name"}
	}
	head := strings.TrimSpace(s[len("rule"):open])
	// name [: tags]
	if k := strings.IndexByte(head, ':'); k >= 0 {
		name = strings.TrimSpace(head[:k])
	} else {
		name = head
	}
	fields := strings.Fields(name)
	if len(fields) == 0 {
		return "", "", 0, RuleError{Reason: "rule has no name"}
	}
	name = fields[0]

	depth := 0
	for i := open; i < len(s); i++ {
		switch s[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return s[open+1 : i], name, i + 1, nil
			}
		}
	}
	return "", "", 0, RuleError{Rule: name, Reason: "unterminated rule body"}
}

func compileOne(name, body string) (*compiledRule, error) {
	r := &compiledRule{name: name, weight: 3.0}
	strSec, condSec, metaSec := splitSections(body)

	if metaSec != "" {
		for _, line := range strings.Split(metaSec, "\n") {
			k, v, ok := splitAssignment(line)
			if !ok {
				continue
			}
			if strings.EqualFold(k, "weight") {
				f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
				if err != nil {
					return nil, RuleError{name, fmt.Sprintf("meta weight %q is not a number", v)}
				}
				r.weight = f
			}
		}
	}

	for _, line := range strings.Split(strSec, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		cs, err := compileString(line)
		if err != nil {
			return nil, RuleError{name, err.Error()}
		}
		r.strs = append(r.strs, cs)
		r.allIDs = append(r.allIDs, cs.id)
	}

	condText := strings.TrimSpace(condSec)
	if condText == "" {
		return nil, RuleError{name, "no condition"}
	}
	cond, err := parseCondition(condText)
	if err != nil {
		return nil, RuleError{name, err.Error()}
	}
	r.cond = cond
	return r, nil
}

// splitSections pulls the meta/strings/condition bodies out of a rule. The
// section keywords may sit at the start of a line (the usual layout) OR run
// together on one line, which YARA allows; content runs from just after a
// keyword to the next keyword.
//
// Sections are located by a scan that SKIPS QUOTED LITERALS, so a string value
// like "condition: x" is data, not a section header. A plain word-boundary check
// would have split the rule on that literal and silently dropped the string.
func splitSections(body string) (strsSec, condSec, metaSec string) {
	type mark struct {
		name string
		at   int
	}
	keywords := []string{"meta:", "strings:", "condition:"}
	var marks []mark
	inQuote := false
	for i := 0; i < len(body); {
		c := body[i]
		if c == '\\' && inQuote && i+1 < len(body) {
			i += 2 // an escaped character inside a literal, e.g. \"
			continue
		}
		if c == '"' {
			inQuote = !inQuote
			i++
			continue
		}
		matched := false
		if !inQuote {
			for _, kw := range keywords {
				if strings.HasPrefix(body[i:], kw) && (i == 0 || !isWordByte(body[i-1])) {
					marks = append(marks, mark{kw, i})
					i += len(kw)
					matched = true
					break
				}
			}
		}
		if !matched {
			i++
		}
	}
	sort.Slice(marks, func(i, j int) bool { return marks[i].at < marks[j].at })
	for i, m := range marks {
		start := m.at + len(m.name)
		end := len(body)
		if i+1 < len(marks) {
			end = marks[i+1].at
		}
		content := body[start:end]
		switch m.name {
		case "strings:":
			strsSec += content
		case "condition:":
			condSec += content
		case "meta:":
			metaSec += content
		}
	}
	return strsSec, condSec, metaSec
}

func splitAssignment(line string) (k, v string, ok bool) {
	i := strings.IndexByte(line, '=')
	if i < 0 {
		return "", "", false
	}
	return strings.TrimSpace(line[:i]), strings.TrimSpace(strings.Trim(line[i+1:], `"`)), true
}

// compileString parses one `$id = "..." flags` or `$id = { hex }` line.
func compileString(line string) (*compiledString, error) {
	eq := strings.IndexByte(line, '=')
	if eq < 0 {
		return nil, fmt.Errorf("string line %q is not $id = ...", line)
	}
	id := strings.TrimSpace(line[:eq])
	if !strings.HasPrefix(id, "$") {
		return nil, fmt.Errorf("string line %q is not $id = ...", line)
	}
	key := strings.TrimPrefix(id, "$")
	rhs := strings.TrimSpace(line[eq+1:])

	if strings.HasPrefix(rhs, "{") {
		end := strings.IndexByte(rhs, '}')
		if end < 0 {
			return nil, fmt.Errorf("hex string %s missing '}'", id)
		}
		pat, err := parseHexPattern(rhs[1:end])
		if err != nil {
			return nil, err
		}
		return &compiledString{id: key, mat: hexMatcher(pat)}, nil
	}
	if !strings.HasPrefix(rhs, `"`) {
		return nil, fmt.Errorf("string %s value must be quoted or hex", id)
	}
	end := strings.LastIndexByte(rhs, '"')
	if end == 0 {
		return nil, fmt.Errorf("string %s has an unterminated value", id)
	}
	lit := rhs[1:end]
	flags := strings.Fields(rhs[end+1:])
	m, err := textMatcher(lit, flags)
	if err != nil {
		return nil, fmt.Errorf("string %s: %w", id, err)
	}
	return &compiledString{id: key, mat: m}, nil
}

func textMatcher(lit string, flags []string) (func([]byte) int, error) {
	var nocase, wide, fullword bool
	ascii := true
	asciiRequested := false
	for _, fl := range flags {
		switch strings.ToLower(fl) {
		case "nocase":
			nocase = true
		case "wide":
			wide = true
		case "ascii":
			ascii = true
			asciiRequested = true
		case "fullword":
			fullword = true
		default:
			return nil, fmt.Errorf("unsupported string modifier %q", fl)
		}
	}
	// YARA semantics: a string is ASCII unless told otherwise, and `wide` ON ITS
	// OWN means wide only. `ascii wide` is what searches both, so a bare `wide`
	// must turn ASCII off or the rule silently over-matches.
	if wide && !asciiRequested {
		ascii = false
	}
	pat := []byte(lit)
	return func(data []byte) int {
		n := 0
		if ascii {
			n += countPattern(data, pat, nocase, fullword)
		}
		if wide {
			n += countPattern(data, toWide(pat), false, fullword)
		}
		return n
	}, nil
}

func countPattern(data, pat []byte, nocase, fullword bool) int {
	if len(pat) == 0 {
		return 0
	}
	n := 0
	for i := 0; i+len(pat) <= len(data); {
		ok := false
		if nocase {
			ok = bytes.EqualFold(data[i:i+len(pat)], pat)
		} else {
			ok = bytes.Equal(data[i:i+len(pat)], pat)
		}
		if ok && fullword {
			ok = wordBoundary(data, i, len(pat))
		}
		if ok {
			n++
			i += len(pat)
			continue
		}
		i++
	}
	return n
}

func wordBoundary(data []byte, off, n int) bool {
	if off > 0 && isWordByte(data[off-1]) {
		return false
	}
	if off+n < len(data) && isWordByte(data[off+n]) {
		return false
	}
	return true
}

func isWordByte(b byte) bool {
	return b == '_' || (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func toWide(p []byte) []byte {
	out := make([]byte, 0, len(p)*2)
	for _, b := range p {
		out = append(out, b, 0)
	}
	return out
}

// parseHexPattern turns "DE AD ?? EF" into bytes, with -1 for a wildcard.
func parseHexPattern(s string) ([]int, error) {
	var out []int
	for _, f := range strings.Fields(s) {
		switch f {
		case "??", "?":
			out = append(out, -1)
		default:
			v, err := strconv.ParseUint(f, 16, 8)
			if err != nil {
				return nil, fmt.Errorf("bad hex byte %q", f)
			}
			out = append(out, int(v))
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("empty hex pattern")
	}
	return out, nil
}

func hexMatcher(pat []int) func([]byte) int {
	return func(data []byte) int {
		n := 0
		for i := 0; i+len(pat) <= len(data); i++ {
			match := true
			for j, b := range pat {
				if b >= 0 && data[i+j] != byte(b) {
					match = false
					break
				}
			}
			if match {
				n++
			}
		}
		return n
	}
}

// --- condition parsing ------------------------------------------------------

type condNode interface {
	eval(counts map[string]int, allIDs []string) bool
}

type andNode struct{ l, r condNode }
type orNode struct{ l, r condNode }
type notNode struct{ n condNode }
type strNode struct{ id string }
type countNode struct {
	id string
	op string
	n  int
}
type ofNode struct {
	min  int
	ids  []string // nil means "them"
	impl bool
}

func (n andNode) eval(c map[string]int, ids []string) bool {
	return n.l.eval(c, ids) && n.r.eval(c, ids)
}
func (n orNode) eval(c map[string]int, ids []string) bool {
	return n.l.eval(c, ids) || n.r.eval(c, ids)
}
func (n notNode) eval(c map[string]int, ids []string) bool { return !n.n.eval(c, ids) }
func (n strNode) eval(c map[string]int, _ []string) bool   { return c[n.id] > 0 }
func (n countNode) eval(c map[string]int, _ []string) bool {
	got := c[n.id]
	switch n.op {
	case ">":
		return got > n.n
	case ">=":
		return got >= n.n
	case "<":
		return got < n.n
	case "<=":
		return got <= n.n
	case "==":
		return got == n.n
	}
	return false
}
func (n ofNode) eval(c map[string]int, allIDs []string) bool {
	ids := n.ids
	if ids == nil {
		ids = allIDs
	}
	matched := 0
	for _, id := range ids {
		if c[id] > 0 {
			matched++
		}
	}
	if n.impl { // all
		return matched == len(ids) && len(ids) > 0
	}
	return matched >= n.min
}

type token struct {
	kind string // "str"/"cnt" carry the BARE string name (no $ or #), "kw", "num", "op", "(", ")"
	val  string
	num  int
}

func parseCondition(s string) (condNode, error) {
	toks, err := lexCondition(s)
	if err != nil {
		return nil, err
	}
	p := &condParser{toks: toks}
	n, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	if p.pos != len(p.toks) {
		return nil, fmt.Errorf("unexpected token %q in condition", p.toks[p.pos].val)
	}
	return n, nil
}

func lexCondition(s string) ([]token, error) {
	var toks []token
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '(':
			toks = append(toks, token{kind: "("})
			i++
		case c == ')':
			toks = append(toks, token{kind: ")"})
			i++
		case c == '$' || c == '#':
			j := i + 1
			for j < len(s) && isWordByte(s[j]) {
				j++
			}
			kind := "str"
			if c == '#' {
				kind = "cnt"
			}
			// The key is the bare name: $a and #a refer to the same string, so
			// both must index the same counts entry.
			toks = append(toks, token{kind: kind, val: s[i+1 : j]})
			i = j
		case c == '>' || c == '<':
			if i+1 < len(s) && s[i+1] == '=' {
				toks = append(toks, token{kind: "op", val: string(c) + "="})
				i += 2
			} else {
				toks = append(toks, token{kind: "op", val: string(c)})
				i++
			}
		case c == '=':
			if i+1 < len(s) && s[i+1] == '=' {
				toks = append(toks, token{kind: "op", val: "=="})
				i += 2
			} else {
				return nil, fmt.Errorf("condition uses '=' (assign); comparisons must be '=='")
			}
		case c >= '0' && c <= '9':
			j := i
			for j < len(s) && s[j] >= '0' && s[j] <= '9' {
				j++
			}
			v, _ := strconv.Atoi(s[i:j])
			toks = append(toks, token{kind: "num", val: s[i:j], num: v})
			i = j
		case isWordByte(c):
			j := i
			for j < len(s) && isWordByte(s[j]) {
				j++
			}
			toks = append(toks, token{kind: "kw", val: strings.ToLower(s[i:j])})
			i = j
		default:
			return nil, fmt.Errorf("unexpected character %q in condition", string(c))
		}
	}
	return toks, nil
}

type condParser struct {
	toks []token
	pos  int
}

func (p *condParser) peek() (token, bool) {
	if p.pos < len(p.toks) {
		return p.toks[p.pos], true
	}
	return token{}, false
}
func (p *condParser) next() token {
	t := p.toks[p.pos]
	p.pos++
	return t
}

func (p *condParser) parseOr() (condNode, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for {
		t, ok := p.peek()
		if !ok || t.kind != "kw" || t.val != "or" {
			return left, nil
		}
		p.next()
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		left = orNode{left, right}
	}
}

func (p *condParser) parseAnd() (condNode, error) {
	left, err := p.parseFactor()
	if err != nil {
		return nil, err
	}
	for {
		t, ok := p.peek()
		if !ok || t.kind != "kw" || t.val != "and" {
			return left, nil
		}
		p.next()
		right, err := p.parseFactor()
		if err != nil {
			return nil, err
		}
		left = andNode{left, right}
	}
}

func (p *condParser) parseFactor() (condNode, error) {
	t, ok := p.peek()
	if !ok {
		return nil, fmt.Errorf("condition ended early")
	}
	switch {
	case t.kind == "kw" && t.val == "not":
		p.next()
		n, err := p.parseFactor()
		if err != nil {
			return nil, err
		}
		return notNode{n}, nil
	case t.kind == "(":
		p.next()
		n, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		if tt, ok := p.peek(); !ok || tt.kind != ")" {
			return nil, fmt.Errorf("missing ')' in condition")
		}
		p.next()
		return n, nil
	case t.kind == "str":
		p.next()
		return strNode{t.val}, nil
	case t.kind == "cnt":
		p.next()
		op, ok := p.peek()
		if !ok || op.kind != "op" {
			return nil, fmt.Errorf("count %s must be followed by a comparison", t.val)
		}
		p.next()
		num, ok := p.peek()
		if !ok || num.kind != "num" {
			return nil, fmt.Errorf("comparison after %s needs a number", t.val)
		}
		p.next()
		return countNode{t.val, op.val, num.num}, nil
	case t.kind == "num" || (t.kind == "kw" && (t.val == "any" || t.val == "all")):
		return p.parseOf()
	}
	return nil, fmt.Errorf("unexpected token %q in condition", t.val)
}

func (p *condParser) parseOf() (condNode, error) {
	t := p.next()
	n := ofNode{}
	switch {
	case t.kind == "num":
		n.min = t.num
	case t.val == "any":
		n.min = 1
	case t.val == "all":
		n.impl = true
	default:
		return nil, fmt.Errorf("expected any/all/N before 'of', got %q", t.val)
	}
	of, ok := p.peek()
	if !ok || of.kind != "kw" || of.val != "of" {
		return nil, fmt.Errorf("expected 'of' in condition")
	}
	p.next()
	// "them" or "(" $a, $b ")"
	th, ok := p.peek()
	if ok && th.kind == "kw" && th.val == "them" {
		p.next()
		return n, nil
	}
	if ok && th.kind == "(" {
		p.next()
		for {
			id, ok := p.peek()
			if !ok {
				return nil, fmt.Errorf("unterminated 'of (' list")
			}
			if id.kind == ")" {
				p.next()
				break
			}
			if id.kind != "str" {
				return nil, fmt.Errorf("'of (' list takes $-strings, got %q", id.val)
			}
			n.ids = append(n.ids, id.val)
			p.next()
			if c, ok := p.peek(); ok && c.kind == "kw" && c.val == "and" {
				// tolerate "and" between ids
				p.next()
			}
		}
		return n, nil
	}
	return nil, fmt.Errorf("expected 'them' or a string list after 'of'")
}

// --- matching ---------------------------------------------------------------

// Match runs every rule over a buffer and returns a Finding per rule that fired.
func (rs *ruleSet) Match(data []byte) []Finding {
	if rs == nil || len(rs.rules) == 0 {
		return nil
	}
	var findings []Finding
	for _, r := range rs.rules {
		counts := make(map[string]int, len(r.strs))
		for _, s := range r.strs {
			counts[s.id] = s.mat(data)
		}
		if r.cond.eval(counts, r.allIDs) {
			findings = append(findings, Finding{
				ID:     "rule." + r.name,
				Desc:   "matches rule " + r.name,
				Weight: r.weight,
			})
		}
	}
	return findings
}

// count returns the number of compiled rules, for telemetry.
func (rs *ruleSet) count() int {
	if rs == nil {
		return 0
	}
	return len(rs.rules)
}

// --- small lexical helpers --------------------------------------------------

func isWordBoundary(s string, i int) bool {
	if i > 0 && isWordByte(s[i-1]) {
		return false
	}
	if i+4 < len(s) && isWordByte(s[i+4]) {
		return false
	}
	return true
}

func isSpace(s string, i int) bool {
	if i >= len(s) {
		return false
	}
	switch s[i] {
	case ' ', '\t', '\n', '\r', '{':
		return true
	}
	return false
}
