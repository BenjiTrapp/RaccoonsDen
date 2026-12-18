// Package rules holds the tamper rule model, validates it, and encodes it for
// the agent.
package rules

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"unicode/utf8"
)

// Action values must match enum tlsi_rule_action.
const (
	ActionModify = 0
	ActionDrop   = 1
	ActionDelay  = 2
	// ActionHold blocks a matching segment on the target and asks the operator
	// to Forward/Drop/Replace it interactively (Burp/Hetty-style). The agent
	// fails open after its hold timeout, so a hold rule never hangs the target.
	ActionHold = 3
)

const MaxRules = 64

// Rule is the shape exchanged with the browser UI.
type Rule struct {
	ID      uint32 `json:"id"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	// "in" or "out", from the hooked process's point of view.
	Direction string `json:"direction"`
	// "modify", "drop" or "delay".
	Action  string `json:"action"`
	Target  string `json:"target"`
	Pattern string `json:"pattern"`
	Replace string `json:"replace"`
	Limit   uint32 `json:"limit"`
	DelayMS uint32 `json:"delayMs"`
	// Hits is maintained by the viewer from MODIFIED frames, so the UI can
	// show whether a rule is actually firing.
	Hits uint64 `json:"hits"`
}

type Set struct {
	mu     sync.RWMutex
	rules  []Rule
	nextID uint32
	// version increments on every mutation so the API can tell clients
	// whether their view is stale.
	version uint64
}

func NewSet() *Set {
	return &Set{nextID: 1}
}

func (s *Set) List() []Rule {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Rule, len(s.rules))
	copy(out, s.rules)
	return out
}

func (s *Set) Version() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.version
}

// Upsert validates and stores a rule. A zero ID means insert.
func (s *Set) Upsert(r Rule) (Rule, error) {
	if err := Validate(r); err != nil {
		return Rule{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if r.ID == 0 {
		if len(s.rules) >= MaxRules {
			return Rule{}, fmt.Errorf("rule limit of %d reached", MaxRules)
		}
		r.ID = s.nextID
		s.nextID++
		s.rules = append(s.rules, r)
		s.version++
		return r, nil
	}

	for i := range s.rules {
		if s.rules[i].ID == r.ID {
			r.Hits = s.rules[i].Hits // hit counts survive edits
			s.rules[i] = r
			s.version++
			return r, nil
		}
	}
	return Rule{}, fmt.Errorf("no rule with id %d", r.ID)
}

func (s *Set) Delete(id uint32) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.rules {
		if s.rules[i].ID == id {
			s.rules = append(s.rules[:i], s.rules[i+1:]...)
			s.version++
			return true
		}
	}
	return false
}

func (s *Set) RecordHit(id uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.rules {
		if s.rules[i].ID == id {
			s.rules[i].Hits++
			return
		}
	}
}

func Validate(r Rule) error {
	switch r.Direction {
	case "in", "out":
	default:
		return fmt.Errorf("direction must be \"in\" or \"out\", got %q", r.Direction)
	}
	switch r.Action {
	case "modify":
		if strings.TrimSpace(r.Pattern) == "" {
			return fmt.Errorf("a modify rule needs a pattern, otherwise it would rewrite every byte")
		}
	case "drop":
	case "delay":
		if r.DelayMS == 0 {
			return fmt.Errorf("a delay rule needs delayMs > 0")
		}
		if r.DelayMS > 60000 {
			return fmt.Errorf("delayMs above 60000 would stall the hooked process for a minute")
		}
	case "hold":
		// A hold with no pattern intercepts every segment in its direction,
		// which is exactly the "intercept all" toggle, so an empty pattern is
		// allowed here (unlike modify).
	default:
		return fmt.Errorf("action must be modify, drop, delay or hold, got %q", r.Action)
	}

	// Compile both patterns here so the operator gets the error in the UI
	// rather than a silent skip inside the agent.
	if err := checkPattern("pattern", r.Pattern); err != nil {
		return err
	}
	if err := checkPattern("target", r.Target); err != nil {
		return err
	}
	return nil
}

// checkPattern is a best-effort syntax check.
//
// Go's regexp and the agent's regcomp(3) do not agree on everything: Go works
// on UTF-8 runes and rejects lone high bytes, while POSIX regcomp works on
// bytes and is perfectly happy to match \xff. So a translated pattern that is
// not valid UTF-8 is a byte pattern we cannot pre-validate here; the agent is
// the authority and will log a skip if it disagrees. Catching the ordinary
// ASCII mistakes in the UI is still worth it.
func checkPattern(field, pat string) error {
	if pat == "" {
		return nil
	}
	translated := ToPOSIX(pat)
	if !utf8.ValidString(translated) {
		return nil
	}
	if _, err := regexp.CompilePOSIX(translated); err != nil {
		return fmt.Errorf("%s is not a valid POSIX regex after translation: %w", field, err)
	}
	return nil
}

// ToPOSIX rewrites the PCRE constructs people reflexively type into something
// regcomp(3) understands. The agent compiles with REG_EXTENDED, where neither
// the \d family nor the \r family is defined, so a rule written as
// (\d+\.\d+\.\d+\.\d+) or User-Agent: [^\r]+ would otherwise be silently
// mangled: regcomp reads \r as a literal "r" and the match stops at the first
// letter r it meets.
//
// Character-class shorthands inside an existing bracket expression are expanded
// to their class body instead of a full bracket, so [\d.] becomes [0-9.] rather
// than nesting. Control escapes become the literal byte, which POSIX treats as
// an ordinary character in both contexts.
func ToPOSIX(pat string) string {
	var out strings.Builder
	out.Grow(len(pat) + 16)

	inBracket := false
	for i := 0; i < len(pat); i++ {
		c := pat[i]

		if c == '\\' && i+1 < len(pat) {
			n := pat[i+1]

			// Control escapes: emit the byte itself.
			if b, ok := controlEscape(n); ok {
				out.WriteByte(b)
				i++
				continue
			}

			// \xHH hex escape, for matching binary protocols.
			if n == 'x' && i+3 < len(pat) {
				if b, ok := hexByte(pat[i+2], pat[i+3]); ok {
					out.WriteByte(b)
					i += 3
					continue
				}
			}

			var bare, class string
			switch n {
			case 'd':
				bare, class = "[0-9]", "0-9"
			case 'D':
				bare, class = "[^0-9]", "^0-9"
			case 'w':
				bare, class = "[A-Za-z0-9_]", "A-Za-z0-9_"
			case 'W':
				bare, class = "[^A-Za-z0-9_]", "^A-Za-z0-9_"
			case 's':
				bare, class = "[[:space:]]", "[:space:]"
			case 'S':
				bare, class = "[^[:space:]]", "^[:space:]"
			}
			if bare != "" {
				if inBracket {
					out.WriteString(class)
				} else {
					out.WriteString(bare)
				}
				i++
				continue
			}

			// Any other escape passes through untouched, including \. and \\.
			out.WriteByte(c)
			out.WriteByte(n)
			i++
			continue
		}

		switch {
		case c == '[' && !inBracket:
			inBracket = true
		case c == ']' && inBracket:
			inBracket = false
		}
		out.WriteByte(c)
	}
	return out.String()
}

func controlEscape(c byte) (byte, bool) {
	switch c {
	case 'r':
		return '\r', true
	case 'n':
		return '\n', true
	case 't':
		return '\t', true
	case 'f':
		return '\f', true
	case 'v':
		return '\v', true
	case 'a':
		return 0x07, true
	case '0':
		return 0x00, true
	}
	return 0, false
}

func hexByte(hi, lo byte) (byte, bool) {
	h, ok1 := hexNibble(hi)
	l, ok2 := hexNibble(lo)
	if !ok1 || !ok2 {
		return 0, false
	}
	return h<<4 | l, true
}

func hexNibble(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// Encode produces a TLSI_FRAME_RULES payload containing only enabled rules.
func (s *Set) Encode() []byte {
	s.mu.RLock()
	defer s.mu.RUnlock()

	active := make([]Rule, 0, len(s.rules))
	for _, r := range s.rules {
		if r.Enabled {
			active = append(active, r)
		}
	}
	if len(active) > MaxRules {
		active = active[:MaxRules]
	}

	var body bytes.Buffer
	var scratch [8]byte

	putU16 := func(v uint16) {
		binary.LittleEndian.PutUint16(scratch[:2], v)
		body.Write(scratch[:2])
	}
	putU32 := func(v uint32) {
		binary.LittleEndian.PutUint32(scratch[:4], v)
		body.Write(scratch[:4])
	}
	putStr := func(s string) {
		if len(s) > 0xffff {
			s = s[:0xffff]
		}
		putU16(uint16(len(s)))
		body.WriteString(s)
	}

	putU16(uint16(len(active)))
	putU16(0)

	for _, r := range active {
		dir := uint8(0)
		if r.Direction == "in" {
			dir = 1
		}
		action := uint8(ActionModify)
		switch r.Action {
		case "drop":
			action = ActionDrop
		case "delay":
			action = ActionDelay
		case "hold":
			action = ActionHold
		}

		putU32(r.ID)
		body.WriteByte(dir)
		body.WriteByte(action)
		putU16(0)
		putU32(r.Limit)
		putU32(r.DelayMS)
		putStr(ToPOSIX(r.Target))
		putStr(ToPOSIX(r.Pattern))
		putStr(r.Replace)
	}

	return body.Bytes()
}
