package evasion

// Import and export of the Cobalt Strike malleable C2 profile language.
//
// WHY A TRANSLATOR AND NOT A SECOND PROFILE FORMAT. This console's own profile
// is a struct (NetworkConfig): user agent, uTLS ClientHello family, headers,
// poll URL, rotating endpoints, SNI, timing fences. A malleable C2 profile is a
// small LANGUAGE, and the two overlap only partly. The honest thing is therefore
// not to claim compatibility but to translate what maps and NAME what does not —
// which is what Import returns alongside the config.
//
// WHAT THE LANGUAGE CAN SAY THAT THIS TRANSPORT CANNOT. A malleable profile does
// not merely set headers: it says WHERE the beacon's metadata lives and HOW it is
// encoded —
//
//	metadata { base64url; prepend "xoxb-"; header "Authorization"; }
//
// means "base64url the session metadata, prefix it with xoxb- and put it in the
// Authorization header". This transport has no such placement language: it has
// its own framing, and the profile's transform blocks have nowhere to go. Every
// one of them is reported as Unmapped with that reason rather than silently
// dropped, because a profile that imports "successfully" while discarding the
// half that made it convincing is worse than a refusal.
//
// The server-side blocks are a second case of the same thing. In Cobalt Strike
// the team server shapes its RESPONSES from the profile; here the C2 is this
// console and its responses are not profile-driven, so `server { … }` is read,
// reported, and not applied.
//
// Verified against eight real community-style profiles (Slack, Amazon CDN,
// Google APIs, OneDrive, jQuery CDN, GitHub API, Outlook/O365, Cloudflare
// Workers) during development.

import (
	"fmt"
	"strconv"
	"strings"
)

// ── tokenizer ───────────────────────────────────────────────────────────────

type mTokKind int

const (
	mTokWord mTokKind = iota
	mTokString
	mTokOpen  // {
	mTokClose // }
	mTokSemi  // ;
)

type mTok struct {
	kind mTokKind
	val  string
	line int
}

// lexMalleable turns profile text into tokens. The language is small: comments
// to end of line, double-quoted strings with backslash escapes, braces,
// semicolons and bare words.
func lexMalleable(src string) ([]mTok, error) {
	var out []mTok
	line := 1
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case c == '\n':
			line++
			i++
		case c == ' ' || c == '\t' || c == '\r':
			i++
		case c == '#':
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case c == '{':
			out = append(out, mTok{mTokOpen, "{", line})
			i++
		case c == '}':
			out = append(out, mTok{mTokClose, "}", line})
			i++
		case c == ';':
			out = append(out, mTok{mTokSemi, ";", line})
			i++
		case c == '"':
			var sb strings.Builder
			// closed tracks whether the terminating quote was actually found. The
			// first version only rejected a newline INSIDE the string, so a file
			// ending mid-string (`set useragent "oops;`) was accepted and the rest
			// of the profile silently became part of that value.
			closed := false
			i++
			for i < len(src) {
				if src[i] == '\\' && i+1 < len(src) {
					// Profiles carry \" and \\ routinely (a JSON prepend is full
					// of them); \n and \t appear too.
					switch src[i+1] {
					case 'n':
						sb.WriteByte('\n')
					case 't':
						sb.WriteByte('\t')
					case 'r':
						sb.WriteByte('\r')
					default:
						sb.WriteByte(src[i+1])
					}
					i += 2
					continue
				}
				if src[i] == '"' {
					i++
					closed = true
					break
				}
				if src[i] == '\n' {
					return nil, fmt.Errorf("line %d: unterminated string", line)
				}
				sb.WriteByte(src[i])
				i++
			}
			if !closed {
				return nil, fmt.Errorf("line %d: unterminated string (reached the end of the profile)", line)
			}
			out = append(out, mTok{mTokString, sb.String(), line})
		default:
			start := i
			for i < len(src) && !strings.ContainsRune(" \t\r\n{};\"#", rune(src[i])) {
				i++
			}
			if i == start {
				return nil, fmt.Errorf("line %d: unexpected %q", line, string(c))
			}
			out = append(out, mTok{mTokWord, src[start:i], line})
		}
	}
	return out, nil
}

// ── parse tree ──────────────────────────────────────────────────────────────

// MalleableBlock is one `name [label] { … }` block.
type MalleableBlock struct {
	Name     string            `json:"name"`
	Label    string            `json:"label,omitempty"` // e.g. transform-x86 "…"
	Sets     map[string]string `json:"sets,omitempty"`  // set k "v";
	Headers  [][2]string       `json:"headers,omitempty"`
	Params   [][2]string       `json:"params,omitempty"`
	Terms    []string          `json:"terms,omitempty"` // bare: base64url; mask; print;
	Children []*MalleableBlock `json:"children,omitempty"`
	Line     int               `json:"line"`
}

// MalleableProfile is a parsed profile: top-level `set`s plus blocks.
type MalleableProfile struct {
	Sets   map[string]string `json:"sets,omitempty"`
	Blocks []*MalleableBlock `json:"blocks,omitempty"`
}

// ParseMalleableText parses profile text into a tree. It is deliberately
// PERMISSIVE about directives it does not know — an unknown `set` or block is
// kept in the tree so the importer can report it, rather than failing the whole
// file. Only genuinely broken syntax (unterminated string, unbalanced brace) is
// an error.
func ParseMalleableText(src string) (*MalleableProfile, error) {
	toks, err := lexMalleable(src)
	if err != nil {
		return nil, err
	}
	p := &MalleableProfile{Sets: map[string]string{}}
	pos := 0

	// parseStatements consumes statements until a closing brace (or EOF at the
	// top level) and attaches them to blk; blk==nil means top level.
	var parseStatements func(blk *MalleableBlock, top bool) error
	parseStatements = func(blk *MalleableBlock, top bool) error {
		for pos < len(toks) {
			t := toks[pos]
			if t.kind == mTokClose {
				if top {
					return fmt.Errorf("line %d: unexpected }", t.line)
				}
				pos++
				return nil
			}
			if t.kind == mTokSemi {
				pos++
				continue
			}
			if t.kind != mTokWord {
				return fmt.Errorf("line %d: expected a directive, got %q", t.line, t.val)
			}
			word := t.val
			pos++

			// Gather the arguments up to ; or {.
			var args []string
			for pos < len(toks) && (toks[pos].kind == mTokString || toks[pos].kind == mTokWord) {
				args = append(args, toks[pos].val)
				pos++
			}

			// A block?
			if pos < len(toks) && toks[pos].kind == mTokOpen {
				pos++
				child := &MalleableBlock{Name: word, Sets: map[string]string{}, Line: t.line}
				if len(args) > 0 {
					child.Label = strings.Join(args, " ")
				}
				if err := parseStatements(child, false); err != nil {
					return err
				}
				if blk == nil {
					p.Blocks = append(p.Blocks, child)
				} else {
					blk.Children = append(blk.Children, child)
				}
				continue
			}

			// A statement. Consume the terminating semicolon if present.
			if pos < len(toks) && toks[pos].kind == mTokSemi {
				pos++
			}
			target := p.Sets
			if blk != nil {
				target = blk.Sets
			}
			switch {
			case word == "set" && len(args) >= 2:
				target[strings.ToLower(args[0])] = strings.Join(args[1:], " ")
			case word == "set" && len(args) == 1:
				// `set x;` is not legal, but tolerate it as an empty value.
				target[strings.ToLower(args[0])] = ""
			case word == "header" && len(args) >= 2 && blk != nil:
				blk.Headers = append(blk.Headers, [2]string{args[0], strings.Join(args[1:], " ")})
			case word == "parameter" && len(args) >= 1 && blk != nil:
				v := ""
				if len(args) > 1 {
					v = strings.Join(args[1:], " ")
				}
				blk.Params = append(blk.Params, [2]string{args[0], v})
			default:
				// A bare term (base64url, mask, print, netbios…) or an unknown
				// directive with arguments. Keep the whole thing so the importer
				// can name it.
				term := word
				if len(args) > 0 {
					term = word + " " + strings.Join(args, " ")
				}
				if blk != nil {
					blk.Terms = append(blk.Terms, term)
				} else {
					// A stray top-level term; record it under a synthetic key so
					// nothing is lost.
					p.Sets["__term_"+strconv.Itoa(len(p.Sets))] = term
				}
			}
		}
		if !top {
			return fmt.Errorf("unexpected end of profile: a block was not closed")
		}
		return nil
	}
	if err := parseStatements(nil, true); err != nil {
		return nil, err
	}
	return p, nil
}

// find returns the first child block with the given name.
func (b *MalleableBlock) find(name string) *MalleableBlock {
	for _, c := range b.Children {
		if strings.EqualFold(c.Name, name) {
			return c
		}
	}
	return nil
}

func (p *MalleableProfile) find(name string) *MalleableBlock {
	for _, b := range p.Blocks {
		if strings.EqualFold(b.Name, name) {
			return b
		}
	}
	return nil
}
