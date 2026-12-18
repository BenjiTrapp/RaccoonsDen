package texpdf

// The scanner: LaTeX source into a flat node list.
//
// This is NOT a TeX tokenizer. TeX's actual model (category codes, expansion,
// \futurelet, the mouth/stomach split) exists to make a programmable language;
// the engine's own template uses none of it beyond \def and \ifnum, and
// implementing it would be a far larger, far riskier job than the problem
// needs. What is here recognises the shapes the shipped template is written in:
// a macro with optional [opts] and {args}, a group, an environment, a comment,
// and runs of text.
//
// Anything it does not recognise becomes a node the renderer can REPORT by
// name, which is the whole reason the scanner keeps unknown macros instead of
// skipping them.

import "strings"

type nodeKind int

const (
	nText     nodeKind = iota // literal text
	nMacro                    // \name, with Opt and Args captured
	nGroup                    // {...}
	nEnvBegin                 // \begin{name}
	nEnvEnd                   // \end{name}
	nMath                     // $...$
	nPar                      // a blank line: paragraph break
	nRowEnd                   // \\ — a line/row break
	nAmp                      // & — a table cell separator
)

type node struct {
	kind nodeKind
	// pos is the BYTE OFFSET in the file this node was scanned from.
	//
	// An offset rather than a line number, deliberately. The scanner advances
	// through newlines in eight different places (comments, arguments,
	// optional arguments, math bodies, paragraph breaks…), and incrementing a
	// counter at each of them is eight chances to miss one — a line number
	// that is quietly off by three is worse than none, because the editor
	// would jump confidently to the wrong line. One offset, converted to a
	// line exactly once, cannot drift.
	pos  int
	text string   // nText: the text · nMacro/nEnv*: the name · nMath: the body
	opt  string   // nMacro: the [optional] argument, if present
	args []string // nMacro: brace arguments, raw
	kids []node   // nGroup: contents
}

// scan turns LaTeX source into nodes. It is deliberately tolerant: an
// unterminated group or a missing argument yields what was found rather than an
// error, because refusing to render a whole report over one typo in one chapter
// is the wrong trade for an operator on a deadline — the renderer reports the
// damage instead.
func scan(src string) []node {
	s := &scanner{src: sanitizeUTF8(src)}
	return s.nodes(0)
}

type scanner struct {
	src string
	i   int
}

// nodes reads until end of input or, when depth > 0, the closing brace of the
// group it was called for.
func (s *scanner) nodes(depth int) []node {
	var out []node
	var text strings.Builder
	textAt := s.i

	flush := func() {
		if text.Len() > 0 {
			out = append(out, node{kind: nText, text: text.String(), pos: textAt})
			text.Reset()
		}
		textAt = s.i
	}

	for s.i < len(s.src) {
		c := s.src[s.i]
		switch c {
		case '%':
			// Comment to end of line — unless escaped, which the text branch
			// below has already consumed as a literal.
			flush()
			j := strings.IndexByte(s.src[s.i:], '\n')
			if j < 0 {
				s.i = len(s.src)
			} else {
				s.i += j + 1
			}
			// A comment swallows the newline, so a comment line between two
			// text lines must not silently join them into one word.
			text.WriteByte(' ')

		case '{':
			flush()
			at := s.i
			s.i++
			out = append(out, node{kind: nGroup, pos: at, kids: s.nodes(depth + 1)})

		case '}':
			flush()
			s.i++
			if depth > 0 {
				return out
			}
			// A stray close brace at top level: keep going, the renderer will
			// not miss a brace it never needed.

		case '&':
			flush()
			s.i++
			out = append(out, node{kind: nAmp, pos: s.i - 1})

		case '$':
			flush()
			s.i++
			j := strings.IndexByte(s.src[s.i:], '$')
			if j < 0 {
				j = len(s.src) - s.i
			}
			out = append(out, node{kind: nMath, text: s.src[s.i : s.i+j], pos: s.i - 1})
			s.i += j
			if s.i < len(s.src) {
				s.i++ // the closing $
			}

		case '\n':
			// Two or more newlines (with only whitespace between) is a
			// paragraph break; one is just a space.
			j := s.i
			nl := 0
			for j < len(s.src) && (s.src[j] == '\n' || s.src[j] == '\r' ||
				s.src[j] == ' ' || s.src[j] == '\t') {
				if s.src[j] == '\n' {
					nl++
				}
				j++
			}
			if nl >= 2 {
				flush()
				out = append(out, node{kind: nPar, pos: s.i})
			} else {
				text.WriteByte(' ')
			}
			s.i = j

		case '\\':
			flush()
			at := s.i
			s.i++
			if s.i >= len(s.src) {
				return out
			}
			// \\ is a row/line break, possibly with an optional length.
			if s.src[s.i] == '\\' {
				s.i++
				s.skipOpt()
				out = append(out, node{kind: nRowEnd, pos: at})
				continue
			}
			// \[ … \] is DISPLAY MATH, not an escaped bracket. Without this
			// the delimiters leaked into the page as literal square brackets
			// around a flattened formula, which reads as a typo rather than as
			// a formula this renderer cannot typeset.
			if s.src[s.i] == '[' {
				s.i++
				body, closed := s.until(`\]`)
				if !closed {
					// Unterminated: keep the text, lose only the display break.
					out = append(out, node{kind: nMath, text: body, pos: at})
					continue
				}
				out = append(out, node{kind: nMath, text: body, opt: mathDisplay, pos: at})
				continue
			}
			name := s.ident()
			if name == "" {
				// A control SYMBOL: \& \% \_ \# \$ \{ \} and the accents.
				ch := string(s.src[s.i])
				s.i++
				// \"{y} is ÿ. Until this was here the scanner emitted the
				// accent symbol as text, so an escaped ÿ reached the page as
				// `"y` — and the raw character could not be used instead,
				// because a T1 font renders a raw ÿ as ß.
				if _, isAccent := accented[ch]; isAccent {
					save := s.i
					if arg, ok := s.arg(); ok {
						if c, ok := accentedChar(ch, strings.TrimSpace(arg)); ok {
							out = append(out, node{kind: nText, text: c, pos: at})
							continue
						}
						s.i = save
					}
				}
				out = append(out, node{kind: nText, text: ch, pos: at})
				continue
			}
			switch name {
			case "begin", "end":
				arg, ok := s.arg()
				if !ok {
					continue
				}
				k := nEnvBegin
				if name == "end" {
					k = nEnvEnd
				}
				nd := node{kind: k, text: strings.TrimSpace(arg), pos: at}
				if k == nEnvBegin {
					// An environment's own arguments (longtable's column spec)
					// follow \begin{name}.
					nd.opt = s.optOnly()
					for {
						a, ok := s.arg()
						if !ok {
							break
						}
						nd.args = append(nd.args, a)
					}
				}
				out = append(out, nd)
			default:
				nd := node{kind: nMacro, text: name, pos: at}
				nd.opt = s.optOnly()
				for len(nd.args) < macroArity(name) {
					// An optional argument may sit BETWEEN two mandatory ones:
					// \newcommand{\tool}[1]{\texttt{#1}} is the canonical
					// case, and looking for "[" only before the first argument
					// meant the body was never captured. It then leaked onto
					// the page as "[1]#1" — invisible in the preamble, which is
					// where the template puts its definitions, and printed for
					// anyone who declared a shorthand while writing a chapter.
					//
					// The optional is KEPT when none was seen yet, because
					// for \newcommand it is the parameter COUNT — and that is
					// precisely what tells the interpreter not to store the
					// body as a plain definition. Dropping it printed "#1"
					// where an argument belonged. It is only looked for while
					// more mandatory arguments are still wanted, so a genuine
					// "[1]" of prose after a complete macro call stays prose.
					if len(nd.args) > 0 {
						if o := s.optOnly(); o != "" && nd.opt == "" {
							nd.opt = o
						}
					}
					a, ok := s.arg()
					if !ok {
						break
					}
					nd.args = append(nd.args, a)
				}
				out = append(out, nd)
			}

		default:
			text.WriteByte(c)
			s.i++
		}
	}
	flush()
	return out
}

// scanArg scans a MACRO ARGUMENT — a string that was itself an argument, not a
// file. Its byte offsets belong to that string and to nothing else, so every
// node is marked position-less and the walk keeps the caller's place instead.
//
// This is the difference between "\footnote on line 6" and "\footnote on line
// 1": the handler walks the footnote's text, that inner walk would adopt the
// text's own offsets, and the diagnostic is recorded afterwards. Marking at the
// scan is the only place that knows which of the two it is.
func scanArg(src string) []node {
	nodes := scan(src)
	markPositionless(nodes)
	return nodes
}

func markPositionless(nodes []node) {
	for i := range nodes {
		nodes[i].pos = -1
		if len(nodes[i].kids) > 0 {
			markPositionless(nodes[i].kids)
		}
	}
}

// mathDisplay marks a math node that is set on its own centred line.
const mathDisplay = "display"

// until consumes up to and including the delimiter, returning what came before
// it and whether the delimiter was actually found.
func (s *scanner) until(delim string) (string, bool) {
	j := strings.Index(s.src[s.i:], delim)
	if j < 0 {
		body := s.src[s.i:]
		s.i = len(s.src)
		return body, false
	}
	body := s.src[s.i : s.i+j]
	s.i += j + len(delim)
	return body, true
}

// ident reads a macro name: letters, or a single non-letter control symbol
// (handled by the caller when this returns "").
func (s *scanner) ident() string {
	start := s.i
	for s.i < len(s.src) {
		c := s.src[s.i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			s.i++
			continue
		}
		break
	}
	name := s.src[start:s.i]
	if name != "" {
		// A macro name may be followed by a star (\section*) and by spaces,
		// both of which belong to the macro rather than to the text after it.
		if s.i < len(s.src) && s.src[s.i] == '*' {
			s.i++
			name += "*"
		}
		s.skipSpace()
	}
	return name
}

func (s *scanner) skipSpace() {
	for s.i < len(s.src) && (s.src[s.i] == ' ' || s.src[s.i] == '\t') {
		s.i++
	}
}

// skipOpt consumes a [..] optional argument if present, discarding it.
func (s *scanner) skipOpt() { s.optOnly() }

// optOnly consumes and returns a [..] optional argument, or "".
func (s *scanner) optOnly() string {
	s.skipSpace()
	if s.i >= len(s.src) || s.src[s.i] != '[' {
		return ""
	}
	depth := 0
	start := s.i + 1
	for s.i < len(s.src) {
		switch s.src[s.i] {
		case '[':
			depth++
		case ']':
			depth--
			if depth == 0 {
				opt := s.src[start:s.i]
				s.i++
				s.skipSpace()
				return opt
			}
		}
		s.i++
	}
	return ""
}

// arg consumes a {..} argument, returning its raw contents. Newlines between a
// macro and its argument are allowed, because the generator emits
// \finding{..}\n{..}\n{..} for readability.
func (s *scanner) arg() (string, bool) {
	j := s.i
	for j < len(s.src) && (s.src[j] == ' ' || s.src[j] == '\t' || s.src[j] == '\n' || s.src[j] == '\r') {
		j++
	}
	if j >= len(s.src) || s.src[j] != '{' {
		return "", false
	}
	s.i = j + 1
	depth := 1
	start := s.i
	for s.i < len(s.src) {
		switch s.src[s.i] {
		case '\\':
			s.i++ // an escaped brace is not a brace
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				raw := s.src[start:s.i]
				s.i++
				return raw, true
			}
		}
		s.i++
	}
	return s.src[start:], true // unterminated: take what there is
}

// macroArity is how many {} arguments a known macro takes. Unknown macros take
// none, so an unrecognised \foo{bar} renders "bar" as text rather than
// swallowing it — losing a sentence is worse than losing its formatting.
func macroArity(name string) int {
	switch name {
	case "finding":
		return 7
	case "rdIfSet", "rdIfText":
		return 3
	case "rdImage", "IfFileExists":
		// \rdImage{opts}{path} and \IfFileExists{path}{yes}{no}. Without the
		// arity the brace groups render as text, so a missing screenshot put
		// "width=0.85\linewidth" into the prose.
		if name == "IfFileExists" {
			return 3
		}
		return 2
	case "rdEvidence", "textcolor", "colorbox", "fcolorbox", "href",
		"newcommand", "renewcommand", "providecommand", "rdFigure", "setlength",
		// \setcounter takes {name}{value}. With arity 1 the value was left as a
		// bare group, which the walker rendered as text — a stray "2" in the
		// document wherever a counter was set.
		"setcounter", "addtocounter":
		return 2
	case "definecolor":
		return 3
	case "textbf", "textit", "texttt", "emph", "underline", "textsc", "textsf",
		"section", "section*", "subsection", "subsection*", "subsubsection",
		"subsubsection*", "paragraph", "paragraph*", "caption", "label", "ref",
		"cite", "parencite", "autocite", "textcite", "input", "include",
		"includegraphics", "url", "rdSeverity", "rdPadThree", "item",
		"addbibresource", "usepackage", "documentclass", "geometry", "hypersetup",
		"footnote", "footnotetext", "title", "author", "date",
		"pagestyle", "thispagestyle", "refstepcounter", "stepcounter",
		"arabic", "value", "vspace", "vspace*", "hspace", "hspace*", "rule",
		"def", "printbibliography", "titleformat", "titlespacing", "titlespacing*",
		"renewcommand*", "DeclareFieldFormat", "addtolength", "mkbibbrackets",
		"thefield", "fboxsep", "dimexpr", "textwidth", "linewidth",
		// \ding{N} is pifont's ZapfDingbats selector and \c{x} a cedilla. Both
		// were missing here, and the default of 0 is not a harmless default: the
		// brace group then renders as text, so a tick in a generated chapter
		// came out as the digits "51" in the middle of a sentence.
		// \ding{N} is pifont's ZapfDingbats selector; the rest are TeX accent
		// commands that take the letter they sit on. All of them were missing,
		// and the default of 0 is not harmless: the brace group then renders as
		// text, so a tick came out as the digits "51" and \v{e} as "e".
		"ding", "c", "v", "u", "H", "k", "r", "d", "b", "t":
		return 1
	}
	return 0
}
