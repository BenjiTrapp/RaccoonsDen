package parse

import "strings"

func decodeSearchRequest(lm *LDAPMessage, content []byte) {
	r := newBER(content)

	base, ok := r.next()
	if !ok {
		lm.ParseNote = "truncated SearchRequest"
		return
	}
	lm.Fields = append(lm.Fields, LDAPField{"baseObject", printable(base.content)})

	if scope, ok := r.next(); ok {
		if v, err := berInt(scope.content); err == nil {
			name := itoa(v)
			if v >= 0 && v < len(ldapScopes) {
				name = ldapScopes[v]
			}
			lm.Fields = append(lm.Fields, LDAPField{"scope", name})
		}
	}
	if deref, ok := r.next(); ok {
		if v, err := berInt(deref.content); err == nil {
			lm.Fields = append(lm.Fields, LDAPField{"derefAliases", itoa(v)})
		}
	}
	if sz, ok := r.next(); ok {
		if v, err := berInt(sz.content); err == nil {
			lm.Fields = append(lm.Fields, LDAPField{"sizeLimit", itoa(v)})
		}
	}
	if tl, ok := r.next(); ok {
		if v, err := berInt(tl.content); err == nil {
			lm.Fields = append(lm.Fields, LDAPField{"timeLimit", itoa(v)})
		}
	}
	if to, ok := r.next(); ok {
		val := "false"
		if berBool(to.content) {
			val = "true"
		}
		lm.Fields = append(lm.Fields, LDAPField{"typesOnly", val})
	}

	if filt, ok := r.next(); ok {
		lm.Fields = append(lm.Fields, LDAPField{"filter", filterString(filt)})
	}

	if attrs, ok := r.next(); ok {
		var names []string
		ar := newBER(attrs.content)
		for ar.more() {
			e, ok := ar.next()
			if !ok {
				break
			}
			names = append(names, printable(e.content))
		}
		if len(names) > 0 {
			lm.Fields = append(lm.Fields, LDAPField{
				"attributes", strings.Join(names, ", "),
			})
		} else {
			lm.Fields = append(lm.Fields, LDAPField{"attributes", "(all)"})
		}
	}
}

func decodeSearchResEntry(lm *LDAPMessage, content []byte) {
	r := newBER(content)

	name, ok := r.next()
	if !ok {
		lm.ParseNote = "truncated SearchResultEntry"
		return
	}
	lm.ObjectName = printable(name.content)

	attrs, ok := r.next()
	if !ok {
		return
	}
	ar := newBER(attrs.content)
	for ar.more() {
		pa, ok := ar.next()
		if !ok {
			break
		}
		pr := newBER(pa.content)
		typ, ok := pr.next()
		if !ok {
			break
		}
		attr := LDAPAttr{Name: printable(typ.content)}
		if vals, ok := pr.next(); ok {
			vr := newBER(vals.content)
			for vr.more() {
				v, ok := vr.next()
				if !ok {
					break
				}
				attr.Values = append(attr.Values, printable(v.content))
			}
		}
		lm.Attributes = append(lm.Attributes, attr)
	}
}

func decodeBindRequest(lm *LDAPMessage, content []byte) {
	r := newBER(content)

	if ver, ok := r.next(); ok {
		if v, err := berInt(ver.content); err == nil {
			lm.Fields = append(lm.Fields, LDAPField{"version", itoa(v)})
		}
	}
	name, ok := r.next()
	if !ok {
		lm.ParseNote = "truncated BindRequest"
		return
	}
	lm.Fields = append(lm.Fields, LDAPField{"name", printable(name.content)})

	auth, ok := r.next()
	if !ok {
		return
	}
	switch auth.number() {
	case 0:
		// Simple bind carries the password in cleartext. This is a protocol
		// analyser, not a credential collector: we record that a secret was
		// present and how long it was, and never its value. Anyone who needs
		// the bytes has the Hex tab on the raw record.
		lm.Fields = append(lm.Fields, LDAPField{"authentication", "simple"})
		lm.Fields = append(lm.Fields, LDAPField{
			"password", "<redacted, " + itoa(len(auth.content)) + " bytes>",
		})
	case 3:
		sr := newBER(auth.content)
		mech := "?"
		if m, ok := sr.next(); ok {
			mech = printable(m.content)
		}
		lm.Fields = append(lm.Fields, LDAPField{"authentication", "sasl"})
		lm.Fields = append(lm.Fields, LDAPField{"mechanism", mech})
		if cred, ok := sr.next(); ok {
			lm.Fields = append(lm.Fields, LDAPField{
				"credentials", "<redacted, " + itoa(len(cred.content)) + " bytes>",
			})
		}
	default:
		lm.Fields = append(lm.Fields, LDAPField{
			"authentication", "choice " + itoa(int(auth.number())),
		})
	}
}

func decodeResult(lm *LDAPMessage, content []byte) {
	r := newBER(content)

	rc, ok := r.next()
	if !ok {
		lm.ParseNote = "truncated result"
		return
	}
	if v, err := berInt(rc.content); err == nil {
		lm.ResultCode = &v
		lm.ResultName = ldapResultNames[v]
	}
	if md, ok := r.next(); ok && len(md.content) > 0 {
		lm.MatchedDN = printable(md.content)
	}
	if dm, ok := r.next(); ok && len(dm.content) > 0 {
		lm.DiagMsg = printable(dm.content)
	}
}

// filterString renders an LDAP filter in the RFC 4515 text form, which is what
// anyone reading a directory trace expects to see.
func filterString(e element) string {
	if e.class() != classContext {
		return "(?)"
	}

	switch e.number() {
	case 0, 1: // and / or
		op := "&"
		if e.number() == 1 {
			op = "|"
		}
		var sb strings.Builder
		sb.WriteString("(")
		sb.WriteString(op)
		r := newBER(e.content)
		for r.more() {
			sub, ok := r.next()
			if !ok {
				break
			}
			sb.WriteString(filterString(sub))
		}
		sb.WriteString(")")
		return sb.String()

	case 2: // not
		r := newBER(e.content)
		if sub, ok := r.next(); ok {
			return "(!" + filterString(sub) + ")"
		}
		return "(!)"

	case 3: // equalityMatch
		return simpleAVA(e.content, "=")
	case 5: // greaterOrEqual
		return simpleAVA(e.content, ">=")
	case 6: // lessOrEqual
		return simpleAVA(e.content, "<=")
	case 8: // approxMatch
		return simpleAVA(e.content, "~=")

	case 4: // substrings
		r := newBER(e.content)
		typ, ok := r.next()
		if !ok {
			return "(?)"
		}
		var parts []string
		leading, trailing := true, true
		if subs, ok := r.next(); ok {
			sr := newBER(subs.content)
			for sr.more() {
				sub, ok := sr.next()
				if !ok {
					break
				}
				switch sub.number() {
				case 0: // initial
					leading = false
					parts = append(parts, escapeFilter(sub.content))
				case 1: // any
					parts = append(parts, escapeFilter(sub.content))
				case 2: // final
					trailing = false
					parts = append(parts, escapeFilter(sub.content))
				}
			}
		}
		body := strings.Join(parts, "*")
		if leading {
			body = "*" + body
		}
		if trailing {
			body = body + "*"
		}
		return "(" + printable(typ.content) + "=" + body + ")"

	case 7: // present
		return "(" + printable(e.content) + "=*)"

	case 9: // extensibleMatch
		r := newBER(e.content)
		var rule, typ, val string
		for r.more() {
			sub, ok := r.next()
			if !ok {
				break
			}
			switch sub.number() {
			case 1:
				rule = printable(sub.content)
			case 2:
				typ = printable(sub.content)
			case 3:
				val = escapeFilter(sub.content)
			}
		}
		out := "(" + typ
		if rule != "" {
			out += ":" + rule
		}
		return out + ":=" + val + ")"
	}

	return "(?)"
}

func simpleAVA(content []byte, op string) string {
	r := newBER(content)
	typ, ok := r.next()
	if !ok {
		return "(?)"
	}
	val, ok := r.next()
	if !ok {
		return "(" + printable(typ.content) + op + ")"
	}
	return "(" + printable(typ.content) + op + escapeFilter(val.content) + ")"
}

// escapeFilter applies RFC 4515 escaping so a value containing parentheses or
// asterisks cannot make the rendered filter ambiguous.
func escapeFilter(b []byte) string {
	const digits = "0123456789abcdef"
	var sb strings.Builder
	sb.Grow(len(b))
	for _, c := range b {
		switch {
		case c == '*' || c == '(' || c == ')' || c == '\\' || c == 0x00:
			sb.WriteByte('\\')
			sb.WriteByte(digits[c>>4])
			sb.WriteByte(digits[c&0x0f])
		case c < 0x20 || c >= 0x7f:
			sb.WriteByte('\\')
			sb.WriteByte(digits[c>>4])
			sb.WriteByte(digits[c&0x0f])
		default:
			sb.WriteByte(c)
		}
	}
	return sb.String()
}
