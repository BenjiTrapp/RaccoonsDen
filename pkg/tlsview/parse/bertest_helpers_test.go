package parse

// BER construction helpers for tests.

func berLen(n int) []byte {
	switch {
	case n < 0x80:
		return []byte{byte(n)}
	case n < 0x100:
		return []byte{0x81, byte(n)}
	case n < 0x10000:
		return []byte{0x82, byte(n >> 8), byte(n)}
	default:
		return []byte{0x83, byte(n >> 16), byte(n >> 8), byte(n)}
	}
}

// tlv wraps content in a tag and definite length.
func tlv(tag byte, content []byte) []byte {
	out := []byte{tag}
	out = append(out, berLen(len(content))...)
	return append(out, content...)
}

func berOctet(s string) []byte { return tlv(0x04, []byte(s)) }

func berOctetRaw(b []byte) []byte { return tlv(0x04, b) }

func berIntVal(v int) []byte {
	if v == 0 {
		return tlv(0x02, []byte{0})
	}
	var body []byte
	neg := v < 0
	tmp := v
	if neg {
		tmp = -tmp
	}
	for tmp > 0 {
		body = append([]byte{byte(tmp & 0xff)}, body...)
		tmp >>= 8
	}
	// Prepend a zero byte when the high bit would make the value look negative.
	if !neg && body[0]&0x80 != 0 {
		body = append([]byte{0x00}, body...)
	}
	return tlv(0x02, body)
}

func berEnum(v int) []byte {
	e := berIntVal(v)
	e[0] = 0x0a
	return e
}

func berBoolVal(v bool) []byte {
	b := byte(0x00)
	if v {
		b = 0xff
	}
	return tlv(0x01, []byte{b})
}

func berSeq(parts ...[]byte) []byte {
	var body []byte
	for _, p := range parts {
		body = append(body, p...)
	}
	return tlv(0x30, body)
}

func berSet(parts ...[]byte) []byte {
	var body []byte
	for _, p := range parts {
		body = append(body, p...)
	}
	return tlv(0x31, body)
}

// app builds an APPLICATION-class constructed element.
func app(num byte, parts ...[]byte) []byte {
	var body []byte
	for _, p := range parts {
		body = append(body, p...)
	}
	return tlv(0x60|num, body)
}

// ctx builds a context-class element, constructed unless prim is set.
func ctx(num byte, prim bool, parts ...[]byte) []byte {
	var body []byte
	for _, p := range parts {
		body = append(body, p...)
	}
	tag := byte(0xa0) | num
	if prim {
		tag = 0x80 | num
	}
	return tlv(tag, body)
}

// ldapMsg wraps a protocolOp in an LDAPMessage envelope.
func ldapMsg(id int, op []byte) []byte {
	return berSeq(berIntVal(id), op)
}
