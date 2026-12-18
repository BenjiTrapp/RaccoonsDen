package parse

import (
	"strings"
	"time"
)

// LDAP protocolOp application tag numbers, RFC 4511 section 4.
const (
	ldapBindRequest      = 0
	ldapBindResponse     = 1
	ldapUnbindRequest    = 2
	ldapSearchRequest    = 3
	ldapSearchResEntry   = 4
	ldapSearchResDone    = 5
	ldapModifyRequest    = 6
	ldapModifyResponse   = 7
	ldapAddRequest       = 8
	ldapAddResponse      = 9
	ldapDelRequest       = 10
	ldapDelResponse      = 11
	ldapModDNRequest     = 12
	ldapModDNResponse    = 13
	ldapCompareRequest   = 14
	ldapCompareResponse  = 15
	ldapAbandonRequest   = 16
	ldapSearchResRef     = 19
	ldapExtendedRequest  = 23
	ldapExtendedResponse = 24
	ldapIntermediateResp = 25
)

var ldapOpNames = map[byte]string{
	ldapBindRequest:      "BindRequest",
	ldapBindResponse:     "BindResponse",
	ldapUnbindRequest:    "UnbindRequest",
	ldapSearchRequest:    "SearchRequest",
	ldapSearchResEntry:   "SearchResultEntry",
	ldapSearchResDone:    "SearchResultDone",
	ldapModifyRequest:    "ModifyRequest",
	ldapModifyResponse:   "ModifyResponse",
	ldapAddRequest:       "AddRequest",
	ldapAddResponse:      "AddResponse",
	ldapDelRequest:       "DelRequest",
	ldapDelResponse:      "DelResponse",
	ldapModDNRequest:     "ModifyDNRequest",
	ldapModDNResponse:    "ModifyDNResponse",
	ldapCompareRequest:   "CompareRequest",
	ldapCompareResponse:  "CompareResponse",
	ldapAbandonRequest:   "AbandonRequest",
	ldapSearchResRef:     "SearchResultReference",
	ldapExtendedRequest:  "ExtendedRequest",
	ldapExtendedResponse: "ExtendedResponse",
	ldapIntermediateResp: "IntermediateResponse",
}

var ldapScopes = []string{"base", "singleLevel", "wholeSubtree"}

// A small subset of result codes, enough to make the common outcomes readable.
var ldapResultNames = map[int]string{
	0:  "success",
	1:  "operationsError",
	2:  "protocolError",
	4:  "sizeLimitExceeded",
	7:  "authMethodNotSupported",
	8:  "strongerAuthRequired",
	10: "referral",
	11: "adminLimitExceeded",
	14: "saslBindInProgress",
	16: "noSuchAttribute",
	32: "noSuchObject",
	34: "invalidDNSyntax",
	48: "inappropriateAuthentication",
	49: "invalidCredentials",
	50: "insufficientAccessRights",
	53: "unwillingToPerform",
	80: "other",
}

type LDAPAttr struct {
	Name   string   `json:"name"`
	Values []string `json:"values"`
}

type LDAPField struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// LDAPMessage is the structured view shown in the Parsed tab.
type LDAPMessage struct {
	MessageID int         `json:"messageId"`
	Op        string      `json:"op"`
	Fields    []LDAPField `json:"fields,omitempty"`
	// ObjectName and Attributes are populated for SearchResultEntry.
	ObjectName string     `json:"objectName,omitempty"`
	Attributes []LDAPAttr `json:"attributes,omitempty"`
	// Result fields, populated for the *Response operations.
	ResultCode *int   `json:"resultCode,omitempty"`
	ResultName string `json:"resultName,omitempty"`
	MatchedDN  string `json:"matchedDn,omitempty"`
	DiagMsg    string `json:"diagnosticMessage,omitempty"`
	ParseNote  string `json:"parseNote,omitempty"`
}

func (c *Conn) feedLDAP(s *stream, dirOut bool, ts time.Time) []Message {
	var out []Message

	for len(s.buf) > 0 {
		clen, hlen, ok := berHeader(s.buf)
		if !ok {
			// Either incomplete or not BER at all. If the first byte cannot
			// start an LDAPMessage, stop treating this stream as LDAP.
			if len(s.buf) >= 2 && s.buf[0] != 0x30 {
				s.proto = ProtoData
				out = append(out, c.feedOpaque(s, dirOut, ts)...)
			}
			break
		}
		total := hlen + clen
		if len(s.buf) < total {
			break // message still arriving
		}

		msg := c.decodeLDAP(s.buf[:total], dirOut, ts)
		out = append(out, msg)
		s.buf = s.buf[total:]
	}

	if len(s.buf) == 0 {
		s.buf = s.buf[:0]
	} else {
		s.buf = append(s.buf[:0:0], s.buf...)
	}
	return out
}

func (c *Conn) decodeLDAP(raw []byte, dirOut bool, ts time.Time) Message {
	lm := &LDAPMessage{Op: "unknown"}

	clen, hlen, ok := berHeader(raw)
	if !ok {
		lm.ParseNote = "could not read the outer SEQUENCE header"
		return c.ldapMessage(lm, raw, dirOut, ts)
	}

	body := newBER(raw[hlen : hlen+clen])

	idEl, ok := body.next()
	if !ok || idEl.number() != tagInteger {
		lm.ParseNote = "missing messageID"
		return c.ldapMessage(lm, raw, dirOut, ts)
	}
	if v, err := berInt(idEl.content); err == nil {
		lm.MessageID = v
	}

	opEl, ok := body.next()
	if !ok {
		lm.ParseNote = "missing protocolOp"
		return c.ldapMessage(lm, raw, dirOut, ts)
	}
	if opEl.class() != classApplication {
		lm.ParseNote = "protocolOp is not an APPLICATION tag"
		return c.ldapMessage(lm, raw, dirOut, ts)
	}

	opNum := opEl.number()
	if name, found := ldapOpNames[opNum]; found {
		lm.Op = name
	} else {
		lm.Op = "Application" + itoa(int(opNum))
	}

	switch opNum {
	case ldapSearchRequest:
		decodeSearchRequest(lm, opEl.content)
	case ldapSearchResEntry:
		decodeSearchResEntry(lm, opEl.content)
	case ldapBindRequest:
		decodeBindRequest(lm, opEl.content)
	case ldapBindResponse, ldapSearchResDone, ldapModifyResponse, ldapAddResponse,
		ldapDelResponse, ldapModDNResponse, ldapCompareResponse, ldapExtendedResponse:
		decodeResult(lm, opEl.content)
	case ldapSearchResRef:
		refs := newBER(opEl.content)
		for refs.more() {
			e, ok := refs.next()
			if !ok {
				break
			}
			lm.Fields = append(lm.Fields, LDAPField{"uri", printable(e.content)})
		}
	case ldapAbandonRequest:
		if v, err := berInt(opEl.content); err == nil {
			lm.Fields = append(lm.Fields, LDAPField{"messageID", itoa(v)})
		}
	case ldapUnbindRequest:
		// Empty by definition.
	default:
		if len(opEl.content) > 0 {
			lm.Fields = append(lm.Fields, LDAPField{
				"raw", hexString(opEl.content, 96),
			})
		}
	}

	return c.ldapMessage(lm, raw, dirOut, ts)
}

func (c *Conn) ldapMessage(lm *LDAPMessage, raw []byte, dirOut bool, ts time.Time) Message {
	return Message{
		Proto:   ProtoLDAP,
		Summary: ldapSummary(lm),
		Raw:     append([]byte(nil), raw...),
		Detail:  lm,
		Request: dirOut,
		Host:    c.hostHint,
		TS:      ts,
	}
}

func ldapSummary(lm *LDAPMessage) string {
	var sb strings.Builder
	sb.WriteString(lm.Op)

	switch {
	case lm.ObjectName != "":
		sb.WriteString(" ")
		sb.WriteString(clip(lm.ObjectName, 120))
	case lm.ResultCode != nil:
		sb.WriteString(" rc=")
		sb.WriteString(itoa(*lm.ResultCode))
		if lm.ResultName != "" {
			sb.WriteString(" (")
			sb.WriteString(lm.ResultName)
			sb.WriteString(")")
		}
		if lm.DiagMsg != "" {
			sb.WriteString(" ")
			sb.WriteString(clip(lm.DiagMsg, 80))
		}
	default:
		// Lead with the most identifying field, which for a search is the
		// base DN and for a bind is the name.
		for _, f := range lm.Fields {
			if f.Name == "baseObject" || f.Name == "name" || f.Name == "dn" {
				if f.Value != "" {
					sb.WriteString(" ")
					sb.WriteString(clip(f.Value, 120))
				}
				break
			}
		}
	}

	if lm.ParseNote != "" {
		sb.WriteString(" [")
		sb.WriteString(lm.ParseNote)
		sb.WriteString("]")
	}
	return sb.String()
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
