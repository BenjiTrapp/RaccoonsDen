package parse

import (
	"strings"
	"testing"
	"time"
)

func TestLDAPSearchRequest(t *testing.T) {
	// (&(objectClass=user)(sAMAccountName=jdoe*))
	filter := ctx(0, false,
		ctx(3, false, berOctet("objectClass"), berOctet("user")),
		ctx(4, false, berOctet("sAMAccountName"),
			berSeq(ctx(0, true, []byte("jdoe")))),
	)

	op := app(3,
		berOctet("CN=Configuration,DC=aperture,DC=local"),
		berEnum(2), // wholeSubtree
		berEnum(0),
		berIntVal(1000),
		berIntVal(30),
		berBoolVal(false),
		filter,
		berSeq(berOctet("cn"), berOctet("objectGUID")),
	)

	c := NewConn(1, "10.0.0.5:636", "dc.aperture.local")
	rows := c.Feed(true, ldapMsg(148267, op), time.Now())
	if len(rows) != 1 {
		t.Fatalf("expected one row, got %d", len(rows))
	}
	if rows[0].Proto != ProtoLDAP {
		t.Fatalf("proto = %q, want ldap", rows[0].Proto)
	}

	lm := rows[0].Detail.(*LDAPMessage)
	if lm.MessageID != 148267 {
		t.Errorf("messageID = %d", lm.MessageID)
	}
	if lm.Op != "SearchRequest" {
		t.Errorf("op = %q", lm.Op)
	}

	fields := map[string]string{}
	for _, f := range lm.Fields {
		fields[f.Name] = f.Value
	}
	if got := fields["baseObject"]; got != "CN=Configuration,DC=aperture,DC=local" {
		t.Errorf("baseObject = %q", got)
	}
	if got := fields["scope"]; got != "wholeSubtree" {
		t.Errorf("scope = %q", got)
	}
	want := "(&(objectClass=user)(sAMAccountName=jdoe*))"
	if got := fields["filter"]; got != want {
		t.Errorf("filter = %q, want %q", got, want)
	}
	if got := fields["attributes"]; got != "cn, objectGUID" {
		t.Errorf("attributes = %q", got)
	}
	if !strings.Contains(rows[0].Summary, "CN=Configuration") {
		t.Errorf("summary = %q", rows[0].Summary)
	}
}

func TestLDAPSearchResultEntryWithBinaryAttribute(t *testing.T) {
	sid := []byte{0x01, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0xff, 0xfe}

	op := app(4,
		berOctet("CN=HealthMailbox,CN=Monitoring Mailboxes,DC=aperture,DC=local"),
		berSeq(
			berSeq(berOctet("displayName"), berSet(berOctet("HealthMailbox-001"))),
			berSeq(berOctet("objectSid"), berSet(berOctetRaw(sid))),
			berSeq(berOctet("proxyAddresses"), berSet(
				berOctet("SMTP:health@aperture.local"),
				berOctet("SIP:health@aperture.local"),
			)),
		),
	)

	c := NewConn(2, "10.0.0.5:636", "")
	rows := c.Feed(false, ldapMsg(42, op), time.Now())
	if len(rows) != 1 {
		t.Fatalf("expected one row, got %d", len(rows))
	}
	lm := rows[0].Detail.(*LDAPMessage)
	if lm.Op != "SearchResultEntry" {
		t.Fatalf("op = %q", lm.Op)
	}
	if !strings.HasPrefix(lm.ObjectName, "CN=HealthMailbox") {
		t.Errorf("objectName = %q", lm.ObjectName)
	}
	if len(lm.Attributes) != 3 {
		t.Fatalf("expected 3 attributes, got %d", len(lm.Attributes))
	}

	byName := map[string][]string{}
	for _, a := range lm.Attributes {
		byName[a.Name] = a.Values
	}
	if v := byName["displayName"]; len(v) != 1 || v[0] != "HealthMailbox-001" {
		t.Errorf("displayName = %v", v)
	}
	if v := byName["proxyAddresses"]; len(v) != 2 {
		t.Errorf("proxyAddresses = %v, want two values", v)
	}
	// A binary attribute must render as hex, not as unreadable text.
	if v := byName["objectSid"]; len(v) != 1 || !strings.HasPrefix(v[0], "0x0105") {
		t.Errorf("objectSid = %v, want a 0x-prefixed hex rendering", v)
	}
}

func TestLDAPResultCodes(t *testing.T) {
	cases := []struct {
		code int
		name string
	}{
		{0, "success"},
		{49, "invalidCredentials"},
		{32, "noSuchObject"},
	}
	for _, tc := range cases {
		op := app(5, berEnum(tc.code), berOctet(""), berOctet(""))
		c := NewConn(3, "10.0.0.5:636", "")
		rows := c.Feed(false, ldapMsg(7, op), time.Now())
		if len(rows) != 1 {
			t.Fatalf("code %d: expected one row", tc.code)
		}
		lm := rows[0].Detail.(*LDAPMessage)
		if lm.ResultCode == nil || *lm.ResultCode != tc.code {
			t.Errorf("code %d: ResultCode = %v", tc.code, lm.ResultCode)
		}
		if lm.ResultName != tc.name {
			t.Errorf("code %d: name = %q, want %q", tc.code, lm.ResultName, tc.name)
		}
		if !strings.Contains(rows[0].Summary, "rc="+itoa(tc.code)) {
			t.Errorf("code %d: summary = %q", tc.code, rows[0].Summary)
		}
	}
}

// A simple bind carries a cleartext password. The parser must show that
// authentication happened without reproducing the secret: this tool reads
// protocols, it does not harvest credentials.
func TestLDAPSimpleBindRedactsPassword(t *testing.T) {
	secret := "SuperSecret123"
	op := app(0,
		berIntVal(3),
		berOctet("CN=svc-scanner,DC=aperture,DC=local"),
		ctx(0, true, []byte(secret)),
	)

	c := NewConn(4, "10.0.0.5:389", "")
	rows := c.Feed(true, ldapMsg(1, op), time.Now())
	if len(rows) != 1 {
		t.Fatalf("expected one row, got %d", len(rows))
	}
	lm := rows[0].Detail.(*LDAPMessage)

	fields := map[string]string{}
	for _, f := range lm.Fields {
		fields[f.Name] = f.Value
	}
	if fields["authentication"] != "simple" {
		t.Errorf("authentication = %q", fields["authentication"])
	}
	if !strings.Contains(fields["password"], "redacted") {
		t.Errorf("password field = %q, want a redaction marker", fields["password"])
	}

	// The secret must not appear anywhere in the structured view or summary.
	for _, f := range lm.Fields {
		if strings.Contains(f.Value, secret) {
			t.Errorf("field %q leaked the password", f.Name)
		}
	}
	if strings.Contains(rows[0].Summary, secret) {
		t.Error("summary leaked the password")
	}
}

// Several LDAP messages commonly share one TLS record, and one message can
// also span records. Both must frame correctly.
func TestLDAPMessageFraming(t *testing.T) {
	m1 := ldapMsg(1, app(3, berOctet("DC=a"), berEnum(0), berEnum(0),
		berIntVal(0), berIntVal(0), berBoolVal(false),
		ctx(7, true, []byte("objectClass")), berSeq()))
	m2 := ldapMsg(2, app(5, berEnum(0), berOctet(""), berOctet("")))

	c := NewConn(5, "10.0.0.5:636", "")
	now := time.Now()

	// Both in one record.
	rows := c.Feed(true, append(append([]byte(nil), m1...), m2...), now)
	if len(rows) != 2 {
		t.Fatalf("expected two rows from one record, got %d", len(rows))
	}
	if rows[0].Detail.(*LDAPMessage).MessageID != 1 ||
		rows[1].Detail.(*LDAPMessage).MessageID != 2 {
		t.Error("message ids out of order")
	}

	// One message split across two records.
	c2 := NewConn(6, "10.0.0.5:636", "")
	if r := c2.Feed(true, m1[:6], now); len(r) != 0 {
		t.Fatalf("partial message emitted %d rows", len(r))
	}
	if r := c2.Feed(true, m1[6:], now); len(r) != 1 {
		t.Fatalf("expected one row after completion, got %d", len(r))
	}
}
