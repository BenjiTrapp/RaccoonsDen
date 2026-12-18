package resolver

import (
	"io"
	"testing"
)

func TestParseDNSResponse_ARecord(t *testing.T) {
	// Craft a minimal DNS response with one A record for "test.example.com" → 93.184.216.34
	resp := buildTestDNSResponse(t, "example.com", 1, []byte{93, 184, 216, 34})
	addrs, err := parseDNSResponse(resp, 1)
	if err != nil {
		t.Fatalf("parseDNSResponse error: %v", err)
	}
	if len(addrs) != 1 {
		t.Fatalf("expected 1 address, got %d", len(addrs))
	}
	if addrs[0] != "93.184.216.34" {
		t.Errorf("addr = %q, want 93.184.216.34", addrs[0])
	}
}

func TestParseDNSResponse_AAAARecord(t *testing.T) {
	// ::1 as 16 bytes
	ip6 := make([]byte, 16)
	ip6[15] = 1
	resp := buildTestDNSResponse(t, "example.com", 28, ip6)
	addrs, err := parseDNSResponse(resp, 28)
	if err != nil {
		t.Fatalf("parseDNSResponse error: %v", err)
	}
	if len(addrs) != 1 {
		t.Fatalf("expected 1 address, got %d", len(addrs))
	}
	if addrs[0] != "::1" {
		t.Errorf("addr = %q, want ::1", addrs[0])
	}
}

func TestParseDNSResponse_MultipleARecords(t *testing.T) {
	resp := buildTestDNSResponseMulti(t, "example.com", 1,
		[]byte{1, 2, 3, 4},
		[]byte{5, 6, 7, 8},
	)
	addrs, err := parseDNSResponse(resp, 1)
	if err != nil {
		t.Fatalf("parseDNSResponse error: %v", err)
	}
	if len(addrs) != 2 {
		t.Fatalf("expected 2 addresses, got %d: %v", len(addrs), addrs)
	}
	if addrs[0] != "1.2.3.4" {
		t.Errorf("addr[0] = %q, want 1.2.3.4", addrs[0])
	}
	if addrs[1] != "5.6.7.8" {
		t.Errorf("addr[1] = %q, want 5.6.7.8", addrs[1])
	}
}

func TestParseDNSResponse_TXTRecord(t *testing.T) {
	// TXT rdata is length-prefixed character-strings. Encode "raccoon-drop".
	payload := "raccoon-drop"
	rdata := append([]byte{byte(len(payload))}, []byte(payload)...)
	resp := buildTestDNSResponse(t, "example.com", 16, rdata)

	txts, err := parseDNSResponse(resp, 16)
	if err != nil {
		t.Fatalf("parseDNSResponse error: %v", err)
	}
	if len(txts) != 1 {
		t.Fatalf("expected 1 TXT, got %d: %v", len(txts), txts)
	}
	if txts[0] != payload {
		t.Errorf("TXT = %q, want %q", txts[0], payload)
	}
}

func TestParseDNSResponse_TXTMultiSegment(t *testing.T) {
	// A single TXT record may contain multiple character-strings that must be concatenated.
	seg1, seg2 := "aaaa", "bbbb"
	var rdata []byte
	rdata = append(rdata, byte(len(seg1)))
	rdata = append(rdata, []byte(seg1)...)
	rdata = append(rdata, byte(len(seg2)))
	rdata = append(rdata, []byte(seg2)...)
	resp := buildTestDNSResponse(t, "example.com", 16, rdata)

	txts, err := parseDNSResponse(resp, 16)
	if err != nil {
		t.Fatalf("parseDNSResponse error: %v", err)
	}
	if len(txts) != 1 || txts[0] != seg1+seg2 {
		t.Fatalf("TXT segments not concatenated: got %v, want [%q]", txts, seg1+seg2)
	}
}

func TestDohConn_Read_Buffer(t *testing.T) {
	c := &dohConn{buf: []byte("hello world")}

	small := make([]byte, 5)
	n, err := c.Read(small)
	if err != nil {
		t.Fatalf("Read error: %v", err)
	}
	if n != 5 || string(small) != "hello" {
		t.Errorf("first read: n=%d, got %q", n, small[:n])
	}

	rest := make([]byte, 20)
	n, err = c.Read(rest)
	if err != nil {
		t.Fatalf("Read error: %v", err)
	}
	if n != 6 || string(rest[:n]) != " world" {
		t.Errorf("second read: n=%d, got %q", n, rest[:n])
	}

	n, err = c.Read(rest)
	if err != io.EOF {
		t.Errorf("expected io.EOF, got err=%v, n=%d", err, n)
	}
}

func TestDohConn_Read_EmptyBuffer(t *testing.T) {
	c := &dohConn{}
	buf := make([]byte, 10)
	_, err := c.Read(buf)
	if err != io.EOF {
		t.Errorf("expected io.EOF for empty buffer, got %v", err)
	}
}

func TestDohConn_NoopMethods(t *testing.T) {
	c := &dohConn{}
	if err := c.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	if c.LocalAddr() != nil {
		t.Error("LocalAddr should be nil")
	}
	if c.RemoteAddr() != nil {
		t.Error("RemoteAddr should be nil")
	}
}

func TestNetResolver(t *testing.T) {
	r := NewDoHResolver("")
	nr := r.NetResolver()
	if nr == nil {
		t.Fatal("NetResolver returned nil")
	}
	if !nr.PreferGo {
		t.Error("PreferGo should be true")
	}
}

func TestBuildDNSQuery_DomainEncoding(t *testing.T) {
	q := buildDNSQuery("sub.example.com", 1)

	// After 12-byte header, first label should be "sub" (length 3)
	if q[12] != 3 {
		t.Errorf("first label length = %d, want 3", q[12])
	}
	if string(q[13:16]) != "sub" {
		t.Errorf("first label = %q, want sub", string(q[13:16]))
	}
	// Second label "example" (length 7)
	if q[16] != 7 {
		t.Errorf("second label length = %d, want 7", q[16])
	}
}

// buildTestDNSResponse crafts a DNS response with one answer record.
func buildTestDNSResponse(t *testing.T, name string, qtype uint16, rdata []byte) []byte {
	t.Helper()
	return buildTestDNSResponseMulti(t, name, qtype, rdata)
}

// buildTestDNSResponseMulti crafts a DNS response with multiple answer records of the same type.
func buildTestDNSResponseMulti(t *testing.T, name string, qtype uint16, rdatas ...[]byte) []byte {
	t.Helper()

	var buf []byte
	// Header
	buf = append(buf, 0x00, 0x00)                                   // Transaction ID
	buf = append(buf, 0x81, 0x80)                                   // Flags: response, recursion desired + available
	buf = append(buf, 0x00, 0x01)                                   // QDCOUNT: 1
	buf = append(buf, byte(len(rdatas)>>8), byte(len(rdatas)&0xff)) // ANCOUNT
	buf = append(buf, 0x00, 0x00)                                   // NSCOUNT: 0
	buf = append(buf, 0x00, 0x00)                                   // ARCOUNT: 0

	// Question section: encode name
	nameStart := len(buf)
	for _, label := range splitLabels(name) {
		buf = append(buf, byte(len(label)))
		buf = append(buf, []byte(label)...)
	}
	buf = append(buf, 0x00)                             // root label
	buf = append(buf, byte(qtype>>8), byte(qtype&0xff)) // QTYPE
	buf = append(buf, 0x00, 0x01)                       // QCLASS: IN
	_ = nameStart

	// Answer sections
	for _, rdata := range rdatas {
		// Name pointer to offset 12 (start of question name)
		buf = append(buf, 0xC0, 0x0C)
		// TYPE
		buf = append(buf, byte(qtype>>8), byte(qtype&0xff))
		// CLASS: IN
		buf = append(buf, 0x00, 0x01)
		// TTL: 300
		buf = append(buf, 0x00, 0x00, 0x01, 0x2C)
		// RDLENGTH
		buf = append(buf, byte(len(rdata)>>8), byte(len(rdata)&0xff))
		// RDATA
		buf = append(buf, rdata...)
	}

	return buf
}

func splitLabels(name string) []string {
	var labels []string
	for _, part := range []string{} {
		_ = part
	}
	current := ""
	for _, c := range name {
		if c == '.' {
			if current != "" {
				labels = append(labels, current)
			}
			current = ""
		} else {
			current += string(c)
		}
	}
	if current != "" {
		labels = append(labels, current)
	}
	return labels
}
