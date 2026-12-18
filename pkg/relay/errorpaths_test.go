package relay

import (
	"bufio"
	"bytes"
	"net"
	"strings"
	"testing"
)

// readSocksAddr / socksHandshake error and address-family paths — cheap unit
// coverage for the parsing that the end-to-end hijack tests only hit for one
// address type.

func TestReadSocksAddrFamilies(t *testing.T) {
	cases := []struct {
		name string
		atyp byte
		in   []byte
		want string
	}{
		{"ipv4", atypIPv4, []byte{192, 168, 1, 5}, "192.168.1.5"},
		{"ipv6", atypIPv6, net.ParseIP("2001:db8::1").To16(), "2001:db8::1"},
		{"domain", atypDomain, append([]byte{byte(len("host.local"))}, []byte("host.local")...), "host.local"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := readSocksAddr(bufio.NewReader(bytes.NewReader(tc.in)), tc.atyp)
			if err != nil {
				t.Fatalf("readSocksAddr: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %q want %q", got, tc.want)
			}
		})
	}
}

func TestReadSocksAddrBadAtyp(t *testing.T) {
	if _, err := readSocksAddr(bufio.NewReader(bytes.NewReader(nil)), 0x09); err == nil {
		t.Fatal("expected unsupported-atyp error")
	}
	// Truncated IPv4 payload → io error.
	if _, err := readSocksAddr(bufio.NewReader(bytes.NewReader([]byte{1, 2})), atypIPv4); err == nil {
		t.Fatal("expected short-read error")
	}
}

// pipeConn drives socksHandshake with a scripted client greeting/request and
// discards the server's replies.
func socksHandshakeOn(t *testing.T, clientBytes []byte) (string, error) {
	t.Helper()
	srv, cli := net.Pipe()
	go func() {
		cli.Write(clientBytes)
		// Drain server replies so writes don't block.
		buf := make([]byte, 256)
		for {
			if _, err := cli.Read(buf); err != nil {
				return
			}
		}
	}()
	defer srv.Close()
	return socksHandshake(bufio.NewReader(srv), srv)
}

func TestSocksHandshakeBadVersion(t *testing.T) {
	_, err := socksHandshakeOn(t, []byte{0x04, 0x01, 0x00})
	if err == nil || !strings.Contains(err.Error(), "SOCKS version") {
		t.Fatalf("expected bad-version error, got %v", err)
	}
}

func TestSocksHandshakeUnsupportedCommand(t *testing.T) {
	// Greeting (v5, 1 method, no-auth) then a BIND (0x02) request for IPv4.
	msg := []byte{socks5Version, 0x01, socksNoAuth,
		socks5Version, 0x02, socksReserved, atypIPv4, 127, 0, 0, 1, 0, 80}
	_, err := socksHandshakeOn(t, msg)
	if err == nil || !strings.Contains(err.Error(), "command") {
		t.Fatalf("expected unsupported-command error, got %v", err)
	}
}

func TestSocksHandshakeSuccess(t *testing.T) {
	msg := []byte{socks5Version, 0x01, socksNoAuth,
		socks5Version, socksCmdConn, socksReserved, atypIPv4, 10, 0, 0, 9, 0x01, 0xbb}
	dst, err := socksHandshakeOn(t, msg)
	if err != nil {
		t.Fatalf("socksHandshake: %v", err)
	}
	if dst != "10.0.0.9:443" {
		t.Fatalf("dst = %q, want 10.0.0.9:443", dst)
	}
}

// LDAPTarget URL parsing error paths.

func TestNewLDAPTargetBadURL(t *testing.T) {
	if _, err := NewLDAPTarget("dc.corp.local"); err == nil {
		t.Fatal("expected error for scheme-less URL")
	}
	if _, err := NewLDAPTarget("http://dc/"); err == nil {
		t.Fatal("expected error for non-ldap scheme")
	}
}

func TestNewLDAPTargetDefaultPorts(t *testing.T) {
	tgt, err := NewLDAPTarget("ldap://dc.corp.local")
	if err != nil {
		t.Fatalf("ldap://: %v", err)
	}
	if !strings.HasSuffix(tgt.addr, ":389") {
		t.Fatalf("ldap default port: addr=%q", tgt.addr)
	}
	tgt, err = NewLDAPTarget("ldaps://dc.corp.local/")
	if err != nil {
		t.Fatalf("ldaps://: %v", err)
	}
	if !tgt.useTLS || !strings.HasSuffix(tgt.addr, ":636") {
		t.Fatalf("ldaps default port/tls: addr=%q tls=%v", tgt.addr, tgt.useTLS)
	}
}

// LDAP acts at bind time; Hijacker must refuse rather than pretend to offer an
// interactive session.
func TestLDAPTargetHijackerRefused(t *testing.T) {
	tgt, err := NewLDAPTarget("ldap://dc")
	if err != nil {
		t.Fatalf("NewLDAPTarget: %v", err)
	}
	if _, err := tgt.Hijacker(); err == nil {
		t.Fatal("expected LDAP Hijacker to refuse")
	}
}

func TestNewRBCDActionValidation(t *testing.T) {
	if _, err := NewRBCDAction("CN=DC,DC=x", "not-a-sid"); err == nil {
		t.Fatal("expected bad-SID error")
	}
	if _, err := NewRBCDAction("CN=DC,DC=x", "S-1-5-21-1-2-3-1104"); err != nil {
		t.Fatalf("valid RBCD action rejected: %v", err)
	}
}
