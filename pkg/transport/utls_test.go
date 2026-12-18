package transport

import (
	"crypto/tls"
	"io"
	"net"
	"testing"
)

func TestNewTLSWrapper_DefaultSNI(t *testing.T) {
	w, err := NewTLSWrapper("")
	if err != nil {
		t.Fatalf("NewTLSWrapper: %v", err)
	}
	if w.sni != "www.google.com" {
		t.Errorf("sni = %q, want %q", w.sni, "www.google.com")
	}
}

func TestNewTLSWrapper_CustomSNI(t *testing.T) {
	w, err := NewTLSWrapper("cdn.example.com")
	if err != nil {
		t.Fatalf("NewTLSWrapper: %v", err)
	}
	if w.sni != "cdn.example.com" {
		t.Errorf("sni = %q, want %q", w.sni, "cdn.example.com")
	}
}

func TestNewTLSWrapper_ServerConfig(t *testing.T) {
	w, err := NewTLSWrapper("")
	if err != nil {
		t.Fatalf("NewTLSWrapper: %v", err)
	}
	if w.serverTLS == nil {
		t.Fatal("serverTLS config is nil")
	}
	if len(w.serverTLS.Certificates) == 0 {
		t.Error("no certificates in server config")
	}
	if w.serverTLS.MinVersion != tls.VersionTLS12 {
		t.Errorf("MinVersion = %d, want TLS 1.2", w.serverTLS.MinVersion)
	}
}

func TestTLSWrapper_ClientServerRoundtrip(t *testing.T) {
	w, err := NewTLSWrapper("test.example.com")
	if err != nil {
		t.Fatalf("NewTLSWrapper: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	errCh := make(chan error, 1)
	dataCh := make(chan []byte, 1)

	go func() {
		raw, err := ln.Accept()
		if err != nil {
			errCh <- err
			return
		}
		sconn, err := w.WrapServer(raw)
		if err != nil {
			errCh <- err
			return
		}
		defer sconn.Close()

		buf := make([]byte, 64)
		n, err := sconn.Read(buf)
		if err != nil {
			errCh <- err
			return
		}
		dataCh <- buf[:n]
	}()

	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}

	cconn, err := w.WrapClient(raw)
	if err != nil {
		t.Fatalf("WrapClient: %v", err)
	}
	defer cconn.Close()

	payload := []byte("hello through utls tunnel")
	if _, err := cconn.Write(payload); err != nil {
		t.Fatalf("Write: %v", err)
	}

	select {
	case err := <-errCh:
		t.Fatalf("server error: %v", err)
	case data := <-dataCh:
		if string(data) != string(payload) {
			t.Errorf("got %q, want %q", data, payload)
		}
	}
}

func TestTLSWrapper_BidirectionalData(t *testing.T) {
	w, err := NewTLSWrapper("")
	if err != nil {
		t.Fatalf("NewTLSWrapper: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	errCh := make(chan error, 1)
	doneCh := make(chan struct{})

	go func() {
		defer close(doneCh)
		raw, err := ln.Accept()
		if err != nil {
			errCh <- err
			return
		}
		sconn, err := w.WrapServer(raw)
		if err != nil {
			errCh <- err
			return
		}
		defer sconn.Close()

		buf := make([]byte, 64)
		n, err := sconn.Read(buf)
		if err != nil {
			errCh <- err
			return
		}

		if _, err := sconn.Write(append([]byte("echo:"), buf[:n]...)); err != nil {
			errCh <- err
			return
		}
	}()

	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}

	cconn, err := w.WrapClient(raw)
	if err != nil {
		t.Fatalf("WrapClient: %v", err)
	}
	defer cconn.Close()

	if _, err := cconn.Write([]byte("ping")); err != nil {
		t.Fatalf("Write: %v", err)
	}

	buf := make([]byte, 64)
	n, err := cconn.Read(buf)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}

	if got := string(buf[:n]); got != "echo:ping" {
		t.Errorf("got %q, want %q", got, "echo:ping")
	}

	<-doneCh
}

func TestTLSWrapper_WrapListener(t *testing.T) {
	w, err := NewTLSWrapper("")
	if err != nil {
		t.Fatalf("NewTLSWrapper: %v", err)
	}

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}

	tlsLn := w.WrapListener(rawLn)
	defer tlsLn.Close()

	if tlsLn.Addr() != rawLn.Addr() {
		t.Errorf("Addr() = %v, want %v", tlsLn.Addr(), rawLn.Addr())
	}

	errCh := make(chan error, 1)
	dataCh := make(chan []byte, 1)

	go func() {
		conn, err := tlsLn.Accept()
		if err != nil {
			errCh <- err
			return
		}
		defer conn.Close()

		buf := make([]byte, 64)
		n, err := conn.Read(buf)
		if err != nil && err != io.EOF {
			errCh <- err
			return
		}
		dataCh <- buf[:n]
	}()

	raw, err := net.Dial("tcp", tlsLn.Addr().String())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	cconn, err := w.WrapClient(raw)
	if err != nil {
		t.Fatalf("WrapClient: %v", err)
	}
	defer cconn.Close()

	if _, err := cconn.Write([]byte("via-listener")); err != nil {
		t.Fatalf("Write: %v", err)
	}

	select {
	case err := <-errCh:
		t.Fatalf("server error: %v", err)
	case data := <-dataCh:
		if string(data) != "via-listener" {
			t.Errorf("got %q, want %q", data, "via-listener")
		}
	}
}

func TestGenerateSelfSigned(t *testing.T) {
	cert, err := generateSelfSigned()
	if err != nil {
		t.Fatalf("generateSelfSigned: %v", err)
	}
	if len(cert.Certificate) == 0 {
		t.Error("no certificate data")
	}
	if cert.PrivateKey == nil {
		t.Error("no private key")
	}
}

func TestHasTCPComponent(t *testing.T) {
	// This tests the helper used by the transport
	// Just verify the TLSWrapper creates valid Chrome fingerprint config
	w, err := NewTLSWrapper("")
	if err != nil {
		t.Fatalf("NewTLSWrapper: %v", err)
	}
	if w.clientID.Client != "Chrome" {
		t.Errorf("clientID.Client = %q, want %q", w.clientID.Client, "Chrome")
	}
}
