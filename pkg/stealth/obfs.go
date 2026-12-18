package stealth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"time"

	"internal/sync-mesh/pkg/keyderiv"
)

const (
	obfsIVSize  = aes.BlockSize // 16 bytes
	obfsTimeout = 5 * time.Second
)

// ObfsKey derives the wire-obfuscation key from a PSK.
func ObfsKey(psk string) []byte {
	k := keyderiv.Key32(psk, "obfs")
	return k[:]
}

// ObfsConn wraps a net.Conn with AES-CTR XOR encryption on both
// read and write directions. Each direction uses its own IV so
// the keystreams never collide. After the obfs handshake the
// underlying bytes are indistinguishable from random, eliminating
// patterns like /multistream/1.0.0 visible under TLS inspection.
type ObfsConn struct {
	net.Conn
	reader cipher.StreamReader
	writer cipher.StreamWriter
}

func (c *ObfsConn) Read(b []byte) (int, error) {
	return c.reader.Read(b)
}

func (c *ObfsConn) Write(b []byte) (int, error) {
	return c.writer.Write(b)
}

// WrapObfsClient performs the client-side obfs handshake:
// send a random IV, receive the server's IV, then wrap the
// connection with AES-CTR streams in both directions.
func WrapObfsClient(conn net.Conn, key []byte) (net.Conn, error) {
	var clientIV [obfsIVSize]byte
	if _, err := io.ReadFull(rand.Reader, clientIV[:]); err != nil {
		return nil, fmt.Errorf("obfs iv gen: %w", err)
	}
	return wrapObfsClientIV(conn, key, clientIV)
}

// wrapObfsClientIV is WrapObfsClient with the IV chosen by the caller, so the
// bytes it puts on the wire can be pinned by testdata/knock-vectors.json. The
// client's own IV keys what the client WRITES; the server's keys what it READS.
func wrapObfsClientIV(conn net.Conn, key []byte, clientIV [obfsIVSize]byte) (net.Conn, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("obfs aes: %w", err)
	}

	conn.SetWriteDeadline(time.Now().Add(obfsTimeout))
	if _, err := conn.Write(clientIV[:]); err != nil {
		conn.SetWriteDeadline(time.Time{})
		return nil, fmt.Errorf("obfs send iv: %w", err)
	}

	var serverIV [obfsIVSize]byte
	conn.SetReadDeadline(time.Now().Add(obfsTimeout))
	if _, err := io.ReadFull(conn, serverIV[:]); err != nil {
		conn.SetReadDeadline(time.Time{})
		conn.SetWriteDeadline(time.Time{})
		return nil, fmt.Errorf("obfs recv iv: %w", err)
	}
	conn.SetReadDeadline(time.Time{})
	conn.SetWriteDeadline(time.Time{})

	return &ObfsConn{
		Conn:   conn,
		writer: cipher.StreamWriter{S: cipher.NewCTR(block, clientIV[:]), W: conn},
		reader: cipher.StreamReader{S: cipher.NewCTR(block, serverIV[:]), R: conn},
	}, nil
}

// WrapObfsServer performs the server-side obfs handshake:
// receive the client's IV, send a random IV, then wrap the
// connection with AES-CTR streams in both directions.
func WrapObfsServer(conn net.Conn, key []byte) (net.Conn, error) {
	var serverIV [obfsIVSize]byte
	if _, err := io.ReadFull(rand.Reader, serverIV[:]); err != nil {
		return nil, fmt.Errorf("obfs iv gen: %w", err)
	}
	return wrapObfsServerIV(conn, key, serverIV)
}

// wrapObfsServerIV is WrapObfsServer with the IV chosen by the caller. The
// server's own IV keys what the server WRITES; the client's keys what it READS.
func wrapObfsServerIV(conn net.Conn, key []byte, serverIV [obfsIVSize]byte) (net.Conn, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("obfs aes: %w", err)
	}

	var clientIV [obfsIVSize]byte
	conn.SetReadDeadline(time.Now().Add(obfsTimeout))
	if _, err := io.ReadFull(conn, clientIV[:]); err != nil {
		conn.SetReadDeadline(time.Time{})
		return nil, fmt.Errorf("obfs recv iv: %w", err)
	}
	conn.SetReadDeadline(time.Time{})

	conn.SetWriteDeadline(time.Now().Add(obfsTimeout))
	if _, err := conn.Write(serverIV[:]); err != nil {
		conn.SetWriteDeadline(time.Time{})
		return nil, fmt.Errorf("obfs send iv: %w", err)
	}
	conn.SetWriteDeadline(time.Time{})

	return &ObfsConn{
		Conn:   conn,
		reader: cipher.StreamReader{S: cipher.NewCTR(block, clientIV[:]), R: conn},
		writer: cipher.StreamWriter{S: cipher.NewCTR(block, serverIV[:]), W: conn},
	}, nil
}
