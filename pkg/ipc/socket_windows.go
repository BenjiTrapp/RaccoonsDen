//go:build windows

package ipc

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/Microsoft/go-winio"
)

// SocketPath is the default named pipe path.  Tests may override it
// via SetSocketPath before creating listeners.
var SocketPath = defaultSocketPath()

// defaultSocketPath builds a named pipe that mimics a Chromium mojo IPC pipe
// (mojo.<pid>.<pid>.<rand64>) but whose numeric fields are PSK-derived, so the
// operator CLI and rascal agree while the pipe name is no longer the fixed
// "mojo.8524.3120.123456789" every deployment shared — a static, correlatable
// host IOC (blueprint M9). Without a PSK the fields hash the current username so
// the two local processes still rendezvous.
func defaultSocketPath() string {
	return `\\.\pipe\mojo.` + mojoSuffix()
}

func mojoSuffix() string {
	tok := ipcToken()
	if tok == "" {
		h := sha256.Sum256([]byte("ipc-fallback:" + os.Getenv("USERNAME")))
		tok = hex.EncodeToString(h[:])
	}
	// Three numeric fields resembling mojo.<pid>.<pid>.<rand64>, derived from the
	// token so both local processes compute the same name.
	a, _ := strconv.ParseUint(tok[0:4], 16, 64)
	b, _ := strconv.ParseUint(tok[4:8], 16, 64)
	c, _ := strconv.ParseUint(tok[8:24], 16, 64)
	return strconv.FormatUint(a, 10) + "." + strconv.FormatUint(b, 10) + "." + strconv.FormatUint(c, 10)
}

var socketMu sync.Mutex

// SetSocketPath overrides the named pipe path (for testing).
func SetSocketPath(p string) {
	socketMu.Lock()
	SocketPath = p
	socketMu.Unlock()
}

// CreateListener creates a Windows Named Pipe listener.
// SDDL grants access to Authenticated Users (AU) and Built-in
// Administrators (BA).  This is far more restrictive than the
// previous World (WD) + Built-in Users (BU) descriptor.
func CreateListener() (net.Listener, error) {
	socketMu.Lock()
	path := SocketPath
	socketMu.Unlock()

	config := &winio.PipeConfig{
		SecurityDescriptor: "D:(A;;GA;;;AU)(A;;GA;;;BA)",
		MessageMode:        false,
		InputBufferSize:    65536,
		OutputBufferSize:   65536,
	}
	return winio.ListenPipe(path, config)
}

// ConnectToRascal connects to the rascal via Named Pipe
func ConnectToRascal() (net.Conn, error) {
	socketMu.Lock()
	path := SocketPath
	socketMu.Unlock()

	timeout := 2 * time.Second
	return winio.DialPipe(path, &timeout)
}

// CleanupSocket is a no-op on Windows (pipes are auto-cleaned)
func CleanupSocket() {
	// Named pipes are automatically cleaned up when the listener closes
}

// SocketExists checks if the rascal pipe exists
func SocketExists() bool {
	socketMu.Lock()
	path := SocketPath
	socketMu.Unlock()

	timeout := 500 * time.Millisecond
	conn, err := winio.DialPipe(path, &timeout)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}
