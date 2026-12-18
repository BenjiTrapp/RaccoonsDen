//go:build !windows

package ipc

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// SocketPath is the default Unix socket path.  Tests may override it
// via direct assignment before creating listeners.
var SocketPath = defaultSocketPath()

// defaultSocketPath builds the control-socket path. A real per-user IPC socket
// lives under the XDG runtime dir (e.g. /run/user/<uid>), so we place ours there
// too — falling back to the temp dir — with a dbus-flavoured, PSK-derived name.
// This fixes two problems with the old fixed "/tmp/.dbus-session-bus": it was not
// where dbus actually lives, and it was byte-identical on every host, making the
// control channel a static, correlatable IOC (blueprint M9). Without a PSK a
// per-UID name keeps the operator CLI and rascal pointed at the same path.
func defaultSocketPath() string {
	dir := os.Getenv("XDG_RUNTIME_DIR")
	if dir == "" {
		run := "/run/user/" + strconv.Itoa(os.Getuid())
		if fi, err := os.Stat(run); err == nil && fi.IsDir() {
			dir = run
		} else {
			dir = os.TempDir()
		}
	}
	tok := ipcToken()
	if tok == "" {
		tok = strconv.Itoa(os.Getuid()) // deterministic per-user fallback (no PSK)
	} else {
		tok = tok[:10]
	}
	// Mimic a dbus session-bus socket (real ones carry a variable suffix and live
	// in the runtime dir) so the channel blends with genuine per-user IPC.
	return filepath.Join(dir, "dbus-"+tok)
}

// SetSocketPath overrides the socket path (for testing).
func SetSocketPath(p string) { SocketPath = p }

// lockPath returns the PID lock file path for the IPC socket.
func lockPath() string { return SocketPath + ".pid" }

// CreateListener creates a Unix domain socket listener with stale-process
// detection.  If another rascal already owns the socket, CreateListener
// returns an error instead of stealing it.
func CreateListener() (net.Listener, error) {
	// Check for an existing lock
	if isSocketOwnerAlive() {
		return nil, fmt.Errorf("another instance owns %s (see %s)", SocketPath, lockPath())
	}

	// Stale socket / lock — clean up
	os.Remove(SocketPath)
	os.Remove(lockPath())

	ln, err := net.Listen("unix", SocketPath)
	if err != nil {
		return nil, err
	}

	// Restrict permissions — only the owning user can connect
	os.Chmod(SocketPath, 0600)

	// Write PID lock
	os.WriteFile(lockPath(), []byte(strconv.Itoa(os.Getpid())), 0600)

	return ln, nil
}

// ConnectToRascal connects to the rascal via Unix socket
func ConnectToRascal() (net.Conn, error) {
	return net.Dial("unix", SocketPath)
}

// CleanupSocket removes the socket file and lock
func CleanupSocket() {
	os.Remove(SocketPath)
	os.Remove(lockPath())
}

// SocketExists checks if the rascal socket exists and the owning process
// is still alive.
func SocketExists() bool {
	if _, err := os.Stat(SocketPath); err != nil {
		return false
	}
	return isSocketOwnerAlive()
}

// isSocketOwnerAlive reads the PID from the lock file and checks if
// that process is still running.
func isSocketOwnerAlive() bool {
	data, err := os.ReadFile(lockPath())
	if err != nil {
		return false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 0 {
		return false
	}
	// Signal 0 checks if the process exists without killing it
	proc, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	return proc.Signal(syscall.Signal(0)) == nil
}
