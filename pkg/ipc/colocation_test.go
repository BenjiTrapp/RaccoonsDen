package ipc

// THE CONTROLLER AND THE RASCAL ARE ON THE SAME MACHINE, BY CONSTRUCTION.
//
// This file exists because of an item I put in the open list twice and then
// designed: "a forward whose port is on the CONTROLLER's machine, with no rascal
// there". Test 134 measured the control channel, found it fast enough, and said
// build it. Reading the code before building it showed the premise was false.
//
//   - ControllerClient dials a UNIX SOCKET and there is no other transport;
//   - it refuses to connect unless the socket's OWNER PROCESS IS ALIVE, which a
//     bind-mounted socket from another container cannot satisfy — the PID in the
//     lock file does not exist in the reader's namespace;
//   - controller/main.go exits with "No running rascal found" when the client
//     cannot be created, so the controller does not run without one at all.
//
// So a controller with no local rascal has no mesh access whatsoever, and a port
// "on the controller's machine" is a port on the rascal's machine. The work was
// not hard, it was imaginary; --bind and --allow (Tests 132 and 133) are the
// whole answer for the containerised case.
//
// The tests below pin the two facts that make that true, so the next person to
// have the idea finds a measurement instead of a maybe.

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

// A live owner is required. This is the half that makes the control channel
// local: the lock file carries a PID and the reader signals it.
func TestAControllerAttachesOnlyWhileTheSocketOwnerIsAlive(t *testing.T) {
	SetSocketPath(shortSocket(t))

	srv, err := NewRascalServer(func(cmd string, args []string) string { return "ok" })
	if err != nil {
		t.Skipf("cannot start an IPC server here: %v", err)
	}
	if !SocketExists() {
		t.Fatal("the socket of a running server does not register as existing")
	}
	cli, err := NewControllerClient()
	if err != nil {
		srv.Stop()
		t.Fatalf("a controller cannot attach to a running rascal: %v", err)
	}
	cli.Close()
	srv.Stop()
}

// A socket file whose owner is NOT alive is refused — and that is exactly the
// shape of a socket shared into another container or mount namespace: the file
// is there, the PID in the lock file means nothing to the reader.
func TestASocketWithoutALiveOwnerIsRefused(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "rd-ipc")
	if err != nil {
		t.Skipf("cannot make a short temp dir: %v", err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "s")
	SetSocketPath(sock)

	// A real listener so the socket FILE exists and would accept a connection…
	srv, err := NewRascalServer(func(cmd string, args []string) string { return "ok" })
	if err != nil {
		t.Skipf("cannot start an IPC server here: %v", err)
	}
	defer srv.Stop()

	// …but a lock file naming a process that does not exist. A PID this large is
	// above every default maximum, so it cannot be alive.
	const impossiblePID = 999999999
	if werr := os.WriteFile(sock+".pid",
		[]byte(strconv.Itoa(impossiblePID)), 0o600); werr != nil {
		t.Fatal(werr)
	}

	if SocketExists() {
		t.Error("a socket whose owner PID does not exist registers as existing; a " +
			"controller would attach to something it cannot verify is there")
	}
	if _, cerr := NewControllerClient(); cerr == nil {
		t.Error("a controller attached to a socket with no live owner — that is the " +
			"exact case of a socket shared in from another container, and it must " +
			"not look like a working rascal")
	}
}

// The transport is a Unix socket and nothing else. A remote rascal would be a
// different product: an authenticated network control channel, with its own
// threat model. Pinned so that "the controller could just connect to a rascal
// over there" is recognised as a new feature rather than a configuration.
func TestTheControlChannelHasNoNetworkTransport(t *testing.T) {
	src, err := os.ReadFile("socket_unix.go")
	if err != nil {
		t.Fatalf("read socket_unix.go: %v", err)
	}
	s := string(src)
	if !contains(s, `net.Dial("unix", SocketPath)`) {
		t.Error("ConnectToRascal no longer dials a Unix socket; if it gained a " +
			"network transport, the co-location argument in this file's comment " +
			"is void and the open list needs the item back")
	}
	for _, net := range []string{`net.Dial("tcp"`, `net.Dial("tcp4"`, `net.Dial("udp"`} {
		if contains(s, net) {
			t.Errorf("the control channel gained %s; see this file's comment — a "+
				"remote rascal changes what the controller is", net)
		}
	}
}

func contains(haystack, needle string) bool {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return true
		}
	}
	return false
}
