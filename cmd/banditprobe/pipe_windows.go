//go:build windows

package main

// Named-pipe server for the Bandit LOCAL plane on Windows.
//
// This exists to close a specific rest-gap honestly. The local plane's framing
// (a 4-byte little-endian length prefix each way) was added to BOTH the AF_UNIX
// and the named-pipe path in one change, and only the AF_UNIX half was executed.
// Shipping "the Windows half is byte-identical so it must work" is the kind of
// claim this repository's honesty contract exists to prevent.
//
// Deliberately NOT using github.com/Microsoft/go-winio: it is not vendored, and
// golang.org/x/sys/windows — which already is — exposes CreateNamedPipe,
// ConnectNamedPipe and DisconnectNamedPipe directly. Three calls do not justify
// a new module in a tree that ships vendor/ inside kitgen's source archive.

import (
	"fmt"
	"log"
	"time"

	"golang.org/x/sys/windows"
)

const (
	pipeAccessDuplex    = 0x00000003
	pipeTypeByte        = 0x00000000
	pipeReadmodeByte    = 0x00000000
	pipeWait            = 0x00000000
	pipeUnlimited       = 255
	pipeBufSize         = 64 * 1024
	pipeDefaultTimeoutM = 5000
)

// servePipe accepts one client at a time. One connection per beacon is exactly
// what the implant does (connect, write, read, close), so a serial accept loop
// is the right shape and not a simplification.
func (h *handler) servePipe(name string) {
	wname, err := windows.UTF16PtrFromString(name)
	if err != nil {
		log.Fatalf("banditprobe: pipe name: %v", err)
	}
	log.Printf("banditprobe serving the LOCAL plane on %s", name)

	for {
		// A fresh instance per connection: a byte-mode pipe cannot be reused
		// after DisconnectNamedPipe without re-arming, and re-creating is
		// simpler than managing that state.
		ph, err := windows.CreateNamedPipe(wname,
			pipeAccessDuplex,
			pipeTypeByte|pipeReadmodeByte|pipeWait,
			pipeUnlimited, pipeBufSize, pipeBufSize, pipeDefaultTimeoutM, nil)
		if err != nil {
			log.Printf("banditprobe: CreateNamedPipe: %v", err)
			time.Sleep(time.Second)
			continue
		}
		// ConnectNamedPipe returns ERROR_PIPE_CONNECTED when the client won the
		// race and connected between create and connect. That is a SUCCESS, and
		// treating it as an error is the classic named-pipe-server bug.
		if err := windows.ConnectNamedPipe(ph, nil); err != nil && err != windows.ERROR_PIPE_CONNECTED {
			log.Printf("banditprobe: ConnectNamedPipe: %v", err)
			windows.CloseHandle(ph)
			continue
		}
		h.handlePipeConn(ph)
		// FlushFileBuffers BEFORE DisconnectNamedPipe, and this is not belt-and-
		// braces: DisconnectNamedPipe DISCARDS data still sitting unread in the
		// pipe, so disconnecting right after writing the reply is a race against
		// the client's ReadFile. Measured on TDC before this line existed: of six
		// tasks handed to a live Bandit, tasks 1 and 7 were answered and 3, 4, 5
		// and 6 vanished — with the agent's UP counters CONTIGUOUS, which proves
		// no beacon was lost and the replies themselves were being thrown away.
		// FlushFileBuffers on a server handle blocks until the client has read
		// everything, which is exactly the barrier needed.
		if err := windows.FlushFileBuffers(ph); err != nil {
			log.Printf("banditprobe: FlushFileBuffers: %v", err)
		}
		windows.DisconnectNamedPipe(ph)
		windows.CloseHandle(ph)
	}
}

func readPipeFull(ph windows.Handle, buf []byte) error {
	got := 0
	for got < len(buf) {
		var n uint32
		if err := windows.ReadFile(ph, buf[got:], &n, nil); err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("pipe closed after %d of %d bytes", got, len(buf))
		}
		got += int(n)
	}
	return nil
}

func writePipeFull(ph windows.Handle, buf []byte) error {
	sent := 0
	for sent < len(buf) {
		var n uint32
		if err := windows.WriteFile(ph, buf[sent:], &n, nil); err != nil {
			return err
		}
		sent += int(n)
	}
	return nil
}

func (h *handler) handlePipeConn(ph windows.Handle) {
	var hdr [4]byte
	if err := readPipeFull(ph, hdr[:]); err != nil {
		log.Printf("<- pipe: no length prefix: %v", err)
		return
	}
	n := uint32(hdr[0]) | uint32(hdr[1])<<8 | uint32(hdr[2])<<16 | uint32(hdr[3])<<24
	if n == 0 || n > 1<<20 {
		log.Printf("<- pipe: framed length %d out of range", n)
		return
	}
	frame := make([]byte, n)
	if err := readPipeFull(ph, frame); err != nil {
		log.Printf("<- pipe: short frame: %v", err)
		return
	}

	up, err := openUpFrame(h, frame)
	if err != nil {
		log.Printf("<- pipe: frame did NOT authenticate (%d bytes) — wrong PSK, or not a Bandit", n)
		return
	}
	out := h.process(up, "pipe")

	// Through frameReply, same as the AF_UNIX plane: nil means write nothing,
	// not write a zero-length header that readFramed refuses.
	if b := frameReply(out); b != nil {
		if err := writePipeFull(ph, b); err != nil {
			log.Printf("-> pipe: write frame: %v", err)
		}
	}
}

func startPipe(h *handler, name string) error {
	go h.servePipe(name)
	return nil
}
