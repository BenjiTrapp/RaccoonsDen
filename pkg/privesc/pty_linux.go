//go:build linux

package privesc

// A pseudo-terminal, in about seventy lines and with no new dependency.
//
// WHY THIS IS NEEDED AT ALL. A quarter of the GTFOBins catalogue is only
// reachable through a program's own interactive prompt: `sudo less /etc/hosts`
// then typing `!sh`, `sudo nano` then `^R^X`, `sudo gdb -q` then `!sh`. Those
// programs REFUSE to run without a terminal — less exits immediately on a pipe,
// vim prints "Vim: Warning: Output is not to a terminal" and dies, nano says
// "Received SIGHUP or SIGTERM". So without a pty they are not exploits at all,
// which is why this package reported twenty-five of them as notes.
//
// WHY NOT A DEPENDENCY. The obvious answer is github.com/creack/pty, and
// measuring it is what decided against it: its Linux half is forty lines —
// open /dev/ptmx, TIOCGPTN for the slave name, TIOCSPTLCK to unlock it — and Go's
// own syscall package already exports both ioctl numbers. The rest of that
// module is six other operating systems this package does not build for.
// pkg/privesc is deliberately stdlib-only so that gating it (`nocap_privesc`)
// costs the binary nothing, and one module for forty lines of ioctl would spend
// that for no gain.
//
// WHAT A PTY COSTS OPERATIONALLY, because it is not free. Opening /dev/ptmx and
// then exec'ing a setuid or sudo binary against it is a distinctive sequence:
// the paired detection rule keys on exactly that, and an EDR with file-open
// visibility sees it. The engine therefore never opens one unless an exploit
// that NEEDS one is run — a scan does not, and a template that works on a pipe
// does not.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// openPTY returns the master and the slave of a fresh pseudo-terminal pair.
//
// The three steps are the documented Linux ptmx protocol: open the multiplexer,
// ask it which slave it allocated, and clear the slave's lock before opening it.
// Skipping the unlock is the classic mistake — the open then fails with EIO and
// looks like a permissions problem.
func openPTY() (master, slave *os.File, err error) {
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("open /dev/ptmx: %w", err)
	}
	defer func() {
		if err != nil {
			_ = m.Close()
		}
	}()

	var n uint32
	if e := ioctl(m.Fd(), syscall.TIOCGPTN, uintptr(unsafe.Pointer(&n))); e != nil {
		return nil, nil, fmt.Errorf("TIOCGPTN: %w", e)
	}
	var unlock int32 // zero clears the lock
	if e := ioctl(m.Fd(), syscall.TIOCSPTLCK, uintptr(unsafe.Pointer(&unlock))); e != nil {
		return nil, nil, fmt.Errorf("TIOCSPTLCK: %w", e)
	}

	name := "/dev/pts/" + strconv.Itoa(int(n))
	s, err := os.OpenFile(name, os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("open %s: %w", name, err)
	}
	return m, s, nil
}

func ioctl(fd, req, arg uintptr) error {
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, req, arg); e != 0 {
		return e
	}
	return nil
}

// setWinsize gives the pty a plausible size.
//
// Not cosmetic: `less` and `man` page their output to the terminal height, and a
// zero-row terminal makes them behave in ways that depend on the build. A
// conventional 80x24 is what every one of these programs was written against.
func setWinsize(f *os.File, rows, cols uint16) {
	ws := struct{ Row, Col, X, Y uint16 }{rows, cols, 0, 0}
	_ = ioctl(f.Fd(), syscall.TIOCSWINSZ, uintptr(unsafe.Pointer(&ws)))
}

// ptySession is a command running on its own terminal, with an expect-style
// reader on top.
type ptySession struct {
	cmd    *exec.Cmd
	master *os.File
	// seen accumulates everything the program has written, so a prompt that
	// arrived before the first Expect call is not missed. A reader that only
	// looked at new bytes would race the program's own start-up banner.
	seen    bytes.Buffer
	readErr error
	done    chan struct{}
}

// startPTY runs argv on a fresh pty.
//
// The child gets the slave as all three standard descriptors AND as its
// controlling terminal (Setsid + Setctty). Without the controlling terminal a
// program can open the pty and still refuse to behave interactively, because
// isatty(0) succeeds while tcgetpgrp() does not — which is the difference
// between "less runs" and "less pages".
func startPTY(ctx context.Context, argv []string, env []string) (*ptySession, error) {
	if len(argv) == 0 {
		return nil, errors.New("nothing to run")
	}
	master, slave, err := openPTY()
	if err != nil {
		return nil, err
	}
	setWinsize(slave, 24, 80)

	c := exec.CommandContext(ctx, argv[0], argv[1:]...)
	c.Stdin, c.Stdout, c.Stderr = slave, slave, slave
	c.Env = env
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}

	if err := c.Start(); err != nil {
		_ = master.Close()
		_ = slave.Close()
		return nil, fmt.Errorf("start %s: %w", argv[0], err)
	}
	// The parent must drop the slave or the master never sees EOF when the
	// child exits, and every read blocks until the context deadline.
	_ = slave.Close()

	s := &ptySession{cmd: c, master: master, done: make(chan struct{})}
	go s.drain()
	return s, nil
}

// drain reads the master until the program closes it.
func (s *ptySession) drain() {
	defer close(s.done)
	buf := make([]byte, 4096)
	for {
		n, err := s.master.Read(buf)
		if n > 0 {
			s.seen.Write(buf[:n])
		}
		if err != nil {
			// EIO on a pty master is how the slave closing is reported. It is
			// the normal end of a session, not a failure.
			if err != io.EOF && !isEIO(err) {
				s.readErr = err
			}
			return
		}
	}
}

func isEIO(err error) bool {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return errno == syscall.EIO
	}
	return strings.Contains(err.Error(), "input/output error")
}

// expect waits until the accumulated output contains any of the needles.
//
// POLLING RATHER THAN BLOCKING ON A READ, deliberately. A blocking reader has
// to decide how long to wait for the NEXT byte, and these programs go quiet for
// a long time while they start: emacs on a cold cache takes seconds to draw
// anything. Polling what has already arrived means a prompt is noticed as soon
// as it is there and the timeout is about the whole wait, not about one read.
func (s *ptySession) expect(needles []string, timeout time.Duration) (bool, error) {
	deadline := time.Now().After
	end := time.Now().Add(timeout)
	for {
		out := s.seen.String()
		for _, n := range needles {
			if n != "" && strings.Contains(out, n) {
				return true, nil
			}
		}
		if s.readErr != nil {
			return false, s.readErr
		}
		select {
		case <-s.done:
			// The program exited. Check once more: its last write may have
			// contained the prompt.
			out := s.seen.String()
			for _, n := range needles {
				if n != "" && strings.Contains(out, n) {
					return true, nil
				}
			}
			return false, fmt.Errorf("%s exited before any of %v appeared",
				s.cmd.Path, needles)
		default:
		}
		if deadline(end) {
			return false, fmt.Errorf("timed out waiting for %v", needles)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// send types into the program.
func (s *ptySession) send(text string) error {
	_, err := s.master.WriteString(text)
	return err
}

// output is everything the program has written so far.
func (s *ptySession) output() string { return s.seen.String() }

// close ends the session.
func (s *ptySession) close() {
	if s.cmd.Process != nil {
		_ = s.cmd.Process.Kill()
	}
	_ = s.master.Close()
	<-s.done
	_ = s.cmd.Wait()
}

// waitExit waits for the program to finish, bounded.
func (s *ptySession) waitExit(timeout time.Duration) {
	select {
	case <-s.done:
	case <-time.After(timeout):
	}
}

// expectBytes waits until the program has written at least n bytes.
//
// The question a pager's readiness actually poses: has it drawn anything. A
// string needle has to know the file's content, and the file is whichever
// candidate the host has — which is how the first version reported less as
// never starting while its screen showed the file and the prompt.
func (s *ptySession) expectBytes(n int, timeout time.Duration) error {
	end := time.Now().Add(timeout)
	for {
		if s.seen.Len() >= n {
			return nil
		}
		if s.readErr != nil {
			return s.readErr
		}
		select {
		case <-s.done:
			if s.seen.Len() >= n {
				return nil
			}
			return fmt.Errorf("%s exited after writing %d of the %d bytes expected",
				s.cmd.Path, s.seen.Len(), n)
		default:
		}
		if time.Now().After(end) {
			return fmt.Errorf("timed out after %d of %d bytes", s.seen.Len(), n)
		}
		time.Sleep(25 * time.Millisecond)
	}
}
