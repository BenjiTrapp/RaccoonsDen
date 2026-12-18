//go:build linux

package capmod

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

// prepareModule puts the module image in an anonymous in-memory file (memfd)
// and builds the command that runs it, so nothing is written to the target's
// filesystem. pkg/staging uses the same primitive but replaces the calling
// process with unix.Exec; the runner needs the agent to survive, so the module
// is a child and the memfd is handed to it through cmd.ExtraFiles.
//
// There is deliberately NO fallback to a temp file when memfd_create fails
// (kernel < 3.17, a seccomp filter that blocks it, or vm.memfd_noexec). pkg/
// staging falls back and documents the leak; here the whole point of the path
// is that the image never touches disk, and a quiet fallback would turn "left
// nothing on disk" into "left nothing on disk, usually". The caller gets an
// error that names the module and decides.
//
// VERIFICATION: executed on Linux (see run_linux_test.go). Not verified: a
// kernel older than 3.17, a memfd-blocking seccomp policy or noexec memfds
// (each should surface here as an error rather than a fallback, but that is
// reasoning, not a run).
func prepareModule(exe []byte, name string) (*preparedModule, error) {
	if !bytes.HasPrefix(exe, []byte("\x7fELF")) {
		// Not an ELF image. Without this the kernel's answer would be ENOEXEC,
		// or, for a "#!" script, an interpreter that cannot open the
		// descriptor: an error that names neither the module nor the cause.
		return nil, fmt.Errorf("the executable is not an ELF image (%d bytes; starts %q)", len(exe), head(exe))
	}

	// MFD_CLOEXEC: the parent's descriptor must not leak into any other child
	// the agent starts. The descriptor the module gets is a dup made by
	// os/exec for ExtraFiles, which clears close-on-exec in the child.
	fd, err := unix.MemfdCreate(name, unix.MFD_CLOEXEC)
	if err != nil {
		return nil, fmt.Errorf("memfd_create: %w (refusing to fall back to a file on disk)", err)
	}
	f := os.NewFile(uintptr(fd), "memfd:"+name)
	if err := writeAll(f, exe); err != nil {
		f.Close()
		return nil, fmt.Errorf("cannot write the executable into memory: %w", err)
	}

	// ExtraFiles[0] is descriptor 3 in the child.
	cmd := exec.Command("/proc/self/fd/" + strconv.Itoa(3))
	cmd.Args = []string{name} // argv[0] is the name it appears under; nothing else is on the command line
	cmd.ExtraFiles = []*os.File{f}
	// Its own process group, so a kill reaches whatever the module started.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	released := false
	return &preparedModule{
		cmd: cmd,
		release: func() {
			if !released {
				released = true
				f.Close() // the child has its own descriptor; ours is no longer needed
			}
		},
		signal: func() { killGroup(cmd) },
		awaitExit: func() error {
			// WNOWAIT: wait for the exit but leave the zombie, so the pid (and
			// the process-group id it names) stays ours until we choose to reap.
			var info unix.Siginfo
			for {
				err := unix.Waitid(unix.P_PID, cmd.Process.Pid, &info, unix.WEXITED|unix.WNOWAIT, nil)
				if err != unix.EINTR {
					return err
				}
			}
		},
		// Nothing was staged anywhere.
		cleanup: func() error { return nil },
	}, nil
}

// killGroup SIGKILLs the module's process group, and the module itself in case
// it left the group. It is only called through preparedModule.kill, which
// refuses once the module has been reaped: after a reap the pid, and so the
// group id, is free for reuse, and shells and services are their own group
// leaders, so a late kill(-pid) could hit an unrelated process group.
// preparedModule.reap sweeps the group while the exited module is still an
// unreaped zombie, which is why a sweep for a grandchild is still safe.
//
// Limitation: a descendant that called setsid or setpgid has left the group
// and is not reached.
func killGroup(cmd *exec.Cmd) {
	if cmd.Process == nil {
		return
	}
	pid := cmd.Process.Pid
	_ = killpg(-pid, int(syscall.SIGKILL))
	_ = cmd.Process.Kill()
}

// killpg is syscall.Kill, behind a variable so a test can observe WHEN the
// group is signalled relative to the module being reaped.
var killpg = func(pid, sig int) error { return syscall.Kill(pid, syscall.Signal(sig)) }

func writeAll(f *os.File, b []byte) error {
	for len(b) > 0 {
		n, err := f.Write(b)
		if err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}
