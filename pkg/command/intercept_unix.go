//go:build (linux || darwin) && !nocap_tap

package command

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"

	"internal/sync-mesh/pkg/logger"
	"internal/sync-mesh/pkg/node"
)

// startInterceptSession stages the delivered capture library into an
// operator-launched child, opens a rascal-owned local socket for it, and bridges
// that socket to a mesh stream back to the operator. The platform-specific
// stagePreload decides HOW the library is injected (fileless memfd + LD_PRELOAD
// on Linux; a dropped .dylib + DYLD_INSERT_LIBRARIES on macOS).
func startInterceptSession(ctx context.Context, n *node.Node, sourcePeer string, lib []byte, token string, dbg bool, argv []string) (string, error) {
	sockPath, err := interceptSockPath()
	if err != nil {
		return "", err
	}
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return "", fmt.Errorf("intercept: local socket: %w", err)
	}

	env, files, cleanupStage, err := stagePreload(lib, sockPath, token, dbg)
	if err != nil {
		ln.Close()
		os.Remove(sockPath)
		return "", err
	}

	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = append(os.Environ(), env...)
	cmd.ExtraFiles = files
	applyProcGroup(cmd)
	// Kill the whole child group on teardown, so a forking target does not leak.
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
	// The target is a normal client; its own stdio is not the capture channel.
	cmd.Stdout = nil
	cmd.Stderr = nil

	if err := cmd.Start(); err != nil {
		ln.Close()
		os.Remove(sockPath)
		cleanupStage()
		return "", fmt.Errorf("intercept: launch %q: %w", argv[0], err)
	}

	// Teardown: when the session context is cancelled, close the listener (ends
	// the accept loop), remove the socket file, and release the staged artifact.
	// CommandContext + Cancel already reaps the child.
	go func() {
		<-ctx.Done()
		ln.Close()
		os.Remove(sockPath)
		cleanupStage()
	}()
	go serveCaptureConns(ctx, n, sourcePeer, ln)
	// Reap the child so its exit tears the session's teardown goroutine cleanup
	// paths are still driven by the caller's cancel; just avoid a zombie here.
	go func() {
		_ = cmd.Wait()
		logger.Debug("intercept: target %q exited", argv[0])
	}()

	return fmt.Sprintf("intercept started (pid %d): %s", cmd.Process.Pid, filepath.Base(argv[0])), nil
}

// interceptSockPath returns a short, private local socket path. It prefers the
// per-user runtime tmpfs when present (no persistent disk artifact), otherwise
// the system temp dir. The name is benign and the file is removed on teardown.
func interceptSockPath() (string, error) {
	dir := os.Getenv("XDG_RUNTIME_DIR")
	if dir == "" {
		dir = os.TempDir()
	}
	f, err := os.CreateTemp(dir, ".sb-")
	if err != nil {
		return "", fmt.Errorf("intercept: socket path: %w", err)
	}
	p := f.Name()
	f.Close()
	// net.Listen("unix") needs the path free.
	os.Remove(p)
	return p, nil
}
