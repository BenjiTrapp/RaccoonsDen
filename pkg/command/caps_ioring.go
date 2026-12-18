//go:build !nocap_ioring

package command

// The io_uring data-plane host recon (pkg/ioring): file/proc/socket access
// submitted through a ring instead of hooked syscalls (Linux only).

func registerCapIoring(e *Executor) {
	e.Register(NewRingReaperCommand())
}
