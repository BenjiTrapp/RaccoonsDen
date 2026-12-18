//go:build linux

package capmod

// ObserveKillpg calls observe with the arguments of every process-group signal
// the runner sends, then performs it. It returns a function that restores the
// real behaviour. Used to check that a group is only ever signalled while its
// leader can still be proven to exist.
func ObserveKillpg(observe func(pid, sig int)) (restore func()) {
	old := killpg
	killpg = func(pid, sig int) error {
		observe(pid, sig)
		return old(pid, sig)
	}
	return func() { killpg = old }
}
