//go:build !nocap_privesc

package command

// Local Linux privilege-escalation enumeration (pkg/privesc) and the
// non-interactive GTFOBins exploits it can drive. Full-only: the standard profile
// does not carry it (use `--caps … ,privesc` or the full profile).

func registerCapPrivesc(e *Executor) {
	e.Register(NewPrivescCommand())
}
