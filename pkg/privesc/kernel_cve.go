package privesc

import (
	"fmt"
	"strconv"
	"strings"
)

// kernelCVE is a kernel-version range for a public local privilege-escalation
// exploit. It is deliberately coarse: a DISTRO KERNEL carries the distro's own
// backported fixes, so a bare upstream version match is a LEAD, not a verdict. The
// report says exactly that (see linuxGaps) rather than pretending the version
// string is authoritative.
type kernelCVE struct {
	ID       string
	Name     string
	Lo       string // inclusive lower bound, "" = no lower bound
	Hi       string // exclusive upper bound (first fixed upstream version, mainline)
	Fixes    []string
	Severity Severity
	Desc     string
}

var kernelCVEs = []kernelCVE{
	{
		ID: "CVE-2022-0847", Name: "Dirty Pipe", Lo: "5.8", Hi: "5.16.11",
		Fixes:    []string{"5.15.25", "5.10.102"},
		Severity: SevHigh,
		Desc:     "pipe-buffer write of read-only page-cache pages; overwrite a SUID binary or /etc/passwd. Fixed 5.16.11 / 5.15.25 / 5.10.102.",
	},
	{
		ID: "CVE-2016-5195", Name: "Dirty COW", Lo: "2.6.22", Hi: "4.8.3",
		Fixes:    []string{"4.7.9", "4.4.26", "4.1.35", "3.16.37", "3.12.64", "3.10.104", "3.2.83"},
		Severity: SevHigh,
		Desc:     "COW race in the memory subsystem yields a write to read-only memory. Fixed 4.8.3 (many distro backports).",
	},
	{
		ID: "CVE-2022-0185", Name: "fs_context heap overflow", Lo: "5.1", Hi: "5.16.2",
		Fixes:    []string{"5.15.16", "5.10.93", "5.4.173"},
		Severity: SevHigh,
		Desc:     "filesystem-context heap overflow (needs unprivileged userns). Fixed 5.16.2 / 5.15.16 / 5.10.93.",
	},
	{
		ID: "CVE-2021-22555", Name: "netfilter heap OOB", Lo: "2.6.19", Hi: "5.12.13",
		Fixes:    []string{"5.10.42", "5.4.124", "4.19.192", "4.14.233", "4.9.270", "4.4.270"},
		Severity: SevHigh,
		Desc:     "xt_compat netfilter out-of-bounds write. Fixed 5.12.13 / 5.10.42 / 5.4.124.",
	},
	{
		ID: "CVE-2022-2588", Name: "cls_route UAF", Lo: "3.0", Hi: "5.19",
		Fixes:    []string{"5.18.17", "5.15.63", "5.10.139", "5.4.211"},
		Severity: SevMedium,
		Desc:     "route4 netfilter classifier use-after-free. Fixed 5.19 / 5.18.17 / 5.15.63 / 5.10.139.",
	},
	{
		ID: "CVE-2023-0386", Name: "OverlayFS copy-up", Lo: "5.11", Hi: "6.2",
		Fixes:    []string{"6.1.9", "5.15.91", "5.10.166"},
		Severity: SevHigh,
		Desc:     "OverlayFS copy-up of a SUID file from a user namespace. Fixed 6.2 / 6.1.9 / 5.15.91.",
	},
	{
		ID: "CVE-2024-1086", Name: "nf_tables UAF", Lo: "5.14", Hi: "6.8",
		Fixes:    []string{"6.7.3", "6.6.15", "6.1.76", "5.15.148", "5.10.209"},
		Severity: SevHigh,
		Desc:     "netfilter nf_tables use-after-free (universal jail escape). Fixed 6.8 / 6.6.15 / 6.1.76 / 5.15.148.",
	},
	{
		ID: "CVE-2019-13272", Name: "ptrace cred→root", Lo: "4.10", Hi: "5.1.17",
		Fixes:    []string{"4.19.60", "4.14.134", "4.9.186", "4.4.186"},
		Severity: SevMedium,
		Desc:     "PTRACE_TRACEME parent-credential confusion. Fixed 5.1.17 / 4.19.60 / 4.14.134.",
	},
	{
		ID: "CVE-2017-16995", Name: "BPF verifier ALU", Lo: "4.4", Hi: "4.14.8",
		Fixes:    []string{"4.9.76", "4.4.111"},
		Severity: SevMedium,
		Desc:     "eBPF verifier sign-extension lets a map pointer be read/written arbitrarily. Fixed 4.14.8.",
	},
}

// kver is a comparable version triple (major, minor, patch) plus an optional
// package-release level (`pN`), so it also compares sudo/polkit versions.
type kver struct{ a, b, c, p int }

// parseKern parses the leading X.Y[.Z] of a kernel release string. A missing patch
// level is 0 (so "5.15" == "5.15.0").
func parseKern(s string) (kver, bool) {
	s = strings.TrimSpace(s)
	// Take the numeric run up to the first non [0-9.] character.
	end := 0
	for end < len(s) && (s[end] == '.' || (s[end] >= '0' && s[end] <= '9')) {
		end++
	}
	parts := strings.Split(s[:end], ".")
	if len(parts) == 0 || parts[0] == "" {
		return kver{}, false
	}
	var v kver
	nums := make([]int, 0, 3)
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			break
		}
		nums = append(nums, n)
	}
	if len(nums) == 0 {
		return kver{}, false
	}
	v.a = nums[0]
	if len(nums) > 1 {
		v.b = nums[1]
	}
	if len(nums) > 2 {
		v.c = nums[2]
	}
	return v, true
}

func (v kver) lt(o kver) bool {
	if v.a != o.a {
		return v.a < o.a
	}
	if v.b != o.b {
		return v.b < o.b
	}
	if v.c != o.c {
		return v.c < o.c
	}
	return v.p < o.p
}

// parseSemverPatch parses "X.Y[.Z][pN]" (a sudo/polkit version) into a kver.
func parseSemverPatch(s string) (kver, bool) {
	base := s
	p := 0
	if i := strings.IndexByte(s, 'p'); i > 0 {
		if n, err := strconv.Atoi(s[i+1:]); err == nil {
			p = n
			base = s[:i]
		}
	}
	v, ok := parseKern(base)
	if !ok {
		return kver{}, false
	}
	v.p = p
	return v, true
}

// inRange reports whether v is in [Lo, Hi), accounting for the fixed backport
// branches: if the running version sits on the same major.minor line as a known
// fix and is at or past it, the range ends there.
func (c kernelCVE) inRange(v kver) bool {
	if c.Hi != "" {
		hi, ok := parseKern(c.Hi)
		if ok && !v.lt(hi) {
			return false
		}
	}
	if c.Lo != "" {
		lo, ok := parseKern(c.Lo)
		if ok && v.lt(lo) {
			return false
		}
	}
	for _, fs := range c.Fixes {
		fv, ok := parseKern(fs)
		if !ok {
			continue
		}
		if fv.a == v.a && fv.b == v.b && !v.lt(fv) {
			return false
		}
	}
	return true
}

func (c kernelCVE) describe(v string) string {
	return fmt.Sprintf("running kernel %s is in %s's affected range (>=%s, <%s downstream-independent)", v, c.ID, orAny(c.Lo), orAny(c.Hi))
}

func orAny(s string) string {
	if s == "" {
		return "any"
	}
	return s
}
