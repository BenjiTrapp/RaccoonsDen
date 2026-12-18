//go:build linux

package evasion

import (
	"os"
	"strconv"
	"strings"
)

// totalMemoryMB reads MemTotal from /proc/meminfo.
func totalMemoryMB() (int, bool) {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "MemTotal:") {
			continue
		}
		fields := strings.Fields(line) // MemTotal: <kb> kB
		if len(fields) < 2 {
			return 0, false
		}
		kb, err := strconv.Atoi(fields[1])
		if err != nil {
			return 0, false
		}
		return kb / 1024, true
	}
	return 0, false
}

// domainJoined makes a best-effort, POSITIVE-ONLY determination of AD/domain
// membership on Linux by looking for the artifacts a realm/SSSD/winbind join
// leaves behind. It returns (true, true) when such an artifact is found and
// (false, false) — "skipped" — otherwise: the absence of an artifact does NOT
// prove the host is unjoined (a low-privilege process may be unable to read the
// join config, or the box may be joined by an unusual mechanism), so we refuse
// to fail closed on a negative. The gate is therefore authoritative when it
// says "joined" and advisory when it can't tell (see RestGaps).
func domainJoined() (bool, bool) {
	// SSSD is the dominant AD-join backend; its config existing is a strong
	// signal even when the file is mode-600 (os.Stat needs no read permission).
	if _, err := os.Stat("/etc/sssd/sssd.conf"); err == nil {
		return true, true
	}
	// Kerberos realm configured (realmd/adcli write default_realm on join).
	if fileHasActiveDirective("/etc/krb5.conf", "default_realm") {
		return true, true
	}
	// Samba/winbind AD membership (tolerate arbitrary spacing around '=').
	if smbHasADSSecurity() {
		return true, true
	}
	return false, false
}

// readDomainName names the domain from the same join artifacts domainJoined
// looks for, in order: default_realm in krb5.conf ("krb5"), the SSSD domain
// ("sssd"), then realm in smb.conf when security = ads ("samba"). Every read is
// a plain file read; nothing is spawned and nothing touches the network.
//
// Honesty limit: these artifacts say a JOIN exists, not that it is Active
// Directory. krb5.conf can name any Kerberos realm, SSSD also fronts plain
// LDAP/IPA, and a Samba realm is whatever the admin typed. That is why the
// console files these under the "artifact" tier and not "joined"; the name is
// evidence of a join, never proof of an AD domain.
//
// Where domainJoined may say "joined" from os.Stat alone (sssd.conf is
// typically mode 600), a NAME needs the file's content. If the content cannot be
// read this returns no name, deliberately: an unprivileged process that knows it
// is joined but not to what stays invisible to the console rather than inventing
// a placeholder. Callers must treat that as "could not tell", not "not joined".
//
// Each source is validated on its own (domainFromArtifacts): an unusable
// default_realm falls through to SSSD and Samba instead of hiding them.
func readDomainName() (name, how string, ok bool) {
	return domainFromArtifacts(os.ReadFile)
}

// fileHasActiveDirective reports whether path contains a non-comment line that
// mentions substr (case-insensitive). A missing/unreadable file yields false.
func fileHasActiveDirective(path, substr string) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	sub := strings.ToLower(substr)
	for _, line := range strings.Split(string(data), "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, ";") {
			continue
		}
		if strings.Contains(strings.ToLower(t), sub) {
			return true
		}
	}
	return false
}

// smbHasADSSecurity reports whether /etc/samba/smb.conf sets "security = ads"
// (any spacing), the marker of a Samba/winbind Active Directory member.
func smbHasADSSecurity() bool {
	data, err := os.ReadFile("/etc/samba/smb.conf")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, ";") {
			continue
		}
		compact := strings.ToLower(strings.ReplaceAll(t, " ", ""))
		if strings.Contains(compact, "security=ads") {
			return true
		}
	}
	return false
}

// debuggerPresent reads TracerPid from /proc/self/status; a non-zero value means
// a debugger/tracer (ptrace) is attached.
func debuggerPresent() (bool, bool) {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false, false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "TracerPid:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return false, false
		}
		pid, err := strconv.Atoi(fields[1])
		if err != nil {
			return false, false
		}
		return pid != 0, true
	}
	return false, false
}
