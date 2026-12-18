//go:build linux

package privesc

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// enumerate runs the full Linux check set. Every check is read-only unless the
// operator explicitly invokes `exploit` later.
func enumerate(ctx context.Context, _ Options) *Report {
	rep := &Report{Platform: runtime.GOOS}
	rep.Hostname, _ = os.Hostname()
	rep.Kernel = kernelRelease()
	collectIdentity(rep)
	rep.Container = detectContainer()

	checks := []func(context.Context, *Report){
		checkSUID,
		checkCapabilities,
		checkSudo,
		checkSudoVersion,
		checkPwnKit,
		checkPolkit,
		checkKernelCVEs,
		checkGroups,
		checkDocker,
		checkLXD,
		checkNFS,
		checkWritable,
		checkPath,
		checkShadow,
		checkLdPreload,
		checkCronUnits,
		checkContainerCgroup,
	}
	for _, c := range checks {
		c(ctx, rep)
	}
	rep.ChecksRun = len(checks)
	collectGaps(ctx, rep)
	return rep
}

// ── identity / environment ────────────────────────────────────────────────────

func kernelRelease() string {
	if b, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		if s := strings.TrimSpace(string(b)); s != "" {
			return s
		}
	}
	if out, err := runShort(context.Background(), "uname", "-r"); err == nil {
		return out
	}
	return ""
}

func collectIdentity(rep *Report) {
	rep.UID = os.Getuid()
	rep.GID = os.Getgid()
	rep.Elevated = rep.UID == 0
	if u, err := user.Current(); err == nil {
		rep.User = u.Username
	} else {
		rep.User = strconv.Itoa(rep.UID)
	}
	gids := []int{rep.GID}
	if g, err := os.Getgroups(); err == nil {
		gids = append(gids, g...)
	}
	rep.Groups = groupNames(gids)
}

// groupNames maps gids to names via /etc/group; an unknown gid keeps its number.
func groupNames(gids []int) []string {
	gidToName := map[int]string{}
	if f, err := os.Open("/etc/group"); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			parts := strings.Split(sc.Text(), ":")
			if len(parts) < 3 {
				continue
			}
			if n, err := strconv.Atoi(parts[2]); err == nil {
				gidToName[n] = parts[0]
			}
		}
		f.Close()
	}
	seen := map[int]bool{}
	var out []string
	for _, g := range gids {
		if seen[g] {
			continue
		}
		seen[g] = true
		if n, ok := gidToName[g]; ok {
			out = append(out, n)
		} else {
			out = append(out, strconv.Itoa(g))
		}
	}
	sort.Strings(out)
	return out
}

// detectContainer names the container runtime the process is inside, or "".
func detectContainer() string {
	if _, err := os.Stat("/.dockerenv"); err == nil {
		if os.Getenv("KUBERNETES_SERVICE_HOST") != "" {
			return "k8s"
		}
		return "docker"
	}
	if b, err := os.ReadFile("/proc/1/cgroup"); err == nil {
		s := string(b)
		switch {
		case strings.Contains(s, "kubepods"):
			return "k8s"
		case strings.Contains(s, "docker"):
			return "docker"
		case strings.Contains(s, "containerd"):
			return "containerd"
		case strings.Contains(s, "lxc"):
			return "lxc"
		}
	}
	if _, err := os.Stat("/run/.containerenv"); err == nil {
		return "podman"
	}
	return ""
}

// ── checks ────────────────────────────────────────────────────────────────────

// checkSUID walks the usual binary directories (plus $PATH) for root-owned SUID
// and SGID files and matches each against the GTFOBins table.
func checkSUID(ctx context.Context, rep *Report) {
	dirs := map[string]bool{
		"/bin": true, "/sbin": true, "/usr/bin": true, "/usr/sbin": true,
		"/usr/local/bin": true, "/usr/local/sbin": true, "/usr/lib": true,
		"/usr/libexec": true, "/opt": true, "/snap/bin": true,
	}
	for _, d := range strings.Split(os.Getenv("PATH"), ":") {
		if d != "" {
			dirs[d] = true
		}
	}
	ordered := make([]string, 0, len(dirs))
	for d := range dirs {
		ordered = append(ordered, d)
	}
	sort.Strings(ordered)

	seen := map[string]bool{}         // basename → already reported
	var otherSUID, otherSGID []string // not in GTFOBins
	budget := 40000
	for _, dir := range ordered {
		if budget <= 0 || ctx.Err() != nil {
			break
		}
		_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
			if err != nil || d == nil {
				if d != nil && d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				// Do not descend into a huge unrelated tree from /opt etc.
				if path != dir && d.Name() == "proc" {
					return filepath.SkipDir
				}
				return nil
			}
			budget--
			if budget%2000 == 0 && ctx.Err() != nil {
				return filepath.SkipAll
			}
			info, ierr := d.Info()
			if ierr != nil {
				return nil
			}
			st, ok := info.Sys().(*syscall.Stat_t)
			if !ok || st.Uid != 0 {
				return nil
			}
			setuid := st.Mode&0o4000 != 0
			setgid := st.Mode&0o2000 != 0
			if !setuid && !setgid {
				return nil
			}
			base := filepath.Base(path)
			if setuid {
				if gt, known := GTFOLookup(base); known {
					if !seen[base] {
						seen[base] = true
						addGTFOFinding(rep, gt, "suid", path, st)
					}
				} else if !seen["other:"+base] {
					seen["other:"+base] = true
					otherSUID = append(otherSUID, path)
				}
			}
			if setgid && !seen["gid:"+base] {
				seen["gid:"+base] = true
				otherSGID = append(otherSGID, path)
			}
			return nil
		})
	}
	// A RENAMED COPY OF AN INTERPRETER IS THE SAME VECTOR UNDER ANOTHER NAME,
	// and matching by basename misses it entirely. Found while demonstrating
	// the feature: a 4755 copy of python3 called `pyhelper` — which is a
	// one-command root path — was reported as LOW, "not in the GTFOBins
	// table", alongside nine genuinely uninteresting binaries.
	//
	// The fix is to ask what the file IS rather than what it is called:
	// compare its content hash against every GTFOBins-named binary on $PATH.
	// A copy, a hardlink and a symlink all match exactly; a recompiled or
	// patched build does not, and that is the correct answer — a modified
	// interpreter may not behave like the table says.
	if matched := identifySUIDByContent(otherSUID); len(matched) > 0 {
		for _, m := range matched {
			gt, _ := GTFOLookup(m.realName)
			f := Finding{
				ID: "suid-renamed-" + filepath.Base(m.path), Category: "suid",
				Title: "SUID " + filepath.Base(m.path) + " is a copy of " + m.realName,
				Evidence: []string{
					m.path + " is byte-identical to " + m.realPath,
					"sha256 " + m.sum[:16] + "…",
				},
				References: []string{"https://gtfobins.github.io/gtfobins/" + gt.Ref + "/"},
			}
			if gt.SUID != "" {
				f.Severity = SevCritical
				f.Exploitable = true
				f.ExploitKind = ExploitGTFOBins
				f.ExploitHint = strings.Replace(gt.SUID, m.realName, m.path, 1)
				f.Description = "A root-owned SUID binary under a different NAME is the same " +
					"vector: this one is byte-identical to " + m.realName + ", which has a " +
					"one-command root path. Matching by basename would have reported it as " +
					"an unremarkable unmatched binary. " + verdict(gt)
			} else {
				f.Severity = SevHigh
				f.ExploitKind = ExploitExternal
				f.Description = "A root-owned SUID binary byte-identical to " + m.realName +
					", which is in the GTFOBins catalogue but has no head-less SUID vector. " +
					gt.Note
				f.ExploitHint = "see the GTFOBins page for " + m.realName
			}
			add(rep, f)
		}
		// The identified ones leave the unmatched list, or they are reported
		// twice at two severities.
		var rest []string
		for _, s := range otherSUID {
			var hit bool
			for _, m := range matched {
				if strings.HasPrefix(s, m.path+" ") || s == m.path {
					hit = true
				}
			}
			if !hit {
				rest = append(rest, s)
			}
		}
		otherSUID = rest
	}
	if len(otherSUID) > 0 {
		sort.Strings(otherSUID)
		add(rep, Finding{
			ID: "suid-unmatched", Title: fmt.Sprintf("%d root-owned SUID binary(ies) not in the GTFOBins table", len(otherSUID)),
			Category: "suid", Severity: SevLow,
			Description: "SUID-root binaries that GTFOBins has no one-line vector for. Still worth a manual look (custom setuid tooling is a common way in).",
			Evidence:    capList(otherSUID, 12),
			ExploitHint: "review each binary's argument surface manually",
		})
	}
	if len(otherSGID) > 0 {
		sort.Strings(otherSGID)
		add(rep, Finding{
			ID: "sgid", Title: fmt.Sprintf("%d root-group SGID binary(ies)", len(otherSGID)),
			Category: "suid", Severity: SevInfo,
			Description: "SGID binaries run with an elevated group; useful when a sensitive file is group-readable.",
			Evidence:    capList(otherSGID, 12),
		})
	}
}

func addGTFOFinding(rep *Report, gt GTFO, vector, path string, st *syscall.Stat_t) {
	var tmpl string
	switch vector {
	case "suid":
		tmpl = gt.SUID
	case "cap":
		tmpl = gt.Cap
	}
	f := Finding{
		ID:         vector + "-" + gt.Bin,
		Title:      fmt.Sprintf("%s %s", strings.ToUpper(vector), groupOrBin(gt.Bin, vector)),
		Category:   vector,
		Evidence:   []string{fmt.Sprintf("%s (mode %04o, owner uid=%d gid=%d)", path, st.Mode&0o7777, st.Uid, st.Gid)},
		References: []string{"https://gtfobins.github.io/gtfobins/" + gt.Ref + "/"},
	}
	if tmpl != "" {
		f.Severity = SevCritical
		f.Exploitable = true
		f.ExploitKind = ExploitGTFOBins
		f.ExploitHint = tmpl
		f.Description = fmt.Sprintf("%s is a GTFOBins vector: it runs an operator-supplied command with elevated privilege.", gt.Bin)
	} else {
		f.Severity = SevHigh
		f.ExploitKind = ExploitExternal
		f.Description = fmt.Sprintf("%s is a GTFOBins candidate but has no non-interactive vector in this build.", gt.Bin)
		f.ExploitHint = gt.Note
	}
	add(rep, f)
}

func groupOrBin(bin, vector string) string {
	switch vector {
	case "cap":
		return "capability on " + bin
	default:
		return bin
	}
}

// checkCapabilities parses `getcap -r /` for file capabilities that grant
// privilege (cap_setuid/gid, DAC override/read-search, sys_admin, sys_ptrace,
// sys_module). Without getcap it reports the gap rather than guessing.
func checkCapabilities(ctx context.Context, rep *Report) {
	if _, err := exec.LookPath("getcap"); err != nil {
		return // collected into gaps by collectGaps
	}
	out, err := runShortCtx(ctx, 20*time.Second, "getcap", "-r", "/")
	if err != nil && out == "" {
		return
	}
	seen := map[string]bool{}
	for _, e := range parseGetcap(out) {
		base := filepath.Base(e.Path)
		if !capGrantsPrivilege(e.Caps) || seen[base] {
			continue
		}
		seen[base] = true
		gt, known := GTFOLookup(base)
		f := Finding{
			ID:       "cap-" + base,
			Title:    fmt.Sprintf("file capability on %s", base),
			Category: "capabilities",
			Evidence: []string{fmt.Sprintf("%s — %s", e.Path, e.Caps)},
		}
		if known && gt.Cap != "" {
			f.Severity = SevCritical
			f.Exploitable = true
			f.ExploitKind = ExploitGTFOBins
			f.ExploitHint = gt.Cap
			f.Description = "The binary is granted a privilege-granting capability (effective+permitted); it can be driven to run a command as root."
			f.References = []string{"https://gtfobins.github.io/gtfobins/" + gt.Ref + "/"}
		} else {
			f.Severity = SevHigh
			f.ExploitKind = ExploitExternal
			f.Description = "The binary holds a privilege-granting capability. No table-driven vector here; review the capability against the binary's behaviour."
			f.ExploitHint = "cap_setuid/setgid on an interpreter, or cap_dac_read_search to read /etc/shadow directly"
		}
		add(rep, f)
	}
}

// checkSudo parses `sudo -n -l` for NOPASSWD rules and maps them to GTFOBins.
func checkSudo(ctx context.Context, rep *Report) {
	if _, err := exec.LookPath("sudo"); err != nil {
		return
	}
	out, err := runShortCtx(ctx, 5*time.Second, "sudo", "-n", "-l")
	if err != nil && out == "" {
		return
	}
	if strings.Contains(out, "a password is required") {
		// `sudo -l` itself needs a password; still a note for the operator.
		add(rep, Finding{
			ID: "sudo-l-needs-password", Title: "sudo present, `sudo -l` requires a password",
			Category: "sudo", Severity: SevInfo,
			Description: "The listing could not be read non-interactively. If the operator knows the password, re-run with it to enumerate NOPASSWD rules.",
			Evidence:    []string{firstLine(out)},
		})
		return
	}
	seen := map[string]bool{}
	for _, rule := range parseSudoList(out) {
		line := rule.Line
		nopass := rule.NoPass
		for _, c := range rule.Commands {
			if c == "ALL" {
				if !seen["ALL"] {
					seen["ALL"] = true
					sev := SevHigh
					desc := "The user may run sudo rules; if any is passwordless this is a full root path."
					if nopass {
						sev = SevCritical
						desc = "NOPASSWD ALL: the user can become root without a password."
					}
					add(rep, Finding{
						ID: "sudo-all", Title: "sudo (ALL) rule", Category: "sudo", Severity: sev,
						Description: desc, Evidence: []string{line},
						ExploitKind: ExploitGTFOBins,
						Exploitable: nopass,
						ExploitHint: `sudo -n sh -c "$RD_PRIVESC_CMD"`,
					})
				}
				continue
			}
			base := filepath.Base(strings.Fields(c)[0])
			gt, known := GTFOLookup(base)
			id := "sudo-" + base
			if seen[id] {
				continue
			}
			seen[id] = true
			f := Finding{
				ID: id, Title: "sudo rule: " + c, Category: "sudo",
				Evidence: []string{line},
			}
			if known && gt.Sudo != "" && nopass {
				f.Severity = SevCritical
				f.Exploitable = true
				f.ExploitKind = ExploitGTFOBins
				f.ExploitHint = ExpandSudo(gt.Sudo)
				f.Description = "Passwordless sudo on a GTFOBins binary — a one-command root path. " +
					verdict(gt)
				f.References = []string{"https://gtfobins.github.io/gtfobins/" + gt.Ref + "/"}
			} else if known && gt.Sudo != "" {
				f.Severity = SevMedium
				f.ExploitKind = ExploitExternal
				f.Description = "sudo on a GTFOBins binary, but a password is required; the vector opens once the password is known."
				f.ExploitHint = "obtain the user's password, then: " + ExpandSudo(gt.Sudo)
			} else {
				f.Severity = SevLow
				f.ExploitKind = ExploitExternal
				f.Description = "A sudo rule with no GTFOBins entry; review the binary's arguments for an escape."
				f.ExploitHint = "no table-driven vector; inspect the binary manually"
			}
			add(rep, f)
		}
	}
}

// checkSudoVersion flags sudo builds vulnerable to the well-known sudo CVEs.
func checkSudoVersion(ctx context.Context, rep *Report) {
	out, err := runShortCtx(ctx, 5*time.Second, "sudo", "--version")
	if err != nil && out == "" {
		return
	}
	ver := parseAfter(out, "Sudo version")
	if ver == "" {
		return
	}
	v, ok := parseSemverPatch(ver)
	if !ok {
		return
	}
	cves := []struct {
		id, name, fix string
		sev           Severity
		desc          string
	}{
		{"CVE-2021-3156", "Baron Samedit", "1.9.5p2", SevHigh, "sudoedit heap overflow; any local user can get root."},
		{"CVE-2023-22809", "sudoedit EDITOR write", "1.9.12p2", SevHigh, "sudoedit honours EDITOR/VISUAL, allowing an arbitrary file write as root."},
		{"CVE-2019-14287", "sudo -u#-1", "1.8.28", SevMedium, "A sudoers rule excluding root can be bypassed with `-u#-1`."},
		{"CVE-2019-18634", "pwfeedback stack overflow", "1.8.26", SevMedium, "Stack overflow in the pwfeedback option when enabled in sudoers."},
	}
	for _, c := range cves {
		fix, ok := parseSemverPatch(c.fix)
		if !ok {
			continue
		}
		if v.lt(fix) {
			add(rep, Finding{
				ID:       "sudo-" + strings.ToLower(strings.ReplaceAll(c.id, "CVE-", "cve-")),
				Title:    fmt.Sprintf("sudo %s < %s (%s)", ver, c.fix, c.name),
				Category: "sudo", Severity: c.sev, Description: c.desc,
				Evidence:    []string{fmt.Sprintf("sudo version %s, fixed in %s", ver, c.fix)},
				ExploitKind: ExploitExternal,
				ExploitHint: "public proof-of-concept is required and is NOT shipped here",
				References:  []string{"https://nvd.nist.gov/vuln/detail/" + c.id},
			})
		}
	}
}

// checkPwnKit flags pkexec versions vulnerable to PwnKit (CVE-2021-4034).
func checkPwnKit(ctx context.Context, rep *Report) {
	path, err := exec.LookPath("pkexec")
	if err != nil {
		return
	}
	out, _ := runShortCtx(ctx, 5*time.Second, "pkexec", "--version")
	ver := parseAfter(out, "version")
	f := Finding{
		ID: "pkexec-pwnkit", Title: "pkexec present (PwnKit, CVE-2021-4034)",
		Category: "pkexec", Severity: SevHigh,
		Description: "pkexec is installed. Versions before polkit 0.120 are vulnerable to a trivial local root exploit (PwnKit).",
		Evidence:    []string{path + versionSuffix(ver)},
		ExploitKind: ExploitExternal,
		ExploitHint: "public PwnKit proof-of-concept required; NOT shipped here",
		References:  []string{"https://nvd.nist.gov/vuln/detail/CVE-2021-4034"},
	}
	if ver != "" {
		if v, ok := parseKern(ver); ok {
			if fix, ok2 := parseKern("0.120"); ok2 && v.lt(fix) {
				f.Severity = SevCritical
			} else {
				f.Severity = SevLow
				f.Description = "pkexec is installed at a version past the PwnKit fix; keep as an observation."
			}
		}
	}
	add(rep, f)
}

// checkPolkit flags polkit versions vulnerable to CVE-2021-3560.
func checkPolkit(ctx context.Context, rep *Report) {
	path, err := exec.LookPath("pkexec")
	if err != nil {
		return
	}
	out, _ := runShortCtx(ctx, 5*time.Second, "pkexec", "--version")
	ver := parseAfter(out, "version")
	if ver == "" {
		return
	}
	v, ok := parseKern(ver)
	if !ok {
		return
	}
	lo, _ := parseKern("0.113")
	hi, _ := parseKern("0.118")
	if !v.lt(lo) && v.lt(hi) {
		add(rep, Finding{
			ID: "polkit-cve-2021-3560", Title: "polkit " + ver + " (CVE-2021-3560)",
			Category: "polkit", Severity: SevHigh,
			Description: "polkit 0.113–0.118 mishandles authentication failures and allows dbus-send to create an account with sudo rights.",
			Evidence:    []string{path + " reports " + ver},
			ExploitKind: ExploitExternal,
			ExploitHint: "public PoC required; NOT shipped here",
			References:  []string{"https://nvd.nist.gov/vuln/detail/CVE-2021-3560"},
		})
	}
}

// checkKernelCVEs matches the running kernel against the CVE range table.
func checkKernelCVEs(_ context.Context, rep *Report) {
	v, ok := parseKern(rep.Kernel)
	if !ok {
		return
	}
	for _, c := range kernelCVEs {
		if !c.inRange(v) {
			continue
		}
		add(rep, Finding{
			ID: strings.ToLower("kernel-" + c.ID), Title: fmt.Sprintf("%s (%s)", c.Name, c.ID),
			Category: "kernel", Severity: c.Severity,
			Description: c.Desc,
			Evidence:    []string{c.describe(rep.Kernel)},
			ExploitKind: ExploitExternal,
			ExploitHint: "public PoC required (not shipped); confirm with the distro changelog first",
			References:  []string{"https://nvd.nist.gov/vuln/detail/" + c.ID},
		})
	}
}

// checkGroups flags membership in groups that grant host root.
func checkGroups(_ context.Context, rep *Report) {
	have := map[string]bool{}
	for _, g := range rep.Groups {
		have[g] = true
	}
	if have["docker"] {
		add(rep, Finding{
			ID: "group-docker", Title: "member of the docker group", Category: "group", Severity: SevCritical,
			Description: "Docker group membership is equivalent to root: a container can mount the host filesystem.",
			Evidence:    []string{"groups: docker"},
		})
	}
	if have["lxd"] || have["lxc"] {
		add(rep, Finding{
			ID: "group-lxd", Title: "member of the lxd/lxc group", Category: "group", Severity: SevCritical,
			Description: "LXD group membership is equivalent to root via a privileged container.",
			Evidence:    []string{"groups: lxd/lxc"},
		})
	}
	if have["disk"] {
		add(rep, Finding{
			ID: "group-disk", Title: "member of the disk group", Category: "group", Severity: SevCritical,
			Description: "The disk group can read and write block devices directly, bypassing file permissions (read /etc/shadow, rewrite the filesystem).",
			Evidence:    []string{"groups: disk"},
			ExploitHint: "debugfs -w /dev/sda1 then `cat /etc/shadow` (read-only proof: debugfs /dev/sda1)",
		})
	}
	if have["adm"] {
		add(rep, Finding{
			ID: "group-adm", Title: "member of the adm group", Category: "group", Severity: SevMedium,
			Description: "The adm group can read system logs, which often leak credentials and host detail.",
			Evidence:    []string{"groups: adm"},
		})
	}
	if have["shadow"] {
		add(rep, Finding{
			ID: "group-shadow", Title: "member of the shadow group", Category: "group", Severity: SevHigh,
			Description: "The shadow group can read /etc/shadow (hashes) on many distros, enabling offline cracking or a direct credential overwrite.",
			Evidence:    []string{"groups: shadow"},
		})
	}
}

// checkDocker flags a writable docker socket even without group membership.
func checkDocker(ctx context.Context, rep *Report) {
	// EVERY KNOWN SOCKET, not just /var/run/docker.sock. Rootless Docker and
	// Podman put theirs elsewhere, and on a developer machine those are
	// increasingly what is actually there.
	// DEDUPLICATED BY RESOLVED PATH. /run/docker.sock is a symlink to
	// /var/run/docker.sock on every systemd distribution, so iterating the
	// candidate list produced TWO critical findings for one socket — measured,
	// in a container with the socket bind-mounted. Two findings for one fact
	// is how a report starts to look padded.
	seenSock := map[string]bool{}
	for _, sock := range DockerSocketPaths {
		if _, err := os.Stat(sock); err != nil {
			continue
		}
		real := sock
		if r, err := filepath.EvalSymlinks(sock); err == nil {
			real = r
		}
		if seenSock[real] {
			continue
		}
		seenSock[real] = true
		if !canWrite(sock) {
			continue
		}
		f := Finding{
			ID: "docker-socket", Title: "writable container socket: " + sock,
			Category: "docker", Severity: SevCritical,
			Evidence: []string{sock + " is writable"},
		}
		if sock != "/var/run/docker.sock" {
			f.ID = "docker-socket-" + strings.NewReplacer("/", "-", ".", "-").Replace(
				strings.TrimPrefix(sock, "/"))
		}

		// ASK THE DAEMON, during the scan, because it is a read-only question
		// (/version, /info, /images/json) and the answers change the finding
		// completely: a ROOTLESS daemon does not escalate at all, and a daemon
		// with no image cannot start a container without egress. A finding
		// that says "the socket is writable" and nothing else leaves the
		// operator to discover both the hard way.
		probe, perr := ProbeDockerSocket(ctx, sock)
		switch {
		case perr != nil:
			f.ExploitKind = ExploitExternal
			f.Description = "A container-runtime socket is writable, but the daemon did not " +
				"answer the Docker API. " + verdictDockerErr(perr)
			f.Evidence = append(f.Evidence, perr.Error())
			f.ExploitHint = "inspect the socket by hand; this engine speaks only the Docker " +
				"Engine API"
		case probe.Rootless:
			// Not critical: it grants what the daemon's user has, which may be
			// nothing more than the operator already holds.
			f.Severity = SevHigh
			f.ExploitKind = ExploitCommand
			f.Exploitable = true
			f.Description = "A ROOTLESS container socket is writable. A container it starts " +
				"runs as the daemon's user, so bind-mounting / yields that user's view and " +
				"NOT root on the host — this grants whatever that user has, which may be " +
				"nothing new. Daemon " + probe.Version + "."
			f.ExploitHint = "privesc exploit " + f.ID + " --cmd '<command>' (runs as the " +
				"daemon's user, not root)"
		default:
			f.ExploitKind = ExploitCommand
			f.Exploitable = true
			f.Description = "The container daemon's socket is writable, so the API can start " +
				"a container with the host filesystem bind-mounted and run a command in it " +
				"AS ROOT ON THE HOST. Not a vulnerability and not an exploit: this is the " +
				"documented API, which is why writable-socket is critical by itself. Daemon " +
				probe.Version + ", API " + probe.APIVersion + ", " +
				itoaInt(probe.ImagesPresent) + " image(s) present."
			f.ExploitHint = "privesc exploit " + f.ID + " --cmd '<command>' — creates, runs " +
				"and REMOVES a container; between create and remove it is visible to " +
				"`docker ps`, and the daemon's event log keeps it either way"
		}
		if probe != nil {
			f.Evidence = append(f.Evidence, probe.Notes...)
			if probe.Image != "" {
				f.Evidence = append(f.Evidence, "image already present: "+probe.Image)
			}
		}
		f.References = []string{"https://attack.mitre.org/techniques/T1610/"}
		add(rep, f)
	}
}

// verdictDockerErr turns a probe failure into something an operator can act on.
func verdictDockerErr(err error) string {
	if strings.Contains(err.Error(), "containerd") {
		return "It looks like a containerd socket, whose API is NOT Docker-compatible — " +
			"containerd speaks gRPC and this engine does not. The socket is still a critical " +
			"finding: `ctr` against it is the same class of access."
	}
	return "Either it is not a Docker-compatible daemon, or it is not answering."
}

func itoaInt(n int) string { return strconv.Itoa(n) }

// checkLXD flags a writable lxd socket similarly.
func checkLXD(_ context.Context, rep *Report) {
	sock := "/var/lib/lxd/unix.socket"
	if _, err := os.Stat(sock); err != nil {
		return
	}
	if canWrite(sock) {
		add(rep, Finding{
			ID: "lxd-socket", Title: "writable lxd socket", Category: "lxd", Severity: SevCritical,
			Description: "The LXD socket is writable; a privileged container can be created that mounts the host root.",
			Evidence:    []string{sock + " is writable"},
			ExploitKind: ExploitExternal,
			ExploitHint: "lxc image import … && lxc init … -c security.privileged=true -c security.nesting=true (needs the lxc CLI)",
		})
	}
}

// checkNFS reads /etc/exports and /proc/mounts for no_root_squash exports.
func checkNFS(_ context.Context, rep *Report) {
	if b, err := os.ReadFile("/etc/exports"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if strings.Contains(line, "no_root_squash") {
				add(rep, Finding{
					ID: "nfs-no-root-squash", Title: "NFS export with no_root_squash", Category: "nfs", Severity: SevHigh,
					Description: "A no_root_squash export lets a client present root to the server; a self-mounted, root-owned SUID binary on the share can then run as root on the server.",
					Evidence:    []string{line},
					ExploitHint: "mount the export on an attacker host, place a root-owned SUID shell, run it",
				})
			}
		}
	}
	if b, err := os.ReadFile("/proc/mounts"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) < 4 || f[2] != "nfs" && f[2] != "nfs4" {
				continue
			}
			if !strings.Contains(f[3], "nosuid") {
				add(rep, Finding{
					ID: "nfs-mount-suid", Title: "NFS mount without nosuid", Category: "nfs", Severity: SevMedium,
					Description: "An NFS mount permits SUID execution; a SUID binary on a writable export is a root path.",
					Evidence:    []string{strings.Join(f[:4], " ")},
				})
			}
		}
	}
}

// checkWritable stats the classic writable-file escalation targets.
func checkWritable(_ context.Context, rep *Report) {
	type target struct {
		path string
		sev  Severity
		desc string
	}
	targets := []target{
		{"/etc/passwd", SevCritical, "A writable /etc/passwd lets a new root-equivalent account be added."},
		{"/etc/shadow", SevCritical, "A writable /etc/shadow lets the root hash be replaced with a known one."},
		{"/etc/sudoers", SevCritical, "A writable /etc/sudoers grants arbitrary sudo rights."},
		{"/etc/sudoers.d", SevCritical, "A writable /etc/sudoers.d drop-in grants arbitrary sudo rights."},
		{"/etc/ld.so.preload", SevCritical, "A writable /etc/ld.so.preload injects a shared object into every process."},
		{"/etc/crontab", SevHigh, "A writable /etc/crontab runs a command as root on schedule."},
		{"/etc/cron.d", SevHigh, "A writable /etc/cron.d runs a command as root on schedule."},
		{"/etc/cron.daily", SevHigh, "A writable /etc/cron.daily script runs as root daily."},
		{"/etc/cron.hourly", SevHigh, "A writable /etc/cron.hourly script runs as root hourly."},
		{"/etc/systemd/system", SevHigh, "A writable systemd unit directory allows a root service to be planted."},
		{"/lib/systemd/system", SevHigh, "A writable systemd unit directory allows a root service to be planted."},
		{"/usr/lib/systemd/system", SevHigh, "A writable systemd unit directory allows a root service to be planted."},
		{"/etc/init.d", SevHigh, "A writable init script runs as root."},
		{"/etc/profile.d", SevMedium, "A writable /etc/profile.d script runs as root at every login."},
		{"/root/.ssh", SevHigh, "A writable /root/.ssh lets an authorised key be planted for root."},
		{"/etc/ld.so.conf.d", SevHigh, "A writable /etc/ld.so.conf.d lets the loader search path be redirected."},
	}
	for _, t := range targets {
		info, err := os.Stat(t.path)
		if err != nil {
			continue
		}
		writable := canWrite(t.path)
		if info.IsDir() && !writable {
			// A writable FILE inside the directory is also useful.
			writable = dirHasWritableEntry(t.path)
		}
		if !writable {
			continue
		}
		add(rep, Finding{
			ID:    "writable-" + strings.TrimPrefix(strings.ReplaceAll(t.path, "/", "-"), "-"),
			Title: "writable " + t.path, Category: "writable", Severity: t.sev,
			Description: t.desc, Evidence: []string{t.path + " is writable by the current user"},
		})
	}
}

// checkPath flags writable directories on $PATH, which enable PATH hijacking of a
// root-run script that calls a bare command.
func checkPath(_ context.Context, rep *Report) {
	for _, d := range strings.Split(os.Getenv("PATH"), ":") {
		if d == "" || d == "." {
			continue
		}
		if canWrite(d) {
			add(rep, Finding{
				ID: "path-writable", Title: "writable directory on $PATH: " + d, Category: "path", Severity: SevMedium,
				Description: "A writable PATH directory enables command hijacking if a privileged script calls a bare command name.",
				Evidence:    []string{d + " is writable"},
				ExploitHint: "plant a same-named executable for a command a root cron/script invokes without a full path",
			})
		}
	}
}

// checkShadow flags an empty root password where /etc/shadow is readable.
func checkShadow(_ context.Context, rep *Report) {
	if !canRead("/etc/shadow") {
		return
	}
	add(rep, Finding{
		ID: "shadow-readable", Title: "/etc/shadow is readable", Category: "shadow", Severity: SevHigh,
		Description: "The current user can read the password hashes; crack them offline or overwrite the root hash if writable.",
		Evidence:    []string{"/etc/shadow is readable"},
	})
	if b, err := os.ReadFile("/etc/shadow"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "root::") || strings.HasPrefix(line, "root:::") {
				add(rep, Finding{
					ID: "shadow-root-empty", Title: "root has an empty password", Category: "shadow", Severity: SevCritical,
					Description: "The root account has no password hash; `su root` (or ssh) yields root directly.",
					Evidence:    []string{"root::… in /etc/shadow"},
				})
			}
		}
	}
}

// checkLdPreload reports a readable+writable loader preload arrangement.
func checkLdPreload(_ context.Context, rep *Report) {
	if _, err := os.Stat("/etc/ld.so.preload"); err == nil && canWrite("/etc/ld.so.preload") {
		add(rep, Finding{
			ID: "ld-preload", Title: "writable /etc/ld.so.preload", Category: "writable", Severity: SevCritical,
			Description: "A writable /etc/ld.so.preload is injected into every dynamically linked process, including root's.",
			Evidence:    []string{"/etc/ld.so.preload is writable"},
		})
	}
}

// checkCronUnits lists writable files inside cron / systemd unit directories.
func checkCronUnits(_ context.Context, rep *Report) {
	dirs := []string{"/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly", "/etc/cron.weekly", "/etc/cron.monthly",
		"/etc/systemd/system", "/usr/lib/systemd/system"}
	var hits []string
	for _, d := range dirs {
		entries, err := os.ReadDir(d)
		if err != nil {
			continue
		}
		for _, e := range entries {
			p := filepath.Join(d, e.Name())
			if !e.IsDir() && canWrite(p) {
				hits = append(hits, p)
			}
		}
	}
	if len(hits) > 0 {
		sort.Strings(hits)
		add(rep, Finding{
			ID: "cron-unit-writable", Title: fmt.Sprintf("%d writable cron/systemd file(s)", len(hits)),
			Category: "cron", Severity: SevHigh,
			Description: "Writable scheduled-task or unit files run their content as root.",
			Evidence:    capList(hits, 12),
		})
	}
}

// checkContainerCgroup flags the cgroup v1 release_agent escape (CVE-2022-0492)
// when the process is inside a container and can write the cgroup hierarchy.
func checkContainerCgroup(_ context.Context, rep *Report) {
	if rep.Container == "" {
		return
	}
	if _, err := os.Stat("/sys/fs/cgroup/release_agent"); err != nil {
		if _, err2 := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err2 == nil {
			return // cgroup v2, the release_agent vector does not apply
		}
	}
	if canWrite("/sys/fs/cgroup") {
		add(rep, Finding{
			ID: "cgroup-release-agent", Title: "cgroup escape (CVE-2022-0492)", Category: "container", Severity: SevHigh,
			Description: "Inside a container with a writable cgroup v1 hierarchy and CAP_SYS_ADMIN, the release_agent can run a command on the host.",
			Evidence:    []string{"container=" + rep.Container, "/sys/fs/cgroup is writable"},
			ExploitKind: ExploitExternal,
			ExploitHint: "requires CAP_SYS_ADMIN; the release_agent technique is documented, no PoC shipped here",
			References:  []string{"https://nvd.nist.gov/vuln/detail/CVE-2022-0492"},
		})
	}
}

// ── gaps ──────────────────────────────────────────────────────────────────────

func collectGaps(ctx context.Context, rep *Report) {
	if _, err := exec.LookPath("getcap"); err != nil {
		rep.Gaps = append(rep.Gaps, "file-capability scan skipped: getcap (libcap2-bin) is not on PATH")
	}
	if _, err := exec.LookPath("sudo"); err != nil {
		rep.Gaps = append(rep.Gaps, "sudo scan skipped: sudo is not installed")
	}
	rep.Gaps = append(rep.Gaps,
		"SUID/SGID scan covers /bin /sbin /usr{,/local}/{bin,sbin} /usr/lib{,exec} /opt /snap/bin and $PATH, not the whole filesystem",
		"kernel and package version ranges read the running version string only; distro backports can turn a range match into a false positive — confirm against the distro changelog",
		"memory-corruption CVEs (PwnKit, Baron Samedit, Dirty Pipe, Dirty COW, Polkit, cgroup release_agent) are reported with the method but NO proof-of-concept binary ships with this build",
	)
	if ctx.Err() != nil {
		rep.Gaps = append(rep.Gaps, "scan deadline reached; results may be partial")
	}
}

// ── helpers ───────────────────────────────────────────────────────────────────

func add(rep *Report, f Finding) { rep.Findings = append(rep.Findings, f) }

func canWrite(path string) bool { return unix.Access(path, unix.W_OK) == nil }
func canRead(path string) bool  { return unix.Access(path, unix.R_OK) == nil }

// dirHasWritableEntry reports whether any entry of a directory is writable.
func dirHasWritableEntry(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if canWrite(filepath.Join(dir, e.Name())) {
			return true
		}
	}
	return false
}

func runShort(ctx context.Context, name string, args ...string) (string, error) {
	return runShortCtx(ctx, 5*time.Second, name, args...)
}

func runShortCtx(ctx context.Context, d time.Duration, name string, args ...string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	out, err := exec.CommandContext(cctx, name, args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// parseAfter returns the first whitespace-delimited token after the marker word on
// the line that contains it (e.g. "Sudo version 1.9.5p2" → "1.9.5p2").
func parseAfter(out, marker string) string {
	for _, line := range strings.Split(out, "\n") {
		i := strings.Index(line, marker)
		if i < 0 {
			continue
		}
		rest := strings.TrimSpace(line[i+len(marker):])
		rest = strings.TrimLeft(rest, ": ")
		if f := strings.Fields(rest); len(f) > 0 {
			return strings.TrimRight(f[0], ",;")
		}
	}
	return ""
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func versionSuffix(v string) string {
	if v == "" {
		return ""
	}
	return " (version " + v + ")"
}

// capList returns up to n entries with a trailing "…(+k more)" marker.
func capList(items []string, n int) []string {
	if len(items) <= n {
		return items
	}
	out := append([]string(nil), items[:n]...)
	return append(out, fmt.Sprintf("…(+%d more)", len(items)-n))
}

// verdict states whether this entry's template was measured working.
//
// It reaches the operator because the difference decides how much weight the
// finding deserves. This table has shipped, at various times, nine templates
// that printed nothing and six that ran unprivileged while reporting success —
// so "looks right" and "was run against the real binary" are not the same
// claim, and only the second one is worth acting on without checking.
func verdict(g GTFO) string {
	if g.Verified {
		return "The template was run against the real binary in a lab and produced root."
	}
	if g.Note != "" {
		return "NOT measured against a real binary: " + g.Note + "."
	}
	return "This template has NOT been measured against a real binary; treat a failure as " +
		"likely rather than surprising."
}

// suidMatch is a SUID binary identified by its content.
type suidMatch struct {
	path     string // the SUID binary
	realName string // the GTFOBins entry it is a copy of
	realPath string // where that binary lives on $PATH
	sum      string
}

// identifySUIDByContent hashes each unmatched SUID binary and looks for a
// GTFOBins-named binary on $PATH with the same content.
//
// BOUNDED ON BOTH SIDES, because this runs on a live target: at most 40
// candidates are hashed, and only files under 64 MB. The index of GTFOBins
// binaries is built once by walking $PATH, which is a stat per name rather
// than a filesystem scan.
func identifySUIDByContent(suids []string) []suidMatch {
	if len(suids) == 0 {
		return nil
	}
	// Index the catalogue's binaries that exist here, by content hash.
	byHash := map[string]struct{ name, path string }{}
	for _, g := range GTFObins {
		p, err := exec.LookPath(g.Bin)
		if err != nil {
			continue
		}
		if sum, err := fileSHA256(p); err == nil {
			// First writer wins: `sh` and `dash` are the same file on Debian,
			// and reporting a copy as "a copy of dash" when the table's dash
			// and sh entries are identical makes no difference to the
			// operator.
			if _, seen := byHash[sum]; !seen {
				byHash[sum] = struct{ name, path string }{g.Bin, p}
			}
		}
	}
	if len(byHash) == 0 {
		return nil
	}

	var out []suidMatch
	for i, s := range suids {
		if i >= 40 {
			break
		}
		// The evidence lines carry "path mode uid" shapes; take the path.
		path := s
		if j := strings.IndexByte(path, ' '); j > 0 {
			path = path[:j]
		}
		sum, err := fileSHA256(path)
		if err != nil {
			continue
		}
		if hit, ok := byHash[sum]; ok {
			out = append(out, suidMatch{path: path, realName: hit.name,
				realPath: hit.path, sum: sum})
		}
	}
	return out
}

// fileSHA256 hashes a regular file, bounded.
func fileSHA256(path string) (string, error) {
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() > 64<<20 {
		if err == nil {
			err = fmt.Errorf("not a regular file under 64 MB")
		}
		return "", err
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
