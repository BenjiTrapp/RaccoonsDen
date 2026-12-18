package logmark

import (
	"regexp"
	"strconv"
	"strings"
)

// Indicator-of-compromise detectors: network atoms an analyst pulls out of logs
// (IPs, domains, URLs, emails). These are lower-signal than credentials/hashes —
// a busy log is full of them — so the viewer aggregates and de-duplicates them in
// the findings panel rather than screaming about every inline hit. Detectors are
// defang-aware (hxxp://, 1[.]2[.]3[.]4, evil[dot]com) because threat-intel and
// analyst notes routinely arrive that way.

var (
	// URL, including the hxxp defang. Ordered before the domain detector so a URL
	// wins the overlap and the bare host inside it is not double-marked.
	reURL = regexp.MustCompile(`(?i)\b(?:https?|hxxps?|ftp)://[^\s"'<>` + "`" + `]{3,}`)

	reEmail = regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.\[\]-]+\.[A-Za-z]{2,}\b`)

	// IPv4, tolerating [.] / (.) defangs between octets. Octet range is validated
	// in reject so 999.1.1.1 and version strings like 10.15.7.1 in prose are less
	// likely to slip through (still range-valid ones pass — that is acceptable for
	// an aggregated indicator list).
	reIPv4 = regexp.MustCompile(`\b\d{1,3}(?:(?:\.|\[\.\]|\(\.\))\d{1,3}){3}\b`)

	// A pragmatic IPv6 shape. The non-compressed arm requires the *full* 8 groups:
	// anything with 2–7 colon-separated groups and no "::" is not a valid IPv6
	// address — and, crucially, a 3-group run is exactly what an HH:MM:SS clock
	// time looks like. Real telemetry (every Sysmon/journald/syslog line carries a
	// timestamp) would otherwise flood the IOC list with false IPv6 hits. The
	// second arm keeps "::"-compressed addresses (fe80::…, ::1), which clock times
	// never contain.
	reIPv6 = regexp.MustCompile(`\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b|\b(?:[0-9a-fA-F]{1,4}:){1,7}:\b`)

	// A dotted hostname with a plausible TLD, defang-aware ([.] / [dot]).
	reDomain = regexp.MustCompile(`\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.|\[\.\]|\[dot\]))+[a-zA-Z]{2,24}\b`)
)

// fileExts are final labels that make a "domain" actually a filename. Marking
// config.json or index.html as an indicator is pure noise.
var fileExts = map[string]bool{
	"json": true, "html": true, "htm": true, "txt": true, "log": true, "md": true,
	"exe": true, "dll": true, "sys": true, "bat": true, "ps1": true, "sh": true,
	"go": true, "py": true, "js": true, "ts": true, "css": true, "yml": true,
	"yaml": true, "xml": true, "csv": true, "png": true, "jpg": true, "jpeg": true,
	"gif": true, "svg": true, "pdf": true, "zip": true, "gz": true, "tar": true,
	"conf": true, "cfg": true, "ini": true, "lock": true, "sql": true, "db": true,
	"dat": true, "tmp": true, "bak": true, "old": true,
}

// refang normalises the common defang encodings back to their live form so the
// masked/aggregated value reads canonically.
func refang(s string) string {
	r := strings.NewReplacer(
		"[.]", ".", "(.)", ".", "[dot]", ".", "hxxp", "http", "hXXp", "http",
	)
	return r.Replace(s)
}

func validIPv4(text string, g []string) bool {
	octets := strings.FieldsFunc(refang(g[0]), func(r rune) bool { return r == '.' })
	if len(octets) != 4 {
		return true // reject
	}
	for _, o := range octets {
		n, err := strconv.Atoi(o)
		if err != nil || n > 255 {
			return true
		}
	}
	return false
}

func domainIsFilename(_ string, g []string) bool {
	labels := strings.Split(strings.ToLower(refang(g[0])), ".")
	if len(labels) < 2 {
		return true
	}
	return fileExts[labels[len(labels)-1]]
}

func iocDetectors() []detector {
	return []detector{
		{re: reURL, category: CategoryIOC, kind: "url", reason: "URL"},
		{re: reEmail, category: CategoryIOC, kind: "email", reason: "email address"},
		{re: reIPv4, category: CategoryIOC, kind: "ipv4", reason: "IPv4 address", reject: validIPv4},
		{re: reIPv6, category: CategoryIOC, kind: "ipv6", reason: "IPv6 address"},
		{re: reDomain, category: CategoryIOC, kind: "domain", reason: "domain name", reject: domainIsFilename},
	}
}
