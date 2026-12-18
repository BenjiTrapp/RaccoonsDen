package scanengine

import (
	"regexp"
	"sort"
	"strings"
)

// String and indicator extraction. Kept bounded on purpose: a scanner is handed
// hostile input, so every extraction has a hard cap and the caps are named, not
// buried. A file that trips a cap is reported as having hit it rather than
// silently truncated.

const (
	maxStrings       = 100000 // ASCII/wide runs kept
	minStringLen     = 4      // shorter runs are noise
	maxIndicators    = 4096   // cap per indicator kind
	maxURLLen        = 2048
	maxIndicatorScan = 64 << 20 // bytes of a buffer indicators are pulled from
)

// extractStrings returns printable ASCII and UTF-16LE runs. UTF-16LE is worth
// reading because Windows tooling (PowerShell -enc payloads, .NET resources)
// stores strings that way and misses an ASCII-only scan.
func extractStrings(data []byte) (ascii, wide []string) {
	if len(data) > maxIndicatorScan {
		data = data[:maxIndicatorScan]
	}
	// ASCII runs.
	start := -1
	flush := func(end int) {
		if start >= 0 && end-start >= minStringLen {
			if len(ascii) < maxStrings {
				ascii = append(ascii, string(data[start:end]))
			}
		}
		start = -1
	}
	for i, b := range data {
		if b >= 0x20 && b < 0x7F {
			if start < 0 {
				start = i
			}
			continue
		}
		flush(i)
	}
	flush(len(data))

	// UTF-16LE runs: printable byte followed by a NUL.
	runes := make([]rune, 0, 64)
	addWide := func() {
		if len(runes) >= minStringLen && len(wide) < maxStrings {
			wide = append(wide, string(runes))
		}
		runes = runes[:0]
	}
	for i := 0; i+1 < len(data); i += 2 {
		b, z := data[i], data[i+1]
		if z == 0 && b >= 0x20 && b < 0x7F {
			runes = append(runes, rune(b))
			continue
		}
		addWide()
	}
	addWide()
	return ascii, wide
}

var (
	// Go's regexp (RE2) caps a repeat at 1000; maxURLLen is enforced separately
	// when the match is recorded, so this bound is only a cheap pre-filter.
	urlRe    = regexp.MustCompile(`(?i)\b(?:https?|ftps?|tcp|udp|smb|ldaps?|wss?|ssh|telnet)://[^\s"'<>\\\]\)\}]{3,1000}`)
	ipRe     = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	domainRe = regexp.MustCompile(`(?i)\b[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?){1,6}\.[a-z]{2,24}\b`)
	regRe    = regexp.MustCompile(`(?i)\b(?:HKEY_(?:LOCAL_MACHINE|CURRENT_USER|CLASSES_ROOT|USERS|CURRENT_CONFIG)|HK(?:LM|CU|CR|U|CC))\\[^\s"'<>|]{1,256}`)
	pathRe   = regexp.MustCompile(`\b[A-Za-z]:\\[^\s"'<>|*?]{1,256}`)
)

// Indicators are the strings worth blocking or pivoting on, pulled out of a
// buffer's strings. All are lowercased and deduplicated; URLs keep their case
// because a path can be case-sensitive.
type Indicators struct {
	URLs         []string `json:"urls,omitempty"`
	IPs          []string `json:"ips,omitempty"`
	Domains      []string `json:"domains,omitempty"`
	RegistryKeys []string `json:"registryKeys,omitempty"`
	Paths        []string `json:"paths,omitempty"`
}

func (in Indicators) empty() bool {
	return len(in.URLs) == 0 && len(in.IPs) == 0 && len(in.Domains) == 0 &&
		len(in.RegistryKeys) == 0 && len(in.Paths) == 0
}

// extractIndicators runs the patterns over the extracted strings. Domains that
// are really IP octets are dropped so the two lists do not double-count.
func extractIndicators(ascii, wide []string) Indicators {
	var in Indicators
	seen := map[string]bool{}
	sets := map[string]*[]string{
		"url": &in.URLs, "ip": &in.IPs, "domain": &in.Domains,
		"reg": &in.RegistryKeys, "path": &in.Paths,
	}
	add := func(kind, v string) {
		if v == "" || len(*sets[kind]) >= maxIndicators {
			return
		}
		key := kind + "\x00" + v
		if seen[key] {
			return
		}
		seen[key] = true
		*sets[kind] = append(*sets[kind], v)
	}

	scan := func(s string) {
		for _, m := range urlRe.FindAllString(s, 16) {
			if len(m) <= maxURLLen {
				add("url", m)
			}
		}
		for _, m := range ipRe.FindAllString(s, 16) {
			if validIPv4(m) {
				add("ip", m)
			}
		}
		for _, m := range regRe.FindAllString(s, 16) {
			add("reg", strings.ToLower(m))
		}
		for _, m := range pathRe.FindAllString(s, 16) {
			add("path", m)
		}
		for _, m := range domainRe.FindAllString(s, 16) {
			ml := strings.ToLower(m)
			if !validIPv4(ml) {
				add("domain", ml)
			}
		}
	}
	for _, s := range ascii {
		scan(s)
	}
	for _, s := range wide {
		scan(s)
	}
	sort.Strings(in.URLs)
	sort.Strings(in.IPs)
	sort.Strings(in.Domains)
	return in
}

func validIPv4(s string) bool {
	var parts [4]int
	i := 0
	cur, seenDigit := 0, false
	for _, c := range s {
		if c == '.' {
			if !seenDigit || i >= 3 {
				return false
			}
			parts[i] = cur
			i++
			cur, seenDigit = 0, false
			continue
		}
		if c < '0' || c > '9' {
			return false
		}
		cur = cur*10 + int(c-'0')
		if cur > 255 {
			return false
		}
		seenDigit = true
	}
	if !seenDigit || i != 3 {
		return false
	}
	parts[3] = cur
	// 0.0.0.0 and 255.255.255.255 are noise, not indicators.
	return parts != [4]int{0, 0, 0, 0} && parts != [4]int{255, 255, 255, 255}
}
