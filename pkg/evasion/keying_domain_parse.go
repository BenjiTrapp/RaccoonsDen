package evasion

import "strings"

// The parsers below turn the text of a join artifact into a domain name. They
// take content rather than a path and carry no build tag so the Linux readers'
// logic is exercised by tests on every host, not only on Linux. They are
// deliberately small and strict: a line they do not understand yields no name,
// and no name is the safe answer.

// confLines yields the active (non-blank, non-comment) lines of an INI-style
// config as (section, key, value). Keys are lower-cased with inner spaces
// removed (smb.conf treats "security" and "se curity" alike and nobody writes
// the latter, but compact keys also make "security=ads" parse). Lines without
// '=' that are not section headers are skipped. A "[domain/x]" header is
// reported as a line with key "[section]" and the section name as value.
func confLines(content string, fn func(section, key, val string)) {
	section := ""
	for _, line := range strings.Split(content, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, ";") {
			continue
		}
		if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
			section = strings.TrimSpace(t[1 : len(t)-1])
			fn(section, "[section]", section)
			continue
		}
		k, v, ok := strings.Cut(t, "=")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(k), " ", ""))
		fn(section, key, strings.TrimSpace(v))
	}
}

// krb5DefaultRealm returns the lower-cased default_realm from the [libdefaults]
// section of a krb5.conf, or "" if there is none.
func krb5DefaultRealm(content string) string {
	realm := ""
	confLines(content, func(section, key, val string) {
		if realm == "" && strings.EqualFold(section, "libdefaults") && key == "default_realm" {
			realm = strings.ToLower(val)
		}
	})
	return realm
}

// sssdDomain returns the first SSSD domain: the first entry of "domains =" in
// [sssd] if present, otherwise the name of the first [domain/<name>] section.
// Lower-cased; "" if neither is there.
func sssdDomain(content string) string {
	listed, sectioned := "", ""
	confLines(content, func(section, key, val string) {
		if key == "[section]" {
			if sectioned == "" && strings.HasPrefix(strings.ToLower(val), "domain/") {
				sectioned = strings.TrimSpace(val[len("domain/"):])
			}
			return
		}
		if listed == "" && strings.EqualFold(section, "sssd") && key == "domains" {
			first, _, _ := strings.Cut(val, ",")
			listed = strings.TrimSpace(first)
		}
	})
	if listed != "" {
		return strings.ToLower(listed)
	}
	return strings.ToLower(sectioned)
}

// sambaRealm returns the lower-cased "realm =" from an smb.conf, but only when
// the same file sets "security = ads": a realm alone does not make the host an
// AD member.
func sambaRealm(content string) string {
	realm, ads := "", false
	confLines(content, func(_, key, val string) {
		switch key {
		case "security":
			if strings.EqualFold(val, "ads") {
				ads = true
			}
		case "realm":
			if realm == "" {
				realm = strings.ToLower(val)
			}
		}
	})
	if !ads {
		return ""
	}
	return realm
}

// domainFromJoinStatus is the Windows gate, kept here (untagged) so its logic is
// tested on every host. dnsName — the DsRoleGetPrimaryDomainInformation lookup —
// is asked for ONLY when the join status is NetSetupDomainName (3); for a
// workgroup (2), an unjoined machine (1) or anything else it is never called
// and no name results. There is no fallback to a flat/NetBIOS name.
func domainFromJoinStatus(status uint32, dnsName func() string) string {
	if status != 3 {
		return ""
	}
	return strings.TrimSpace(dnsName())
}

// stockRealms are the realms a Kerberos package ships in its default
// krb5.conf (Debian's krb5-config, RHEL's krb5-libs). Nobody joined anything to
// them; reporting one would draw a domain nobody configured.
var stockRealms = map[string]bool{"athena.mit.edu": true, "example.com": true}

// domainFromArtifacts reads the join artifacts in order — krb5 default_realm,
// the SSSD domain, then a Samba realm under security = ads — and returns the
// first name that passes the same gate DomainName applies (acceptDomain) and is
// not a package-default realm.
//
// EACH CANDIDATE IS JUDGED ON ITS OWN. Validating only the final answer let a
// non-empty but unusable default_realm (a single label, or ATHENA.MIT.EDU from
// an unconfigured krb5.conf) win, and the wrapper then threw it away, hiding a
// perfectly good SSSD or Samba domain behind it. An unusable name falls through
// to the next source; if none is usable the answer is "could not tell".
//
// read is injected so this runs, and is tested, on every host.
func domainFromArtifacts(read func(path string) ([]byte, error)) (name, how string, ok bool) {
	sources := []struct {
		path, how string
		parse     func(string) string
	}{
		{"/etc/krb5.conf", "krb5", krb5DefaultRealm},
		{"/etc/sssd/sssd.conf", "sssd", sssdDomain},
		{"/etc/samba/smb.conf", "samba", sambaRealm},
	}
	for _, s := range sources {
		data, err := read(s.path)
		if err != nil {
			continue
		}
		n := s.parse(string(data))
		if n == "" || stockRealms[strings.ToLower(n)] {
			continue
		}
		if n, how, ok := acceptDomain(n, s.how, true); ok {
			return n, how, true
		}
	}
	return "", "skipped", false
}
