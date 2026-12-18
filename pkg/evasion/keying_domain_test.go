package evasion

import (
	"os"
	"strings"
	"testing"
)

func TestDomainNameNeverReturnsASingleLabelName(t *testing.T) {
	name, _, ok := DomainName()
	if ok && !strings.Contains(name, ".") {
		t.Fatalf("DomainName returned single-label %q as a domain", name)
	}
}

func TestAcceptDomainRejectsWhatIsNotAFullyQualifiedName(t *testing.T) {
	cases := []struct {
		name, how string
		ok        bool
		want      bool
	}{
		{"corp.example.com", "krb5", true, true},
		{"CORP", "netapi32", true, false},
		{"WORKGROUP", "netapi32", true, false},
		{"", "krb5", true, false},
		{"corp.example.com", "krb5", false, false},
		{"corp.example.com # comment", "samba", true, false},
		{".", "sssd", true, false},
		{"corp.", "sssd", true, false},
		{".corp", "sssd", true, false},
		{"corp..com", "sssd", true, false},
	}
	for _, c := range cases {
		name, how, ok := acceptDomain(c.name, c.how, c.ok)
		if ok != c.want {
			t.Errorf("acceptDomain(%q,%q,%v) ok=%v, want %v", c.name, c.how, c.ok, ok, c.want)
		}
		if !ok && (name != "" || how != "skipped") {
			t.Errorf("acceptDomain(%q) rejected but returned (%q,%q); want (\"\",\"skipped\")", c.name, name, how)
		}
	}
}

func TestKrb5DefaultRealm(t *testing.T) {
	conf := "# comment\n[logging]\n default_realm = NOPE\n\n[libdefaults]\n  ; x\n  dns_lookup_realm = false\n  default_realm = CORP.EXAMPLE.COM\n"
	if got := krb5DefaultRealm(conf); got != "corp.example.com" {
		t.Errorf("got %q", got)
	}
	if got := krb5DefaultRealm("[libdefaults]\n# default_realm = X.Y\n"); got != "" {
		t.Errorf("commented directive yielded %q", got)
	}
	if got := krb5DefaultRealm("[realms]\n default_realm = X.Y\n"); got != "" {
		t.Errorf("wrong section yielded %q", got)
	}
}

func TestSSSDDomain(t *testing.T) {
	if got := sssdDomain("[sssd]\nservices = nss, pam\ndomains = Corp.Example.com, other.example.com\n"); got != "corp.example.com" {
		t.Errorf("domains= got %q", got)
	}
	if got := sssdDomain("[sssd]\nservices = nss\n\n[domain/ad.example.org]\nid_provider = ad\n"); got != "ad.example.org" {
		t.Errorf("section got %q", got)
	}
	if got := sssdDomain("[sssd]\nservices = nss\n"); got != "" {
		t.Errorf("no domain yielded %q", got)
	}
	if got := sssdDomain("[sssd]\n# domains = a.b\n"); got != "" {
		t.Errorf("commented domains yielded %q", got)
	}
}

func TestSambaRealm(t *testing.T) {
	ads := "[global]\n  workgroup = CORP\n  security = ads\n  realm = CORP.EXAMPLE.COM\n"
	if got := sambaRealm(ads); got != "corp.example.com" {
		t.Errorf("got %q", got)
	}
	if got := sambaRealm("[global]\nsecurity=ADS\nrealm=Corp.Example.Com\n"); got != "corp.example.com" {
		t.Errorf("compact got %q", got)
	}
	if got := sambaRealm("[global]\nsecurity = user\nrealm = CORP.EXAMPLE.COM\n"); got != "" {
		t.Errorf("non-ads yielded %q", got)
	}
	if got := sambaRealm("[global]\nsecurity = ads\n"); got != "" {
		t.Errorf("ads with no realm yielded %q", got)
	}
}

func TestDomainFromJoinStatusAsksForTheDNSNameOnlyAtStatusThree(t *testing.T) {
	for _, status := range []uint32{0, 1, 2, 4} {
		called := false
		got := domainFromJoinStatus(status, func() string { called = true; return "WORKGROUP.local" })
		if got != "" || called {
			t.Errorf("status %d: got %q, dns lookup called=%v; want no name and no lookup", status, got, called)
		}
	}
	if got := domainFromJoinStatus(3, func() string { return "corp.example.com" }); got != "corp.example.com" {
		t.Errorf("status 3: got %q", got)
	}
	if got := domainFromJoinStatus(3, func() string { return "" }); got != "" {
		t.Errorf("status 3 with empty DNS name: got %q; must not fall back to anything", got)
	}
}

func TestAnUnusableArtifactNameFallsThroughToTheNextSource(t *testing.T) {
	files := func(m map[string]string) func(string) ([]byte, error) {
		return func(p string) ([]byte, error) {
			if c, ok := m[p]; ok {
				return []byte(c), nil
			}
			return nil, os.ErrNotExist
		}
	}
	sssd := "[sssd]\ndomains = corp.example.com\n"
	smb := "[global]\nsecurity = ads\nrealm = SAMBA.EXAMPLE.NET\n"

	cases := []struct {
		name  string
		files map[string]string
		want  string
		how   string
		ok    bool
	}{
		{"krb5 realm is a single label, sssd is valid",
			map[string]string{"/etc/krb5.conf": "[libdefaults]\n default_realm = CORP\n", "/etc/sssd/sssd.conf": sssd},
			"corp.example.com", "sssd", true},
		{"stock Debian realm, sssd is valid",
			map[string]string{"/etc/krb5.conf": "[libdefaults]\n default_realm = ATHENA.MIT.EDU\n", "/etc/sssd/sssd.conf": sssd},
			"corp.example.com", "sssd", true},
		{"stock RHEL realm, samba is valid",
			map[string]string{"/etc/krb5.conf": "[libdefaults]\n default_realm = EXAMPLE.COM\n", "/etc/samba/smb.conf": smb},
			"samba.example.net", "samba", true},
		{"sssd name has whitespace, samba is valid",
			map[string]string{"/etc/sssd/sssd.conf": "[sssd]\ndomains = bad name\n", "/etc/samba/smb.conf": smb},
			"samba.example.net", "samba", true},
		{"a valid krb5 realm still wins",
			map[string]string{"/etc/krb5.conf": "[libdefaults]\n default_realm = KRB.EXAMPLE.NET\n", "/etc/sssd/sssd.conf": sssd},
			"krb.example.net", "krb5", true},
		{"nothing usable anywhere",
			map[string]string{"/etc/krb5.conf": "[libdefaults]\n default_realm = ATHENA.MIT.EDU\n", "/etc/sssd/sssd.conf": "[sssd]\ndomains = lonely\n"},
			"", "skipped", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			name, how, ok := domainFromArtifacts(files(c.files))
			if name != c.want || how != c.how || ok != c.ok {
				t.Fatalf("got (%q, %q, %v), want (%q, %q, %v)", name, how, ok, c.want, c.how, c.ok)
			}
		})
	}
}
