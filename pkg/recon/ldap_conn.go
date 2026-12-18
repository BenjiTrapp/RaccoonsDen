package recon

// Live LDAP bind/search backend for the LDAP module.
//
// This is the only lab-only edge of the module: it opens a real connection to a
// domain controller, binds (NTLM by default so a plaintext password never
// crosses an unencrypted ldap:// link, and to support pass-the-hash), and
// adapts the resulting *ldap.Conn to a recon.LDAPSearchFunc. All parsing/
// classification lives in ldap.go and is tested against a fake search func.

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// LDAPDialConfig configures the live bind. Exactly one credential path is used:
// Hash (pass-the-hash) takes precedence over Password; SimpleBind forces a
// cleartext simple bind (which the caller should only allow over TLS).
type LDAPDialConfig struct {
	Host       string
	Port       int
	UseTLS     bool // ldaps:// (implicit TLS, default port 636)
	StartTLS   bool // negotiate TLS on the plaintext port after connect
	SkipVerify bool // do not verify the DC certificate
	Domain     string
	User       string
	Password   string
	Hash       string // NT hash hex for pass-the-hash (overrides Password)
	SimpleBind bool
	// Anonymous asks for an unauthenticated bind and ignores User/Password.
	// It exists for exactly one job: reading the RootDSE, which Active
	// Directory answers without a credential and which names the domain, its
	// DN and the DC itself.
	Anonymous bool
	Timeout   time.Duration

	// NetConn, when non-nil, is used as the underlying transport instead of a
	// direct net.Dial. This is how the `--via` mesh-proxy path injects a
	// libp2p-stream-backed connection: the forward peer already dialed the DC,
	// and we drive the LDAP protocol over the tunnelled byte stream via
	// ldap.NewConn. TLS (ldaps) is negotiated by us over the tunnel; StartTLS
	// works too. When set, Host is used only for the TLS ServerName / bind DN.
	NetConn net.Conn
}

// DialLDAP connects and binds according to cfg, returning a live connection the
// caller must Close.
func DialLDAP(ctx context.Context, cfg LDAPDialConfig) (*ldap.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if cfg.Port == 0 {
		if cfg.UseTLS {
			cfg.Port = 636
		} else {
			cfg.Port = 389
		}
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}

	// --via path: drive LDAP over a caller-supplied transport (a libp2p stream).
	if cfg.NetConn != nil {
		return dialLDAPOverConn(ctx, cfg, timeout)
	}

	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	scheme := "ldap"
	if cfg.UseTLS {
		scheme = "ldaps"
	}

	opts := []ldap.DialOpt{ldap.DialWithDialer(&net.Dialer{Timeout: timeout})}
	if cfg.UseTLS {
		opts = append(opts, ldap.DialWithTLSConfig(&tls.Config{ServerName: cfg.Host, InsecureSkipVerify: cfg.SkipVerify}))
	}
	conn, err := ldap.DialURL(scheme+"://"+addr, opts...)
	if err != nil {
		return nil, fmt.Errorf("ldap dial %s://%s: %w", scheme, addr, err)
	}
	conn.SetTimeout(timeout)

	if cfg.StartTLS && !cfg.UseTLS {
		if err := conn.StartTLS(&tls.Config{ServerName: cfg.Host, InsecureSkipVerify: cfg.SkipVerify}); err != nil {
			conn.Close()
			return nil, fmt.Errorf("starttls: %w", err)
		}
	}

	if err := bind(conn, cfg); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

// dialLDAPOverConn drives the LDAP protocol over cfg.NetConn (the --via tunnel).
// For ldaps we complete the TLS handshake over the tunnel ourselves; StartTLS is
// negotiated after Start() like the direct path.
func dialLDAPOverConn(ctx context.Context, cfg LDAPDialConfig, timeout time.Duration) (*ldap.Conn, error) {
	var conn *ldap.Conn
	if cfg.UseTLS {
		tlsConn := tls.Client(cfg.NetConn, &tls.Config{ServerName: cfg.Host, InsecureSkipVerify: cfg.SkipVerify})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			cfg.NetConn.Close()
			return nil, fmt.Errorf("tls handshake over via: %w", err)
		}
		conn = ldap.NewConn(tlsConn, true)
	} else {
		conn = ldap.NewConn(cfg.NetConn, false)
	}
	conn.Start()
	conn.SetTimeout(timeout)

	if cfg.StartTLS && !cfg.UseTLS {
		if err := conn.StartTLS(&tls.Config{ServerName: cfg.Host, InsecureSkipVerify: cfg.SkipVerify}); err != nil {
			conn.Close()
			return nil, fmt.Errorf("starttls over via: %w", err)
		}
	}
	if err := bind(conn, cfg); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

// bindMode names which bind a config asks for.
//
// IT IS A SEPARATE FUNCTION SO THE PRECEDENCE CAN BE ASSERTED. bind() needs a
// live connection, so the choice itself was untestable — and the ORDER matters
// more than the mechanics: if Anonymous came after SimpleBind, a config
// carrying both would perform a credentialed bind while the card said "no
// credential is sent". A falsification that reordered the switch could not be
// caught at all.
func bindMode(cfg LDAPDialConfig) string {
	switch {
	case cfg.Anonymous:
		return "anonymous"
	case cfg.SimpleBind:
		return "simple"
	case cfg.Hash != "":
		return "ntlm-hash"
	default:
		return "ntlm"
	}
}

func bind(conn *ldap.Conn, cfg LDAPDialConfig) error {
	switch bindMode(cfg) {
	case "anonymous":
		// AN UNAUTHENTICATED BIND, ON PURPOSE. Active Directory answers a
		// RootDSE read without a credential, and that one read gives the
		// domain, its DN and the DC's own name — everything the operator
		// otherwise has to know in advance.
		//
		// WHY IT IS WORTH HAVING a path with no credential at all: there is
		// nothing to mask in the audit log, nothing to leak if the host is
		// wrong, and nothing to lock out if the account is. It is also the
		// quietest query this tool can make — one bind, one base-scope search
		// of a zero-length DN.
		//
		// UnauthenticatedBind rather than no bind: some servers refuse any
		// operation before a bind, and an explicit anonymous bind is what the
		// protocol has for this.
		if err := conn.UnauthenticatedBind(""); err != nil {
			return fmt.Errorf("anonymous bind: %w (a server may refuse it; "+
				"supply a credential instead)", err)
		}
	case "simple":
		// Simple bind needs a bind DN; on AD a UPN works. This sends the password
		// in the clear unless TLS is active — the command layer requires
		// --ldaps/--starttls for this path.
		who := cfg.User
		if cfg.Domain != "" && !containsAny(who, "@\\") {
			who = cfg.User + "@" + cfg.Domain
		}
		if err := conn.Bind(who, cfg.Password); err != nil {
			return fmt.Errorf("simple bind: %w", err)
		}
	case "ntlm-hash":
		if err := conn.NTLMBindWithHash(cfg.Domain, cfg.User, cfg.Hash); err != nil {
			return fmt.Errorf("ntlm bind (pass-the-hash): %w", err)
		}
	default:
		if err := conn.NTLMBind(cfg.Domain, cfg.User, cfg.Password); err != nil {
			return fmt.Errorf("ntlm bind: %w", err)
		}
	}
	return nil
}

func containsAny(s, chars string) bool {
	for _, c := range chars {
		for _, r := range s {
			if r == c {
				return true
			}
		}
	}
	return false
}

// DetectBaseDN reads defaultNamingContext from the RootDSE so the caller does
// not have to know the domain DN in advance.
func DetectBaseDN(conn *ldap.Conn) (string, error) {
	req := ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false,
		"(objectClass=*)", []string{"defaultNamingContext"}, nil)
	res, err := conn.Search(req)
	if err != nil {
		return "", err
	}
	if len(res.Entries) == 0 {
		return "", fmt.Errorf("RootDSE returned no entries")
	}
	dn := res.Entries[0].GetAttributeValue("defaultNamingContext")
	if dn == "" {
		return "", fmt.Errorf("defaultNamingContext absent in RootDSE")
	}
	return dn, nil
}

// NewLDAPSearch adapts a bound connection to a recon.LDAPSearchFunc, transparently
// paging large result sets (1000 entries/page).
func NewLDAPSearch(conn *ldap.Conn) LDAPSearchFunc {
	return func(ctx context.Context, baseDN, filter string, attrs []string) ([]LDAPEntry, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		req := ldap.NewSearchRequest(baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, filter, attrs, nil)
		res, err := conn.SearchWithPaging(req, 1000)
		if err != nil {
			return nil, err
		}
		out := make([]LDAPEntry, 0, len(res.Entries))
		for _, e := range res.Entries {
			m := make(map[string][]string, len(e.Attributes))
			for _, a := range e.Attributes {
				m[a.Name] = a.Values
			}
			out = append(out, LDAPEntry{DN: e.DN, Attributes: m})
		}
		return out, nil
	}
}

// rootDSEAttrs are the RootDSE attributes worth having. Each one answers a
// question the operator otherwise has to answer from memory.
var rootDSEAttrs = []string{
	"defaultNamingContext",       // the domain's DN — the base DN
	"rootDomainNamingContext",    // the forest root, which differs in a child domain
	"configurationNamingContext", // where sites, subnets and cert templates live
	"schemaNamingContext",
	"dnsHostName",     // the DC's own name, which the certificate will match
	"serverName",      // its DN inside the Configuration partition
	"ldapServiceName", // "domain:host$@REALM" — the Kerberos realm
	"domainFunctionality",
	"forestFunctionality",
	"domainControllerFunctionality",
	"supportedSASLMechanisms", // whether GSSAPI/NTLM bind is even on offer
	"supportedLDAPVersion",
	"namingContexts",
	"currentTime",
	"isSynchronized",
	"isGlobalCatalogReady",
}

// ReadRootDSE reads the server's own description of itself.
//
// A zero-length base DN with base scope is the RootDSE, and Active Directory
// serves it to an unauthenticated bind. It is the cheapest and quietest query
// this tool makes, and it answers what a form otherwise asks the operator to
// know: which domain this is, what its DN is, what the DC is actually called,
// and whether a Kerberos or NTLM bind is possible at all.
//
// The attribute map is returned WHOLE rather than parsed into a struct: a
// server that returns something unexpected should show it, not have it
// discarded by a field list written months earlier.
func ReadRootDSE(conn *ldap.Conn) (map[string][]string, error) {
	req := ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases,
		0, 0, false, "(objectClass=*)", rootDSEAttrs, nil)
	res, err := conn.Search(req)
	if err != nil {
		return nil, err
	}
	if len(res.Entries) == 0 {
		return nil, fmt.Errorf("the RootDSE returned no entry: this may not be an " +
			"LDAP server, or it may refuse anonymous reads")
	}
	out := make(map[string][]string, len(res.Entries[0].Attributes))
	for _, a := range res.Entries[0].Attributes {
		out[a.Name] = a.Values
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("the RootDSE entry carried no attributes: the server " +
			"answered but told us nothing, which an anonymous-read restriction looks like")
	}
	return out, nil
}

// DomainFromDN turns "DC=sevenkingdoms,DC=local" into "sevenkingdoms.local".
//
// It is the inverse of what the Domain field does, and it exists so that
// discovering the base DN also fills in the domain — an operator who has one
// should never be asked for the other.
func DomainFromDN(dn string) string {
	var parts []string
	for _, rdn := range strings.Split(dn, ",") {
		rdn = strings.TrimSpace(rdn)
		if len(rdn) > 3 && strings.EqualFold(rdn[:3], "DC=") {
			parts = append(parts, rdn[3:])
		}
	}
	return strings.Join(parts, ".")
}
