package reconcmd

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"internal/sync-mesh/pkg/lateral"
	"internal/sync-mesh/pkg/recon"
)

// LDAPCommand runs read-only Active-Directory enumeration over LDAP from the
// peer's network position (LDAP module of the Recon & Enumeration Blueprint v9).
//
// Two modes:
//   - Curated selectors: Kerberoastable/AS-REP-roastable candidates, delegation
//     (unconstrained/constrained/RBCD), domain trusts, readable LAPS passwords.
//   - Free query: an arbitrary --query filter or a named --preset (see
//     `ldap --presets`), rendered as --format json|table|csv, with an optional
//     server-side --limit.
//
// It binds over NTLM by default (so a plaintext password never crosses an
// unencrypted ldap:// link, and to allow pass-the-hash). The bind credential
// rides the encrypted mesh in the args and is never echoed in the report; use
// the controller's -env form ($RD_SMB_CRED). It IDENTIFIES roastable accounts —
// it does not request/extract tickets or crack them (documented rest-gap).
//
// --via <peer[,peer...]> tunnels the LDAP connection through one or more mesh
// peers (see pkg/via). OPSEC: the FORWARD peer makes the real DC connection, so
// its host/EDR sees the LDAP traffic — the calling peer generates none.
type LDAPCommand struct {
	via *Via // may be nil; only required for --via
}

// NewLDAPCommand builds the command. n may be nil (then --via is unavailable).
func NewLDAPCommand(v *Via) *LDAPCommand { return &LDAPCommand{via: v} }

func (c *LDAPCommand) Name() string { return "ldap" }
func (c *LDAPCommand) Description() string {
	return "LDAP domain enum: selectors (kerberoast/asrep/delegation/trusts/laps) or free --query/--preset (read-only)"
}

const ldapUsage = "usage: ldap <host> <user> <pass|nthash|-env> " +
	"[--domain D] [--base-dn DN] [--ldaps] [--starttls] [--insecure] [--simple-bind] [--port N] " +
	"[--kerberoast] [--asrep] [--delegation] [--trusts] [--laps] " +
	"[--query FILTER | --preset NAME [--group CN]] [--attrs a,b,c] [--limit N] [--scope base|one|sub] " +
	"[--format json|table|csv] " +
	"[--via PEER[,PEER...]]  |  ldap --presets  |  ldap <host> --rootdse [--ldaps] [--insecure] [--port N]"

// Execute parses "<host> <user> <secret> [flags]" where <secret> is a password,
// LM:NT/NT hash, or "-env".
func (c *LDAPCommand) Execute(ctx context.Context, rawArgs string) (string, error) {
	// QUOTE-AWARE, because Active Directory's own containers have spaces in them.
	// strings.Fields made `--base-dn "OU=Domain Controllers,DC=corp,DC=local"`
	// impossible — quoted or not, it split at the space and the next token came
	// back as `unknown flag "Controllers,DC=corp,DC=local"`. The same applied to
	// `--group "Domain Admins"`, which is the group the group-members preset
	// exists for. Measured against a directory before this was changed.
	//
	// splitArgs is the tokenizer reident.go already uses for header values with
	// spaces; an unclosed quote is an error there rather than a silent
	// truncation, which is the behaviour wanted here too.
	toks, serr := SplitArgs(rawArgs)
	if serr != nil {
		return "", serr
	}

	// `ldap --presets` — list the preset library, no network / no credentials.
	if len(toks) >= 1 && toks[0] == "--presets" {
		return recon.FormatPresetList(), nil
	}

	// `ldap <host> --rootdse` — the one query that needs NO CREDENTIAL.
	//
	// Active Directory serves the RootDSE to an unauthenticated bind, and that
	// single read answers what the operator otherwise has to know in advance:
	// which domain this is, what its DN is, what the DC is actually called, and
	// whether a Kerberos or NTLM bind is on offer at all.
	//
	// It is handled before the "<host> <user> <secret>" arity check on purpose:
	// requiring a user and a password for a query that uses neither would be a
	// requirement invented by the parser. There is nothing to mask in the audit
	// log, nothing to leak if the host is wrong, and nothing to lock out if the
	// account is — because there is no account.
	if len(toks) >= 2 && hasFlag(toks[1:], "--rootdse") {
		return c.rootDSE(ctx, toks)
	}

	if len(toks) < 3 {
		return "", fmt.Errorf(ldapUsage)
	}
	host := toks[0]
	user := toks[1]
	pass, hash := lateral.ParseSMBSecret(toks[2])
	hashHex := ""
	if len(hash) > 0 {
		hashHex = hex.EncodeToString(hash)
	}

	var (
		domain, baseDN                        string
		port                                  int
		ldaps, starttls, insecure, simpleBind bool
		query, preset, group, format, viaCSV  string
		attrs                                 []string
		limit                                 int
		scope                                 recon.Scope
		cfg                                   recon.LDAPConfig
	)
	rest := toks[3:]
	for i := 0; i < len(rest); i++ {
		flag := rest[i]
		next := func() (string, error) {
			if i+1 >= len(rest) {
				return "", fmt.Errorf("%s needs a value", flag)
			}
			i++
			return rest[i], nil
		}
		var err error
		var v string
		switch flag {
		case "--domain":
			if v, err = next(); err == nil {
				domain = v
			}
		case "--base-dn":
			if v, err = next(); err == nil {
				baseDN = v
			}
		case "--port":
			if v, err = next(); err == nil {
				if port, err = strconv.Atoi(v); err != nil {
					err = fmt.Errorf("invalid --port %q", v)
				}
			}
		case "--ldaps":
			ldaps = true
		case "--starttls":
			starttls = true
		case "--insecure":
			insecure = true
		case "--simple-bind":
			simpleBind = true
		case "--kerberoast":
			cfg.Kerberoast = true
		case "--asrep":
			cfg.ASREP = true
		case "--delegation":
			cfg.Delegation = true
		case "--trusts":
			cfg.Trusts = true
		case "--laps":
			cfg.LAPS = true
		case "--query":
			if v, err = next(); err == nil {
				query = v
			}
		case "--preset":
			if v, err = next(); err == nil {
				preset = v
			}
		case "--group":
			if v, err = next(); err == nil {
				group = v
			}
		case "--attrs":
			if v, err = next(); err == nil {
				attrs = splitAttrs(v)
			}
		case "--limit":
			if v, err = next(); err == nil {
				if limit, err = strconv.Atoi(v); err != nil || limit < 0 {
					err = fmt.Errorf("invalid --limit %q", v)
				}
			}
		case "--scope":
			// base | one | sub. One level is what a directory BROWSER needs; the
			// default stays `sub` so every existing invocation answers the same
			// question it answered before.
			if v, err = next(); err == nil {
				scope = recon.Scope(strings.ToLower(v))
				if _, serr := recon.ValidateScope(scope); serr != nil {
					err = serr
				}
			}
		case "--format":
			if v, err = next(); err == nil {
				format = v
			}
		case "--via":
			if v, err = next(); err == nil {
				viaCSV = v
			}
		default:
			return "", fmt.Errorf("unknown flag %q", flag)
		}
		if err != nil {
			return "", err
		}
	}

	if query != "" && preset != "" {
		return "", fmt.Errorf("--query and --preset are mutually exclusive")
	}
	// A simple (cleartext) bind must not send the password over plaintext LDAP.
	if simpleBind && !ldaps && !starttls {
		return "", fmt.Errorf("--simple-bind sends the password in cleartext; require --ldaps or --starttls")
	}

	cfg.Domain = domain
	cfg.BaseDN = baseDN

	if port == 0 {
		if ldaps {
			port = 636
		} else {
			port = 389
		}
	}

	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()

	dialCfg := recon.LDAPDialConfig{
		Host:       host,
		Port:       port,
		UseTLS:     ldaps,
		StartTLS:   starttls,
		SkipVerify: insecure,
		Domain:     domain,
		User:       user,
		Password:   pass,
		Hash:       hashHex,
		SimpleBind: simpleBind,
	}

	// --via: tunnel the TCP connection through the mesh, hand the resulting
	// net.Conn to the LDAP layer (ldap.NewConn drives the protocol over it).
	if viaCSV != "" {
		hops, err := c.via.hops(viaCSV)
		if err != nil {
			return "", err
		}
		target := net.JoinHostPort(host, strconv.Itoa(port))
		conn, err := c.via.Dial(ctx, hops, target)
		if err != nil {
			return "", err
		}
		dialCfg.NetConn = conn // DialLDAP takes ownership and closes on error
	}

	conn, err := recon.DialLDAP(ctx, dialCfg)
	if err != nil {
		return "", err
	}
	defer conn.Close()

	if cfg.BaseDN == "" {
		bd, err := recon.DetectBaseDN(conn)
		if err != nil {
			return "", fmt.Errorf("auto base-dn from RootDSE failed: %w (supply --base-dn)", err)
		}
		cfg.BaseDN = bd
	}

	// Free-query / preset mode.
	if query != "" || preset != "" {
		filter := query
		searchBase := cfg.BaseDN
		qAttrs := attrs
		if preset != "" {
			p, ok := recon.LDAPPresets[strings.ToLower(preset)]
			if !ok {
				return "", fmt.Errorf("unknown preset %q (see: ldap --presets)", preset)
			}
			rp, err := recon.ResolvePreset(p, cfg.BaseDN, group)
			if err != nil {
				return "", err
			}
			filter = rp.Filter
			searchBase = recon.PresetSearchBase(p.Name, cfg.BaseDN)
			if len(qAttrs) == 0 {
				qAttrs = rp.Attrs
			}
		}
		res, err := recon.SearchScoped(ctx, conn, searchBase, filter, qAttrs, limit, scope)
		if err != nil {
			return "", err
		}
		if format == "" {
			format = "table"
		}
		return res.Format(format)
	}

	// Curated-selector mode (default; runs all selectors if none flagged).
	report := recon.EnumDomain(ctx, cfg, recon.NewLDAPSearch(conn))
	out, _ := json.Marshal(report)
	return string(out), nil
}

// splitAttrs parses a comma-separated attribute list, trimming spaces and
// dropping empties.
func splitAttrs(s string) []string {
	var out []string
	for _, a := range strings.Split(s, ",") {
		a = strings.TrimSpace(a)
		if a != "" {
			out = append(out, a)
		}
	}
	return out
}

// hasFlag reports whether a token list contains a flag.
func hasFlag(toks []string, flag string) bool {
	for _, t := range toks {
		if t == flag {
			return true
		}
	}
	return false
}

// rootDSE reads the server's own description of itself, with no credential.
//
// WHAT IT REFUSES TO DO: accept a user or a password. A flag that is silently
// ignored teaches an operator that the tool reads their mind; being told "this
// mode takes no credential" teaches them what actually happened. The same
// applies to the hunting flags — a RootDSE read is not a Kerberoast.
func (c *LDAPCommand) rootDSE(ctx context.Context, toks []string) (string, error) {
	host := toks[0]
	var (
		ldaps, starttls, insecure bool
		port                      int
	)
	for i := 1; i < len(toks); i++ {
		switch toks[i] {
		case "--rootdse":
		case "--ldaps":
			ldaps = true
		case "--starttls":
			starttls = true
		case "--insecure":
			insecure = true
		case "--port":
			if i+1 >= len(toks) {
				return "", fmt.Errorf("--port needs a value")
			}
			i++
			v, err := strconv.Atoi(toks[i])
			if err != nil || v < 1 || v > 65535 {
				return "", fmt.Errorf("invalid --port %q", toks[i])
			}
			port = v
		default:
			return "", fmt.Errorf("--rootdse takes only --ldaps, --starttls, "+
				"--insecure and --port; %q is not one of them (it reads the server's "+
				"own description and uses no credential)", toks[i])
		}
	}
	if port == 0 {
		if ldaps {
			port = 636
		} else {
			port = 389
		}
	}

	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()

	conn, err := recon.DialLDAP(ctx, recon.LDAPDialConfig{
		Host: host, Port: port, UseTLS: ldaps, StartTLS: starttls,
		SkipVerify: insecure, Anonymous: true, Timeout: 30 * time.Second,
	})
	if err != nil {
		return "", err
	}
	defer conn.Close()

	attrs, err := recon.ReadRootDSE(conn)
	if err != nil {
		return "", err
	}
	out := map[string]any{
		"host":  host,
		"port":  port,
		"attrs": attrs,
	}
	if dn := firstOf(attrs, "defaultNamingContext"); dn != "" {
		out["base_dn"] = dn
		out["domain"] = recon.DomainFromDN(dn)
	}
	if n := firstOf(attrs, "dnsHostName"); n != "" {
		out["dc"] = n
	}
	b, merr := json.MarshalIndent(out, "", "  ")
	if merr != nil {
		return "", merr
	}
	return string(b), nil
}

func firstOf(m map[string][]string, name string) string {
	for k, v := range m {
		if strings.EqualFold(k, name) && len(v) > 0 {
			return v[0]
		}
	}
	return ""
}
