package reconcmd

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"internal/sync-mesh/pkg/lateral"
	"internal/sync-mesh/pkg/recon"
	"internal/sync-mesh/pkg/relayscan"
)

// ReconCommand orchestrates SMB reconnaissance of one or more targets from the
// peer: SMB2 signing/reachability probe → authentication → share enumeration →
// per-host operational risk verdict, plus the execution host's own AV/EDR
// posture. The orchestrated SMB recon command of the Recon & Enumeration Blueprint v9.
//
// It chains only what is real today; domain users, password policy, sessions
// and LAPS are documented rest-gaps (SAMR/SRVSVC = ErrNotImplemented, LAPS via
// LDAP) and are listed in the report's rest_gaps so blank fields are never
// mistaken for a clean host. The credential rides the encrypted mesh in the
// args and is never echoed in the report; use the controller's -env form.
type ReconCommand struct {
	via *Via // may be nil; only required for --via
}

func NewReconCommand(v *Via) *ReconCommand { return &ReconCommand{via: v} }

func (c *ReconCommand) Name() string { return "recon" }
func (c *ReconCommand) Description() string {
	return "orchestrated SMB recon: signing→auth→shares→risk verdict per host (+ local AV/EDR posture)"
}

// Execute parses "smb <targets> <user> <secret> [flags]" where <targets> is a
// comma-separated host list and <secret> is a password, LM:NT/NT hash, or "-".
func (c *ReconCommand) Execute(ctx context.Context, rawArgs string) (string, error) {
	toks := strings.Fields(rawArgs)
	if len(toks) < 4 || !strings.EqualFold(toks[0], "smb") {
		return "", fmt.Errorf("usage: recon smb <host,host,...> <user> <pass|nthash|-> " +
			"[--domain D] [--port 445] [--no-shares] [--no-local] [--via PEER[,PEER...]]")
	}

	targets := recon.SplitList(toks[1])
	if len(targets) == 0 {
		return "", fmt.Errorf("no targets parsed from %q", toks[1])
	}
	user := toks[2]
	pass, hash := lateral.ParseSMBSecret(toks[3])

	var (
		domain          string
		port            = 445
		noShares, noLoc bool
		viaCSV          string
	)
	rest := toks[4:]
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
		case "--port":
			if v, err = next(); err == nil {
				if port, err = strconv.Atoi(v); err != nil {
					err = fmt.Errorf("invalid --port %q", v)
				}
			}
		case "--no-shares":
			noShares = true
		case "--no-local":
			noLoc = true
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

	hops, err := c.via.hops(viaCSV)
	if err != nil {
		return "", err
	}
	dialer := c.via.smbDialer(hops)

	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()

	creds := lateral.SMBCreds{User: user, Password: pass, Hash: hash, Domain: domain, Dialer: dialer}

	backend := recon.ReconBackend{
		Signing: func(sctx context.Context, host string) (bool, bool, error) {
			// Route the signing probe through the same mesh tunnel as auth/shares
			// when --via is set, so the forward peer's source IP is consistent.
			var (
				res *relayscan.SMB2Result
				err error
			)
			if dialer != nil {
				conn, derr := dialer(sctx, net.JoinHostPort(host, strconv.Itoa(port)))
				if derr != nil {
					return false, false, derr
				}
				defer conn.Close()
				res, err = relayscan.ProbeSMB2SigningConn(conn, 8*time.Second)
			} else {
				res, err = relayscan.ProbeSMB2Signing(host, 8*time.Second)
			}
			if err != nil {
				return false, false, err
			}
			return res.SigningEnabled, res.SigningRequired, nil
		},
		Auth: func(ctx context.Context, host string) (recon.Outcome, error) {
			status, err := lateral.SMBAuth(ctx, host, port, creds)
			if err != nil && status == 0 {
				return recon.OutcomeError, err
			}
			return recon.ClassifyNTStatus(status), err
		},
	}
	if !noShares {
		backend.Shares = func(ctx context.Context, host string) ([]string, error) {
			return lateral.SMBEnumShares(ctx, host, port, creds)
		}
	}
	if !noLoc {
		backend.LocalSecurity = func(ctx context.Context) (*recon.Report, error) {
			return recon.DetectLocal(ctx)
		}
	}

	report := recon.ReconSMB(ctx, targets, domain, backend)
	out, _ := json.Marshal(report)
	return string(out), nil
}
