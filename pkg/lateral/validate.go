package lateral

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// maxValidateTargets caps a single validate run — a quiet, deliberate check,
// not a spray. Same "cap the blast radius" ethos as scan's /16 limit.
const maxValidateTargets = 256

// validateConcurrency bounds simultaneous SSH dials.
const validateConcurrency = 16

// ValidateResult is the outcome of one credential check against one host.
type ValidateResult struct {
	Target   string `json:"target"`
	Protocol string `json:"protocol"`
	User     string `json:"user"`
	Success  bool   `json:"success"`
	Detail   string `json:"detail,omitempty"` // server banner on success, error reason otherwise
}

// ValidateSSH tries a single credential against each host. A host may be
// "host", "host:port", or "[ipv6]:port" (default port 22). secret is a
// password, or "key:<path>" to authenticate with a private key file on the
// target host. It never brute-forces: exactly one attempt per host.
func ValidateSSH(ctx context.Context, hosts []string, user, secret string) ([]ValidateResult, error) {
	if user == "" {
		return nil, fmt.Errorf("empty user")
	}
	if len(hosts) == 0 {
		return nil, fmt.Errorf("no targets")
	}
	if len(hosts) > maxValidateTargets {
		return nil, fmt.Errorf("too many targets (%d, max %d)", len(hosts), maxValidateTargets)
	}
	auth, err := sshAuth(secret)
	if err != nil {
		return nil, err
	}

	results := make([]ValidateResult, len(hosts))
	sem := make(chan struct{}, validateConcurrency)
	var wg sync.WaitGroup
	for i, h := range hosts {
		wg.Add(1)
		go func(i int, h string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[i] = trySSH(ctx, h, user, auth)
		}(i, h)
	}
	wg.Wait()
	return results, nil
}

func sshAuth(secret string) (ssh.AuthMethod, error) {
	if strings.HasPrefix(secret, "key:") {
		path := strings.TrimPrefix(secret, "key:")
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read key %s: %w", path, err)
		}
		signer, err := ssh.ParsePrivateKey(data)
		if err != nil {
			return nil, fmt.Errorf("parse private key: %w", err)
		}
		return ssh.PublicKeys(signer), nil
	}
	return ssh.Password(secret), nil
}

func trySSH(ctx context.Context, host, user string, auth ssh.AuthMethod) ValidateResult {
	res := ValidateResult{Target: normalizeSSHAddr(host), Protocol: "ssh", User: user}
	client, err := dialSSH(ctx, host, user, auth)
	if err != nil {
		res.Detail = strings.TrimSpace(err.Error())
		return res
	}
	defer client.Close()

	res.Success = true
	res.Detail = string(client.ServerVersion())
	return res
}

// dialSSH establishes an authenticated SSH client to host (host or host:port,
// default 22). Shared by credential validation (validate.go) and
// operator-driven lateral deployment (deploy.go). It uses
// InsecureIgnoreHostKey — we authenticate credentials, not the host, and avoid
// writing to known_hosts. The handshake is bounded by a deadline that is
// cleared once the connection is up so long file transfers are not cut off.
func dialSSH(ctx context.Context, host, user string, auth ssh.AuthMethod) (*ssh.Client, error) {
	addr := normalizeSSHAddr(host)
	cfg := &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{auth},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         8 * time.Second,
	}
	d := net.Dialer{Timeout: 8 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("dial: %w", err)
	}
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{}) // clear; sessions manage their own timing
	return ssh.NewClient(c, chans, reqs), nil
}

// normalizeSSHAddr ensures a "host:port" form, defaulting to port 22.
func normalizeSSHAddr(h string) string {
	h = strings.TrimSpace(h)
	if _, _, err := net.SplitHostPort(h); err == nil {
		return h
	}
	// A bracketed IPv6 literal without a port ("[2001:db8::1]") — strip the
	// brackets so JoinHostPort re-wraps it correctly.
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}
	return net.JoinHostPort(h, "22")
}
