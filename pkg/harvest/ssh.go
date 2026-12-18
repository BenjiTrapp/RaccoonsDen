package harvest

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"
)

// maxKeyBytes caps how much of a key/config file we read. Private keys and SSH
// configs are small; anything larger is almost certainly not what we want.
const maxKeyBytes = 256 * 1024

// collectSSH gathers SSH private keys and the client config from ~/.ssh. It only
// reports private key material and the config (which can leak internal hostnames
// and per-host identity paths). Public keys and known_hosts are ignored — the
// latter is already covered by pkg/lateral discovery.
func collectSSH(ctx context.Context, opt Options) ([]Finding, error) {
	dir := join(homeDir(), ".ssh")
	if dir == "" {
		return nil, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}

	var out []Finding
	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		if e.IsDir() {
			continue
		}
		name := e.Name()
		path := filepath.Join(dir, name)

		if name == "config" {
			if f, ok := sshConfigFinding(path, opt); ok {
				out = append(out, f)
			}
			continue
		}
		// Skip obvious non-keys.
		if strings.HasSuffix(name, ".pub") || name == "known_hosts" || name == "authorized_keys" {
			continue
		}
		if f, ok := sshKeyFinding(path, opt); ok {
			out = append(out, f)
		}
	}
	return out, nil
}

// sshKeyFinding builds a finding for path if it holds a private key.
func sshKeyFinding(path string, opt Options) (Finding, bool) {
	data, err := readFileCapped(path, maxKeyBytes)
	if err != nil {
		return Finding{}, false
	}
	if !strings.Contains(string(data), "PRIVATE KEY") {
		return Finding{}, false
	}

	encrypted := false
	if _, err := ssh.ParseRawPrivateKey(data); err != nil {
		var pm *ssh.PassphraseMissingError
		if errors.As(err, &pm) {
			encrypted = true
		}
	}

	f := Finding{
		Collector: CollectorSSH,
		Type:      "ssh_private_key",
		Path:      path,
		Encrypted: encrypted,
		Preview:   keyPreview(data),
	}
	if encrypted {
		f.Detail = "passphrase-protected"
	}
	if opt.Full {
		f.Value = string(data)
	}
	return f, true
}

// sshConfigFinding builds a finding for the SSH client config.
func sshConfigFinding(path string, opt Options) (Finding, bool) {
	data, err := readFileCapped(path, maxKeyBytes)
	if err != nil || len(data) == 0 {
		return Finding{}, false
	}
	hosts := 0
	for _, ln := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(ln)), "host ") {
			hosts++
		}
	}
	f := Finding{
		Collector: CollectorSSH,
		Type:      "ssh_config",
		Path:      path,
		Preview:   fmt.Sprintf("%d host block(s), %d bytes", hosts, len(data)),
		Detail:    "may reveal internal hostnames and identity paths",
	}
	if opt.Full {
		f.Value = string(data)
	}
	return f, true
}

// keyPreview returns the PEM header line plus a size summary — enough to
// identify the key type without disclosing the key bytes.
func keyPreview(data []byte) string {
	head := ""
	for _, ln := range strings.Split(string(data), "\n") {
		ln = strings.TrimSpace(ln)
		if strings.HasPrefix(ln, "-----BEGIN") {
			head = ln
			break
		}
	}
	lines := strings.Count(string(data), "\n") + 1
	if head == "" {
		head = "private key"
	}
	return fmt.Sprintf("%s (%d lines, %d bytes)", head, lines, len(data))
}
