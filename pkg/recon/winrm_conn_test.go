package recon

import (
	"context"
	"strings"
	"testing"
	"time"
)

// The live WS-Management exchange requires a real Windows WinRM listener (a lab
// requirement — see the WinRM honesty contract). These tests cover the
// offline-decidable parts of the backend: the cleartext-Basic guard, client
// construction (which does NOT dial), and the Run error path against a closed
// loopback port (deterministic connection-refused, no external network).

func TestNewWinRMExecutorBasicRequiresHTTPS(t *testing.T) {
	_, err := NewWinRMExecutor(WinRMDialConfig{
		Host:  "dc01",
		User:  "admin",
		Basic: true,
		HTTPS: false, // Basic over plain HTTP would send credentials in cleartext
	})
	if err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Fatalf("Basic without HTTPS must be refused, got %v", err)
	}
}

func TestNewWinRMExecutorConstructsWithoutDial(t *testing.T) {
	// Client construction is offline (WS-Man is stateless per-command); a valid
	// config must yield a usable executor without any network contact.
	ex, err := NewWinRMExecutor(WinRMDialConfig{
		Host:     "dc01",
		User:     "admin",
		Domain:   "CORP", // exercises the domain\user identity path
		Password: "pw",
		// Port/Timeout left zero to exercise defaulting.
	})
	if err != nil {
		t.Fatalf("valid NTLM config should construct without error: %v", err)
	}
	if ex == nil {
		t.Fatal("expected a non-nil executor")
	}
}

func TestWinRMExecutorRunConnRefused(t *testing.T) {
	// Port 1 on loopback is closed → deterministic connection-refused. This
	// exercises Run for both shells (the PowerShell branch wraps via
	// winrm.Powershell) and the error-wrapping path, without a live server.
	ex, err := NewWinRMExecutor(WinRMDialConfig{
		Host:     "127.0.0.1",
		Port:     1,
		User:     "admin",
		Password: "pw",
		Timeout:  2 * time.Second,
	})
	if err != nil {
		t.Fatalf("construct: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	for _, shell := range []WinRMShell{ShellCmd, ShellPowerShell} {
		_, runErr := ex.Run(ctx, shell, "whoami")
		if runErr == nil {
			t.Errorf("shell %q: expected a transport error against a closed port", shell)
		}
	}
}
