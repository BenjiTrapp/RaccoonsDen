package command

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"

	"internal/sync-mesh/pkg/tunnel"
)

type TunnelCommand struct{}

func NewTunnelCommand() *TunnelCommand {
	return &TunnelCommand{}
}

func (c *TunnelCommand) Name() string {
	return "tunnel"
}

func (c *TunnelCommand) Description() string {
	return "Deploy ligolo-iwa tunnel agent via Chrome IWA"
}

// Execute handles tunnel subcommands:
//   - tunnel deploy <base64_swbn> <proxy_ws_url> [mode] [key=val ...]
//     mode:    temp | real | auto   (default auto)
//     options: profile=<name> seed=<hex> sid=<SID> force=1 backupext=<ext>
//     (seed/sid needed only for `real` mode on Google Chrome; see
//     pkg/tunnel/secureprefs.go rest-gap note)
//   - tunnel revert [profile=<name>] [backupext=<ext>]   (restore real-mode edits)
//   - tunnel status
func (c *TunnelCommand) Execute(ctx context.Context, rawArgs string) (string, error) {
	parts := strings.Fields(rawArgs)
	if len(parts) < 1 {
		return "", fmt.Errorf("usage: tunnel deploy <base64_swbn> <ws://proxy:port> [mode] [opts] | tunnel revert | tunnel status")
	}

	switch parts[0] {
	case "deploy":
		if len(parts) < 3 {
			return "", fmt.Errorf("usage: tunnel deploy <base64_swbn> <ws://proxy:port> [temp|real|auto] [profile= seed= sid= force= backupext=]")
		}
		swbnData, err := base64.StdEncoding.DecodeString(parts[1])
		if err != nil {
			return "", fmt.Errorf("decode .swbn data: %w", err)
		}
		proxyAddr := parts[2]

		opts := tunnel.InstallOptions{Mode: tunnel.ProfileModeAuto}
		rest := parts[3:]
		// An optional bare mode token may lead the options.
		if len(rest) > 0 && !strings.Contains(rest[0], "=") {
			m, err := tunnel.ParseProfileMode(rest[0])
			if err != nil {
				return "", err
			}
			opts.Mode = m
			rest = rest[1:]
		}
		if err := applyTunnelOpts(&opts, rest); err != nil {
			return "", err
		}

		result, err := tunnel.DeployWithOptions(swbnData, proxyAddr, opts)
		if err != nil {
			return "", err
		}
		return result.Message, nil

	case "revert":
		udd, err := tunnel.FindChromeUserDataDir()
		if err != nil {
			return "", fmt.Errorf("Chrome user data dir: %w", err)
		}
		var opts tunnel.InstallOptions
		if err := applyTunnelOpts(&opts, parts[1:]); err != nil {
			return "", err
		}
		if err := tunnel.RevertProfile(udd, opts.ProfileName, opts.BackupExt); err != nil {
			return "", fmt.Errorf("revert: %w", err)
		}
		return "Profile reverted from backups", nil

	case "status":
		return tunnel.Status(), nil

	default:
		return "", fmt.Errorf("unknown subcommand: %s (use: deploy, revert, status)", parts[0])
	}
}

// applyTunnelOpts parses key=value option tokens into an InstallOptions.
func applyTunnelOpts(opts *tunnel.InstallOptions, tokens []string) error {
	for _, tok := range tokens {
		kv := strings.SplitN(tok, "=", 2)
		if len(kv) != 2 {
			return fmt.Errorf("bad option %q (want key=value)", tok)
		}
		key, val := kv[0], kv[1]
		switch key {
		case "profile":
			opts.ProfileName = val
		case "seed":
			b, err := hex.DecodeString(val)
			if err != nil {
				return fmt.Errorf("seed must be hex: %w", err)
			}
			opts.Hash.Seed = b
		case "sid":
			opts.Hash.DeviceID = val
		case "backupext":
			opts.BackupExt = val
		case "force":
			opts.Force = val == "1" || strings.EqualFold(val, "true")
		default:
			return fmt.Errorf("unknown option %q", key)
		}
	}
	return nil
}
