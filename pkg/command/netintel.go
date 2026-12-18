//go:build !nocap_netintel

package command

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"internal/sync-mesh/pkg/netintel"
)

// NetIntelCommand runs a passive network-intelligence sweep: it listens on a
// local interface and harvests topology/host-discovery signals (LLDP, CDP, DTP,
// 802.1Q, 802.1X, ARP, DNS) WITHOUT emitting a single probe. Blueprint Sprint
// 6.2 — zero-traffic recon. Linux-only (AF_PACKET + CAP_NET_RAW); other
// platforms report unsupported.
//
// The L2 collectors (cdp/dtp/vlan/dot1x) answer SEGMENTATION questions — what
// the uplink is, whether trunk negotiation is enabled, which VLANs reach this
// port, whether NAC is in the way. They remain receive-only: this command reads
// the switch's own advertisements and does not negotiate, hop or bypass anything.
type NetIntelCommand struct{}

func NewNetIntelCommand() *NetIntelCommand { return &NetIntelCommand{} }

func (c *NetIntelCommand) Name() string { return "netintel" }
func (c *NetIntelCommand) Description() string {
	return "passive network intel (LLDP/CDP/DTP/802.1Q/802.1X/ARP/DNS harvest, zero probes sent) — Linux+CAP_NET_RAW"
}

// Execute accepts optional flags:
//
//	netintel                        → all collectors, default window, all ifaces
//	netintel --iface eth0            → bind to one interface
//	netintel --duration 20           → listen for 20 seconds (default 35)
//	netintel lldp arp                → only the named collectors (else all)
//	netintel cdp dtp                 → switch identity + trunk-negotiation state
//	netintel vlan                    → 802.1Q tags observed arriving on the port
//	netintel dot1x                   → 802.1X/NAC presence + supplicant identities
//	netintel json                    → machine-readable JSON report
//
// Bare collector flags also honour the "=true" form via flagIs.
func (c *NetIntelCommand) Execute(ctx context.Context, args string) (string, error) {
	var (
		opts   netintel.Options
		asJSON bool
		toks   = strings.Fields(args)
	)

	needVal := func(i int, flag string) (string, error) {
		if i+1 >= len(toks) {
			return "", fmt.Errorf("%s requires a value", flag)
		}
		return toks[i+1], nil
	}

	for i := 0; i < len(toks); i++ {
		t := toks[i]
		switch {
		case t == "--iface":
			val, e := needVal(i, t)
			if e != nil {
				return "", e
			}
			opts.Interface = val
			i++
		case t == "--duration":
			val, e := needVal(i, t)
			if e != nil {
				return "", e
			}
			secs, pe := strconv.Atoi(val)
			if pe != nil || secs <= 0 {
				return "", fmt.Errorf("invalid --duration %q (want seconds)", val)
			}
			opts.Duration = time.Duration(secs) * time.Second
			i++
		case flagIs(t, "lldp"):
			opts.LLDP = true
		case flagIs(t, "cdp"):
			opts.CDP = true
		case flagIs(t, "dtp"):
			opts.DTP = true
		case flagIs(t, "vlan"):
			opts.VLAN = true
		case flagIs(t, "dot1x"), flagIs(t, "8021x"), flagIs(t, "nac"):
			opts.Dot1X = true
		case flagIs(t, "arp"):
			opts.ARP = true
		case flagIs(t, "dns"):
			opts.DNS = true
		case flagIs(t, "json"):
			asJSON = true
		default:
			return "", fmt.Errorf("unknown netintel argument %q", t)
		}
	}

	// netintel.Run enables all collectors when none are explicitly selected.
	rep, err := netintel.Run(opts)
	if err != nil {
		return "", fmt.Errorf("passive capture failed: %w", err)
	}

	if asJSON {
		data, _ := json.Marshal(rep)
		return string(data), nil
	}
	return rep.String(), nil
}
