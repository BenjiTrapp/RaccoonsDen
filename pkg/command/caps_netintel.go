//go:build !nocap_netintel

package command

// Passive LLDP/ARP/DNS network intelligence (AF_PACKET, zero-transmit, Linux).
// Gating drops google/gopacket from the link.

func registerCapNetintel(e *Executor) {
	e.Register(NewNetIntelCommand())
}
