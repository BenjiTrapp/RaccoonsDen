//go:build !nocap_vmloot

package command

// Offline virtual-disk credential looting: no-mount VHD/VHDX/VMDK readers,
// MBR/GPT + read-only NTFS, regf hive parsing (four pkg/vmloot packages).

import "internal/sync-mesh/pkg/node"

func registerCapVmloot(e *Executor, n *node.Node) {
	e.Register(NewVmlootCommand(n))
}
