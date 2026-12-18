//go:build !nocap_media

package command

// Screen/webcam capture and clipboard monitoring. Gating removes the gdi32
// capture cluster (BitBlt, GetDC, GetDIBits, CreateCompatibleDC/Bitmap,
// SelectObject) and the clipboard cluster (OpenClipboard, GetClipboardData,
// GlobalLock/Size/Unlock) from the binary's string table.

import "internal/sync-mesh/pkg/node"

func registerCapMedia(e *Executor, n *node.Node) {
	e.Register(NewScreenCommand(n))
	e.Register(NewClipboardCommand(n))
}
