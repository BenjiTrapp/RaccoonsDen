package main

import (
	"fmt"
	"strings"

	"internal/sync-mesh/pkg/ipc"
)

// The `proxy` peer command runs an on-target loopback forward MITM proxy that
// streams decoded flows into the SAME operator-side TLS-intercept viewer as the
// `intercept` capability. It rides the identical relay plane: the target opens
// the capture stream on the PSK-derived intercept protocol, the operator's local
// rascal InterceptRelay fans it to IPC keyed by the target peer id, and the
// controller subscribes to that cmdID and feeds the viewer. Because the generic
// `intercept` IPC verb simply forwards a peer-command line and returns the
// relay cmdID (intercept-<peerID>), we reuse it verbatim to launch `proxy` — no
// new relay or IPC plumbing is needed.

// startProxy ensures the viewer is up, launches `proxy start …` on the target
// (with the viewer token injected so its HELLO greets authenticated), subscribes
// to the resulting relay stream, and feeds it into the viewer. startArgs is the
// operator's flags after `proxy start` (e.g. --scope, --port, --allow-decrypt,
// --via). Returns the viewer URL.
func startProxy(client *ipc.ControllerClient, peer string, startArgs []string) (string, error) {
	v, err := ensureTLSViewer()
	if err != nil {
		return "", fmt.Errorf("start viewer: %w", err)
	}
	url := viewerURL(v)

	var sb strings.Builder
	sb.WriteString("proxy start")
	for _, a := range startArgs {
		sb.WriteByte(' ')
		sb.WriteString(a)
	}
	if tok := v.Token(); tok != "" {
		sb.WriteString(" --token ")
		sb.WriteString(tok)
	}

	// The generic "intercept" IPC verb forwards the peer command and returns the
	// relay stream cmdID (intercept-<peerID>) the controller subscribes to.
	cmdID, err := client.Send("intercept", peer, sb.String())
	if err != nil {
		return "", err
	}
	if cmdID == "" || strings.HasPrefix(cmdID, "error:") || strings.HasPrefix(cmdID, "usage:") {
		return "", fmt.Errorf("rascal: %s", cmdID)
	}

	conn := newIPCStreamConn(client, peer, cmdID)
	go v.Ingest(conn)
	return url, nil
}

// stopProxy tells the target to tear its proxy session down (which resets the
// relay stream and scrubs the in-memory CA).
func stopProxy(client *ipc.ControllerClient, peer string) error {
	_, err := client.Send("send", peer, "proxy stop")
	return err
}
