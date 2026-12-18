package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"internal/sync-mesh/pkg/ipc"
)

type MCPServer struct {
	client *ipc.ControllerClient
}

func New(client *ipc.ControllerClient) *MCPServer {
	return &MCPServer{client: client}
}

func (m *MCPServer) Run(ctx context.Context) error {
	srv := mcp.NewServer(&mcp.Implementation{
		Name:    "app-sync",
		Version: "1.0.0",
	}, nil)

	m.registerTools(srv)

	return srv.Run(ctx, &mcp.StdioTransport{})
}

type noArgs struct{}

type radarArgs struct {
	Timeout string `json:"timeout,omitempty" jsonschema:"Scan timeout, e.g. '3s'. Default is 3s."`
}

type peerArgs struct {
	PeerID string `json:"peer_id" jsonschema:"The target peer ID"`
}

type runCommandArgs struct {
	PeerID  string `json:"peer_id"  jsonschema:"The target peer ID"`
	Command string `json:"command"  jsonschema:"The shell command to execute"`
}

type listDirectoryArgs struct {
	PeerID string `json:"peer_id" jsonschema:"The target peer ID"`
	Path   string `json:"path"    jsonschema:"The directory path to list"`
}

type uploadArgs struct {
	PeerID     string `json:"peer_id"      jsonschema:"The target peer ID"`
	LocalPath  string `json:"local_path"   jsonschema:"Local file path on the operator machine"`
	RemotePath string `json:"remote_path"  jsonschema:"Destination path on the remote node"`
}

type downloadArgs struct {
	PeerID     string `json:"peer_id"      jsonschema:"The target peer ID"`
	RemotePath string `json:"remote_path"  jsonschema:"Source path on the remote node"`
	LocalPath  string `json:"local_path"   jsonschema:"Destination path on the operator machine"`
}

type runBOFArgs struct {
	PeerID string `json:"peer_id" jsonschema:"The target peer ID"`
	BOFID  string `json:"bof_id"  jsonschema:"The cache ID of a BOF already preloaded on the peer (from list_remote_bofs)"`
	Args   string `json:"args,omitempty" jsonschema:"Optional BOF arguments, space-separated"`
}

type connectArgs struct {
	Multiaddr string `json:"multiaddr" jsonschema:"A libp2p multiaddr to dial, e.g. /ip4/10.0.0.5/tcp/4001/p2p/<peerid>"`
}

func textResult(text string) *mcp.CallToolResult {
	return &mcp.CallToolResult{
		Content: []mcp.Content{
			&mcp.TextContent{Text: text},
		},
	}
}

func (m *MCPServer) sendAndWait(timeout time.Duration, cmd string, args ...string) (string, error) {
	cmdID, err := m.client.Send(cmd, args...)
	if err != nil {
		return "", fmt.Errorf("ipc send error: %w", err)
	}
	if cmdID == "" {
		return "", fmt.Errorf("rascal returned no command ID")
	}

	resp, err := m.client.WaitAsync(cmdID, timeout)
	if err != nil {
		return "", fmt.Errorf("waiting for response (cmdID=%s): %w", cmdID, err)
	}
	return resp, nil
}

func (m *MCPServer) registerTools(srv *mcp.Server) {
	mcp.AddTool(srv,
		&mcp.Tool{
			Name:        "list_peers",
			Description: "List all peers currently connected to the local node.",
		},
		func(ctx context.Context, _ *mcp.CallToolRequest, _ noArgs) (*mcp.CallToolResult, any, error) {
			resp, err := m.client.Send("peers")
			if err != nil {
				return nil, nil, fmt.Errorf("list_peers: %w", err)
			}
			return textResult(resp), nil, nil
		},
	)

	mcp.AddTool(srv,
		&mcp.Tool{
			Name:        "radar_scan",
			Description: "Discover all nodes reachable in the network via a radar scan.",
		},
		func(ctx context.Context, _ *mcp.CallToolRequest, args radarArgs) (*mcp.CallToolResult, any, error) {
			timeout := "3s"
			if args.Timeout != "" {
				timeout = args.Timeout
			}
			resp, err := m.client.Send("radar", timeout)
			if err != nil {
				return nil, nil, fmt.Errorf("radar_scan: %w", err)
			}
			return textResult(resp), nil, nil
		},
	)

	mcp.AddTool(srv,
		&mcp.Tool{
			Name: "run_command",
			Description: "Execute a command on a remote node and return its output. This is the " +
				"general escape hatch: besides shell commands it also runs any registered " +
				"rascal command on the peer — e.g. 'info', 'ps', 'env', 'bof-list', " +
				"'bof-run <id>', 'socks ...', 'recon ...', or a 'bf-*' BusyBOX applet. " +
				"Controller-only REPL commands (cache/transfers, armory, iwa) are NOT reachable " +
				"this way — they live in the interactive controller, not the peer.",
		},
		func(ctx context.Context, _ *mcp.CallToolRequest, args runCommandArgs) (*mcp.CallToolResult, any, error) {
			if args.PeerID == "" || args.Command == "" {
				return nil, nil, fmt.Errorf("run_command: peer_id and command are required")
			}
			resp, err := m.sendAndWait(30*time.Second, "send", args.PeerID, args.Command)
			if err != nil {
				return nil, nil, fmt.Errorf("run_command: %w", err)
			}
			return textResult(resp), nil, nil
		},
	)

	mcp.AddTool(srv,
		&mcp.Tool{
			Name:        "list_directory",
			Description: "List files and directories at the given path on a remote node.",
		},
		func(ctx context.Context, _ *mcp.CallToolRequest, args listDirectoryArgs) (*mcp.CallToolResult, any, error) {
			if args.PeerID == "" || args.Path == "" {
				return nil, nil, fmt.Errorf("list_directory: peer_id and path are required")
			}
			resp, err := m.sendAndWait(15*time.Second, "send", args.PeerID, "ls "+args.Path)
			if err != nil {
				return nil, nil, fmt.Errorf("list_directory: %w", err)
			}
			return textResult(resp), nil, nil
		},
	)

	mcp.AddTool(srv,
		&mcp.Tool{
			Name:        "get_system_info",
			Description: "Retrieve system information (OS, CPU, memory, etc.) from a remote node.",
		},
		func(ctx context.Context, _ *mcp.CallToolRequest, args peerArgs) (*mcp.CallToolResult, any, error) {
			if args.PeerID == "" {
				return nil, nil, fmt.Errorf("get_system_info: peer_id is required")
			}
			resp, err := m.sendAndWait(15*time.Second, "send", args.PeerID, "info")
			if err != nil {
				return nil, nil, fmt.Errorf("get_system_info: %w", err)
			}
			return textResult(resp), nil, nil
		},
	)

	mcp.AddTool(srv,
		&mcp.Tool{
			Name:        "list_processes",
			Description: "List running processes on a remote node.",
		},
		func(ctx context.Context, _ *mcp.CallToolRequest, args peerArgs) (*mcp.CallToolResult, any, error) {
			if args.PeerID == "" {
				return nil, nil, fmt.Errorf("list_processes: peer_id is required")
			}
			resp, err := m.sendAndWait(15*time.Second, "send", args.PeerID, "ps")
			if err != nil {
				return nil, nil, fmt.Errorf("list_processes: %w", err)
			}
			return textResult(resp), nil, nil
		},
	)

	mcp.AddTool(srv,
		&mcp.Tool{
			Name:        "upload_file",
			Description: "Upload a local file to a remote node.",
		},
		func(ctx context.Context, _ *mcp.CallToolRequest, args uploadArgs) (*mcp.CallToolResult, any, error) {
			if args.PeerID == "" || args.LocalPath == "" || args.RemotePath == "" {
				return nil, nil, fmt.Errorf("upload_file: peer_id, local_path and remote_path are required")
			}
			resp, err := m.sendAndWait(120*time.Second, "send", args.PeerID, "upload", args.LocalPath, args.RemotePath)
			if err != nil {
				return nil, nil, fmt.Errorf("upload_file: %w", err)
			}
			return textResult(resp), nil, nil
		},
	)

	mcp.AddTool(srv,
		&mcp.Tool{
			Name:        "download_file",
			Description: "Download a file from a remote node to the local machine.",
		},
		func(ctx context.Context, _ *mcp.CallToolRequest, args downloadArgs) (*mcp.CallToolResult, any, error) {
			if args.PeerID == "" || args.RemotePath == "" || args.LocalPath == "" {
				return nil, nil, fmt.Errorf("download_file: peer_id, remote_path and local_path are required")
			}
			resp, err := m.sendAndWait(120*time.Second, "send", args.PeerID, "download", args.RemotePath, args.LocalPath)
			if err != nil {
				return nil, nil, fmt.Errorf("download_file: %w", err)
			}
			return textResult(resp), nil, nil
		},
	)

	mcp.AddTool(srv,
		&mcp.Tool{
			Name:        "get_node_id",
			Description: "Return the local node ID (public key fingerprint).",
		},
		func(ctx context.Context, _ *mcp.CallToolRequest, _ noArgs) (*mcp.CallToolResult, any, error) {
			resp, err := m.client.Send("id")
			if err != nil {
				return nil, nil, fmt.Errorf("get_node_id: %w", err)
			}
			return textResult(resp), nil, nil
		},
	)

	mcp.AddTool(srv,
		&mcp.Tool{
			Name:        "get_topology",
			Description: "Return the full network topology as JSON (nodes and edges).",
		},
		func(ctx context.Context, _ *mcp.CallToolRequest, _ noArgs) (*mcp.CallToolResult, any, error) {
			resp, err := m.client.Send("topology")
			if err != nil {
				return nil, nil, fmt.Errorf("get_topology: %w", err)
			}
			var v any
			if json.Unmarshal([]byte(resp), &v) == nil {
				if pretty, err := json.MarshalIndent(v, "", "  "); err == nil {
					resp = string(pretty)
				}
			}
			return textResult(resp), nil, nil
		},
	)

	mcp.AddTool(srv,
		&mcp.Tool{
			Name: "get_addresses",
			Description: "Return the local node's listen multiaddrs (share these so another " +
				"node can dial in via connect_peer).",
		},
		func(ctx context.Context, _ *mcp.CallToolRequest, _ noArgs) (*mcp.CallToolResult, any, error) {
			resp, err := m.client.Send("addrs")
			if err != nil {
				return nil, nil, fmt.Errorf("get_addresses: %w", err)
			}
			return textResult(resp), nil, nil
		},
	)

	mcp.AddTool(srv,
		&mcp.Tool{
			Name: "get_auth_status",
			Description: "Report whether the local node is signed in with an operator key. " +
				"Peer-targeting tools (run_command, upload_file, ...) require 'signed'.",
		},
		func(ctx context.Context, _ *mcp.CallToolRequest, _ noArgs) (*mcp.CallToolResult, any, error) {
			resp, err := m.client.Send("auth-status")
			if err != nil {
				return nil, nil, fmt.Errorf("get_auth_status: %w", err)
			}
			return textResult(resp), nil, nil
		},
	)

	mcp.AddTool(srv,
		&mcp.Tool{
			Name:        "connect_peer",
			Description: "Dial a libp2p multiaddr to establish a direct connection to another node.",
		},
		func(ctx context.Context, _ *mcp.CallToolRequest, args connectArgs) (*mcp.CallToolResult, any, error) {
			if args.Multiaddr == "" {
				return nil, nil, fmt.Errorf("connect_peer: multiaddr is required")
			}
			resp, err := m.client.Send("connect", args.Multiaddr)
			if err != nil {
				return nil, nil, fmt.Errorf("connect_peer: %w", err)
			}
			return textResult(resp), nil, nil
		},
	)

	mcp.AddTool(srv,
		&mcp.Tool{
			Name: "list_remote_bofs",
			Description: "List the BOFs currently held in a peer's live in-memory cache (its " +
				"'bof-list'): embedded (compiled-in) plus any preloaded, run-by-id objects.",
		},
		func(ctx context.Context, _ *mcp.CallToolRequest, args peerArgs) (*mcp.CallToolResult, any, error) {
			if args.PeerID == "" {
				return nil, nil, fmt.Errorf("list_remote_bofs: peer_id is required")
			}
			resp, err := m.sendAndWait(15*time.Second, "send", args.PeerID, "bof-list")
			if err != nil {
				return nil, nil, fmt.Errorf("list_remote_bofs: %w", err)
			}
			return textResult(resp), nil, nil
		},
	)

	mcp.AddTool(srv,
		&mcp.Tool{
			Name: "run_remote_bof",
			Description: "Run a BOF already cached on a peer, by its cache ID (from " +
				"list_remote_bofs), with no re-transfer.",
		},
		func(ctx context.Context, _ *mcp.CallToolRequest, args runBOFArgs) (*mcp.CallToolResult, any, error) {
			if args.PeerID == "" || args.BOFID == "" {
				return nil, nil, fmt.Errorf("run_remote_bof: peer_id and bof_id are required")
			}
			cmd := "bof-run " + args.BOFID
			if args.Args != "" {
				cmd += " " + args.Args
			}
			resp, err := m.sendAndWait(60*time.Second, "send", args.PeerID, cmd)
			if err != nil {
				return nil, nil, fmt.Errorf("run_remote_bof: %w", err)
			}
			return textResult(resp), nil, nil
		},
	)
}
