package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"internal/sync-mesh/pkg/ipc"
)

var testCounter atomic.Int64

// uniquePipePath returns a unique named-pipe / socket path per test so
// that tests never collide.
func uniquePipePath(t *testing.T) string {
	n := testCounter.Add(1)
	t.Helper()
	if os.PathSeparator == '\\' {
		return fmt.Sprintf(`\\.\pipe\raccoons-den-test-%d-%d`, os.Getpid(), n)
	}
	return fmt.Sprintf("/tmp/.raccoons-test-%d-%d.sock", os.Getpid(), n)
}

func mockIPCServer(t *testing.T) *ipc.RascalServer {
	t.Helper()
	ipc.SetSocketPath(uniquePipePath(t))

	srv, err := ipc.NewRascalServer(func(cmd string, args []string) string {
		switch cmd {
		case "peers":
			return `["peer1", "peer2"]`
		case "id":
			return "my-test-id"
		case "radar":
			return `[{"peer_id":"peer1","latency_ms":10}]`
		case "addrs":
			return `["/ip4/10.0.0.1/tcp/4001/p2p/peer1"]`
		case "auth-status":
			return "signed"
		case "connect":
			return "connected"
		case "send":
			return "cmd_1234"
		default:
			return "unknown"
		}
	})
	if err != nil {
		t.Fatalf("failed to start mock agent: %v", err)
	}

	// Give the accept loop time to start
	time.Sleep(100 * time.Millisecond)
	return srv
}

func setupMCPTest(t *testing.T) (*mcp.Server, *ipc.RascalServer, *ipc.ControllerClient) {
	t.Helper()
	agent := mockIPCServer(t)

	client, err := ipc.NewControllerClient()
	if err != nil {
		agent.Stop()
		t.Fatalf("failed to connect to mock agent: %v", err)
	}

	mcpSrv := mcp.NewServer(&mcp.Implementation{
		Name:    "raccoons-den-test",
		Version: "1.0",
	}, nil)

	handler := New(client)
	handler.registerTools(mcpSrv)

	return mcpSrv, agent, client
}

func TestToolsList(t *testing.T) {
	srv, agent, client := setupMCPTest(t)
	defer agent.Stop()
	defer client.Close()

	time.Sleep(50 * time.Millisecond)

	if srv == nil {
		t.Fatalf("mcp server should not be nil")
	}
}

func TestListPeersTool(t *testing.T) {
	srv, agent, client := setupMCPTest(t)
	defer agent.Stop()
	defer client.Close()

	t1, t2 := mcp.NewInMemoryTransports()
	go func() {
		_ = srv.Run(context.Background(), t1)
	}()

	c := mcp.NewClient(&mcp.Implementation{Name: "testClient", Version: "1.0"}, nil)
	session, err := c.Connect(context.Background(), t2, nil)
	if err != nil {
		t.Fatalf("failed to connect client: %v", err)
	}
	defer session.Close()

	time.Sleep(100 * time.Millisecond)

	res, err := session.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "list_peers",
		Arguments: map[string]interface{}{},
	})
	if err != nil {
		t.Fatalf("CallTool list_peers failed: %v", err)
	}

	if len(res.Content) == 0 {
		t.Fatalf("expected content in result")
	}

	tc, ok := res.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("expected text content")
	}

	if tc.Text != `["peer1", "peer2"]` {
		t.Errorf("expected peers array, got %q", tc.Text)
	}
}

func TestAsyncTool_RunCommand(t *testing.T) {
	srv, agent, client := setupMCPTest(t)
	defer agent.Stop()
	defer client.Close()

	t1, t2 := mcp.NewInMemoryTransports()
	go func() {
		_ = srv.Run(context.Background(), t1)
	}()

	c := mcp.NewClient(&mcp.Implementation{Name: "testClient", Version: "1.0"}, nil)
	session, err := c.Connect(context.Background(), t2, nil)
	if err != nil {
		t.Fatalf("failed to connect client: %v", err)
	}
	defer session.Close()

	go func() {
		time.Sleep(100 * time.Millisecond)
		agent.PushWithCmdID("root\n", "cmd_1234")
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	res, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: "run_command",
		Arguments: map[string]interface{}{
			"peer_id": "test-peer",
			"command": "whoami",
		},
	})
	if err != nil {
		t.Fatalf("CallTool run_command failed: %v", err)
	}

	if len(res.Content) == 0 {
		t.Fatalf("expected content in result")
	}

	tc, ok := res.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("expected text content")
	}

	if tc.Text != "root\n" {
		t.Errorf("expected 'root\n', got %q", tc.Text)
	}
}

func TestTopologyTool_JSONFormat(t *testing.T) {
	ipc.SetSocketPath(uniquePipePath(t))

	srv, err := ipc.NewRascalServer(func(cmd string, args []string) string {
		if cmd == "topology" {
			return `{"nodes":["n1","n2"],"edges":[{"from":"n1","to":"n2"}]}`
		}
		return ""
	})
	if err != nil {
		t.Fatalf("failed to start mock agent: %v", err)
	}
	defer srv.Stop()

	time.Sleep(50 * time.Millisecond)

	client, err := ipc.NewControllerClient()
	if err != nil {
		t.Fatalf("failed to connect to mock agent: %v", err)
	}
	defer client.Close()

	mcpSrv := mcp.NewServer(&mcp.Implementation{Name: "raccoons-den-test"}, nil)
	mcs := New(client)
	mcs.registerTools(mcpSrv)

	t1, t2 := mcp.NewInMemoryTransports()
	go func() {
		_ = mcpSrv.Run(context.Background(), t1)
	}()

	c := mcp.NewClient(&mcp.Implementation{Name: "testClient"}, nil)
	session, err := c.Connect(context.Background(), t2, nil)
	if err != nil {
		t.Fatalf("failed to connect client: %v", err)
	}
	defer session.Close()

	res, err := session.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "get_topology",
		Arguments: map[string]interface{}{},
	})
	if err != nil {
		t.Fatalf("CallTool get_topology failed: %v", err)
	}

	tc, _ := res.Content[0].(*mcp.TextContent)

	var dummy map[string]interface{}
	if err := json.Unmarshal([]byte(tc.Text), &dummy); err != nil {
		t.Errorf("result is not valid JSON: %v", err)
	}

	if len(tc.Text) < 50 || tc.Text[0] != '{' {
		t.Errorf("result doesn't seem pretty printed: %q", tc.Text)
	}
}

// dialSession runs the given server over an in-memory transport and returns a
// connected client session, cleaned up via t.Cleanup.
func dialSession(t *testing.T, srv *mcp.Server) *mcp.ClientSession {
	t.Helper()
	t1, t2 := mcp.NewInMemoryTransports()
	go func() { _ = srv.Run(context.Background(), t1) }()

	c := mcp.NewClient(&mcp.Implementation{Name: "testClient", Version: "1.0"}, nil)
	session, err := c.Connect(context.Background(), t2, nil)
	if err != nil {
		t.Fatalf("failed to connect client: %v", err)
	}
	t.Cleanup(func() { session.Close() })

	time.Sleep(100 * time.Millisecond)
	return session
}

func callText(t *testing.T, session *mcp.ClientSession, name string, args map[string]interface{}) string {
	t.Helper()
	res, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("CallTool %s failed: %v", name, err)
	}
	if len(res.Content) == 0 {
		t.Fatalf("%s: expected content in result", name)
	}
	tc, ok := res.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("%s: expected text content", name)
	}
	return tc.Text
}

func TestGetAddressesTool(t *testing.T) {
	srv, agent, client := setupMCPTest(t)
	defer agent.Stop()
	defer client.Close()

	got := callText(t, dialSession(t, srv), "get_addresses", map[string]interface{}{})
	if got != `["/ip4/10.0.0.1/tcp/4001/p2p/peer1"]` {
		t.Errorf("unexpected addrs: %q", got)
	}
}

func TestGetAuthStatusTool(t *testing.T) {
	srv, agent, client := setupMCPTest(t)
	defer agent.Stop()
	defer client.Close()

	if got := callText(t, dialSession(t, srv), "get_auth_status", map[string]interface{}{}); got != "signed" {
		t.Errorf("expected 'signed', got %q", got)
	}
}

func TestConnectPeerTool(t *testing.T) {
	srv, agent, client := setupMCPTest(t)
	defer agent.Stop()
	defer client.Close()

	session := dialSession(t, srv)

	// Missing multiaddr must be rejected before hitting IPC.
	if _, err := session.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "connect_peer",
		Arguments: map[string]interface{}{},
	}); err == nil {
		t.Errorf("expected error for missing multiaddr")
	}

	got := callText(t, session, "connect_peer", map[string]interface{}{
		"multiaddr": "/ip4/10.0.0.5/tcp/4001/p2p/peerX",
	})
	if got != "connected" {
		t.Errorf("expected 'connected', got %q", got)
	}
}

func TestListRemoteBofsTool(t *testing.T) {
	srv, agent, client := setupMCPTest(t)
	defer agent.Stop()
	defer client.Close()

	go func() {
		time.Sleep(300 * time.Millisecond)
		agent.PushWithCmdID("busybof (embedded)\n", "cmd_1234")
	}()

	got := callText(t, dialSession(t, srv), "list_remote_bofs", map[string]interface{}{
		"peer_id": "peer1",
	})
	if got != "busybof (embedded)\n" {
		t.Errorf("unexpected bof-list output: %q", got)
	}
}

func TestRunRemoteBofTool(t *testing.T) {
	srv, agent, client := setupMCPTest(t)
	defer agent.Stop()
	defer client.Close()

	go func() {
		time.Sleep(300 * time.Millisecond)
		agent.PushWithCmdID("BOF output\n", "cmd_1234")
	}()

	session := dialSession(t, srv)

	// Missing bof_id must be rejected.
	if _, err := session.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "run_remote_bof",
		Arguments: map[string]interface{}{"peer_id": "peer1"},
	}); err == nil {
		t.Errorf("expected error for missing bof_id")
	}

	got := callText(t, session, "run_remote_bof", map[string]interface{}{
		"peer_id": "peer1",
		"bof_id":  "abc123",
		"args":    "-v",
	})
	if got != "BOF output\n" {
		t.Errorf("unexpected bof-run output: %q", got)
	}
}
