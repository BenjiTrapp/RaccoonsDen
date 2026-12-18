package via

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"internal/sync-mesh/pkg/node"

	"github.com/libp2p/go-libp2p/core/peer"
)

// echoServer accepts one connection and echoes everything back until closed.
func echoServer(t *testing.T) (addr string, stop func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func mkNode(t *testing.T) *node.Node {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	n, err := node.NewNode(ctx, node.NodeConfig{})
	if err != nil {
		cancel()
		t.Fatalf("NewNode: %v", err)
	}
	t.Cleanup(func() {
		_ = n.Host().Close()
		cancel()
	})
	return n
}

func connect(t *testing.T, from, to *node.Node) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ai := peer.AddrInfo{ID: to.ID(), Addrs: to.Host().Addrs()}
	if err := from.Host().Connect(ctx, ai); err != nil {
		t.Fatalf("connect: %v", err)
	}
}

// Single-hop: initiator --via exit--> echo server.
func TestViaSingleHop(t *testing.T) {
	echoAddr, stop := echoServer(t)
	defer stop()

	initiator := mkNode(t)
	exit := mkNode(t)
	RegisterForwardHandler(exit)
	connect(t, initiator, exit)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := Dial(ctx, initiator, []peer.ID{exit.ID()}, echoAddr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()

	roundTrip(t, conn, "hello-via")
}

// Two-hop: initiator --via mid--> exit --> echo server.
func TestViaMultiHop(t *testing.T) {
	echoAddr, stop := echoServer(t)
	defer stop()

	initiator := mkNode(t)
	mid := mkNode(t)
	exit := mkNode(t)
	RegisterForwardHandler(mid)
	RegisterForwardHandler(exit)
	connect(t, initiator, mid)
	connect(t, mid, exit)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := Dial(ctx, initiator, []peer.ID{mid.ID(), exit.ID()}, echoAddr)
	if err != nil {
		t.Fatalf("Dial (multi-hop): %v", err)
	}
	defer conn.Close()

	roundTrip(t, conn, "hello-multi-hop")
}

// Exit dial failure must surface as a Dial error (status byte != OK).
func TestViaExitDialFailure(t *testing.T) {
	initiator := mkNode(t)
	exit := mkNode(t)
	RegisterForwardHandler(exit)
	connect(t, initiator, exit)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// 127.0.0.1:1 is (almost certainly) closed → exit dial fails.
	if _, err := Dial(ctx, initiator, []peer.ID{exit.ID()}, "127.0.0.1:1"); err == nil {
		t.Fatal("expected dial failure to propagate")
	}
}

func roundTrip(t *testing.T, conn net.Conn, msg string) {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte(msg)); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(got) != msg {
		t.Fatalf("echo = %q want %q", got, msg)
	}
}
