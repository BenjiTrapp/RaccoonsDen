// Package smbserve is a MINIMAL, READ-ONLY SMB2 file server. It exports a single
// local directory tree (intended: a macOS .app bundle) so a client can mount the
// share and copy/launch its contents — the delivery half of the mac-10
// app-bundle/SMB Gatekeeper technique. Files copied from a mounted SMB share do
// not receive the com.apple.quarantine xattr the way browser downloads do, so an
// unsigned .app fetched this way can side-step the first-launch Gatekeeper
// assessment on a default-configured Mac (see pkg/appbundle for the honest
// quarantine/Gatekeeper caveats).
//
// VERIFIABLE CORE (pure-Go, unit-tested end-to-end against an in-process client
// in server_test.go):
//   - SMB2 Direct-TCP (NetBIOS) framing and the 2.0.2 request/response headers.
//   - The command set a read-only mount exercises: NEGOTIATE, SESSION_SETUP
//     (2-round NTLM, granted as GUEST), TREE_CONNECT, CREATE, QUERY_DIRECTORY
//     (FileIdBothDirectoryInformation), QUERY_INFO (FileStandard/FileBasic),
//     READ, CLOSE, TREE_DISCONNECT, LOGOFF.
//   - Rooted path resolution that refuses to escape the exported directory.
//
// DOCUMENTED REST-GAPS (honesty contract — NOT built, NOT claimed as verified):
//   - REAL macOS/Windows client interop is NOT execute-verified. There is no way
//     to mount this from a Finder/smbfs client on the dev host, so end-to-end
//     "mount + Finder copy + double-click launch" remains an authorized-lab task.
//     The tests prove the wire encoding against our OWN client, nothing more.
//   - SMB 2.0.2 ONLY, with a minimal NEGOTIATE and no negotiate contexts. Clients
//     that require SMB 3.x, encryption, pre-auth integrity, or that ENFORCE
//     signing will not complete against this server (macOS smbfs can be strict).
//   - GUEST auth only: the NTLM Type-3 is accepted WITHOUT verification and
//     mapped to a guest session. No real authentication, no SMB signing, no SMB3
//     encryption. A target that disallows guest access rejects the mount.
//   - READ-ONLY: no WRITE / SET_INFO / IOCTL / oplocks / leases / change-notify /
//     durable handles. Directory enumeration is single-shot per handle.
//   - Compound (chained) requests and async responses are not handled; one
//     request → one response per message.
//
// Authorized-lab use only (Gatekeeper-evasion delivery). Pairs with the Sigma
// rule detection/sigma/macos_smb_app_bundle_execution.yml.
package smbserve

import (
	"fmt"
	"net"
	"os"
	"sync"
	"sync/atomic"
)

// Server is a read-only SMB2 file server exporting a single directory tree.
type Server struct {
	root string
	log  func(format string, args ...any)

	sessionCounter uint64

	mu  sync.Mutex
	ln  net.Listener
	off bool
}

// NewServer validates that root is an existing directory and returns a server
// ready to Serve. A nil log is replaced with a no-op.
func NewServer(root string, log func(format string, args ...any)) (*Server, error) {
	if log == nil {
		log = func(string, ...any) {}
	}
	info, err := os.Stat(root)
	if err != nil {
		return nil, fmt.Errorf("smbserve: export root: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("smbserve: export root %q is not a directory", root)
	}
	return &Server{root: root, log: log}, nil
}

// Serve accepts client connections on ln until Close is called.
func (s *Server) Serve(ln net.Listener) error {
	s.mu.Lock()
	s.ln = ln
	s.mu.Unlock()
	for {
		nc, err := ln.Accept()
		if err != nil {
			s.mu.Lock()
			off := s.off
			s.mu.Unlock()
			if off {
				return nil
			}
			return err
		}
		go s.handle(nc)
	}
}

// Close stops accepting and shuts the listener.
func (s *Server) Close() error {
	s.mu.Lock()
	s.off = true
	ln := s.ln
	s.mu.Unlock()
	if ln != nil {
		return ln.Close()
	}
	return nil
}

// Addr returns the listener address once Serve is running, or nil.
func (s *Server) Addr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln == nil {
		return nil
	}
	return s.ln.Addr()
}

func (s *Server) nextSessionID() uint64 {
	return atomic.AddUint64(&s.sessionCounter, 1)
}

// conn is the per-connection state: one SMB2 session and one exported tree with
// its own open-handle table.
type conn struct {
	s         *Server
	tree      *tree
	sessionID uint64
	treeID    uint32
	treeOK    bool
	authed    bool
}

func (s *Server) handle(nc net.Conn) {
	defer nc.Close()
	t, err := newTree(s.root)
	if err != nil {
		s.log("smbserve: tree init: %v", err)
		return
	}
	c := &conn{s: s, tree: t}
	remote := nc.RemoteAddr()

	for {
		msg, err := readNetBIOS(nc)
		if err != nil {
			return // client closed / malformed framing
		}
		req, err := parseSMB2Header(msg)
		if err != nil {
			return
		}
		if req.sessionID != 0 {
			c.sessionID = req.sessionID
		}

		resp := c.dispatch(msg, req)
		if resp == nil {
			continue
		}
		if err := writeNetBIOS(nc, resp); err != nil {
			return
		}
		_ = remote
	}
}

// dispatch routes one parsed request to its handler and returns the framed
// response (or nil to send nothing).
func (c *conn) dispatch(msg []byte, req *smb2Request) []byte {
	switch req.cmd {
	case smb2CmdNegotiate:
		return c.handleNegotiate(req)
	case smb2CmdSessionSetup:
		return c.handleSessionSetup(msg, req)
	case smb2CmdLogoff:
		return c.handleLogoff(req)
	case smb2CmdTreeConnect:
		return c.handleTreeConnect(req)
	case smb2CmdTreeDisconnect:
		return c.handleTreeDisconnect(req)
	case smb2CmdCreate:
		return c.handleCreate(msg, req)
	case smb2CmdClose:
		return c.handleClose(req)
	case smb2CmdRead:
		return c.handleRead(req)
	case smb2CmdQueryDirectory:
		return c.handleQueryDirectory(msg, req)
	case smb2CmdQueryInfo:
		return c.handleQueryInfo(req)
	default:
		return buildErrorResponse(req.cmd, req.msgID, req.treeID, c.sessionID, statusNotSupported)
	}
}
