package relayscan

import (
	"errors"
	"net"
	"time"
)

// ErrNotImplemented marks a coercion prober whose confirmation path is a
// documented rest-gap (needs a DCE/RPC-over-SMB named-pipe client).
var ErrNotImplemented = errors.New("relayscan: coercion prober not implemented (rest-gap)")

// CoercionVector names an authentication-coercion technique that can drive a
// victim to authenticate at a relay's capture front-end.
type CoercionVector string

const (
	VecMSRPRN  CoercionVector = "MS-RPRN"  // PrinterBug (\pipe\spoolss)
	VecMSEFSR  CoercionVector = "MS-EFSR"  // PetitPotam (\pipe\lsarpc / \pipe\efsrpc)
	VecMSDFSNM CoercionVector = "MS-DFSNM" // DFSCoerce (\pipe\netdfs)
	VecWebDAV  CoercionVector = "WebDAV"   // WebClient service (cross-protocol → HTTP)
	VecSMB     CoercionVector = "SMB"      // SMB reachable (prerequisite for the above)
)

// CoercionSignal is one prober's finding for a host.
type CoercionSignal struct {
	Vector    CoercionVector
	Present   bool
	Confirmed bool   // true only for real interface-level confirmation
	Note      string // honest qualifier (e.g. "prerequisite, not confirmed")
}

// CoercionProber probes a single host for one coercion vector.
type CoercionProber interface {
	Vector() CoercionVector
	Probe(host string, timeout time.Duration) (CoercionSignal, error)
}

// DefaultProbers is the registry the scanner runs. Only smbReachable performs a
// real, verifiable check today; the RPC-interface probers are documented stubs.
func DefaultProbers() []CoercionProber {
	return []CoercionProber{
		smbReachableProber{},
		rpcStubProber{vector: VecMSRPRN, pipe: `\pipe\spoolss`, uuid: "12345678-1234-abcd-ef00-0123456789ab"},
		rpcStubProber{vector: VecMSEFSR, pipe: `\pipe\efsrpc`, uuid: "c681d488-d850-11d0-8c52-00c04fd90f7e"},
		rpcStubProber{vector: VecMSDFSNM, pipe: `\pipe\netdfs`, uuid: "4fc742e0-4a10-11cf-8273-00aa004ae673"},
	}
}

// smbReachableProber reports whether TCP/445 is open — the shared prerequisite
// for the SMB-borne coercion vectors. This is a candidacy signal, not a
// confirmation that any specific RPC interface is exposed.
type smbReachableProber struct{}

func (smbReachableProber) Vector() CoercionVector { return VecSMB }

func (smbReachableProber) Probe(host string, timeout time.Duration) (CoercionSignal, error) {
	addr := host
	if _, _, err := net.SplitHostPort(host); err != nil {
		addr = net.JoinHostPort(host, "445")
	}
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return CoercionSignal{Vector: VecSMB, Present: false}, nil
	}
	conn.Close()
	return CoercionSignal{
		Vector:  VecSMB,
		Present: true,
		Note:    "SMB reachable — PrinterBug/PetitPotam/DFSCoerce are candidates; interface confirmation is a rest-gap",
	}, nil
}

// rpcStubProber is a placeholder for interface-level coercion confirmation. A
// real implementation would establish an SMB session, tree-connect to IPC$,
// open the named pipe, and issue a DCE/RPC bind to the interface UUID; a
// successful bind confirms the coercion surface. That client is not built —
// this returns ErrNotImplemented so the scanner records the gap honestly rather
// than silently claiming coverage.
type rpcStubProber struct {
	vector CoercionVector
	pipe   string
	uuid   string
}

func (p rpcStubProber) Vector() CoercionVector { return p.vector }

func (p rpcStubProber) Probe(host string, timeout time.Duration) (CoercionSignal, error) {
	return CoercionSignal{
		Vector:    p.vector,
		Present:   false,
		Confirmed: false,
		Note:      "confirmation requires DCE/RPC bind on " + p.pipe + " (rest-gap)",
	}, ErrNotImplemented
}
