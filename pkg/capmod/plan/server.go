package capmodplan

import (
	"encoding/json"
	"io"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/protocol"

	"internal/sync-mesh/pkg/capmod"
	capmodstream "internal/sync-mesh/pkg/capmod/stream"
	"internal/sync-mesh/pkg/logger"
)

// Server is the OPERATOR side of module delivery: it answers a stream with a
// sealed module blob. It lives here, in the build-host/controller half of the
// package, and not beside StreamSource in pkg/capmod/stream (R4): that package is
// linked into the agent, so serving code placed there would ship in every agent
// whether or not it was called. Here it cannot reach the agent at all — pkg/capmod's
// import guard fails the build if rascal/ ever depends on this package.
//
// That is what makes "a peer cannot pull a module from another peer" a property
// of the binary and not of discipline. A delivery channel that any node could
// also serve is a lingering second control plane.
//
// Limitation: the server does not know WHICH peer is asking. Anyone on the
// private network (same PSK) can request a module the operator holds. The blob
// is sealed under the PSK and signed, so a requester gains what a PSK-holder can
// already read; the server is not an authorisation boundary.
type Server struct {
	h    host.Host
	pid  protocol.ID
	mods map[capmod.ModuleID][]byte
}

// requestLimit caps how much of a stream is read as a request. A request is one
// short JSON object; reading more is only ever a peer feeding the operator.
const requestLimit = 4 << 10

// serveTimeout bounds one exchange, so a client that connects and says nothing
// cannot hold a stream, a goroutine and a deadline-less read open forever.
const serveTimeout = 30 * time.Second

// NewServer registers the delivery handler for ProtocolID(psk) on h and serves
// the given sealed blobs. The map is copied (the slices are shared, not
// copied: they are the operator's sealed blobs and are only read), so changing
// the caller's map afterwards does not change what is served.
//
// Call Close to stop serving. The handler is a registration on h, so it stays
// until removed.
func NewServer(h host.Host, psk string, modules map[capmod.ModuleID][]byte) *Server {
	s := &Server{
		h:    h,
		pid:  protocol.ID(capmodstream.ProtocolID(psk)),
		mods: make(map[capmod.ModuleID][]byte, len(modules)),
	}
	for id, b := range modules {
		s.mods[id] = b
	}
	h.SetStreamHandler(s.pid, s.handle)
	return s
}

// Close removes the handler, so the host stops answering module requests.
func (s *Server) Close() {
	s.h.RemoveStreamHandler(s.pid)
}

// handle serves one request. Every refusal — unreadable request, empty id,
// unknown id, a module too large for the frame cap — is the same thing on the
// wire: the stream is closed with nothing written. Writing a reason would let a
// peer tell "no such module" from "too large" from "I could not parse that", and
// the module error taxonomy is a PSK-correctness oracle (R11), so no text from
// this side ever goes back. The reason is logged here, where only the operator
// reads it.
func (s *Server) handle(st network.Stream) {
	defer st.Close()
	_ = st.SetDeadline(time.Now().Add(serveTimeout))

	var req capmodstream.StreamRequest
	if err := json.NewDecoder(io.LimitReader(st, requestLimit)).Decode(&req); err != nil {
		logger.Warn("capmod: refused a malformed module request: %v", err)
		return
	}
	blob, ok := s.mods[req.ID]
	if req.ID == "" || !ok {
		logger.Warn("capmod: refused a request for unknown module %q", req.ID)
		return
	}
	// Writing the frame cannot partially succeed on size: WriteFrame checks the
	// cap before the first byte, so an oversize module is refused here as
	// silence instead of as a header the client would wait on.
	if len(blob) > capmod.MaxFrame {
		logger.Warn("capmod: module %q is %d bytes, over the %d-byte frame cap; not served", req.ID, len(blob), capmod.MaxFrame)
		return
	}
	if err := capmod.WriteFrame(st, blob); err != nil {
		logger.Warn("capmod: serving module %q failed: %v", req.ID, err)
		_ = st.Reset()
	}
}
