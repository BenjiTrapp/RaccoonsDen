package armory

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"
)

// Server is the Private Armory Server (blueprint Module P.9.1): a minimal HTTP
// server that serves a PrivateRepo's index and artifacts. It is meant to bind
// to loopback on the controller host (default 127.0.0.1:9090) and is NOT an
// internet-facing endpoint — there is no auth beyond the loopback bind.
//
// Routes:
//
//	GET /api/v1/index                         → JSON []Entry
//	GET /api/v1/health                        → {"status":"ok","bofs":N}
//	GET /api/v1/bof/<name>?os=&arch=          → raw artifact (octet-stream)
//	GET /api/v1/sig/<name>?os=&arch=          → detached Ed25519 signature
//
// os/arch default to the server host's runtime when omitted.
type Server struct {
	repo *PrivateRepo
	addr string
	srv  *http.Server
	ln   net.Listener
}

// NewServer builds a Private Armory Server for repo. addr defaults to
// 127.0.0.1:9090 when empty.
func NewServer(repo *PrivateRepo, addr string) *Server {
	if addr == "" {
		addr = "127.0.0.1:9090"
	}
	return &Server{repo: repo, addr: addr}
}

// Handler returns the HTTP handler (exposed for testing without a live socket).
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/index", s.handleIndex)
	mux.HandleFunc("/api/v1/health", s.handleHealth)
	mux.HandleFunc("/api/v1/bof/", s.handleBOF)
	mux.HandleFunc("/api/v1/sig/", s.handleSig)
	return mux
}

// Start binds the listener and serves in the background. Returns the actual
// listen address (useful when the port is 0).
func (s *Server) Start() (string, error) {
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return "", fmt.Errorf("listen %s: %w", s.addr, err)
	}
	s.ln = ln
	s.srv = &http.Server{
		Handler:      s.Handler(),
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 60 * time.Second,
		IdleTimeout:  120 * time.Second,
	}
	go func() { _ = s.srv.Serve(ln) }()
	return ln.Addr().String(), nil
}

// Stop gracefully shuts the server down.
func (s *Server) Stop() {
	if s.srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = s.srv.Shutdown(ctx)
	}
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	entries, err := s.repo.List()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(entries)
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprintf(w, `{"status":"ok","bofs":%d}`, s.repo.Count())
}

func (s *Server) handleBOF(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/api/v1/bof/")
	if name == "" {
		http.Error(w, "missing BOF name", http.StatusBadRequest)
		return
	}
	targetOS, arch := reqPlatform(r)
	data, err := s.repo.ReadArtifact(name, targetOS, arch)
	if err != nil {
		// Fall back to the best-matching variant if no exact platform match.
		if e, ok := s.repo.Get(name, targetOS, arch); ok {
			data, err = s.repo.ReadArtifact(e.Name, e.OS, e.Arch)
		}
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Content-SHA256", ComputeSHA256(data))
	_, _ = w.Write(data)
}

func (s *Server) handleSig(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/api/v1/sig/")
	if name == "" {
		http.Error(w, "missing BOF name", http.StatusBadRequest)
		return
	}
	targetOS, arch := reqPlatform(r)
	sig, ok := s.repo.ReadSignature(name, targetOS, arch)
	if !ok {
		if e, found := s.repo.Get(name, targetOS, arch); found {
			sig, ok = s.repo.ReadSignature(e.Name, e.OS, e.Arch)
		}
	}
	if !ok {
		http.Error(w, "no signature for BOF", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write(sig)
}

// reqPlatform reads os/arch from the query, defaulting to the server runtime.
func reqPlatform(r *http.Request) (OS, Arch) {
	targetOS := RuntimeOS()
	arch := RuntimeArch()
	if v := r.URL.Query().Get("os"); v != "" {
		targetOS = OS(v)
	}
	if v := r.URL.Query().Get("arch"); v != "" {
		arch = mapSliverArch(v)
	}
	return targetOS, arch
}
