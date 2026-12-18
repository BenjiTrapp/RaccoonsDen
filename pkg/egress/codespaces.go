package egress

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// CodespacesProvider repurposes ephemeral GitHub Codespaces as rotating egress
// hops. Unlike the cloud providers it deploys NO target-side HTTP proxy: it creates
// a codespace per requested geo via the GitHub REST control plane, then opens a
// LOCAL SOCKS5 listener tunnelled into the codespace over SSH (the gh CLI, which
// provisions the codespace SSH key). The endpoint's URL is that local
// socks5://127.0.0.1:PORT address; the rotating proxy dials real targets through
// it, so the target sees GitHub's Codespaces egress IP.
//
// It is provider-agnostic control-plane REST (verified by offline unit tests) plus
// a subprocess SSH tunnel (not exercised in CI — see RestGaps).
type CodespacesProvider struct {
	token   string
	owner   string
	repo    string
	machine string

	apiBase  string
	client   *http.Client
	poll     time.Duration
	maxPolls int

	// startTunnel opens a local SOCKS5 tunnel to the named codespace and returns
	// the local listen addr ("127.0.0.1:PORT") plus a stop func. Defaults to a gh
	// codespace ssh -D subprocess; injectable so tests need no gh/ssh.
	startTunnel func(ctx context.Context, name string) (addr string, stop func() error, err error)
}

// CodespacesOptions configure a CodespacesProvider. The token arrives via env,
// never argv (see controller/egress.go).
type CodespacesOptions struct {
	Token   string // GitHub PAT with 'codespace' scope
	Repo    string // "owner/name" the codespaces are created from
	Machine string // machine type (default "basicLinux32gb")
}

// NewCodespacesProvider builds a Codespaces egress provider.
func NewCodespacesProvider(opts CodespacesOptions) (*CodespacesProvider, error) {
	if opts.Token == "" {
		return nil, fmt.Errorf("codespaces: GitHub token required")
	}
	owner, repo, ok := splitRepo(opts.Repo)
	if !ok {
		return nil, fmt.Errorf("codespaces: --repo owner/name required")
	}
	machine := opts.Machine
	if machine == "" {
		machine = "basicLinux32gb"
	}
	c := &CodespacesProvider{
		token:    opts.Token,
		owner:    owner,
		repo:     repo,
		machine:  machine,
		apiBase:  "https://api.github.com",
		client:   httpClient,
		poll:     3 * time.Second,
		maxPolls: 100,
	}
	c.startTunnel = func(ctx context.Context, name string) (string, func() error, error) {
		return ghSocksTunnel(ctx, name, c.token)
	}
	return c, nil
}

// Name implements Provider.
func (c *CodespacesProvider) Name() string { return "codespaces" }

// Regions lists the GitHub Codespaces geos usable as egress locations. GitHub does
// not expose a per-account list, so this is the documented static set.
func (c *CodespacesProvider) Regions(ctx context.Context) ([]string, error) {
	return []string{"UsEast", "UsWest", "EuropeWest", "SoutheastAsia", "AustraliaCentral"}, nil
}

// Deploy creates one codespace per requested geo and opens a local SOCKS5 tunnel to
// each. Partial success is possible (see Provider docs).
func (c *CodespacesProvider) Deploy(ctx context.Context, opts DeployOpts) ([]Endpoint, error) {
	geos := opts.Regions
	if len(geos) == 0 {
		geos = []string{"EuropeWest"}
	}
	rid, err := c.repoID(ctx)
	if err != nil {
		return nil, err
	}
	var (
		eps  []Endpoint
		errs []string
	)
	for _, geo := range geos {
		ep, err := c.deployOne(ctx, rid, geo)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", geo, err))
			continue
		}
		eps = append(eps, ep)
	}
	if len(errs) > 0 {
		return eps, fmt.Errorf("codespaces deploy: %s", strings.Join(errs, "; "))
	}
	return eps, nil
}

func (c *CodespacesProvider) deployOne(ctx context.Context, repoID int64, geo string) (Endpoint, error) {
	body, code, err := c.do(ctx, "POST", c.apiBase+"/user/codespaces", map[string]any{
		"repository_id": repoID,
		"geo":           geo,
		"machine":       c.machine,
	})
	if err != nil {
		return Endpoint{}, err
	}
	if code != 201 && code != 202 {
		return Endpoint{}, apiError("codespaces create", code, body)
	}
	var cs struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(body, &cs); err != nil || cs.Name == "" {
		return Endpoint{}, fmt.Errorf("codespaces create: no name in response")
	}
	if err := c.waitAvailable(ctx, cs.Name); err != nil {
		return Endpoint{}, err
	}
	addr, stop, err := c.startTunnel(ctx, cs.Name)
	if err != nil {
		return Endpoint{}, fmt.Errorf("socks tunnel: %w", err)
	}
	registerTunnel(cs.Name, stop)
	return Endpoint{
		ID:       cs.Name,
		Provider: "codespaces",
		Region:   geo,
		URL:      "socks5://" + addr,
		Backend:  BackendSOCKS5,
		Created:  time.Now().UTC(),
	}, nil
}

// waitAvailable polls the codespace until it reaches the Available state.
func (c *CodespacesProvider) waitAvailable(ctx context.Context, name string) error {
	getURL := c.apiBase + "/user/codespaces/" + name
	for i := 0; i < c.maxPolls; i++ {
		body, code, err := c.do(ctx, "GET", getURL, nil)
		if err != nil {
			return err
		}
		if code != 200 {
			return apiError("codespaces poll", code, body)
		}
		var cs struct {
			State string `json:"state"`
		}
		_ = json.Unmarshal(body, &cs)
		switch cs.State {
		case "Available":
			return nil
		case "Failed", "Deleted":
			return fmt.Errorf("codespace %s entered state %q", name, cs.State)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(c.poll):
		}
	}
	return fmt.Errorf("codespace %s not Available after %d polls", name, c.maxPolls)
}

// Destroy kills any local tunnel and deletes the codespace. Idempotent (404 is ok).
func (c *CodespacesProvider) Destroy(ctx context.Context, ids []string) error {
	var errs []string
	for _, name := range ids {
		stopTunnel(name)
		body, code, err := c.do(ctx, "DELETE", c.apiBase+"/user/codespaces/"+name, nil)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", name, err))
			continue
		}
		if code != 202 && code != 200 && code != 404 {
			errs = append(errs, fmt.Sprintf("%s: %s", name, snippet(body)))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("codespaces destroy: %s", strings.Join(errs, "; "))
	}
	return nil
}

// List queries the account's codespaces (best-effort; the ledger holds the live
// socks5:// address — List cannot, so its endpoints carry an empty URL).
func (c *CodespacesProvider) List(ctx context.Context) ([]Endpoint, error) {
	body, code, err := c.do(ctx, "GET", c.apiBase+"/user/codespaces", nil)
	if err != nil {
		return nil, err
	}
	if code != 200 {
		return nil, apiError("codespaces list", code, body)
	}
	var resp struct {
		Codespaces []struct {
			Name     string `json:"name"`
			Location string `json:"location"`
		} `json:"codespaces"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, err
	}
	var eps []Endpoint
	for _, cs := range resp.Codespaces {
		eps = append(eps, Endpoint{ID: cs.Name, Provider: "codespaces", Region: cs.Location, Backend: BackendSOCKS5})
	}
	return eps, nil
}

// do issues a GitHub REST call with the PAT bearer + GitHub API headers.
func (c *CodespacesProvider) do(ctx context.Context, method, url string, body any) ([]byte, int, error) {
	req, err := jsonRequest(ctx, method, url, c.token, body)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	return doHTTP(ctx, c.client, req)
}

func (c *CodespacesProvider) repoID(ctx context.Context) (int64, error) {
	body, code, err := c.do(ctx, "GET", fmt.Sprintf("%s/repos/%s/%s", c.apiBase, c.owner, c.repo), nil)
	if err != nil {
		return 0, err
	}
	if code != 200 {
		return 0, apiError("codespaces repo lookup", code, body)
	}
	var r struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(body, &r); err != nil {
		return 0, err
	}
	if r.ID == 0 {
		return 0, fmt.Errorf("codespaces: repo %s/%s has no id", c.owner, c.repo)
	}
	return r.ID, nil
}

// ── local SOCKS5 tunnels ─────────────────────────────────────────────────────

// codespaceTunnels tracks the stop func of every live local SOCKS5 tunnel by
// codespace name so Destroy can tear them down within the operator session. It is
// process-scoped: a controller restart drops the map (and the child ssh procs die
// with it) — the ledger still tracks the codespace for `egress destroy`.
var codespaceTunnels = struct {
	mu sync.Mutex
	m  map[string]func() error
}{m: map[string]func() error{}}

func registerTunnel(name string, stop func() error) {
	codespaceTunnels.mu.Lock()
	defer codespaceTunnels.mu.Unlock()
	if old := codespaceTunnels.m[name]; old != nil {
		_ = old()
	}
	codespaceTunnels.m[name] = stop
}

func stopTunnel(name string) {
	codespaceTunnels.mu.Lock()
	stop := codespaceTunnels.m[name]
	delete(codespaceTunnels.m, name)
	codespaceTunnels.mu.Unlock()
	if stop != nil {
		_ = stop()
	}
}

// ghSocksTunnel opens a local SOCKS5 proxy tunnelled into the codespace over SSH,
// using the gh CLI (which provisions the codespace SSH key/config). The GitHub
// token is passed via the child env (GH_TOKEN), never argv. It returns the local
// listen address and a stop func that kills the tunnel.
func ghSocksTunnel(ctx context.Context, name, token string) (string, func() error, error) {
	port, err := freeLocalPort()
	if err != nil {
		return "", nil, err
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	// -N: no remote command; -D: dynamic SOCKS5 forward; fail fast if the bind fails.
	cmd := exec.Command("gh", "codespace", "ssh", "--codespace", name, "--",
		"-N", "-D", addr,
		"-o", "ExitOnForwardFailure=yes",
		"-o", "StrictHostKeyChecking=no")
	cmd.Env = tunnelEnv(token)
	if err := cmd.Start(); err != nil {
		return "", nil, fmt.Errorf("start gh codespace ssh: %w", err)
	}
	if err := waitForListen(addr, 60*time.Second); err != nil {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		return "", nil, err
	}
	stop := func() error {
		if cmd.Process != nil {
			return cmd.Process.Kill()
		}
		return nil
	}
	return addr, stop, nil
}

func tunnelEnv(token string) []string {
	env := os.Environ()
	if token != "" {
		env = append(env, "GH_TOKEN="+token)
	}
	return env
}

// freeLocalPort grabs an ephemeral loopback port. A tiny race exists between close
// and re-bind by ssh; acceptable for an operator-local tunnel.
func freeLocalPort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

// waitForListen blocks until addr accepts a TCP connection or the timeout elapses.
func waitForListen(addr string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err == nil {
			_ = conn.Close()
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return fmt.Errorf("socks5 tunnel %s did not come up in time", addr)
}

func splitRepo(s string) (owner, repo string, ok bool) {
	s = strings.TrimSpace(s)
	i := strings.IndexByte(s, '/')
	if i <= 0 || i == len(s)-1 {
		return "", "", false
	}
	return s[:i], s[i+1:], true
}

var _ Provider = (*CodespacesProvider)(nil)
