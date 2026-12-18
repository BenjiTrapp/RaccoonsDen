package command

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strings"
	"sync"
)

// Runtime beacon HTTP-identity hot-swap (mesh-push counterpart of the
// launch-time -user-agent / -tls-hello / profile network.* fields and the
// SIGHUP profile hot-reload).
//
// `reident` re-skins a running rascal's malleable-C2 HTTP identity — the
// User-Agent, the uTLS ClientHello family (JA3/JA4), and the extra request
// headers — WITHOUT a restart and WITHOUT a local profile file (so it reaches a
// no-SIGHUP agent, e.g. Windows). It is the identity counterpart of `retime`
// (which reshapes only the cadence) and rides the same ordinary signed command
// path: operator Ed25519 command-auth already gates it, so a peer only re-skins
// on an authenticated operator's say-so — no new wire type is introduced.
//
// pkg/command must not import pkg/polling (the rascal is what wires the two
// together), so the plumbing goes through the reidentHook the rascal registers
// at startup. When no polling beacon exists (launched without -poll-url / a
// profile poll_url) the hook is nil and the command reports that honestly.

// IdentityUpdate is a partial HTTP-identity change. A nil scalar means "leave
// this knob unchanged"; Headers carries per-key edits (empty value = delete the
// header), and ClearHeaders replaces the whole header set with Headers instead
// of merging onto the live one. The rascal-side hook merges it onto the live
// identity before applying.
type IdentityUpdate struct {
	UserAgent    *string
	TLSHello     *string
	Headers      map[string]string
	ClearHeaders bool
}

// Empty reports whether the update carries no change (a bare `reident` = report
// the current identity).
func (u IdentityUpdate) Empty() bool {
	return u.UserAgent == nil && u.TLSHello == nil && len(u.Headers) == 0 && !u.ClearHeaders
}

var (
	reidentMu   sync.RWMutex
	reidentHook func(IdentityUpdate) (string, error)
)

// SetReidentHook registers the rascal's polling-client re-skin bridge. The hook
// merges the update onto the live identity, applies it (User-Agent + headers
// always, the uTLS transport only on a tls_hello change), and returns a
// human-readable summary of the NEW effective identity (or an error). Passing
// nil (no polling beacon) leaves `reident` reporting that it is unavailable.
func SetReidentHook(fn func(IdentityUpdate) (string, error)) {
	reidentMu.Lock()
	reidentHook = fn
	reidentMu.Unlock()
}

// knownTLSHellos mirrors transport.ClientHelloByName's accepted tokens without
// importing pkg/transport (kept lean, like retime's non-import of pkg/polling).
// Empty is the valid Chrome default; anything else here maps to a uTLS hello.
var knownTLSHellos = map[string]bool{
	"": true, "chrome": true, "chromium": true, "firefox": true,
	"safari": true, "edge": true, "ios": true, "randomized": true, "random": true,
}

// ReidentCommand is the peer command surface for runtime HTTP-identity hot-swap.
type ReidentCommand struct{}

func NewReidentCommand() *ReidentCommand { return &ReidentCommand{} }

func (c *ReidentCommand) Name() string { return "reident" }
func (c *ReidentCommand) Description() string {
	return "Hot-swap the live HTTPS-beacon HTTP identity (User-Agent, uTLS hello, headers) without a restart"
}

const reidentUsage = "usage: reident [--user-agent \"Mozilla/5.0 …\"] " +
	"[--tls-hello chrome|firefox|safari|edge|ios|randomized] " +
	"[--header \"X-Foo: bar\" ...] [--clear-headers]  " +
	"(bare `reident` reports the current identity; empty --header value deletes that header)"

func (c *ReidentCommand) Execute(ctx context.Context, rawArgs string) (string, error) {
	_ = ctx
	fs := flag.NewFlagSet("reident", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		userAgent = fs.String("user-agent", "", "")
		tlsHello  = fs.String("tls-hello", "", "")
		clearHdr  = fs.Bool("clear-headers", false, "")
		hdrs      headerList
	)
	fs.Var(&hdrs, "header", "")

	// --user-agent / a header value can contain spaces, so split honouring quotes
	// rather than on raw whitespace (retime's args are all token-shaped; ours are
	// not).
	args, err := splitArgs(rawArgs)
	if err != nil {
		return "", err
	}
	if err := fs.Parse(args); err != nil {
		return "", fmt.Errorf("%s", reidentUsage)
	}

	var up IdentityUpdate
	var perr error
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "user-agent":
			up.UserAgent = userAgent
		case "tls-hello":
			tok := strings.ToLower(strings.TrimSpace(*tlsHello))
			if !knownTLSHellos[tok] {
				perr = fmt.Errorf("--tls-hello: want chrome|firefox|safari|edge|ios|randomized, got %q", *tlsHello)
				return
			}
			up.TLSHello = tlsHello
		case "clear-headers":
			up.ClearHeaders = *clearHdr
		}
	})
	if perr != nil {
		return "", perr
	}
	if len(hdrs) > 0 {
		up.Headers = make(map[string]string, len(hdrs))
		for _, h := range hdrs {
			k, v, err := parseHeader(h)
			if err != nil {
				return "", err
			}
			up.Headers[k] = v
		}
	}

	reidentMu.RLock()
	hook := reidentHook
	reidentMu.RUnlock()
	if hook == nil {
		return "", fmt.Errorf("reident unavailable: this rascal has no HTTPS-polling beacon (launch with -poll-url or a profile poll_url)")
	}
	return hook(up)
}

// headerList collects repeated --header flags.
type headerList []string

func (h *headerList) String() string { return strings.Join(*h, ", ") }
func (h *headerList) Set(v string) error {
	*h = append(*h, v)
	return nil
}

// parseHeader splits "Name: value" (or "Name=value") into a canonical key and
// value. An empty value is legal — the hook treats it as a delete.
func parseHeader(s string) (name, value string, err error) {
	sep := strings.IndexAny(s, ":=")
	if sep < 0 {
		return "", "", fmt.Errorf("--header %q: want \"Name: value\" (empty value deletes)", s)
	}
	name = strings.TrimSpace(s[:sep])
	value = strings.TrimSpace(s[sep+1:])
	if name == "" {
		return "", "", fmt.Errorf("--header %q: empty header name", s)
	}
	return name, value, nil
}

// splitArgs tokenizes a raw arg string honouring single/double quotes so a
// User-Agent or header value with spaces survives as one token. Unclosed quotes
// are an error rather than a silent truncation.
func splitArgs(raw string) ([]string, error) {
	var out []string
	var cur strings.Builder
	inTok := false
	quote := byte(0)
	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		switch {
		case quote != 0:
			if ch == quote {
				quote = 0
			} else {
				cur.WriteByte(ch)
			}
		case ch == '\'' || ch == '"':
			quote = ch
			inTok = true
		case ch == ' ' || ch == '\t' || ch == '\n':
			if inTok {
				out = append(out, cur.String())
				cur.Reset()
				inTok = false
			}
		default:
			cur.WriteByte(ch)
			inTok = true
		}
	}
	if quote != 0 {
		return nil, fmt.Errorf("unclosed %c quote in arguments", quote)
	}
	if inTok {
		out = append(out, cur.String())
	}
	return out, nil
}
