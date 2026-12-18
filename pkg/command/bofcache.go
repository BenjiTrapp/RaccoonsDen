//go:build !nocap_bof

package command

import (
	"context"
	"encoding/base64"
	"fmt"
	"strings"

	"internal/sync-mesh/pkg/bof"
)

// bofCache is the process-wide in-memory BOF cache (Module S.1). It is shared by
// the bof-preload/bof-run/bof-list/bof-flush commands so a BOF transferred once
// can be executed repeatedly without re-transfer. The session key lives only in
// memory and is scrubbed on flush.
var bofCache = bof.NewCache()

// BofPreloadCommand caches a BOF without executing it.
type BofPreloadCommand struct{}

func NewBofPreloadCommand() *BofPreloadCommand { return &BofPreloadCommand{} }

func (c *BofPreloadCommand) Name() string { return "bof-preload" }
func (c *BofPreloadCommand) Description() string {
	return "Cache a BOF in memory without executing it (returns cache id)"
}

func (c *BofPreloadCommand) Execute(ctx context.Context, rawArgs string) (string, error) {
	parts := strings.Fields(rawArgs)
	if len(parts) < 1 {
		return "", fmt.Errorf("usage: bof-preload <base64_coff>")
	}
	data, err := base64.StdEncoding.DecodeString(parts[0])
	if err != nil {
		return "", fmt.Errorf("decode COFF data: %w", err)
	}
	// Module S.6: verify + strip the operator signature at preload time so the
	// cached payload is the bare object and its verified status is recorded for
	// bof-run to enforce. Deferred execution (P.9.3) still gets a signature check
	// up front, not at run time.
	payload, signed, err := openBOF(data)
	if err != nil {
		return "", err
	}
	id, err := bofCache.StoreVerified(payload, signed)
	if err != nil {
		return "", err
	}
	sig := "unsigned"
	if signed {
		sig = "signed"
	}
	return fmt.Sprintf("cached %d bytes as %s (%s)", len(payload), id, sig), nil
}

// BofRunCommand executes a previously cached BOF by id — no transfer needed.
type BofRunCommand struct{}

func NewBofRunCommand() *BofRunCommand { return &BofRunCommand{} }

func (c *BofRunCommand) Name() string { return "bof-run" }
func (c *BofRunCommand) Description() string {
	return "Execute a cached BOF by id (no re-transfer): bof-run <id> [entry] [base64_args]"
}

func (c *BofRunCommand) Execute(ctx context.Context, rawArgs string) (string, error) {
	parts := strings.Fields(rawArgs)
	if len(parts) < 1 {
		return "", fmt.Errorf("usage: bof-run <cache-id> [entry_func] [base64_args]")
	}
	data, ok := bofCache.Fetch(parts[0])
	if !ok {
		return "", fmt.Errorf("no cached BOF with id %s (preload it first)", parts[0])
	}
	// Module S.6: under strict enforcement, refuse to run a cache entry that was
	// not preloaded from a verified signed envelope.
	if requireSignedBOFs.Load() && !bofCache.IsVerified(parts[0]) {
		return "", fmt.Errorf("cached BOF %s is unsigned: rascal enforces --require-signed-bofs", parts[0])
	}

	// BOF-PE: a cached full PE image runs through the reflective loader. The
	// signature policy above already applied, identical to a COFF BOF. Here the
	// [entry] token is argv[0] and [base64_args] is a base64 command line.
	if isBOFPE(data) {
		nameTok, argsTok := "", ""
		if len(parts) >= 2 {
			nameTok = parts[1]
		}
		if len(parts) >= 3 {
			argsTok = parts[2]
		}
		return runBOFPE(ctx, data, nameTok, argsTok)
	}

	entryPoint := "go"
	if len(parts) >= 2 {
		entryPoint = parts[1]
	}
	var args []byte
	if len(parts) >= 3 {
		var err error
		args, err = base64.StdEncoding.DecodeString(parts[2])
		if err != nil {
			return "", fmt.Errorf("decode BOF args: %w", err)
		}
	}

	result := bof.Run(data, entryPoint, args)
	if result.Err != nil {
		return "", result.Err
	}
	if result.Output == "" {
		return "[BOF executed successfully, no output]", nil
	}
	return result.Output, nil
}

// BofListCommand lists cached BOFs.
type BofListCommand struct{}

func NewBofListCommand() *BofListCommand { return &BofListCommand{} }

func (c *BofListCommand) Name() string        { return "bof-list" }
func (c *BofListCommand) Description() string { return "List cached BOFs (id + size)" }

func (c *BofListCommand) Execute(ctx context.Context, rawArgs string) (string, error) {
	entries := bofCache.List()
	if len(entries) == 0 {
		return "[BOF cache empty]", nil
	}
	var b strings.Builder
	for _, e := range entries {
		sig := "unsigned"
		if e.Verified {
			sig = "signed"
		}
		fmt.Fprintf(&b, "%s  %d bytes  %s\n", e.ID, e.Size, sig)
	}
	return strings.TrimRight(b.String(), "\n"), nil
}

// BofFlushCommand scrubs and empties the cache.
type BofFlushCommand struct{}

func NewBofFlushCommand() *BofFlushCommand { return &BofFlushCommand{} }

func (c *BofFlushCommand) Name() string        { return "bof-flush" }
func (c *BofFlushCommand) Description() string { return "Scrub and empty the in-memory BOF cache" }

func (c *BofFlushCommand) Execute(ctx context.Context, rawArgs string) (string, error) {
	n := len(bofCache.List())
	bofCache.Scrub()
	// Scrub also zeroes the session key; replace the cache so later preloads
	// re-key with fresh randomness.
	bofCache = bof.NewCache()
	return fmt.Sprintf("scrubbed %d cached BOF(s)", n), nil
}
