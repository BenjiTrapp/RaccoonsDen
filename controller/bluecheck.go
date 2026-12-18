package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"internal/sync-mesh/pkg/audit"
	"internal/sync-mesh/pkg/bluecheck"
	"internal/sync-mesh/pkg/signing"
)

// ─────────────────────────────────────────────────────────────────────────────
// BlueCheck on-burn auto-repair loop (controller side).
//
// pkg/bluecheck fires a BurnHandler on a clean→burned transition but deliberately
// owns none of the heavy lifting. This file IS that handler: it can rebuild a
// fresh operator-signed rascal variant (kitgen shell-out) and — for the full
// auto-repair loop — morph-push it to exactly the peers observed running the
// burned build.
//
// DESIGN: full auto-repair is OPT-IN and FAIL-CLOSED. The default action
// (notify) never reaches here. Even when configured for rebuild/morph, every
// precondition that is unmet degrades gracefully to "notify + a logged reason":
//
//   - no rebuild spec / unreadable spec / kitgen missing  → skip, burn stays notified
//   - action=morph but MORPH_SIGN_KEY unset               → rebuild only, do NOT push
//   - no peer matched the burned hash (inventory empty)   → build+sign, do NOT push
//
// So the "safe variant" (notify-only, no new OpSec, no unsolicited network
// activity to peers) is always the fallback, and the aggressive path only fires
// when the operator has explicitly provisioned all of its inputs.
// ─────────────────────────────────────────────────────────────────────────────

// EnvMorphKey names the environment variable holding the operator's base64
// Ed25519 PRIVATE signing key, used to sign an auto-rebuilt variant so running
// implants accept it via `morph`. Per the project secrets rule this lives in the
// environment ONLY — never on argv, never logged. Unset ⇒ auto-morph fails closed.
const EnvMorphKey = "MORPH_SIGN_KEY"

// peerBinaryHashes maps a peer ID → the last-observed SHA-256 of its running
// binary (from the `info` command's SelfSHA256 line). It backs findPeersWithHash
// so an on-burn morph can target exactly the peers running a burned build.
var (
	peerHashMu       sync.RWMutex
	peerBinaryHashes = map[string]string{}
)

// rebuildSpec is a controller-side JSON build recipe (pointed at by
// Config.RebuildConfig). It is deliberately decoupled from engagement config,
// which carries no build flags — that engagement-integrated auto-config is a
// documented rest-gap. All fields map onto `kitgen generate` flags.
type rebuildSpec struct {
	OS         string `json:"os"`                    // target GOOS (required)
	Arch       string `json:"arch"`                  // target GOARCH (required)
	PubKey     string `json:"pubkey,omitempty"`      // operator pubkey baked into the variant (--key)
	Mode       string `json:"mode,omitempty"`        // --mode
	OutDir     string `json:"out_dir,omitempty"`     // where to write the variant
	RemotePath string `json:"remote_path,omitempty"` // path to upload to on the peer before morph
	Kitgen     string `json:"kitgen,omitempty"`      // path to the kitgen binary (default: PATH lookup)
	Transport  string `json:"transport,omitempty"`   // --transport (tcp|ws|both|ovl|ovl+tcp|rly|rly+tcp); empty = default
	OvlPeers   string `json:"ovl_peers,omitempty"`   // --ovl-peer (comma-separated URIs)
	OvlListen  string `json:"ovl_listen,omitempty"`  // --ovl-listen URI
	OvlAllow   string `json:"ovl_allow,omitempty"`   // --ovl-allow key fingerprints
	// The five relay settings, carried for the same reason as the three
	// overlay ones: a morph-rebuild that passed --transport rly+tcp and none
	// of these would produce a relay-capable kit running on the RASCAL's flag
	// defaults, so a persistent hub would come back as a burst one and the
	// replacement would differ from the burned build in posture, signal
	// channel and work-hours gate. ExtraArgs could carry them by hand, but an
	// escape hatch is not a default.
	//
	// They are strings (and one bool) threaded to kitgen unparsed: kitgen owns
	// every relay rule — the two enums, the burst-only idle window, the
	// single-quote refusal and the profile lint — so a bad value is refused by
	// the build, not silently baked.
	RlyHost     string   `json:"rly_host,omitempty"`     // --rly-host (SHOULD be empty; kitgen's lint warns)
	RlyLifetime string   `json:"rly_lifetime,omitempty"` // --rly-lifetime (burst|persistent)
	RlyIdle     string   `json:"rly_idle,omitempty"`     // --rly-idle (Go duration; burst only)
	RlySignal   string   `json:"rly_signal,omitempty"`   // --rly-signal (mesh|site|poll|log)
	RlyAnytime  bool     `json:"rly_anytime,omitempty"`  // --rly-anytime (drop the work-hours gate; hub only)
	ExtraArgs   []string `json:"extra_args,omitempty"`   // extra `generate` flags, e.g. ["--mutate"]
}

// recordPeerHash stores a peer's observed binary hash. Non-SHA256 values (e.g.
// from an older rascal without the SelfSHA256 line) are ignored.
func recordPeerHash(peer, hash string) {
	hash = strings.ToLower(strings.TrimSpace(hash))
	if peer == "" || !isSHA256Hex(hash) {
		return
	}
	peerHashMu.Lock()
	peerBinaryHashes[peer] = hash
	peerHashMu.Unlock()
}

// findPeersWithHash returns the sorted peer IDs currently observed running the
// given binary hash.
func findPeersWithHash(hash string) []string {
	hash = strings.ToLower(strings.TrimSpace(hash))
	if !isSHA256Hex(hash) {
		return nil
	}
	peerHashMu.RLock()
	defer peerHashMu.RUnlock()
	var out []string
	for peer, h := range peerBinaryHashes {
		if h == hash {
			out = append(out, peer)
		}
	}
	sort.Strings(out)
	return out
}

// parseSelfSHA256 extracts the value of the `SelfSHA256:` line from an `info`
// command's output (empty if absent — older rascals predate the line).
func parseSelfSHA256(infoOut string) string {
	for _, line := range strings.Split(infoOut, "\n") {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(line), "SelfSHA256:"); ok {
			return strings.ToLower(strings.TrimSpace(rest))
		}
	}
	return ""
}

// refreshBlueCheckInventory sends `info` to every known peer and records each
// peer's SelfSHA256 into the inventory. Returns the number of peers whose hash
// was captured. Best-effort: peers that time out or omit the line are skipped.
func refreshBlueCheckInventory(ctx context.Context) (int, error) {
	mu.RLock()
	peers := append([]string(nil), peerList...)
	mu.RUnlock()
	got := 0
	for _, peer := range peers {
		select {
		case <-ctx.Done():
			return got, ctx.Err()
		default:
		}
		cmdID, err := client.Send("send", peer, "info")
		if err != nil || cmdID == "" {
			continue
		}
		resp, err := client.WaitAsync(cmdID, 15*time.Second)
		if err != nil {
			continue
		}
		if h := parseSelfSHA256(resp); h != "" {
			recordPeerHash(peer, h)
			// And the topology chip's own map, which this is the BULK path to.
			// Without it, a peer the console had already probed keeps the older
			// hash for ever — observedHashes overlays peerSelfHash on top of
			// peerBinaryHashes and has no timestamp to arbitrate — so the one
			// verb that re-observes the whole mesh could not correct a stale
			// mark. The direction matters: this writes the chip's map, never
			// the reverse, because peerBinaryHashes is the auto-morph targeting
			// set and filling it from a page render would enroll peers the
			// operator never consented to target.
			recordPeerSelfHash(peer, h)
			got++
		}
	}
	return got, nil
}

// autoBurnHandler is the bluecheck.BurnHandler registered on the Monitor. It runs
// with no locks held and must return quickly, so it validates cheap preconditions
// synchronously and kicks the actual rebuild/sign/push into its own goroutine.
// The returned note is audit-logged by the Monitor; the goroutine logs its own
// completion/failure separately.
func autoBurnHandler(_ context.Context, ev bluecheck.BurnEvent) (string, error) {
	if ev.Action == bluecheck.OnBurnNotify {
		return "", nil // defensive; fireBurn already filters notify
	}

	specPath := strings.TrimSpace(ev.Config.RebuildConfig)
	if specPath == "" {
		return "auto-repair skipped: no rebuild spec (set `bluecheck rebuild-config <spec.json>`) — burn was notified", nil
	}
	spec, err := loadRebuildSpec(specPath)
	if err != nil {
		return "auto-repair skipped: rebuild spec unusable (" + err.Error() + ") — burn was notified", nil
	}
	kitgenBin, err := resolveKitgen(spec.Kitgen)
	if err != nil {
		return "auto-repair skipped: " + err.Error() + " — burn was notified", nil
	}

	signKey := strings.TrimSpace(os.Getenv(EnvMorphKey))
	note := fmt.Sprintf("auto-repair started: rebuild %s/%s via %s", spec.OS, spec.Arch, filepath.Base(kitgenBin))
	switch {
	case ev.Action == bluecheck.OnBurnMorph && signKey == "":
		note += fmt.Sprintf(" (action=morph but %s unset → will rebuild only, NOT push)", EnvMorphKey)
	case ev.Action == bluecheck.OnBurnMorph:
		note += " + morph-push to matched peers"
	default:
		note += " (rebuild only, no push)"
	}

	// Detach from the Monitor's cycle context (which may be cancelled shortly).
	go runAutoRepair(context.Background(), ev, spec, kitgenBin, signKey)
	return note, nil
}

// runAutoRepair performs the slow rebuild → sign → (morph-push) work and logs
// each outcome to the audit log. It is the only place that fires unsolicited
// commands at peers, and only for OnBurnMorph with all inputs present.
func runAutoRepair(ctx context.Context, ev bluecheck.BurnEvent, spec rebuildSpec, kitgenBin, signKey string) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()

	logf := func(format string, a ...any) {
		if auditLog != nil {
			auditLog.Log(audit.EventBlueCheck, "", "bluecheck", "auto-repair: "+fmt.Sprintf(format, a...))
		}
	}

	variantPath, newHash, err := rebuildVariant(ctx, spec, kitgenBin)
	if err != nil {
		logf("rebuild FAILED for burned %s: %v", shortHash(ev.Hash), err)
		return
	}
	logf("rebuilt %s/%s → %s (sha256 %s)", spec.OS, spec.Arch, variantPath, shortHash(newHash))
	trackNewVariant(newHash, "auto-rebuild of "+shortHash(ev.Hash))

	if ev.Action != bluecheck.OnBurnMorph {
		logf("action=rebuild → not pushing; variant ready at %s for manual `morph`", variantPath)
		return
	}
	if signKey == "" {
		logf("action=morph but %s unset → NOT pushing (fail-closed); sign %s manually then `morph`", EnvMorphKey, variantPath)
		return
	}

	data, err := os.ReadFile(variantPath)
	if err != nil {
		logf("cannot read rebuilt variant for signing: %v", err)
		return
	}
	sig, err := signing.SignWithKey(data, signKey)
	if err != nil {
		logf("signing rebuilt variant FAILED: %v", err)
		return
	}

	peers := findPeersWithHash(ev.Hash)
	if len(peers) == 0 {
		logf("no peers matched burned %s (inventory empty/stale — run `bluecheck inventory`); signed variant ready at %s", shortHash(ev.Hash), variantPath)
		return
	}

	remote := strings.TrimSpace(spec.RemotePath)
	if remote == "" {
		remote = "./" + filepath.Base(variantPath)
	}
	pushed, failed := 0, 0
	for _, peer := range peers {
		if err := morphPushToPeer(ctx, peer, variantPath, remote, sig); err != nil {
			failed++
			logf("morph push to %s FAILED: %v", peer, err)
			continue
		}
		pushed++
	}
	logf("morph pushed to %d/%d peers running burned %s (%d failed)", pushed, len(peers), shortHash(ev.Hash), failed)
}

// morphPushToPeer uploads the fresh variant to a peer and triggers a morph.
//
// REST-GAP (timing): upload and morph are two separate mesh commands; the morph
// is issued after a short settle rather than a confirmed transfer completion, so
// on a slow link the morph could race the upload. The safe manual workflow
// (upload, confirm, then `morph`) remains available; this best-effort push logs
// each step so a failed morph is visible.
func morphPushToPeer(ctx context.Context, peer, localPath, remotePath, sig string) error {
	if _, err := client.Send("send", peer, "upload", localPath, remotePath); err != nil {
		return fmt.Errorf("upload: %w", err)
	}
	// Give the transfer a moment before morphing (see REST-GAP above).
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(3 * time.Second):
	}
	cmdID, err := client.Send("send", peer, "morph "+remotePath+" "+sig)
	if err != nil {
		return fmt.Errorf("morph send: %w", err)
	}
	if cmdID == "" {
		return nil
	}
	resp, err := client.WaitAsync(cmdID, 60*time.Second)
	if err != nil {
		return nil // dispatched; result arrives asynchronously — not a hard failure
	}
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(resp)), "error") {
		return fmt.Errorf("%s", strings.TrimSpace(resp))
	}
	return nil
}

// rebuildVariant shells out to `kitgen generate` to produce a fresh variant and
// returns its path + SHA-256. It intentionally does NOT import kitgen (the
// builder is package main, not importable) — the controller drives the binary.
func rebuildVariant(ctx context.Context, spec rebuildSpec, kitgenBin string) (path, hash string, err error) {
	outDir := strings.TrimSpace(spec.OutDir)
	if outDir == "" {
		home, herr := os.UserHomeDir()
		if herr != nil || home == "" {
			home = os.TempDir()
		}
		outDir = filepath.Join(home, ".raccoons", "bluecheck-rebuilds")
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return "", "", err
	}
	name := "rascal-" + spec.OS + "-" + spec.Arch
	if spec.OS == "windows" {
		name += ".exe"
	}
	outPath := filepath.Join(outDir, name)

	cmdArgs := rebuildSpecToArgs(spec, outPath)

	out, err := exec.CommandContext(ctx, kitgenBin, cmdArgs...).CombinedOutput()
	if err != nil {
		return "", "", fmt.Errorf("kitgen generate: %v: %s", err, strings.TrimSpace(string(out)))
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		// kitgen may write a variant-suffixed name (e.g. with --variants N>1).
		// Auto-rebuild expects a single deterministic output; report honestly.
		return "", "", fmt.Errorf("read rebuilt variant %s (use a single-output spec, no --variants>1): %w", outPath, err)
	}
	sum := sha256.Sum256(data)
	return outPath, hex.EncodeToString(sum[:]), nil
}

// trackNewVariant adds a freshly rebuilt hash to BlueCheck's manual tracking so
// the monitor keeps watching the replacement too. No-op if already tracked.
func trackNewVariant(hash, label string) {
	if blueCheck == nil || !isSHA256Hex(hash) {
		return
	}
	cfg := blueCheck.Config()
	for _, a := range cfg.ManualHashes {
		if a.Hash == hash {
			return
		}
	}
	cfg.ManualHashes = append(cfg.ManualHashes, bluecheck.Artifact{Hash: hash, Label: label})
	_ = blueCheck.UpdateConfig(cfg)
}

// rebuildSpecToArgs returns the kitgen generate argument list for spec writing
// to outPath. It is the pure mapping extracted from rebuildVariant for testing
// without a live kitgen binary.
func rebuildSpecToArgs(spec rebuildSpec, outPath string) []string {
	args := []string{"generate", "--os", spec.OS, "--arch", spec.Arch, "--out", outPath}
	if spec.PubKey != "" {
		args = append(args, "--key", spec.PubKey)
	}
	if spec.Mode != "" {
		args = append(args, "--mode", spec.Mode)
	}
	if spec.Transport != "" {
		args = append(args, "--transport", spec.Transport)
	}
	if spec.OvlPeers != "" {
		for _, p := range strings.Split(spec.OvlPeers, ",") {
			p = strings.TrimSpace(p)
			if p != "" {
				args = append(args, "--ovl-peer", p)
			}
		}
	}
	if spec.OvlListen != "" {
		args = append(args, "--ovl-listen", spec.OvlListen)
	}
	if spec.OvlAllow != "" {
		args = append(args, "--ovl-allow", spec.OvlAllow)
	}
	// The five relay flags. Not quote-checked here and deliberately so: these
	// become argv entries for exec.CommandContext (no shell), and kitgen's own
	// validate() refuses a single quote in any of the four strings because it
	// would corrupt the linker's -X parse. One resolver, same as the lint.
	//
	// --rly-anytime is valueless: kitgen reads `--rly-anytime false` as the
	// next flag's value, and an absent flag is the "not asked for" the rascal
	// distinguishes from an explicit false.
	for _, f := range []struct{ flag, val string }{
		{"--rly-host", spec.RlyHost},
		{"--rly-lifetime", spec.RlyLifetime},
		{"--rly-idle", spec.RlyIdle},
		{"--rly-signal", spec.RlySignal},
	} {
		if f.val != "" {
			args = append(args, f.flag, f.val)
		}
	}
	if spec.RlyAnytime {
		args = append(args, "--rly-anytime")
	}
	args = append(args, spec.ExtraArgs...)
	return args
}

// resolveKitgen returns a runnable kitgen path from the spec (explicit path) or
// the PATH, erroring if neither resolves.
func resolveKitgen(configured string) (string, error) {
	if configured = strings.TrimSpace(configured); configured != "" {
		if _, err := os.Stat(configured); err != nil {
			return "", fmt.Errorf("kitgen not found at %q", configured)
		}
		return configured, nil
	}
	p, err := exec.LookPath("kitgen")
	if err != nil {
		return "", fmt.Errorf("kitgen not on PATH (set \"kitgen\" in the rebuild spec)")
	}
	return p, nil
}

// loadRebuildSpec reads and validates a rebuild-spec JSON file.
func loadRebuildSpec(path string) (rebuildSpec, error) {
	var spec rebuildSpec
	data, err := os.ReadFile(path)
	if err != nil {
		return spec, err
	}
	if err := json.Unmarshal(data, &spec); err != nil {
		return spec, fmt.Errorf("invalid JSON: %w", err)
	}
	spec.OS = strings.TrimSpace(spec.OS)
	spec.Arch = strings.TrimSpace(spec.Arch)
	if spec.OS == "" || spec.Arch == "" {
		return spec, fmt.Errorf(`spec must set "os" and "arch"`)
	}
	return spec, nil
}
