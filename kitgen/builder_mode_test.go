package main

import (
	"os"
	"strings"
	"testing"
)

func TestBuildTarget(t *testing.T) {
	cases := map[string]string{
		modeStageless: "./rascal",
		modeStaged:    "./cmd/stub",
		"":            "./rascal", // empty defaults to stageless
	}
	for mode, want := range cases {
		got := buildTarget(&BuildConfig{Mode: mode})
		if got != want {
			t.Errorf("buildTarget(mode=%q) = %q, want %q", mode, got, want)
		}
	}
}

func TestBuildLdflags_Staged(t *testing.T) {
	cfg := &BuildConfig{
		Mode:            modeStaged,
		StagePayloadURL: "https://ex.com/p.enc",
		StageKeyURL:     "https://ex.com/k.enc",
		StageArgv0:      "systemd-worker",
		StagePSK:        "s3cr3t",
		PublicKey:       "SHOULD_NOT_APPEAR",
	}
	ld := buildLdflags(cfg, " -X 'internal/sync-mesh/pkg/buildtag.Stamp=abc'")

	for _, want := range []string{
		"-X 'main.payloadURL=https://ex.com/p.enc'",
		"-X 'main.keyURL=https://ex.com/k.enc'",
		"-X 'main.psk=s3cr3t'",
		"-X 'main.argv0=systemd-worker'",
		"buildtag.Stamp=abc",
	} {
		if !strings.Contains(ld, want) {
			t.Errorf("staged ldflags missing %q\n  got: %s", want, ld)
		}
	}
	// The stub verifies nothing — the signing key must never be baked in.
	if strings.Contains(ld, "signing.publicKeyB64") || strings.Contains(ld, "SHOULD_NOT_APPEAR") {
		t.Errorf("staged ldflags must not carry a signing key\n  got: %s", ld)
	}
}

func TestBuildLdflags_StagedOmitsEmptyArgv0(t *testing.T) {
	cfg := &BuildConfig{
		Mode:            modeStaged,
		StagePayloadURL: "https://ex.com/p",
		StageKeyURL:     "https://ex.com/k",
		StagePSK:        "k",
	}
	ld := buildLdflags(cfg, "")
	if strings.Contains(ld, "main.argv0") {
		t.Errorf("empty argv0 should be omitted, got: %s", ld)
	}
}

func TestBuildLdflags_Stageless(t *testing.T) {
	cfg := &BuildConfig{Mode: modeStageless, PublicKey: "PUBKEYB64"}
	ld := buildLdflags(cfg, " -X 'internal/sync-mesh/pkg/buildtag.Stamp=xyz'")
	if !strings.Contains(ld, "signing.publicKeyB64=PUBKEYB64") {
		t.Errorf("stageless ldflags must bake the signing key, got: %s", ld)
	}
	if strings.Contains(ld, "main.payloadURL") || strings.Contains(ld, "main.psk") {
		t.Errorf("stageless ldflags must not carry staging config, got: %s", ld)
	}
}

func TestBuildLdflags_TeamsPollStagelessOnly(t *testing.T) {
	const want = "-X 'main.teamsPollDefault=2s'"

	stageless := buildLdflags(&BuildConfig{Mode: modeStageless, PublicKey: "PK", TeamsPoll: "2s"}, "")
	if !strings.Contains(stageless, want) {
		t.Errorf("stageless ldflags must bake the teams-poll default\n  got: %s", stageless)
	}

	// Staged returns before the teams-poll branch: the stub carries no rascal flags.
	staged := buildLdflags(&BuildConfig{
		Mode: modeStaged, StagePayloadURL: "https://ex/p", StageKeyURL: "https://ex/k",
		StagePSK: "k", TeamsPoll: "2s",
	}, "")
	if strings.Contains(staged, "teamsPollDefault") {
		t.Errorf("staged ldflags must not carry teams-poll\n  got: %s", staged)
	}

	// Empty TeamsPoll => no bake.
	none := buildLdflags(&BuildConfig{Mode: modeStageless, PublicKey: "PK"}, "")
	if strings.Contains(none, "teamsPollDefault") {
		t.Errorf("empty teams-poll should not be baked\n  got: %s", none)
	}
}

func TestBuildLdflags_KDFSaltBakedBothModes(t *testing.T) {
	const want = "-X 'internal/sync-mesh/pkg/keyderiv.deploymentSalt=engagement-42'"

	stageless := buildLdflags(&BuildConfig{Mode: modeStageless, PublicKey: "PK", KDFSalt: "engagement-42"}, "")
	if !strings.Contains(stageless, want) {
		t.Errorf("stageless ldflags must bake the KDF salt\n  got: %s", stageless)
	}

	staged := buildLdflags(&BuildConfig{
		Mode: modeStaged, StagePayloadURL: "https://ex/p", StageKeyURL: "https://ex/k",
		StagePSK: "k", KDFSalt: "engagement-42",
	}, "")
	if !strings.Contains(staged, want) {
		t.Errorf("staged ldflags must bake the SAME KDF salt (peers must agree)\n  got: %s", staged)
	}
}

func TestBuildLdflags_NoKDFSaltWhenUnset(t *testing.T) {
	ld := buildLdflags(&BuildConfig{Mode: modeStageless, PublicKey: "PK"}, "")
	if strings.Contains(ld, "keyderiv.deploymentSalt") {
		t.Errorf("no salt flag should be emitted when KDFSalt is empty, got: %s", ld)
	}
}

func TestBuildLdflags_BakesTheTransport(t *testing.T) {
	ld := buildLdflags(&BuildConfig{Mode: modeStageless, PublicKey: "PK", Transport: "ovl"}, "")
	if !strings.Contains(ld, "-X 'main.transportDefault=ovl'") {
		t.Errorf("stageless ldflags must bake the transport\n  got: %s", ld)
	}

	none := buildLdflags(&BuildConfig{Mode: modeStageless, PublicKey: "PK"}, "")
	if strings.Contains(none, "main.transportDefault") {
		t.Errorf("no transport flag should be emitted when Transport is empty\n  got: %s", none)
	}

	// The staged stub carries no rascal flags.
	staged := buildLdflags(&BuildConfig{
		Mode: modeStaged, StagePayloadURL: "https://ex/p", StageKeyURL: "https://ex/k",
		StagePSK: "k", Transport: "ovl", YggListen: "quic://0.0.0.0:0",
	}, "")
	if strings.Contains(staged, "transportDefault") || strings.Contains(staged, "ListenDefault") {
		t.Errorf("staged ldflags must not carry the transport\n  got: %s", staged)
	}
}

func TestBuildLdflags_BakesYggPeersAndListen(t *testing.T) {
	cfg := &BuildConfig{
		Mode: modeStageless, PublicKey: "PK", Transport: "ovl+tcp",
		YggPeers:  "tls://hub.example:443?key=ab12,quic://10.0.0.1:9001?key=cd34",
		YggListen: "tls://0.0.0.0:443",
		YggAllow:  "ab12,cd34",
	}
	ld := buildLdflags(cfg, "")
	for _, want := range []string{
		"-X 'main.transportDefault=ovl+tcp'",
		"-X 'main.yggPeersDefault=tls://hub.example:443?key=ab12,quic://10.0.0.1:9001?key=cd34'",
		"-X 'main.yggListenDefault=tls://0.0.0.0:443'",
		"-X 'main.yggAllowDefault=ab12,cd34'",
	} {
		if !strings.Contains(ld, want) {
			t.Errorf("ldflags missing %s\n  got: %s", want, ld)
		}
	}

	only := buildLdflags(&BuildConfig{Mode: modeStageless, PublicKey: "PK", Transport: "ovl", YggListen: "quic://0.0.0.0:0"}, "")
	if strings.Contains(only, "PeersDefault") || strings.Contains(only, "AllowDefault") {
		t.Errorf("an empty overlay list must not be stamped\n  got: %s", only)
	}
}

// TestPrependEnvPath guards the --garble PATH shim: garble shells out to `go`
// itself, so the embedded toolchain's bin dir MUST land at the FRONT of PATH,
// ahead of any host go. A regression here would have garble silently drive a
// stray host toolchain (wrong target Go version) instead of kitgen's own.
func TestPrependEnvPath(t *testing.T) {
	sep := string(os.PathListSeparator)

	// Existing PATH: the toolchain dir is prepended, original entries preserved.
	env := []string{"HOME=/h", "PATH=/usr/bin" + sep + "/bin", "GOOS=linux"}
	got := prependEnvPath(env, "/tc/go/bin")
	want := "PATH=/tc/go/bin" + sep + "/usr/bin" + sep + "/bin"
	var found string
	for _, e := range got {
		if strings.HasPrefix(e, "PATH=") {
			found = e
		}
	}
	if found != want {
		t.Errorf("prependEnvPath = %q, want %q", found, want)
	}

	// No PATH present: one is appended.
	got = prependEnvPath([]string{"HOME=/h"}, "/tc/go/bin")
	want = "PATH=/tc/go/bin"
	var has bool
	for _, e := range got {
		if e == want {
			has = true
		}
	}
	if !has {
		t.Errorf("prependEnvPath with no PATH should append %q, got %v", want, got)
	}
}
