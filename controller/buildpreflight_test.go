package main

import (
	"testing"

	"internal/sync-mesh/pkg/buildreq"
)

// Found by an end-to-end run, not by a unit test: pkg/buildreq grew five Rust
// tool rows, and this detector probes a FIXED list that did not include them.
// present[KeyCargo] was therefore always false, so every Rust verdict reported
// cargo missing on every host — including one with cargo, nasm, cmake and both
// musl compilers installed. The table existed and nothing fed it.
func TestPreflightProbesTheRustToolchain(t *testing.T) {
	probes, _ := probeBuildTools()

	seen := map[string]bool{}
	for _, p := range probes {
		seen[p.Key] = true
	}
	for _, key := range []string{
		buildreq.KeyCargo, buildreq.KeyNasm, buildreq.KeyCMake,
		buildreq.KeyMuslX64, buildreq.KeyMuslArm64,
	} {
		if !seen[key] {
			t.Errorf("preflight does not probe %q, so buildreq always sees it as absent and "+
				"every Rust verdict names it missing — on a host that has it", key)
		}
	}
	// And the Go rows must still be there.
	for _, key := range []string{buildreq.KeyGo, buildreq.KeyDocker, buildreq.KeyMingw} {
		if !seen[key] {
			t.Errorf("preflight stopped probing %q", key)
		}
	}
}

// The Rust probes must honour the same env overrides the Go ones do, for the
// reason envOr's own comment gives: the preflight must probe the binary the
// BUILD would run. cargo in particular is commonly at ~/.cargo/bin, which is on
// an operator's interactive PATH and not necessarily on the controller's.
func TestTheRustProbesHonourTheirEnvOverrides(t *testing.T) {
	for _, tc := range []struct{ env, want string }{
		{"CARGO", "/opt/custom/cargo"},
		{"NASM", "/opt/custom/nasm"},
		{"CMAKE", "/opt/custom/cmake"},
		{"MUSL_GCC_X64", "/opt/custom/x64-musl-gcc"},
		{"MUSL_GCC_ARM64", "/opt/custom/arm64-musl-gcc"},
	} {
		t.Setenv(tc.env, tc.want)
		probes, _ := probeBuildTools()
		var found bool
		for _, p := range probes {
			if p.Binary == tc.want {
				found = true
			}
		}
		if !found {
			t.Errorf("$%s=%q is ignored, so the preflight would probe a different binary than "+
				"the build runs — which envOr exists to prevent", tc.env, tc.want)
		}
	}
}
