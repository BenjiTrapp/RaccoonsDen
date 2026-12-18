package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

// cmdRustProbe implements `kitgen rust-probe-build`: the re-runnable canary
// for the Task-2 Rust toolchain embed gate. It does exactly what
// scripts/gate-rust-toolchain-embed.sh measures kitgen doing — extract the
// embedded Rust toolchain (rustc, cargo, std, mingw-w64, nasm, cmake,
// libclang) and cross-build kitgen/testdata/rustprobe for
// x86_64-pc-windows-gnu, using nothing else on PATH.
//
// Kept as a real kitgen subcommand (not a one-off test) because an embedded
// toolchain that silently rots needs a canary someone can re-run later, the
// same reason the probe crate itself is kept rather than deleted.
func cmdRustProbe() {
	args := os.Args[2:]
	manifestPath := filepath.Join("kitgen", "testdata", "rustprobe", "Cargo.toml")
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--manifest-path":
			// A FLAG WITH NO VALUE IS REFUSED, not ignored. This read `i++; if i
			// < len(args) { … }`, so `kitgen rust-probe-build --manifest-path`
			// fell through to the DEFAULT manifest and built the embedded probe
			// — answering a question nobody asked, under a command line that
			// asked a different one. The gate this subcommand serves reports
			// PASS or FAIL about whatever was built, so a silently substituted
			// manifest is a result attributed to the wrong crate.
			i++
			if i >= len(args) {
				fmt.Fprintln(os.Stderr, "--manifest-path needs a path; it was given with no value")
				fmt.Fprintln(os.Stderr, "Leave the flag off entirely to build the embedded probe crate.")
				os.Exit(1)
			}
			manifestPath = args[i]
		case "--help", "-h":
			fmt.Println("Usage: kitgen rust-probe-build [--manifest-path <path>]")
			fmt.Println()
			fmt.Printf("  Cross-builds kitgen/testdata/rustprobe for %s using ONLY the\n", rustProbeTarget)
			fmt.Println("  embedded Rust toolchain (assets/rust-toolchain.tar.gz) — cargo, rustc,")
			fmt.Println("  mingw-w64, nasm, cmake and libclang are all extracted from it, not read")
			fmt.Println("  from the host's PATH. This is the Task-2 embed gate's own build step;")
			fmt.Println("  see scripts/gate-rust-toolchain-embed.sh.")
			return
		default:
			fmt.Fprintf(os.Stderr, "unknown flag: %s\n", args[i])
			os.Exit(1)
		}
	}

	if err := RustProbeBuild(manifestPath); err != nil {
		fmt.Fprintf(os.Stderr, "\n[✗] %v\n", err)
		os.Exit(1)
	}
}

// RustProbeBuild extracts the embedded Rust toolchain (if needed) and
// cross-builds the probe crate at manifestPath for rustProbeTarget, returning
// the path to the resulting PE.
func RustProbeBuild(manifestPath string) error {
	fmt.Println("[*] Checking Rust toolchain...")
	if err := ensureRustToolchain(); err != nil {
		return err
	}

	cargoBin, err := rustCargoBin()
	if err != nil {
		return err
	}
	env, err := rustCrossEnv()
	if err != nil {
		return fmt.Errorf("building cross-build environment: %w", err)
	}

	fmt.Printf("[*] Cross-building %s for %s (boring2 included)...\n", manifestPath, rustProbeTarget)
	cmd := exec.Command(cargoBin, "build", "--release", "--target", rustProbeTarget,
		"--manifest-path", manifestPath)
	cmd.Env = env
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("cargo build failed: %w", err)
	}

	crateDir := filepath.Dir(manifestPath)
	outPath := filepath.Join(crateDir, "target", rustProbeTarget, "release", "rustprobe.exe")
	if _, err := os.Stat(outPath); err != nil {
		return fmt.Errorf("cargo reported success but %s is missing: %w", outPath, err)
	}
	fmt.Printf("[✓] rustprobe cross-built: %s\n", outPath)
	return nil
}
