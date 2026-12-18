package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const raccoonsDenDirName = ".cache/app-build"

// raccoonsDenHome returns the path to ~/.raccoons-den/
func raccoonsDenHome() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("cannot determine home directory: %w", err)
	}
	return filepath.Join(home, raccoonsDenDirName), nil
}

// toolchainDir returns the path to ~/.raccoons-den/toolchain/
func toolchainDir() (string, error) {
	home, err := raccoonsDenHome()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "toolchain"), nil
}

// goRoot returns the path to ~/.raccoons-den/toolchain/go/
func goRoot() (string, error) {
	tcDir, err := toolchainDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(tcDir, "go"), nil
}

// goBin returns the path to the go binary inside the extracted toolchain.
func goBin() (string, error) {
	root, err := goRoot()
	if err != nil {
		return "", err
	}
	bin := "go"
	if runtime.GOOS == "windows" {
		bin = "go.exe"
	}
	return filepath.Join(root, "bin", bin), nil
}

// toolchainPlatformMismatch compares an embedded toolchain's platform stamp with
// the platform that will run it. An empty or absent stamp is tolerated: archives
// predating the stamp cannot be checked, and refusing them would break trees
// that worked before.
func toolchainPlatformMismatch(stamp, want string) error {
	got := strings.TrimSpace(stamp)
	if got == "" || got == want {
		return nil
	}
	return fmt.Errorf("this kitgen is built for %s but carries a Go toolchain for %s.\n"+
		"  The embedded archive is named assets/toolchain.tar.gz with no platform in it, so a\n"+
		"  stale one from a previous `make kitgen` was reused. Rebuild with the matching\n"+
		"  toolchain:\n"+
		"      make kitgen HOST_OS=%s HOST_ARCH=%s",
		want, got, runtime.GOOS, runtime.GOARCH)
}

// checkToolchainPlatform refuses to extract a toolchain this binary cannot run.
// The embedded archive's NAME records no platform, so the Makefile writes a stamp
// beside it; see kitgen/embed.go for the failure this prevents.
func checkToolchainPlatform() error {
	stamp, err := assetsFS.ReadFile("assets/toolchain.platform")
	if err != nil {
		return nil // no stamp: nothing to check against
	}
	return toolchainPlatformMismatch(string(stamp), runtime.GOOS+"-"+runtime.GOARCH)
}

// ensureToolchain extracts the embedded Go toolchain if not already present.
func ensureToolchain() error {
	if err := checkToolchainPlatform(); err != nil {
		return err
	}
	bin, err := goBin()
	if err != nil {
		return err
	}
	if _, err := os.Stat(bin); err == nil {
		return nil // already extracted
	}

	tcDir, err := toolchainDir()
	if err != nil {
		return err
	}

	fmt.Println("[*] Extracting Go toolchain (first run, this may take a moment)...")

	// Determine which toolchain archive was embedded. Either may be absent: the
	// embed is a glob over assets/ (kitgen/embed.go), so a binary built without
	// `make kitgen` carries no toolchain at all and only finds out here.
	var archive []byte
	var isZip bool
	archive, err = assetsFS.ReadFile("assets/toolchain.zip")
	if err == nil {
		isZip = true
	} else {
		archive, err = assetsFS.ReadFile("assets/toolchain.tar.gz")
		if err != nil {
			return fmt.Errorf("this kitgen has no embedded Go toolchain (neither " +
				"assets/toolchain.zip nor assets/toolchain.tar.gz), so it cannot compile anything.\n" +
				"  Both are gitignored, so a fresh checkout has none, and a plain `go build ./kitgen`\n" +
				"  does not download one — only the Makefile does:\n" +
				"      make kitgen   # downloads the toolchain, builds the source archive, then the binary\n" +
				"  A binary from `make kitgen` always carries one; this one was not built that way.")
		}
	}

	if isZip {
		if err := extractZip(archive, tcDir); err != nil {
			return fmt.Errorf("toolchain zip extraction failed: %w", err)
		}
	} else {
		if err := extractTarGz(archive, tcDir); err != nil {
			return fmt.Errorf("toolchain tar.gz extraction failed: %w", err)
		}
	}

	// Verify the binary exists after extraction.
	if _, err := os.Stat(bin); err != nil {
		return fmt.Errorf("toolchain extracted but go binary not found at %s", bin)
	}

	fmt.Println("[✓] Toolchain ready")
	return nil
}

// extractTarGz extracts a gzip-compressed tar archive into destDir.
// Sanitizes paths to prevent directory traversal.
func extractTarGz(archive []byte, destDir string) error {
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return err
	}

	gr, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return fmt.Errorf("invalid gzip archive: %w", err)
	}
	defer gr.Close()

	tr := tar.NewReader(gr)

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("tar read error: %w", err)
		}

		// Sanitize: prevent directory traversal.
		cleanName := filepath.Clean(hdr.Name)
		if cleanName == ".." || strings.HasPrefix(cleanName, ".."+string(filepath.Separator)) {
			continue
		}
		target := filepath.Join(destDir, cleanName)

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, os.FileMode(hdr.Mode)|0o755); err != nil {
				return err
			}

		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(hdr.Mode))
			if err != nil {
				return err
			}
			if _, err := io.Copy(f, tr); err != nil {
				f.Close()
				return err
			}
			f.Close()

		case tar.TypeSymlink:
			// THE LINK DESTINATION IS CHECKED, and it used to go straight to
			// os.Symlink. A symlink is the one tar entry whose danger is not in
			// its own name: `bin/x -> ../../../../etc/passwd` lands inside
			// destDir and is harmless by itself, and then ANY LATER ENTRY whose
			// path runs through `bin/x` writes wherever the link points. The
			// name sanitisation above cannot see that, because the later entry's
			// own name is innocent.
			//
			// An ABSOLUTE destination is refused outright: inside an extracted
			// toolchain it names a path on whatever machine built the archive,
			// which is never what the extracted tree should reach for. A
			// RELATIVE one is resolved against the link's own directory and must
			// stay inside destDir.
			if err := symlinkStaysInside(destDir, target, hdr.Linkname); err != nil {
				return err
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			os.Remove(target) // remove if exists
			if err := os.Symlink(hdr.Linkname, target); err != nil {
				return err
			}
		}
	}
	return nil
}

// symlinkStaysInside reports whether a tar symlink entry may be created.
//
// WHY A SEPARATE FUNCTION. The check is three rules and each has a reason worth
// writing down, which is hard to do inside a switch arm — and it is testable on
// its own, against the paths an archive would carry rather than against an
// archive.
func symlinkStaysInside(destDir, linkPath, linkname string) error {
	if linkname == "" {
		return fmt.Errorf("tar symlink %s has an empty destination", linkPath)
	}
	// ABSOLUTE DESTINATIONS ARE REFUSED. Inside an extracted toolchain an
	// absolute link names a path on the machine that BUILT the archive; if the
	// extracted tree needs it, the tree is not self-contained, which is the
	// property the embed gate exists to establish.
	if filepath.IsAbs(linkname) || strings.HasPrefix(linkname, "/") {
		return fmt.Errorf("tar symlink %s points at the absolute path %q, so the extracted "+
			"tree would depend on the machine that built the archive", linkPath, linkname)
	}

	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return err
	}
	// Resolved against the LINK'S OWN DIRECTORY, which is what the kernel does.
	resolved := filepath.Clean(filepath.Join(filepath.Dir(linkPath), linkname))
	absResolved, err := filepath.Abs(resolved)
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(absDest, absResolved)
	if err != nil {
		return err
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("tar symlink %s -> %q resolves to %s, outside the extraction "+
			"directory %s. A later entry whose path runs through this link would write "+
			"there, and its own name would look innocent", linkPath, linkname, absResolved, absDest)
	}
	return nil
}

// ─────────────────────────────────────────────────────────────────────────
// Rust toolchain — the embed gate (Task 2 of the rust-core-milestone-4 plan).
//
// Mirrors the Go toolchain above (goRoot/ensureToolchain/checkToolchainPlatform)
// with one structural difference the Go case never had: a Rust core cross-links
// through BoringSSL, and BoringSSL's build drags in FOUR more tools beyond
// cargo itself — mingw-w64 (the cross linker), nasm (BoringSSL's assembly),
// CMake (boring-sys's build system) and a clang/libclang bindgen needs to parse
// BoringSSL's headers for the target. All five live under ONE extracted root,
// ~/.cache/app-build/rust-toolchain/, so there is one archive and one stamp to
// get wrong instead of five. See spike-rust-mesh/README.md, "The real cost is
// the build, not the bytes", for where this list of five came from.
//
// rustProbeTarget is the one target this gate proves: x86_64-pc-windows-gnu,
// the only one spike-rust-mesh actually linked BoringSSL for on a darwin host.
const rustProbeTarget = "x86_64-pc-windows-gnu"

// rustToolchainDir returns the path to ~/.cache/app-build/rust-toolchain/,
// beside toolchainDir's Go equivalent.
func rustToolchainDir() (string, error) {
	home, err := raccoonsDenHome()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "rust-toolchain"), nil
}

// rustRoot returns the path to the extracted rustc+cargo+std tree, beside
// goRoot. Unlike goRoot this is not a full self-contained SDK: the directory
// alongside it (mingw/, nasm/, cmake/, clang/) is what makes a BoringSSL cross
// build possible at all.
func rustRoot() (string, error) {
	tcDir, err := rustToolchainDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(tcDir, "rust"), nil
}

// rustCargoBin returns the path to the extracted, standalone cargo binary.
// This is NOT a rustup proxy (those need rustup on PATH to resolve a
// toolchain) — it is the real binary from inside a rustup toolchain directory,
// which resolves its own sysroot via its own location and needs nothing else
// on PATH. Verified by hand before this code was written: copying
// $RUSTUP_HOME/toolchains/<name>/ elsewhere and invoking bin/cargo directly,
// with rustup absent from PATH, still works.
func rustCargoBin() (string, error) {
	root, err := rustRoot()
	if err != nil {
		return "", err
	}
	bin := "cargo"
	if runtime.GOOS == "windows" {
		bin = "cargo.exe"
	}
	return filepath.Join(root, "bin", bin), nil
}

// rustMingwRoot, rustNasmBin, rustCMakeBin and rustClangDir are the other four
// moving parts, all siblings of rust/ under the same extracted root.
func rustMingwRoot() (string, error) {
	tcDir, err := rustToolchainDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(tcDir, "mingw"), nil
}

func rustNasmBin() (string, error) {
	tcDir, err := rustToolchainDir()
	if err != nil {
		return "", err
	}
	bin := "nasm"
	if runtime.GOOS == "windows" {
		bin = "nasm.exe"
	}
	return filepath.Join(tcDir, "nasm", "bin", bin), nil
}

func rustCMakeBin() (string, error) {
	tcDir, err := rustToolchainDir()
	if err != nil {
		return "", err
	}
	bin := "cmake"
	if runtime.GOOS == "windows" {
		bin = "cmake.exe"
	}
	return filepath.Join(tcDir, "cmake", "bin", bin), nil
}

// rustClangDir holds ONLY libclang(.dylib|.so) — not a full clang install.
// bindgen's clang-sys talks to libclang directly (LIBCLANG_PATH); it never
// shells out to a `clang` binary, which is why no clang executable needs to be
// embedded, only the library bindgen loads.
func rustClangDir() (string, error) {
	tcDir, err := rustToolchainDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(tcDir, "clang"), nil
}

// rustToolchainStampWant is what checkRustToolchainPlatform compares an
// embedded stamp against. Unlike the Go case (host only), this one carries
// HOST AND TARGET: a Rust core cross-links a specific C toolchain (mingw-w64
// here) into the mix, so a stamp that only named the host could still carry a
// toolchain built for the wrong cross target and the mismatch would be as
// silent as the darwin-toolchain-in-a-linux-kitgen defect this whole stamp
// mechanism exists to prevent. See kitgen/embed.go.
func rustToolchainStampWant() string {
	return fmt.Sprintf("host=%s-%s target=%s", runtime.GOOS, runtime.GOARCH, rustProbeTarget)
}

// rustToolchainPlatformMismatch is toolchainPlatformMismatch's Rust sibling:
// same tolerant-of-empty-stamp rule, same actionable message, two fields
// instead of one.
func rustToolchainPlatformMismatch(stamp, want string) error {
	got := strings.TrimSpace(stamp)
	if got == "" || got == want {
		return nil
	}
	return fmt.Errorf("this kitgen is built for %s but carries a Rust toolchain for %s.\n"+
		"  The embedded archive is named assets/rust-toolchain.tar.gz with no host or target in\n"+
		"  it, so a stale one from a previous `make kitgen-rust-toolchain` was reused. Rebuild\n"+
		"  with the matching toolchain:\n"+
		"      make kitgen-rust-toolchain HOST_OS=%s HOST_ARCH=%s",
		want, got, runtime.GOOS, runtime.GOARCH)
}

// checkRustToolchainPlatform refuses to extract a Rust toolchain built for a
// host/target pair this binary cannot use.
func checkRustToolchainPlatform() error {
	stamp, err := rustToolchainFS.ReadFile("assets/rust-toolchain.platform")
	if err != nil {
		return nil // no stamp: nothing to check against
	}
	return rustToolchainPlatformMismatch(string(stamp), rustToolchainStampWant())
}

// ensureRustToolchain extracts the embedded Rust toolchain bundle (rustc,
// cargo, std for host+target, mingw-w64, nasm, cmake, libclang — see the
// package comment above) if not already present. Mirrors ensureToolchain.
func ensureRustToolchain() error {
	if err := checkRustToolchainPlatform(); err != nil {
		return err
	}
	cargoBin, err := rustCargoBin()
	if err != nil {
		return err
	}
	if _, err := os.Stat(cargoBin); err == nil {
		return nil // already extracted
	}

	tcDir, err := rustToolchainDir()
	if err != nil {
		return err
	}

	fmt.Println("[*] Extracting Rust toolchain (first run, this may take a moment)...")

	archive, err := rustToolchainFS.ReadFile("assets/rust-toolchain.tar.gz")
	if err != nil {
		return fmt.Errorf("embedded Rust toolchain archive not found (assets/rust-toolchain.tar.gz): %w", err)
	}
	if err := extractTarGz(archive, tcDir); err != nil {
		return fmt.Errorf("rust toolchain tar.gz extraction failed: %w", err)
	}

	if _, err := os.Stat(cargoBin); err != nil {
		return fmt.Errorf("rust toolchain extracted but cargo binary not found at %s", cargoBin)
	}

	fmt.Println("[✓] Rust toolchain ready")
	return nil
}

// rustCrossEnv builds the environment kitgen cross-builds a Rust crate with
// for rustProbeTarget, using ONLY the extracted toolchain under
// rustToolchainDir() — never a host-installed cargo, nasm, cmake or mingw-w64.
// The toolchain bin dirs go to the FRONT of PATH (prependEnvPath), same
// reasoning TestPrependEnvPath pins for the Go case: a stray host tool ahead
// of the embedded one would make this gate measure the wrong toolchain.
//
// The five environment settings are spike-rust-mesh's own findings, in the
// order that spike hit each error (see spike-rust-mesh/README.md and
// docs/RUST_BUILD_TARGETS.md): the CMake toolchain file and the
// BINDGEN_EXTRA_CLANG_ARGS variable are what let cmake and bindgen find
// mingw-w64's cross headers; LIBCLANG_PATH is what lets bindgen's clang-sys
// find a libclang without a `clang` binary on PATH at all.
func rustCrossEnv() ([]string, error) {
	tcDir, err := rustToolchainDir()
	if err != nil {
		return nil, err
	}
	rustRootDir, err := rustRoot()
	if err != nil {
		return nil, err
	}
	mingwRootDir, err := rustMingwRoot()
	if err != nil {
		return nil, err
	}
	nasmBin, err := rustNasmBin()
	if err != nil {
		return nil, err
	}
	cmakeBin, err := rustCMakeBin()
	if err != nil {
		return nil, err
	}
	clangDir, err := rustClangDir()
	if err != nil {
		return nil, err
	}

	mingwSysroot := filepath.Join(mingwRootDir, "x86_64-w64-mingw32")
	toolchainCMake := filepath.Join(tcDir, "mingw-toolchain.cmake")
	cmakeFile := "set(CMAKE_SYSTEM_NAME Windows)\n" +
		"set(CMAKE_SYSTEM_PROCESSOR x86_64)\n" +
		"set(CMAKE_C_COMPILER x86_64-w64-mingw32-gcc)\n" +
		"set(CMAKE_CXX_COMPILER x86_64-w64-mingw32-g++)\n" +
		"set(CMAKE_RC_COMPILER x86_64-w64-mingw32-windres)\n" +
		"set(CMAKE_FIND_ROOT_PATH " + mingwSysroot + ")\n" +
		"set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)\n" +
		"set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)\n" +
		"set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)\n"
	if err := os.WriteFile(toolchainCMake, []byte(cmakeFile), 0o644); err != nil {
		return nil, fmt.Errorf("writing CMake toolchain file: %w", err)
	}

	pathDirs := strings.Join([]string{
		filepath.Join(rustRootDir, "bin"),
		filepath.Join(mingwRootDir, "bin"),
		filepath.Dir(nasmBin),
		filepath.Dir(cmakeBin),
		"/usr/bin", "/bin", "/usr/sbin", "/sbin",
	}, string(os.PathListSeparator))

	// Built from scratch, NOT filtered from os.Environ(). A criterion-2 PATH
	// scrub is not enough by itself: a host with CC/CXX/RUSTFLAGS set, or a
	// stray cc-rs/cargo env var, would still leak into a build that inherited
	// the caller's whole environment, and criterion 2 would have no way to
	// notice. CARGO_HOME is pointed at a directory under THIS toolchain root,
	// not the caller's $HOME/.cargo.
	//
	// WHAT THIS DOES NOT CLOSE, qualified rather than overstated (the same
	// correction the libclang claim got last round): cargo ALSO discovers
	// `.cargo/config.toml` by walking up from the current working directory —
	// a mechanism CARGO_HOME, HOME and an `env -i` invocation do none of
	// anything about. If an ancestor of cwd carries
	// `[target.x86_64-pc-windows-gnu] linker = ...`, cargo reads it
	// regardless. kitgen runs from the repo root here, so that chain
	// genuinely includes the operator's real home directory. This is why the
	// two CARGO_TARGET_*_LINKER/_AR variables below are set explicitly:
	// verified on this host that an env var wins over an ancestor config file
	// for the same key, so setting them closes the practical risk even though
	// the discovery path itself is not disabled.
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	mingwGCC := filepath.Join(mingwRootDir, "bin", "x86_64-w64-mingw32-gcc")
	mingwAR := filepath.Join(mingwRootDir, "bin", "x86_64-w64-mingw32-ar")
	env := []string{
		"HOME=" + home,
		"TMPDIR=" + os.TempDir(),
		"CARGO_HOME=" + filepath.Join(tcDir, "cargo-home"),
	}
	env = prependEnvPath(env, pathDirs)
	env = append(env,
		"CMAKE_TOOLCHAIN_FILE_x86_64_pc_windows_gnu="+toolchainCMake,
		"BINDGEN_EXTRA_CLANG_ARGS_x86_64_pc_windows_gnu=--target=x86_64-w64-mingw32 -I"+filepath.Join(mingwSysroot, "include"),
		"LIBCLANG_PATH="+clangDir,
		// An env var beats a [target.*] table set by an ancestor
		// .cargo/config.toml for the same key — this is what actually
		// forecloses the risk the comment above describes, not CARGO_HOME.
		"CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER="+mingwGCC,
		"CARGO_TARGET_X86_64_PC_WINDOWS_GNU_AR="+mingwAR,
	)
	return env, nil
}

// extractZip extracts a zip archive into destDir.
// Sanitizes paths to prevent directory traversal.
func extractZip(archive []byte, destDir string) error {
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return err
	}

	zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return fmt.Errorf("invalid zip archive: %w", err)
	}

	for _, f := range zr.File {
		// Sanitize: prevent directory traversal.
		cleanName := filepath.Clean(f.Name)
		if strings.HasPrefix(cleanName, "..") {
			continue
		}
		target := filepath.Join(destDir, cleanName)

		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(target, f.Mode()|0o755); err != nil {
				return err
			}
			continue
		}

		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}

		rc, err := f.Open()
		if err != nil {
			return err
		}

		dst, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, f.Mode())
		if err != nil {
			rc.Close()
			return err
		}

		_, copyErr := io.Copy(dst, rc)
		dst.Close()
		rc.Close()

		if copyErr != nil {
			return copyErr
		}
	}
	return nil
}
