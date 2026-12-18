package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"internal/sync-mesh/pkg/bof/armory"
)

// cmdArmory implements the private-armory management CLI (blueprint Module
// P.9.2): a self-hosted, operator-controlled BOF repository on the controller
// host.
//
//	kitgen armory init                          Create ~/.raccoons/armory + SDK
//	kitgen armory add <name> --file ... --os ...  Add a compiled BOF (or a BOF-PE:
//	                                              a full native PE run reflectively)
//	kitgen armory build <name> --source ...       Compile + add (needs gcc)
//	kitgen armory list [--os] [--arch]            List private BOFs
//	kitgen armory info <name>                     Show a BOF's details
//	kitgen armory serve [--listen]                Run the Private Armory Server
func cmdArmory() {
	args := os.Args[2:]
	if len(args) == 0 {
		printArmoryUsage()
		os.Exit(1)
	}

	sub := args[0]
	rest := args[1:]
	switch sub {
	case "init":
		armoryInit(rest)
	case "add":
		armoryAdd(rest)
	case "build":
		armoryBuild(rest)
	case "list":
		armoryList(rest)
	case "info":
		armoryInfo(rest)
	case "serve":
		armoryServe(rest)
	case "help", "-h", "--help":
		printArmoryUsage()
	default:
		fmt.Fprintf(os.Stderr, "unknown armory subcommand: %s\n\n", sub)
		printArmoryUsage()
		os.Exit(1)
	}
}

// flagset is a tiny --flag <value> parser shared by the subcommands. Bare
// (non-flag) tokens are returned as positionals.
func parseArmoryFlags(args []string) (positional []string, flags map[string]string) {
	flags = make(map[string]string)
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "--") {
			key := strings.TrimPrefix(a, "--")
			if i+1 < len(args) && !strings.HasPrefix(args[i+1], "--") {
				flags[key] = args[i+1]
				i++
			} else {
				flags[key] = "true"
			}
			continue
		}
		positional = append(positional, a)
	}
	return positional, flags
}

func armoryDir(flags map[string]string) string {
	if d := flags["dir"]; d != "" {
		return d
	}
	return armory.DefaultPrivateDir()
}

func armoryInit(args []string) {
	_, flags := parseArmoryFlags(args)
	dir := armoryDir(flags)
	if dir == "" {
		fmt.Fprintln(os.Stderr, "error: could not resolve armory dir; pass --dir")
		os.Exit(1)
	}
	repo, err := armory.OpenPrivateRepo(dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	if err := repo.Init(); err != nil {
		fmt.Fprintf(os.Stderr, "error: init: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("[*] Private armory initialised at %s\n", dir)
	fmt.Printf("[*] SDK written to %s\n", filepath.Join(dir, "sdk"))
	fmt.Println("[*] Add BOFs with: kitgen armory add <name> --file <artifact> --os linux --arch x64")
}

func armoryAdd(args []string) {
	pos, flags := parseArmoryFlags(args)
	if len(pos) < 1 {
		fmt.Fprintln(os.Stderr, "usage: kitgen armory add <name> --file <path> --os <os> --arch <arch> [--format coff|elf|pe|so|dylib] [--entry go] [--desc ...] [--author ...] [--sign <priv-b64>]")
		fmt.Fprintln(os.Stderr, "  note: --format so|dylib registers a preload shared library (LD_PRELOAD/DYLD_INSERT_LIBRARIES); it is NOT object-loaded. Explicit --format is required (a .so is indistinguishable from an ELF exe by magic bytes).")
		os.Exit(1)
	}
	name := pos[0]
	file := flags["file"]
	if file == "" {
		fmt.Fprintln(os.Stderr, "error: --file is required")
		os.Exit(1)
	}
	data, err := os.ReadFile(file)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: read file: %v\n", err)
		os.Exit(1)
	}

	opts := armory.AddOptions{
		Name:        name,
		Description: flags["desc"],
		Author:      flags["author"],
		OS:          armory.OS(strings.ToLower(flags["os"])),
		Arch:        normalizeArch(flags["arch"]),
		EntryPoint:  flags["entry"],
		Data:        data,
	}
	if opts.Author == "" {
		opts.Author = "operator"
	}
	if f := flags["format"]; f != "" {
		opts.Format = armory.EntryFormat(strings.ToLower(f))
	}
	if priv := flags["sign"]; priv != "" {
		key, err := armory.ParsePrivateKeyB64(priv)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: --sign: %v\n", err)
			os.Exit(1)
		}
		opts.PrivKey = key
	}

	repo := openRepoOrDie(armoryDir(flags))
	entry, err := repo.Add(opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: add: %v\n", err)
		os.Exit(1)
	}
	signed := ""
	if opts.PrivKey != nil {
		signed = ", signed"
	}
	fmt.Printf("[*] Added %s (%s/%s, %s, %d bytes%s)\n", entry.Name, entry.OS, entry.Arch, entry.Format, len(data), signed)
	fmt.Printf("[*] sha256=%s\n", entry.SHA256)
}

func armoryBuild(args []string) {
	pos, flags := parseArmoryFlags(args)
	if len(pos) < 1 || flags["source"] == "" {
		fmt.Fprintln(os.Stderr, "usage: kitgen armory build <name> --source <file.c> [--os linux,windows] [--arch x64,arm64] [--sign <priv-b64>] [--desc ...]")
		os.Exit(1)
	}
	name := pos[0]
	src := flags["source"]
	if _, err := os.Stat(src); err != nil {
		fmt.Fprintf(os.Stderr, "error: source: %v\n", err)
		os.Exit(1)
	}

	oses := splitList(flags["os"], "linux")
	arches := splitList(flags["arch"], "x64")
	sdkInclude := filepath.Join(armoryDir(flags), "sdk")

	repo := openRepoOrDie(armoryDir(flags))
	var priv []byte
	if p := flags["sign"]; p != "" {
		key, err := armory.ParsePrivateKeyB64(p)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: --sign: %v\n", err)
			os.Exit(1)
		}
		priv = key
	}

	built := 0
	for _, targetOS := range oses {
		for _, arch := range arches {
			cc, ext, ok := compilerFor(targetOS, arch)
			if !ok {
				fmt.Printf("[!] skip %s/%s: no known toolchain\n", targetOS, arch)
				continue
			}
			if _, err := exec.LookPath(cc); err != nil {
				fmt.Printf("[!] skip %s/%s: %s not found in PATH\n", targetOS, arch, cc)
				continue
			}
			outFile := fmt.Sprintf("%s.%s.%s%s", name, targetOS, arch, ext)
			cmd := exec.Command(cc, "-Os", "-fno-stack-protector", "-fPIC", "-I", sdkInclude, "-c", "-o", outFile, src)
			if out, err := cmd.CombinedOutput(); err != nil {
				fmt.Printf("[!] %s/%s compile failed: %v\n%s\n", targetOS, arch, err, out)
				continue
			}
			data, err := os.ReadFile(outFile)
			if err != nil {
				fmt.Printf("[!] %s/%s: read output: %v\n", targetOS, arch, err)
				continue
			}
			opts := armory.AddOptions{
				Name:        name,
				Description: flags["desc"],
				Author:      "operator",
				OS:          armory.OS(targetOS),
				Arch:        normalizeArch(arch),
				Data:        data,
			}
			if priv != nil {
				opts.PrivKey = priv
			}
			if _, err := repo.Add(opts); err != nil {
				fmt.Printf("[!] %s/%s: add: %v\n", targetOS, arch, err)
				continue
			}
			os.Remove(outFile)
			fmt.Printf("[*] built + added %s (%s/%s, %d bytes)\n", name, targetOS, arch, len(data))
			built++
		}
	}
	if built == 0 {
		fmt.Fprintln(os.Stderr, "error: nothing built (missing toolchains?)")
		os.Exit(1)
	}
}

func armoryList(args []string) {
	_, flags := parseArmoryFlags(args)
	repo := openRepoOrDie(armoryDir(flags))
	entries, _ := repo.List()
	filterOS := armory.OS(strings.ToLower(flags["os"]))
	filterArch := normalizeArch(flags["arch"])

	fmt.Printf("\n  %-24s %-8s %-6s %-6s %-6s SHA256\n", "NAME", "OS", "ARCH", "FMT", "SIGN")
	fmt.Println("  " + strings.Repeat("─", 78))
	n := 0
	for _, e := range entries {
		if filterOS != "" && e.OS != filterOS {
			continue
		}
		if filterArch != "" && e.Arch != filterArch {
			continue
		}
		signed := "-"
		if _, ok := repo.ReadSignature(e.Name, e.OS, e.Arch); ok {
			signed = "yes"
		}
		sh := e.SHA256
		if len(sh) > 12 {
			sh = sh[:12]
		}
		fmt.Printf("  %-24s %-8s %-6s %-6s %-6s %s\n", e.Name, e.OS, e.Arch, e.Format, signed, sh)
		n++
	}
	fmt.Printf("\n  %d BOF(s) in %s\n\n", n, repo.Dir())
}

func armoryInfo(args []string) {
	pos, flags := parseArmoryFlags(args)
	if len(pos) < 1 {
		fmt.Fprintln(os.Stderr, "usage: kitgen armory info <name>")
		os.Exit(1)
	}
	repo := openRepoOrDie(armoryDir(flags))
	entries, _ := repo.List()
	found := false
	for _, e := range entries {
		if e.Name != pos[0] {
			continue
		}
		found = true
		signed := false
		if _, ok := repo.ReadSignature(e.Name, e.OS, e.Arch); ok {
			signed = true
		}
		fmt.Printf("  %s  [%s/%s, %s]\n", e.Name, e.OS, e.Arch, e.Format)
		if e.Description != "" {
			fmt.Printf("    desc:   %s\n", e.Description)
		}
		fmt.Printf("    author: %s\n", e.Author)
		fmt.Printf("    entry:  %s\n", e.EntryPoint)
		fmt.Printf("    sha256: %s\n", e.SHA256)
		fmt.Printf("    signed: %v\n", signed)
	}
	if !found {
		fmt.Fprintf(os.Stderr, "BOF %q not found in private armory\n", pos[0])
		os.Exit(1)
	}
}

func armoryServe(args []string) {
	_, flags := parseArmoryFlags(args)
	listen := flags["listen"]
	if listen == "" {
		listen = "127.0.0.1:9090"
	}
	repo := openRepoOrDie(armoryDir(flags))
	srv := armory.NewServer(repo, listen)
	addr, err := srv.Start()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	defer srv.Stop()
	fmt.Printf("[*] Private Armory Server on http://%s serving %d BOF(s)\n", addr, repo.Count())
	fmt.Println("[*] Ctrl-C to stop")
	select {} // block until killed
}

// helpers ------------------------------------------------------------------

func openRepoOrDie(dir string) *armory.PrivateRepo {
	if dir == "" {
		fmt.Fprintln(os.Stderr, "error: could not resolve armory dir; pass --dir")
		os.Exit(1)
	}
	repo, err := armory.OpenPrivateRepo(dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: open armory: %v\n", err)
		os.Exit(1)
	}
	return repo
}

func normalizeArch(a string) armory.Arch {
	switch strings.ToLower(a) {
	case "amd64", "x86_64", "x64":
		return armory.ArchX64
	case "arm64", "aarch64":
		return armory.ArchARM64
	case "386", "x86", "i386":
		return armory.ArchI386
	case "":
		return ""
	default:
		return armory.ArchAny
	}
}

func splitList(s, def string) []string {
	if s == "" {
		return []string{def}
	}
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return []string{def}
	}
	return out
}

// compilerFor returns the C compiler, object extension, and ok for a target.
func compilerFor(targetOS, arch string) (cc, ext string, ok bool) {
	switch targetOS {
	case "linux":
		switch normalizeArch(arch) {
		case armory.ArchX64:
			return "gcc", ".elf.o", true
		case armory.ArchARM64:
			return "aarch64-linux-gnu-gcc", ".arm64.o", true
		}
	case "windows":
		if normalizeArch(arch) == armory.ArchX64 {
			return "x86_64-w64-mingw32-gcc", ".x64.o", true
		}
	}
	return "", "", false
}

func printArmoryUsage() {
	fmt.Println()
	fmt.Println("Usage: kitgen armory <subcommand> [flags]")
	fmt.Println()
	fmt.Println("Subcommands:")
	fmt.Println("  init                       Create the private armory + SDK (~/.raccoons/armory)")
	fmt.Println("  add <name> --file <p>      Add a compiled BOF artifact")
	fmt.Println("  build <name> --source <c>  Compile a .c BOF and add it (needs gcc/cross-gcc)")
	fmt.Println("  list [--os] [--arch]       List private BOFs")
	fmt.Println("  info <name>                Show a BOF's details")
	fmt.Println("  serve [--listen host:port] Run the Private Armory Server (loopback)")
	fmt.Println()
	fmt.Println("Common flags:")
	fmt.Println("  --dir <path>     Armory directory (default: ~/.raccoons/armory)")
	fmt.Println("  --os <os>        linux | windows")
	fmt.Println("  --arch <arch>    x64 | arm64 | x86")
	fmt.Println("  --format <fmt>   coff | elf | pe   (auto-detected from magic if omitted:")
	fmt.Println("                   an \"MZ\" image is a BOF-PE, run reflectively via the PE loader)")
	fmt.Println("  --sign <b64>     Ed25519 private key (base64) to sign the BOF")
	fmt.Println()
	fmt.Println("BOF-PE: a full native PE (EXE/DLL) added to the armory is stored, signed,")
	fmt.Println("cached and mesh-distributed exactly like a COFF BOF, but the rascal detonates")
	fmt.Println("it in-memory with the reflective PE loader (MITRE T1620) — no --entry needed.")
	fmt.Println()
	fmt.Println("Example:")
	fmt.Println("  kitgen armory init")
	fmt.Println("  kitgen armory add whoami --file whoami.elf.o --os linux --arch x64 --entry go")
	fmt.Println("  kitgen armory add mimikatz --file mimikatz.exe --os windows --arch x64  # BOF-PE")
	fmt.Println("  kitgen armory serve --listen 127.0.0.1:9090")
}
