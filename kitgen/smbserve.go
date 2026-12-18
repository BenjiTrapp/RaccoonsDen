package main

import (
	"fmt"
	"net"
	"os"
	"os/signal"
	"syscall"

	"internal/sync-mesh/pkg/smbserve"
)

// cmdSMBServe runs the minimal read-only SMB2 file server (pkg/smbserve) over a
// local directory — the delivery half of the mac-10 app-bundle/Gatekeeper
// technique. A client that mounts this share and copies out the `.app` gets it
// WITHOUT the com.apple.quarantine xattr, so an unsigned bundle side-steps the
// first-launch Gatekeeper assessment on a default Mac.
//
// This is authorized-lab tooling. See pkg/smbserve for the honest rest-gaps
// (SMB 2.0.2 only, guest auth, read-only, not interop-verified vs real smbfs).
func cmdSMBServe() {
	var (
		root string
		addr = "0.0.0.0:4455"
	)

	args := os.Args[2:]
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--addr":
			i++
			if i < len(args) {
				addr = args[i]
			}
		case "--help", "-h":
			printSMBServeUsage()
			return
		default:
			if args[i][0] == '-' {
				fmt.Fprintf(os.Stderr, "unknown flag: %s\n", args[i])
				printSMBServeUsage()
				os.Exit(1)
			}
			if root != "" {
				fmt.Fprintf(os.Stderr, "error: only one export directory may be given\n")
				os.Exit(1)
			}
			root = args[i]
		}
	}

	if root == "" {
		fmt.Fprintln(os.Stderr, "error: an export directory is required")
		printSMBServeUsage()
		os.Exit(1)
	}

	srv, err := smbserve.NewServer(root, func(format string, a ...any) {
		fmt.Fprintf(os.Stderr, "    "+format+"\n", a...)
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: listen %s: %v\n", addr, err)
		os.Exit(1)
	}

	fmt.Printf("[*] SMB2 (read-only, guest) serving %q on %s\n", root, ln.Addr())
	fmt.Println("    ⚠  Unsigned/guest/read-only SMB 2.0.2 — authorized-lab delivery only.")
	fmt.Println("       Files copied from the mounted share arrive WITHOUT com.apple.quarantine,")
	fmt.Println("       so an unsigned .app can launch without the first-launch Gatekeeper prompt.")
	if p := portOf(ln.Addr()); p != "445" {
		fmt.Printf("    ℹ  Non-standard port %s: real macOS smbfs expects 445 (needs sudo/root to bind).\n", p)
		fmt.Printf("       Mount example: mount_smbfs -d 0777 //guest@HOST:%s/share /Volumes/x\n", p)
	} else {
		fmt.Println("    ℹ  Mount example: mount_smbfs //guest@HOST/share /Volumes/x")
	}
	fmt.Println("    ⚠  NOT interop-verified against a real smbfs/Finder client (see pkg/smbserve).")
	fmt.Println("       Ctrl-C to stop.")

	// Graceful shutdown on SIGINT/SIGTERM.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sig
		fmt.Fprintln(os.Stderr, "\n[*] shutting down")
		_ = srv.Close()
	}()

	if err := srv.Serve(ln); err != nil {
		fmt.Fprintf(os.Stderr, "error: serve: %v\n", err)
		os.Exit(1)
	}
}

// portOf extracts the port string from a net.Addr, or "" if it cannot.
func portOf(a net.Addr) string {
	if _, p, err := net.SplitHostPort(a.String()); err == nil {
		return p
	}
	return ""
}

func printSMBServeUsage() {
	fmt.Println()
	fmt.Println("Usage: kitgen smb-serve <dir> [--addr host:port]")
	fmt.Println()
	fmt.Println("  Serve a directory (e.g. a generated .app bundle) over a minimal read-only")
	fmt.Println("  SMB 2.0.2 guest share, so a client mounting it copies files out WITHOUT the")
	fmt.Println("  com.apple.quarantine xattr — the delivery half of the app-bundle/Gatekeeper")
	fmt.Println("  technique (pair `kitgen generate --app-bundle`).")
	fmt.Println()
	fmt.Println("Flags:")
	fmt.Println("  --addr host:port   Listen address (default 0.0.0.0:4455; real smbfs wants 445)")
	fmt.Println()
	fmt.Println("Rest-gaps: SMB 2.0.2 only, guest auth, read-only, NOT interop-verified against a")
	fmt.Println("real smbfs/Finder client. Authorized-lab use only. See pkg/smbserve for details.")
}
