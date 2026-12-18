// Command phantomprobe detonates the Phantom DLL Hollowing BOF through the real
// in-memory COFF loader.
//
// A VERIFICATION HARNESS, NOT A PRODUCT SURFACE. bof-src/phantom's site
// selector is tested natively against real PEs, and the object is compile- and
// symbol-verified — but until this runs, NtCreateSection(SEC_IMAGE), the
// transacted write and the implant itself are Compile-only. This turns the
// README's "RUNTIME UNVERIFIED" into a measurement.
//
//	GOOS=windows GOARCH=amd64 go build -o phantomprobe.exe ./cmd/phantomprobe
//	phantomprobe.exe probe          # select a host DLL + a site; writes/maps nothing
//	phantomprobe.exe map            # implant, DO NOT execute
//	phantomprobe.exe txf            # transacted implant, DO NOT execute
//	phantomprobe.exe map exec       # implant AND run the payload
//	phantomprobe.exe txf noexec C:\Stage\signed.dll   # name the host DLL
//
// EXECUTION IS OPT-IN AND SEPARATE, for the reason the BOF itself separates
// them: implanting and executing are two decisions, and `map`/`txf` without
// exec is how the mapping is verified to have landed before anything runs in
// it. The default payload is a `ret` — the smallest thing that proves a thread
// can start at the implanted address and come back.
//
// Same posture as cmd/pegraphprobe and cmd/dllhuntprobe.
package main

import (
	"fmt"
	"os"
	"strings"

	"internal/sync-mesh/pkg/bof"
	"internal/sync-mesh/pkg/bof/phantombof"
)

func main() {
	mode := phantombof.ModeProbe
	if len(os.Args) > 1 {
		mode = strings.ToLower(os.Args[1])
	}
	exec := len(os.Args) > 2 && strings.EqualFold(os.Args[2], "exec")
	host := ""
	if len(os.Args) > 3 {
		host = os.Args[3]
	}

	if !phantombof.ValidMode(mode) {
		fmt.Fprintf(os.Stderr, "unknown mode %q (want %v)\n", mode, phantombof.Modes())
		os.Exit(2)
	}
	if !bof.LoaderActive {
		fmt.Fprintln(os.Stderr, "the COFF loader is not compiled into this build")
		os.Exit(1)
	}

	obj, err := phantombof.Object("windows", "x64")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Object: %v\n", err)
		os.Exit(1)
	}

	// A bare `ret`. Enough to prove a thread starts at the implanted address and
	// returns; anything larger would be testing the payload rather than the
	// mapping. Padded so the selector has a realistic size to place.
	payload := make([]byte, 256)
	payload[0] = 0xC3
	for i := 1; i < len(payload); i++ {
		payload[i] = 0x90
	}

	fmt.Printf("phantomprobe — mode=%s exec=%v payload=%d bytes obj=%d bytes host=%s\n",
		mode, exec, len(payload), len(obj), map[bool]string{true: "(search System32)", false: host}[host == ""])

	bof.ResetOutput()
	res := bof.Run(obj, "go", phantombof.Args(mode, payload, exec, host))
	// res.Output already carries the collected Beacon output; concatenating
	// GetOutput() as well printed the whole run twice.
	out := res.Output
	if out == "" {
		out = bof.GetOutput()
	}
	// The BOF emits one BeaconPrintf per line and the loader concatenates them
	// without separators, so a run reads as one long line. Split on the
	// message prefixes the BOF uses.
	for _, m := range []string{"[*] ", "[+] ", "[-] ", "[!] "} {
		out = strings.ReplaceAll(out, m, "\n"+m)
	}
	fmt.Println(strings.TrimSpace(out))
	if res.Err != nil {
		fmt.Fprintf(os.Stderr, "Run: %v\n", res.Err)
		os.Exit(1)
	}

	// The BOF reports every failure through CALLBACK_ERROR, which the loader
	// renders inline — so a run that "succeeded" but printed a [-] line is a
	// failure, and the harness must not report it as a pass.
	if strings.Contains(out, "[-]") {
		fmt.Fprintln(os.Stderr, "\nthe BOF reported an error (a [-] line above)")
		os.Exit(1)
	}
	fmt.Println("\n[harness] no error lines — see the BOF output above for what was proven")
}
