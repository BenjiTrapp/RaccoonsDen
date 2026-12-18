//go:build !nocap_recon

// Command dllhuntprobe runs pkg/dllhunt on the host it is executed on.
//
// A VERIFICATION HARNESS, NOT A PRODUCT SURFACE. It exists so the Windows half
// of pkg/dllhunt can be measured on a real Windows host before any of it is
// trusted: the attacker-relative DACL walk, the KnownDLLs hive read, the
// registry enumeration, the HijackLibs correlation and the loader-verify probe
// are all Windows-only code paths that the dev host cannot execute, so until
// this runs they are Compile-only.
//
// It takes the same flags the `dllhunt` peer command does, so what is measured
// here is the same code an operator drives — not a parallel path that could
// diverge from it.
//
//	GOOS=windows GOARCH=arm64 go build -o dllhuntprobe.exe ./cmd/dllhuntprobe
//	dllhuntprobe.exe --lpe-only
//	dllhuntprobe.exe --target notepad.exe --verify-load --scope C:\Temp
//
// IT GOES THROUGH pkg/command, NOT pkg/dllhunt. cmd/privescprobe imports its
// engine directly, which avoids any capset coupling — but then the harness is
// measuring a path the operator does not take. Here the flag parsing is part of
// what needs verifying (the first version rejected `--lpe-only`, the spelling
// every piece of documentation showed), so the harness drives the real command
// and inherits its `!nocap_recon` build tag, with a stub beside it for the
// capability-stripped build.
//
// Same posture as cmd/pegraphprobe and cmd/privescprobe.
package main

import (
	"context"
	"fmt"
	"os"
	"strings"

	"internal/sync-mesh/pkg/reconcmd"
)

func main() {
	args := strings.Join(os.Args[1:], " ")
	c := reconcmd.NewDLLHuntCommand()
	out, err := c.Execute(context.Background(), args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "dllhuntprobe: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(out)
}
