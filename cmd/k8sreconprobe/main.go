// Command k8sreconprobe runs pkg/k8srecon from inside a pod.
//
// It exists to verify the enumerator against a REAL cluster from a REAL
// foothold, which is the only place the in-cluster paths (token claims,
// projected CA, the API service env vars) are exercised at all. The rascal's
// own `cloud k8s` command uses the same package; this is the minimal harness
// so a verification run needs no implant deployment.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"internal/sync-mesh/pkg/k8srecon"
)

func main() {
	var (
		mode      = flag.String("mode", "offensive", "offensive | recon | reviewer")
		asJSON    = flag.Bool("json", false, "emit the full JSON report")
		out       = flag.String("out", "", "write the JSON report to this file")
		brute     = flag.Bool("bruteforce-ns", false, "probe for namespaces that cannot be listed")
		stealth   = flag.Bool("stealth", false, "skip SSRR and SSAR entirely")
		skipSSAR  = flag.Bool("skip-ssar", false, "skip only the access-review matrix")
		dumpSec   = flag.Bool("dump-secrets", false, "read secret VALUES (loud)")
		timeout   = flag.Duration("timeout", 60*time.Second, "overall deadline")
		reqTmo    = flag.Duration("request-timeout", 15*time.Second, "per-request timeout")
		conc      = flag.Int("concurrency", 8, "max in-flight requests")
		allNS     = flag.Bool("all-namespaces", true, "try cluster-wide listing")
		namespace = flag.String("namespace", "", "extra namespace to include (repeatable, comma-separated)")
	)
	flag.Parse()

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	opts := k8srecon.Options{
		Mode:                 k8srecon.Mode(*mode),
		AllNamespaces:        *allNS,
		Timeout:              *reqTmo,
		Concurrency:          *conc,
		Stealth:              *stealth,
		SkipSSAR:             *skipSSAR,
		DumpSecrets:          *dumpSec,
		BruteforceNamespaces: *brute,
	}
	if *namespace != "" {
		opts.Namespaces = strings.Split(*namespace, ",")
	}

	rep, err := k8srecon.Run(ctx, opts)
	if err != nil {
		fmt.Fprintln(os.Stderr, "k8srecon:", err)
		// A report is still printed when there is one: a partial answer beats
		// an error message that throws the collected material away.
		if rep == nil {
			os.Exit(1)
		}
	}

	if *out != "" {
		b, _ := json.MarshalIndent(rep, "", "  ")
		if werr := os.WriteFile(*out, b, 0o600); werr != nil {
			fmt.Fprintln(os.Stderr, "write:", werr)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "wrote %s (%d bytes)\n", *out, len(b))
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
		return
	}
	fmt.Print(rep.Summary())
}
