//go:build nocap_recon

// The capability-stripped build of the harness.
//
// `dllhunt` lives under the recon capset, so in a `nocap_recon` build the
// command does not exist and neither can a harness for it. This says so instead
// of leaving the package with no Go files, which is a build error rather than an
// answer.
package main

import "fmt"

func main() {
	fmt.Println("dllhuntprobe: built with -tags nocap_recon, so the dllhunt command is not " +
		"compiled in and there is nothing to probe. Rebuild without that tag.")
}
