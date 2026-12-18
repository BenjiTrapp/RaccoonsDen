//go:build !nocap_tap && !nocap_bof

package command

// interceptCaptureLib fetches the TLS-capture BOF and applies the signature
// policy — the one place the TAP capability reaches into the BOF capability.
//
// WHY IT IS A SEPARATE FUNCTION IN A SEPARATE FILE. intercept.go is tagged
// !nocap_tap and used to call bofCache and requireSignedBOFs directly, both of
// which live under !nocap_bof. That combination is reachable: `--caps tap`
// resolves to a tag set containing nocap_bof, and it DID NOT COMPILE —
// "undefined: bofCache". A build configuration an operator can ask for simply
// did not build, and nothing noticed because CI builds neither the capability
// profiles nor the custom combinations.
//
// The obvious fix — declaring that tap requires bof — would be wrong. The tap
// capability is three things: TLS intercept, the forward-MITM proxy, and the
// host-telemetry logtap. Only the first needs a BOF. Pulling bof in, or gating
// all of tap, would remove a proxy and a logtap that work perfectly without it.
//
// So the dependency is isolated to this one call instead, and the nocap_bof
// build gets the same function returning an honest error. See
// intercept_lib_nobof.go.

import "fmt"

func interceptCaptureLib(libID string) ([]byte, error) {
	lib, ok := bofCache.Fetch(libID)
	if !ok {
		return nil, fmt.Errorf("intercept: no cached library %q — push it first "+
			"(armory push / bof-preload)", libID)
	}
	// Same signature policy as bof-run: under strict enforcement the capture
	// library must have arrived through a verified signed envelope.
	if requireSignedBOFs.Load() && !bofCache.IsVerified(libID) {
		return nil, fmt.Errorf("intercept: library %s is unsigned: rascal "+
			"enforces --require-signed-bofs", libID)
	}
	return lib, nil
}
