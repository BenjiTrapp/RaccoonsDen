//go:build !nocap_bof

package command

import (
	"fmt"
	"sync/atomic"

	"internal/sync-mesh/pkg/bof"
	"internal/sync-mesh/pkg/signing"
)

// Module S.6 — verify-before-execute policy for wire-delivered BOFs.
//
// A BOF that arrives over the mesh (bof / bof-preload / armory exec / armory
// push) is untrusted supply-chain input. openBOF checks the operator signature
// before the loader ever touches the object. Embedded BusyBOF tools ship inside
// the (signed/morphed) rascal binary and are not routed through this path.

// requireSignedBOFs is the strict-enforcement toggle. When true the rascal
// refuses to execute or cache any BOF that is not a valid operator-signed
// envelope. Default false so unsigned engagements keep working; enable with the
// rascal --require-signed-bofs flag.
var requireSignedBOFs atomic.Bool

// SetRequireSignedBOFs sets the strict BOF signature-enforcement posture.
func SetRequireSignedBOFs(on bool) { requireSignedBOFs.Store(on) }

// RequireSignedBOFs reports the current enforcement posture (for stealth-status).
func RequireSignedBOFs() bool { return requireSignedBOFs.Load() }

// openBOF applies the signature policy to a wire-delivered BOF blob and returns
// the bare payload the loader should execute.
//
//   - A valid signed envelope is always verified against the baked operator
//     key(s) and stripped to its payload (signed=true).
//   - A tampered / wrong-key envelope is a hard error — never executed.
//   - An unsigned blob is returned as-is only when strict enforcement is off;
//     under --require-signed-bofs it is refused.
func openBOF(blob []byte) (payload []byte, signed bool, err error) {
	payload, signed, err = bof.OpenSigned(blob, signing.VerifyRaw)
	if err != nil {
		return nil, false, err // framed but tampered / wrong key
	}
	if requireSignedBOFs.Load() && !signed {
		return nil, false, fmt.Errorf("unsigned BOF rejected: rascal enforces --require-signed-bofs (sign it operator-side with RD_SIGN_KEY)")
	}
	return payload, signed, nil
}
