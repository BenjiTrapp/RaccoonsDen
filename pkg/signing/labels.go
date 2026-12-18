package signing

import "strings"

// Optional operator-label registry: a build-time map from an operator's KID
// (OperatorID — see OperatorID) to a human-readable, CANONICAL display handle.
//
// Purpose (docs/MULTI_OPERATOR.md M1): the multi-operator chat/presence handle
// otherwise comes from the free-form `--op-name` flag, which is self-reported and
// unbound to the signing key — so an operator could display under a colleague's
// name. When a label is registered for a KID, callers resolve the handle FROM the
// authenticated KID instead of trusting the wire's self-reported name, making the
// displayed handle verifiable (bound to the key). Unregistered keys keep the old
// free-form behaviour, clearly marked unverified.
//
// Labels are NOT secret (they are derived-from/paired-with public keys). Inject at
// build time alongside the operator keys, e.g.:
//
//	-ldflags "-X internal/sync-mesh/pkg/signing.publicKeyB64=<opA_pub>,<opB_pub>
//	          -X internal/sync-mesh/pkg/signing.operatorLabels=<opA_kid>:alice,<opB_kid>:bob"
//
// where <op_kid> is signing.OperatorID(<op_pub>). An empty registry (the default)
// simply means every handle stays unverified — the feature is opt-in and never
// weakens the fail-closed key trust.
var (
	// operatorLabels is the injected, comma-separated "KID:label" registry.
	operatorLabels = ""

	// labelByKID is the parsed lookup. Populated once at init and by AddOperatorLabel.
	labelByKID = map[string]string{}
)

func init() {
	for _, entry := range strings.Split(operatorLabels, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		kid, label, ok := strings.Cut(entry, ":")
		kid, label = strings.TrimSpace(kid), strings.TrimSpace(label)
		if !ok || kid == "" || label == "" {
			panic("invalid operator label entry (want KID:label): " + entry)
		}
		labelByKID[kid] = label
	}
}

// OperatorLabel returns the canonical, key-bound display handle registered for a
// KID and true, or ("", false) when the KID has no registered label. The lookup is
// by the authenticated operator key identity (OperatorID), so the result is a
// VERIFIED handle — it cannot be spoofed by a self-reported name on the wire.
func OperatorLabel(kid string) (string, bool) {
	if kid == "" {
		return "", false
	}
	label, ok := labelByKID[kid]
	return label, ok
}

// AddOperatorLabel registers a KID→label binding at runtime. It mirrors
// AddOperatorKey for build-time tooling and tests that set the registry
// dynamically; production deployments should bake labels via -ldflags -X. There is
// deliberately no wire path that calls this — the label set, like the key set,
// cannot be extended by a remote peer.
func AddOperatorLabel(kid, label string) {
	kid, label = strings.TrimSpace(kid), strings.TrimSpace(label)
	if kid == "" || label == "" {
		return
	}
	labelByKID[kid] = label
}
