package recon

// TCC (Transparency, Consent & Control) awareness — mac-5.
//
// macOS gates access to protected resources (Full Disk Access, Screen
// Recording, Accessibility, Camera, Microphone, …) behind TCC. A rascal that
// blindly attempts a TCC-gated operation either fails silently or triggers a
// user-visible consent prompt — both are OPSEC-relevant. TCCStatus lets the
// operator see, BEFORE acting, which permissions the rascal's own process
// already holds and which gated operations would fail or prompt.
//
// Design constraints (honesty contract):
//   - Read-only and side-effect-free. The only permission we can determine
//     without an intrusive, prompt-triggering probe is Full Disk Access, which
//     we test by attempting to open a TCC-protected file (a denied open is a
//     benign EPERM — FDA denial does NOT prompt the user). Screen Recording,
//     Accessibility, Camera and Microphone are reported "unknown" because the
//     only reliable probe is to attempt the capability, which WOULD prompt.
//   - Never overstate. A statically-mapped, un-probed permission is labelled
//     "unknown", never "granted"/"denied".
//   - Warn, don't no-op. The operation→permission gate table is emitted so a
//     blank/unknown field is read as "will prompt or fail if attempted", not
//     as "safe to run".

// TCCPermission is the resolved state of one TCC-gated capability for the
// rascal's own process.
type TCCPermission struct {
	Name   string `json:"name"`   // e.g. "Full Disk Access"
	Status string `json:"status"` // granted | denied | unknown
	Method string `json:"method"` // how the status was determined
}

// OperationGate maps a rascal capability to the TCC permission it needs, with
// the resolved status of that permission carried through so the operator sees
// the consequence of attempting it.
type OperationGate struct {
	Operation  string `json:"operation"`  // rascal capability, e.g. "keychain harvest"
	Permission string `json:"permission"` // TCC permission it requires
	Status     string `json:"status"`     // resolved status of Permission (granted|denied|unknown)
	Note       string `json:"note,omitempty"`
}

// TCCReport is the result of a TCC-awareness probe.
type TCCReport struct {
	Supported   bool            `json:"supported"` // false on non-darwin
	Permissions []TCCPermission `json:"permissions"`
	Gates       []OperationGate `json:"gates"`
	Notes       []string        `json:"notes,omitempty"`
}

// TCCStatus probes the rascal's current TCC posture. On non-darwin it returns a
// Supported=false report (TCC is a macOS-only mechanism) rather than an error,
// so the caller can render a clean "not applicable" message.
func TCCStatus() *TCCReport { return tccProbe() }

// buildGates joins the static operation→permission map to the resolved
// per-permission statuses. Shared by all platforms so the gate list is
// identical everywhere (only the resolved statuses differ).
func buildGates(status map[string]string) []OperationGate {
	// Each rascal capability and the TCC permission it depends on. Kept in
	// one place so mac-1/mac-2/mac-7 land with their gate already documented.
	type spec struct{ op, perm, note string }
	specs := []spec{
		{"keychain harvest", "Full Disk Access", "reading login.keychain-db / the SecItem store; also subject to per-item keychain ACLs + the user's login password"},
		{"file harvest under ~/Library", "Full Disk Access", "browser profiles, Mail, Messages, etc. live under TCC-protected paths"},
		{"Teams local-log read (covert channel)", "Full Disk Access", "another app's ~/Library/Application Support is FDA-gated on modern macOS"},
		{"screen capture", "Screen Recording", "un-probed: the only reliable check triggers a consent prompt"},
		{"keystroke/UI automation", "Accessibility", "un-probed: attempting AX APIs prompts the user"},
		{"webcam capture", "Camera", "un-probed: attempting capture prompts the user"},
		{"microphone capture", "Microphone", "un-probed: attempting capture prompts the user"},
	}
	gates := make([]OperationGate, 0, len(specs))
	for _, s := range specs {
		st := status[s.perm]
		if st == "" {
			st = "unknown"
		}
		gates = append(gates, OperationGate{
			Operation:  s.op,
			Permission: s.perm,
			Status:     st,
			Note:       s.note,
		})
	}
	return gates
}
