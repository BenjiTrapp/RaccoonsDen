package canary

// RestGaps returns the honest list of what the burn-tripwire (canary) feature does
// and does NOT do — the Honesty-Contract surface. The controller `canary` command
// prints this so operators never over-trust a tripwire.
//
// The feature has four variants, layered by how much external infrastructure they
// need. V3 (mesh-native self-defense) needs nothing but the mesh; V4 (honeytoken
// decoys) needs only the local FS; V1 (DNS token) and V2 (HTTP drop-sink token) are
// the Sliver-analog passive tiers that need the operator's own authoritative zone /
// drop-sink AND the /api/canary/hit relay to surface a hit.
func RestGaps() []string {
	return []string{
		"V3 sandbox/debugger self-checks are HEURISTICS, not proof: a thin-but-legit VM (1 vCPU / <1 GB RAM) can false-positive, and a well-provisioned sandbox will pass. Tune the interval and reactions accordingly.",
		"V1 DNS and V2 HTTP tokens are BAKE-ONLY on the agent — they only fire an alarm if the operator runs the authoritative zone / drop-sink AND relays observed detonations to the loopback /api/canary/hit endpoint. No zone/sink = no passive trip.",
		"/api/canary/hit TRUSTS its caller: it cannot verify a hit came from a real resolution/fetch, and is loopback-only by design (tunnel your zone/sink webhook to localhost). It is a convenience sink, not an authentication boundary.",
		"No drop-sink POLLER is implemented — the operator must POST hits to /api/canary/hit (point the sink webhook at it). Auto-reading pkg/egress BackendDropSink/S3 is a documented rest-gap.",
		"V4 honeyfile read-detection relies on access-time (atime): on relatime/noatime mounts (the common default) a plain read may NOT update atime, so a read can go unseen. Placement/enumeration tripwires are more reliable than read tripwires there.",
		"Passive trips (V1/V2) have NO on-target reaction: by the time the operator's zone sees a resolution the agent may be gone or unreachable, so morph/scrub cannot be driven on the agent — only notify + operator-side rebuild.",
		"The morph reaction rebuilds+signs a fresh variant but does NOT auto-push: a canary trip identifies a BUILD (BuildID), not the SHA-256 hash BlueCheck's peer inventory is keyed on, so peer resolution finds no match (honest P5 blast-radius outcome — the operator gets a ready-to-push variant + an explicit note, not an unsolicited fleet push).",
		"The canary Config.BuildID is minted at assembly and differs from the linker-minted buildtag.BuildID; the operator must record the mapping to correlate a trip back to a specific build (surfaced in the bake summary).",
		"scrub is opt-in and LOCAL: it is the agent self-terminating/scrubbing before the operator hears about it — there is no remote confirmation the scrub completed.",
	}
}
