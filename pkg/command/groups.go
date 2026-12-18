package command

//go:generate go run ./gen

// GroupOf returns the capability group a registered command belongs to. ok is
// false for a name no group claims.
//
// The answer exists so a core that does not carry a command can name, in its
// refusal, the capability the operator would need ("needs capability
// \"recon\""). Without it that text would read `capability ""`, which is
// indistinguishable from a bug.
//
// ok=false covers two different things and the caller must not conflate them.
// A name the tier table has never heard of is genuinely unknown. A name the tier
// table carries as Tier A needs no group because it is never refused. And seven
// Tier C names (see ungroupedCore in groups_test.go) are core commands that no
// build tag gates, so no group exists to name.
//
// The table behind it is generated and committed rather than derived from
// pkg/capmod/plan at init: see gen/groups.go for why that import is avoided.
func GroupOf(name string) (group string, ok bool) {
	group, ok = groupTable[name]
	return group, ok
}
