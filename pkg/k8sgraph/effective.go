package k8sgraph

import (
	"strings"

	"internal/sync-mesh/pkg/k8srecon"
)

// ─────────────────────────────────────────────────────────────────────────────
//  Effective permissions, derived from RBAC objects
//
//  THE PASS WITHOUT WHICH NOTHING MULTI-HOP WORKS, and it was missing from the
//  first version. Measured against the lab with FULL RBAC visibility: the graph
//  found exactly one path, and it was the trivial "I may already list secrets".
//  The intended chain — become rd-prod-deployer, who can create a
//  ClusterRoleBinding — was absent, because capability nodes were built only
//  from the FOOTHOLD's own SelfSubjectAccessReview answers. What some OTHER
//  identity may do is not in SSAR at all; it is written in RoleBindings and
//  Roles, and nothing read it.
//
//  So: for every binding, for every subject, for every rule of the role it
//  references, emit the capability the subject effectively holds. Capability
//  nodes are shared, so the movement edges wired in capabilities.go then apply
//  to ANY identity that reaches them — which is what turns "steal this token"
//  into "steal this token, and then you can bind cluster-admin".
//
//  SCOPE IS NOT OPTIONAL HERE. A ClusterRole bound by a ClusterRoleBinding
//  applies in every namespace; the same ClusterRole bound by a RoleBinding
//  applies in that namespace ONLY. Getting this wrong in the generous direction
//  invents cluster-wide power from a namespaced grant, which would make every
//  report useless.
// ─────────────────────────────────────────────────────────────────────────────

// verbExpansion maps the aggregate verbs to the concrete ones the capability
// wiring understands, so a role granting ["*"] is not silently inert.
var verbExpansion = []string{"get", "list", "create", "update", "patch", "delete", "impersonate", "escalate", "bind"}

// resourceExpansion is what a wildcard RESOURCE expands to. Deliberately NOT
// every resource in the API: only the ones that are escalation primitives, so a
// role with resources ["*"] produces the edges that matter instead of thousands
// that do not.
var resourceExpansion = []struct{ resource, subresource string }{
	{"clusterrolebindings", ""},
	{"rolebindings", ""},
	{"clusterroles", ""},
	{"pods", ""},
	{"pods", "exec"},
	{"secrets", ""},
	{"serviceaccounts", ""},
	{"serviceaccounts", "token"},
	{"deployments", ""},
	{"daemonsets", ""},
	{"nodes", "proxy"},
	{"mutatingwebhookconfigurations", ""},
}

// splitResource separates "pods/exec" into resource and subresource. RBAC rules
// write subresources with a slash — the opposite convention from
// SelfSubjectAccessReview, where they are separate fields. Mixing the two up is
// how exec permissions become invisible, so the conversion happens in exactly
// this one place.
func splitResource(res string) (resource, subresource string) {
	if i := strings.Index(res, "/"); i > 0 {
		return res[:i], res[i+1:]
	}
	return res, ""
}

// addEffectivePermissions wires every identity to what its bindings grant.
func addEffectivePermissions(g *Graph, rep *k8srecon.Report) {
	// Index roles so a binding can resolve its reference.
	roleByID := map[string]k8srecon.Role{}
	for _, r := range rep.Cluster.Roles {
		roleByID[idRole(r.ClusterScope, r.Namespace, r.Name)] = r
	}

	for _, b := range rep.Cluster.Bindings {
		roleClusterScope := b.RoleKind == "ClusterRole"
		roleNS := b.Namespace
		if roleClusterScope {
			roleNS = ""
		}
		rid := idRole(roleClusterScope, roleNS, b.RoleName)
		role, ok := roleByID[rid]
		if !ok {
			// A binding whose role cannot be resolved is either dangling (the
			// role does not exist) or simply not readable. Both are worth
			// recording, and neither may be silently treated as "grants
			// nothing": the first is a latent escalation, the second is
			// blindness.
			if len(rep.Cluster.Roles) > 0 {
				g.addNode(Node{
					ID: rid, Kind: KindRole, Name: b.RoleName, Namespace: roleNS,
					Label: b.RoleName,
					Attrs: map[string]string{
						"unresolved": "this " + b.RoleKind + " was referenced by " +
							bindingKindName(b.ClusterScope) + " " + b.Name + " but is not among the " +
							"roles that were read — either it does not exist (a dangling binding " +
							"that becomes live the moment someone creates it) or it was not visible",
					},
				})
			}
			continue
		}

		// The scope the grant actually applies in.
		capNS := b.Namespace
		if b.ClusterScope {
			capNS = "" // cluster-wide
		}

		for _, subj := range b.Subjects {
			sid := subjectID(struct{ Kind, Name, Namespace string }{subj.Kind, subj.Name, subj.Namespace})
			if g.NodeByID(sid) == nil {
				label := subj.Name
				if subj.Kind != "ServiceAccount" {
					label = subj.Kind + " " + subj.Name
				}
				g.addNode(Node{ID: sid, Kind: KindSA, Name: subj.Name,
					Namespace: subj.Namespace, Label: label})
			}
			wireRoleRules(g, rep, role, capNS, sid, b)
		}
	}
}

// wireRoleRules emits the capability nodes a role grants to one subject, and
// connects the subject to them.
func wireRoleRules(g *Graph, rep *k8srecon.Report, role k8srecon.Role, capNS, subjectNode string, b k8srecon.Binding) {
	grantedVia := bindingKindName(b.ClusterScope) + " " + b.Name + " → " + b.RoleKind + " " + b.RoleName

	emit := func(resource, subresource, verb string) {
		chk := k8srecon.AccessCheck{
			Namespace: capNS, Resource: resource, Subresource: subresource, Verb: verb,
		}
		res := resource
		if subresource != "" {
			res += "/" + subresource
		}
		where := capNS
		if where == "" {
			where = "cluster-wide"
		}
		attrs := map[string]string{
			"verb": verb, "resource": res, "scope": where,
			"granted_via": grantedVia,
		}
		if why := k8srecon.WhyAllowed(chk); why != "" {
			attrs["consequence"] = why
		}
		cid := g.addNode(Node{
			ID: idCapability(capNS, resource, subresource, verb), Kind: KindCapability,
			Name: verb + " " + res, Namespace: capNS, Label: verb + " " + res, Attrs: attrs,
		})
		g.addEdge(Edge{From: subjectNode, To: cid, Kind: EdgeHolds, Weight: weightFor(EdgeHolds),
			Why: "granted by " + grantedVia})
		wireCapability(g, rep, chk, cid)
	}

	for _, rule := range role.Rules {
		if len(rule.Resources) == 0 {
			continue // non-resource rules grant no object access
		}
		// ResourceNames narrows a rule to named objects. A rule limited to one
		// object name is a much weaker grant, and treating it as unlimited
		// would invent power — so it is recorded and skipped for the
		// capability wiring rather than silently widened.
		if len(rule.ResourceNames) > 0 {
			if n := g.NodeByID(idRole(role.ClusterScope, role.Namespace, role.Name)); n != nil {
				if n.Attrs == nil {
					n.Attrs = map[string]string{}
				}
				n.Attrs["narrowed"] = "some rules apply only to named objects (" +
					strings.Join(rule.ResourceNames, ", ") + "), which is a far weaker grant than " +
					"the verbs alone suggest"
			}
			continue
		}

		verbs := rule.Verbs
		if containsAny(verbs, "*") {
			verbs = verbExpansion
		}
		for _, res := range rule.Resources {
			if res == "*" {
				for _, rx := range resourceExpansion {
					for _, v := range verbs {
						emit(rx.resource, rx.subresource, v)
					}
				}
				continue
			}
			resource, subresource := splitResource(res)
			for _, v := range verbs {
				emit(resource, subresource, v)
			}
		}
	}
}
