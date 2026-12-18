package k8sgraph

import (
	"strings"

	"internal/sync-mesh/pkg/k8srecon"
)

// RBAC rules. Written from the Kubernetes authorisation model: every one of
// these is a property of how RBAC evaluates, not a signature.
//
// ATT&CK IDs are the ones that describe the ACTION the finding enables, not a
// generic "cloud" bucket — T1098.004 for an added binding, T1134.001 for
// impersonation, and so on. A rule whose technique does not describe what an
// attacker would do with it has the wrong ID, and that is worse than none.

var rbacRules = []Rule{
	{
		ID: "RD-K8S-001", Title: "ServiceAccount bound to cluster-admin",
		Severity: SevCritical, ATTACK: []string{"T1078.003"}, Needs: []string{"rbac"},
		Check: func(c *ruleCtx) []Finding {
			var out []Finding
			for _, b := range c.rep.Cluster.Bindings {
				if !isAdminRole(b.RoleName, c.rep) {
					continue
				}
				for _, s := range b.Subjects {
					id := subjectID(struct{ Kind, Name, Namespace string }{s.Kind, s.Name, s.Namespace})
					out = append(out, c.find(
						s.Kind+" "+subjectLabel(s)+" holds "+b.RoleName+" through "+
							bindingKindName(b.ClusterScope)+" "+b.Name,
						[]string{id, idBinding(b.ClusterScope, b.Namespace, b.Name)},
						[]string{bindingKindName(b.ClusterScope) + " " + b.Name + " → " + b.RoleKind + " " + b.RoleName,
							"subject: " + s.Kind + " " + subjectLabel(s)},
						"Replace the admin grant with a role scoped to what this identity actually "+
							"needs. If it is a controller, read its own documentation for the minimal "+
							"rule set — almost none of them need cluster-admin."))
				}
			}
			return out
		},
	},
	{
		ID: "RD-K8S-002", Title: "Role grants verbs [*] on resources [*]",
		Severity: SevCritical, ATTACK: []string{"T1078.003"}, Needs: []string{"rbac"},
		Check: func(c *ruleCtx) []Finding {
			var out []Finding
			for _, r := range c.rep.Cluster.Roles {
				if !grantsEverything(r) || isBuiltinAdmin(r.Name) {
					continue
				}
				out = append(out, c.find(
					roleOmnipotenceReason(r),
					[]string{idRole(r.ClusterScope, r.Namespace, r.Name)},
					[]string{roleKindName(r.ClusterScope) + " " + r.Name + ": " + summariseRules(r.Rules)},
					"A wildcard rule is cluster-admin under another name, and it silently grows "+
						"with every API the cluster gains. Enumerate the verbs and resources."))
			}
			return out
		},
	},
	{
		ID: "RD-K8S-003", Title: "Identity can create ClusterRoleBindings",
		Severity: SevCritical, ATTACK: []string{"T1098.004", "T1078.003"}, Needs: []string{"rbac"},
		Check: func(c *ruleCtx) []Finding {
			return findingsForVerb(c, "clusterrolebindings", []string{"create"},
				"can bind any ClusterRole — including cluster-admin — to any subject, which is a "+
					"one-object route to full control",
				"Nothing but the RBAC controller should create ClusterRoleBindings. Remove the "+
					"verb; if a controller genuinely needs it, restrict it with resourceNames.")
		},
	},
	{
		ID: "RD-K8S-004", Title: "Identity holds the escalate verb",
		Severity: SevCritical, ATTACK: []string{"T1098.004"}, Needs: []string{"rbac"},
		Check: func(c *ruleCtx) []Finding {
			return findingsForVerb(c, "clusterroles", []string{"escalate"},
				"the escalate verb exists specifically to permit granting rights the grantor does "+
					"not hold, which removes the one guard RBAC has against privilege growth",
				"Remove `escalate`. It has no legitimate use outside the RBAC controller itself.")
		},
	},
	{
		ID: "RD-K8S-005", Title: "Identity can bind roles stronger than itself",
		Severity: SevHigh, ATTACK: []string{"T1098.004"}, Needs: []string{"rbac"},
		Check: func(c *ruleCtx) []Finding {
			return findingsForVerb(c, "clusterroles", []string{"bind"},
				"the bind verb permits attaching a role whose permissions exceed the binder's own",
				"Remove `bind`, or pin it to specific roles with resourceNames.")
		},
	},
	{
		ID: "RD-K8S-006", Title: "Identity can rewrite an existing ClusterRole",
		Severity: SevHigh, ATTACK: []string{"T1098.004"}, Needs: []string{"rbac"},
		Check: func(c *ruleCtx) []Finding {
			return findingsForVerb(c, "clusterroles", []string{"update", "patch"},
				"an existing ClusterRole that is already bound can be widened in place — no new "+
					"binding appears, which is considerably quieter than creating one",
				"Separate who may author roles from who may be bound to them.")
		},
	},
	{
		ID: "RD-K8S-007", Title: "Identity can impersonate ServiceAccounts",
		Severity: SevCritical, ATTACK: []string{"T1134.001"}, Needs: []string{"rbac"},
		Check: func(c *ruleCtx) []Finding {
			return findingsForVerb(c, "serviceaccounts", []string{"impersonate"},
				"any ServiceAccount can be assumed with a single request header: no pod, no token "+
					"to steal, and the audit entry names the impersonator only if anyone reads the "+
					"impersonatedUser field",
				"Impersonation is for human break-glass, not for workloads. Remove it from any "+
					"ServiceAccount.")
		},
	},
	{
		ID: "RD-K8S-008", Title: "Identity can impersonate groups (system:masters)",
		Severity: SevCritical, ATTACK: []string{"T1134.001"}, Needs: []string{"rbac"},
		Check: func(c *ruleCtx) []Finding {
			return findingsForVerb(c, "groups", []string{"impersonate"},
				"impersonating the group system:masters is authorised unconditionally by the API "+
					"server — RBAC is not consulted at all, so no role or binding limits it",
				"Remove group impersonation entirely. There is no way to scope it safely.")
		},
	},
	{
		ID: "RD-K8S-009", Title: "Identity can mint tokens for other ServiceAccounts",
		Severity: SevHigh, ATTACK: []string{"T1528", "T1134.001"}, Needs: []string{"rbac"},
		Check: func(c *ruleCtx) []Finding {
			return findingsForVerb(c, "serviceaccounts/token", []string{"create"},
				"a TokenRequest returns a working credential for another identity, and the call "+
					"looks like what every kubelet does thousands of times a day",
				"Restrict with resourceNames to the specific ServiceAccounts a controller must "+
					"issue tokens for.")
		},
	},
	{
		ID: "RD-K8S-010", Title: "Identity can exec into pods",
		Severity: SevHigh, ATTACK: []string{"T1609", "T1552.001"}, Needs: []string{"rbac"},
		Check: func(c *ruleCtx) []Finding {
			return findingsForVerb(c, "pods/exec", []string{"create"},
				"exec reaches inside another pod, where its mounted ServiceAccount token is simply "+
					"a file — so this is identity theft, not just command execution",
				"exec is a debugging grant. Scope it to a namespace, prefer ephemeral containers "+
					"with an audited approval, and alert on it.")
		},
	},
	{
		ID: "RD-K8S-011", Title: "Identity can read secrets cluster-wide",
		Severity: SevCritical, ATTACK: []string{"T1552.007"}, Needs: []string{"rbac"},
		Check: func(c *ruleCtx) []Finding {
			var out []Finding
			for _, b := range c.rep.Cluster.Bindings {
				if !b.ClusterScope {
					continue
				}
				role := findRole(c.rep, b.RoleKind == "ClusterRole", b.Namespace, b.RoleName)
				if role == nil || !ruleAllows(role.Rules, "secrets", "", []string{"get", "list"}) {
					continue
				}
				for _, s := range b.Subjects {
					out = append(out, c.find(
						s.Kind+" "+subjectLabel(s)+" can read every secret in the cluster via "+
							b.RoleName,
						[]string{subjectID(struct{ Kind, Name, Namespace string }{s.Kind, s.Name, s.Namespace})},
						[]string{"ClusterRoleBinding " + b.Name + " → " + b.RoleName,
							"rules: " + summariseRules(role.Rules)},
						"Cluster-wide secret read is equivalent to holding every credential the "+
							"cluster has, including those for systems outside it. Scope to namespaces, "+
							"and prefer a secret store with per-workload policy."))
				}
			}
			return out
		},
	},
	{
		ID: "RD-K8S-012", Title: "Dangling RoleBinding subject",
		Severity: SevMedium, ATTACK: []string{"T1098.004"}, Needs: []string{"rbac", "sa"},
		Check: func(c *ruleCtx) []Finding {
			known := map[string]bool{}
			for _, sa := range c.rep.Cluster.ServiceAccounts {
				known[sa.Namespace+"/"+sa.Name] = true
			}
			var out []Finding
			for _, b := range c.rep.Cluster.Bindings {
				for _, s := range b.Subjects {
					if s.Kind != "ServiceAccount" {
						continue
					}
					ns := s.Namespace
					if ns == "" {
						ns = b.Namespace
					}
					if known[ns+"/"+s.Name] {
						continue
					}
					out = append(out, c.find(
						bindingKindName(b.ClusterScope)+" "+b.Name+" grants "+b.RoleName+
							" to ServiceAccount "+ns+"/"+s.Name+", which does not exist",
						[]string{idBinding(b.ClusterScope, b.Namespace, b.Name)},
						[]string{"binding " + b.Name + " → " + b.RoleKind + " " + b.RoleName,
							"missing subject: " + ns + "/" + s.Name},
						"A dangling binding is inert until somebody creates a ServiceAccount with "+
							"that name — at which point the grant activates silently. Anyone who can "+
							"create ServiceAccounts in "+ns+" can claim it. Delete the binding."))
				}
			}
			return out
		},
	},
	{
		ID: "RD-K8S-013", Title: "Aggregated ClusterRole can be extended by labelling",
		Severity: SevMedium, ATTACK: []string{"T1098.004"}, Needs: []string{"rbac"},
		Check: func(c *ruleCtx) []Finding {
			var out []Finding
			for _, r := range c.rep.Cluster.Roles {
				if len(r.AggregationLabels) == 0 {
					continue
				}
				var sels []string
				for _, m := range r.AggregationLabels {
					for k, v := range m {
						sels = append(sels, k+"="+v)
					}
				}
				out = append(out, c.find(
					"ClusterRole "+r.Name+" aggregates other roles by label selector",
					[]string{idRole(true, "", r.Name)},
					append([]string{"selectors: " + strings.Join(sels, ", ")},
						"anyone who can create a ClusterRole with those labels extends this one "+
							"without modifying it"),
					"Aggregation is a feature, but it means the effective permission set is not "+
						"visible in this object. Audit who may create or label ClusterRoles."))
			}
			return out
		},
	},
	{
		ID: "RD-K8S-014", Title: "Identity can create pods (identity of its choosing)",
		Severity: SevHigh, ATTACK: []string{"T1610", "T1078.003"}, Needs: []string{"rbac"},
		Check: func(c *ruleCtx) []Finding {
			return findingsForVerb(c, "pods", []string{"create"},
				"a pod spec chooses its own serviceAccountName, host mounts and privileges — so "+
					"this single verb is identity assumption AND node access, with no exploit",
				"Pod creation should go through a controller, not a user-facing identity. Where it "+
					"must exist, pair it with an admission policy (Pod Security Admission "+
					"`restricted`) that forbids host access and privilege.")
		},
	},
	{
		ID: "RD-K8S-015", Title: "Identity can patch workloads and inherit their identity",
		Severity: SevHigh, ATTACK: []string{"T1098.004", "T1610"}, Needs: []string{"rbac"},
		Check: func(c *ruleCtx) []Finding {
			var out []Finding
			for _, res := range []string{"deployments", "daemonsets", "statefulsets", "replicasets", "cronjobs", "jobs"} {
				out = append(out, findingsForVerb(c, res, []string{"patch", "update"},
					"a workload's pod template names its ServiceAccount, so whoever can change the "+
						"template inherits that identity on the next rollout — and can add a "+
						"privileged container at the same time",
					"Separate deploy permissions from the identities workloads run as. A GitOps "+
						"controller that reverts drift also turns this into a detectable event.")...)
			}
			return out
		},
	},
	{
		ID: "RD-K8S-016", Title: "Identity can create DaemonSets (a pod on every node)",
		Severity: SevCritical, ATTACK: []string{"T1610"}, Needs: []string{"rbac"},
		Check: func(c *ruleCtx) []Finding {
			return findingsForVerb(c, "daemonsets", []string{"create"},
				"a DaemonSet schedules a pod on EVERY node, which is the widest foothold a single "+
					"object can produce — and if its template is privileged, that is root on every "+
					"host in the cluster",
				"DaemonSet creation belongs to platform automation only.")
		},
	},
	{
		ID: "RD-K8S-017", Title: "Identity can reach the kubelet API (nodes/proxy)",
		Severity: SevCritical, ATTACK: []string{"T1609"}, Needs: []string{"rbac"},
		Check: func(c *ruleCtx) []Finding {
			return findingsForVerb(c, "nodes/proxy", []string{"create", "get"},
				"the kubelet's own API runs commands in any pod on that node and reads their "+
					"environments — and the request is logged as a node proxy, not as an exec",
				"nodes/proxy is needed by the API server and metrics collection, not by workloads. "+
					"Remove it and alert on its use.")
		},
	},
	{
		ID: "RD-K8S-018", Title: "Identity can create mutating admission webhooks",
		Severity: SevCritical, ATTACK: []string{"T1554", "T1610"}, Needs: []string{"rbac"},
		Check: func(c *ruleCtx) []Finding {
			return findingsForVerb(c, "mutatingwebhookconfigurations", []string{"create", "update", "patch"},
				"a mutating webhook rewrites objects as they are admitted, so it injects into "+
					"workloads that do not exist yet — persistence that survives deleting every pod",
				"Webhook configuration is cluster infrastructure. Restrict it, and monitor the "+
					"objects themselves for changes.")
		},
	},
	{
		ID: "RD-K8S-019", Title: "Identity can delete validating webhooks (removing a guard)",
		Severity: SevHigh, ATTACK: []string{"T1562.001"}, Needs: []string{"rbac"},
		Check: func(c *ruleCtx) []Finding {
			return findingsForVerb(c, "validatingwebhookconfigurations", []string{"delete", "update", "patch"},
				"deleting or weakening a validating webhook removes the control that would have "+
					"refused a privileged pod — an enabling step rather than an escalation itself",
				"Treat admission configuration as tamper-evident: restrict writes and alert on them.")
		},
	},
	{
		ID: "RD-K8S-020", Title: "Identity can approve certificate signing requests",
		Severity: SevCritical, ATTACK: []string{"T1098.004", "T1649"}, Needs: []string{"rbac"},
		Check: func(c *ruleCtx) []Finding {
			return findingsForVerb(c, "certificatesigningrequests/approval", []string{"update", "create"},
				"approving a CSR yields a client certificate for whatever subject was requested, "+
					"including a group the API server trusts unconditionally — and a certificate "+
					"does not expire when a token would",
				"CSR approval belongs to the controller manager. Where a custom approver exists, "+
					"pin which signerNames it may approve.")
		},
	},
	{
		ID: "RD-K8S-021", Title: "Identity can modify its own namespace's RoleBindings",
		Severity: SevHigh, ATTACK: []string{"T1098.004"}, Needs: []string{"rbac"},
		Check: func(c *ruleCtx) []Finding {
			return findingsForVerb(c, "rolebindings", []string{"create", "update", "patch"},
				"a namespaced binding can grant any ClusterRole's rules INSIDE that namespace, "+
					"which includes reading its secrets and exec'ing its pods",
				"RoleBinding writes are an administrative action even inside one namespace.")
		},
	},
	{
		ID: "RD-K8S-022", Title: "Identity can delete pods (forcing a mutated template to run)",
		Severity: SevMedium, ATTACK: []string{"T1489"}, Needs: []string{"rbac"},
		Check: func(c *ruleCtx) []Finding {
			return findingsForVerb(c, "pods", []string{"delete"},
				"on its own this is disruption; combined with a workload patch it is the trigger "+
					"that makes the mutated template run now rather than at the next deploy",
				"Low severity alone. Review it together with workload write permissions.")
		},
	},
	{
		ID: "RD-K8S-023", Title: "Default ServiceAccount carries permissions",
		Severity: SevHigh, ATTACK: []string{"T1078.003"}, Needs: []string{"rbac"},
		Check: func(c *ruleCtx) []Finding {
			var out []Finding
			for _, b := range c.rep.Cluster.Bindings {
				for _, s := range b.Subjects {
					if s.Kind != "ServiceAccount" || s.Name != "default" {
						continue
					}
					ns := s.Namespace
					if ns == "" {
						ns = b.Namespace
					}
					out = append(out, c.find(
						"the `default` ServiceAccount in "+ns+" is bound to "+b.RoleName,
						[]string{idSA(ns, "default")},
						[]string{bindingKindName(b.ClusterScope) + " " + b.Name + " → " + b.RoleKind + " " + b.RoleName},
						"Every pod that does not name a ServiceAccount gets `default`. Granting it "+
							"anything means granting it to workloads nobody reviewed. Bind to a named "+
							"ServiceAccount instead."))
				}
			}
			return out
		},
	},
	{
		ID: "RD-K8S-024", Title: "Identity can list or read all pods cluster-wide",
		Severity: SevLow, ATTACK: []string{"T1613"}, Needs: []string{"rbac"},
		Check: func(c *ruleCtx) []Finding {
			var out []Finding
			for _, b := range c.rep.Cluster.Bindings {
				if !b.ClusterScope {
					continue
				}
				role := findRole(c.rep, b.RoleKind == "ClusterRole", "", b.RoleName)
				if role == nil || !ruleAllows(role.Rules, "pods", "", []string{"list"}) {
					continue
				}
				if isAdminRole(b.RoleName, c.rep) {
					continue // already reported as cluster-admin, louder
				}
				for _, s := range b.Subjects {
					out = append(out, c.find(
						s.Kind+" "+subjectLabel(s)+" can list every pod in the cluster",
						[]string{subjectID(struct{ Kind, Name, Namespace string }{s.Kind, s.Name, s.Namespace})},
						[]string{"ClusterRoleBinding " + b.Name + " → " + b.RoleName},
						"Not an escalation, but it is the reconnaissance that makes one efficient: "+
							"pod specs expose every workload's identity, its mounts and any inline "+
							"environment credentials."))
				}
			}
			return out
		},
	},
	{
		ID: "RD-K8S-025", Title: "Role scoped by resourceNames (weaker than it looks)",
		Severity: SevInfo, ATTACK: nil, Needs: []string{"rbac"},
		Check: func(c *ruleCtx) []Finding {
			var out []Finding
			for _, r := range c.rep.Cluster.Roles {
				for _, rule := range r.Rules {
					if len(rule.ResourceNames) == 0 {
						continue
					}
					out = append(out, c.find(
						roleKindName(r.ClusterScope)+" "+r.Name+" restricts some verbs to named "+
							"objects",
						[]string{idRole(r.ClusterScope, r.Namespace, r.Name)},
						[]string{"verbs " + strings.Join(rule.Verbs, ",") + " on " +
							strings.Join(rule.Resources, ",") + " limited to " +
							strings.Join(rule.ResourceNames, ", ")},
						"Reported so the graph's own limits are visible: this tool does NOT model "+
							"resourceNames when wiring capabilities, so it treats such a rule as "+
							"granting nothing rather than guessing. Verify by hand whether the named "+
							"objects matter."))
					break
				}
			}
			return out
		},
	},
}

// ── helpers ──────────────────────────────────────────────────────────────────

func roleKindName(clusterScope bool) string {
	if clusterScope {
		return "ClusterRole"
	}
	return "Role"
}

func subjectLabel(s k8srecon.Subject) string {
	if s.Namespace != "" {
		return s.Namespace + "/" + s.Name
	}
	return s.Name
}

func findRole(rep *k8srecon.Report, clusterScope bool, ns, name string) *k8srecon.Role {
	for i := range rep.Cluster.Roles {
		r := &rep.Cluster.Roles[i]
		if r.Name != name || r.ClusterScope != clusterScope {
			continue
		}
		if !clusterScope && r.Namespace != ns {
			continue
		}
		return r
	}
	return nil
}

// isAdminRole reports whether a role name grants everything — by looking at its
// rules where possible, and falling back to the built-in name only when the
// object itself was not readable.
func isAdminRole(name string, rep *k8srecon.Report) bool {
	if r := findRole(rep, true, "", name); r != nil {
		return grantsEverything(*r)
	}
	return name == "cluster-admin"
}

func isBuiltinAdmin(name string) bool { return name == "cluster-admin" }

// ruleAllows reports whether any rule grants one of verbs on resource.
func ruleAllows(rules []k8srecon.PolicyRule, resource, subresource string, verbs []string) bool {
	want := resource
	if subresource != "" {
		want = resource + "/" + subresource
	}
	for _, r := range rules {
		resMatch := containsAny(r.Resources, want) || containsAny(r.Resources, "*")
		if !resMatch {
			continue
		}
		if containsAny(r.Verbs, "*") {
			return true
		}
		for _, v := range verbs {
			if containsAny(r.Verbs, v) {
				return true
			}
		}
	}
	return false
}

// findingsForVerb is the shape most RBAC rules share: find every identity whose
// bindings grant <verbs> on <resource>, and report each one with the binding
// that did it as evidence.
func findingsForVerb(c *ruleCtx, resource string, verbs []string, consequence, remediation string) []Finding {
	res, sub := splitResource(resource)
	var out []Finding
	seen := map[string]bool{}

	for _, b := range c.rep.Cluster.Bindings {
		roleClusterScope := b.RoleKind == "ClusterRole"
		roleNS := b.Namespace
		if roleClusterScope {
			roleNS = ""
		}
		role := findRole(c.rep, roleClusterScope, roleNS, b.RoleName)
		if role == nil || !ruleAllows(role.Rules, res, sub, verbs) {
			continue
		}
		// A role that grants everything is reported by RD-K8S-001/002; listing
		// it again under every individual verb would bury the specific findings
		// under dozens of duplicates of the same fact.
		if grantsEverything(*role) {
			continue
		}
		scope := "namespace " + b.Namespace
		if b.ClusterScope {
			scope = "cluster-wide"
		}
		for _, s := range b.Subjects {
			sid := subjectID(struct{ Kind, Name, Namespace string }{s.Kind, s.Name, s.Namespace})
			key := sid + "|" + b.Name
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, c.find(
				s.Kind+" "+subjectLabel(s)+" may "+strings.Join(verbs, "/")+" "+resource+
					" ("+scope+"): "+consequence,
				[]string{sid, idRole(roleClusterScope, roleNS, b.RoleName)},
				[]string{
					bindingKindName(b.ClusterScope) + " " + b.Name + " → " + b.RoleKind + " " + b.RoleName,
					roleKindName(roleClusterScope) + " " + b.RoleName + ": " + summariseRules(role.Rules),
				},
				remediation))
		}
	}
	return out
}
