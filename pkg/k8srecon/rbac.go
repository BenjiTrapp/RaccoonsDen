package k8srecon

import (
	"context"
	"encoding/json"
	"strings"
)

// ─────────────────────────────────────────────────────────────────────────────
//  RBAC: roles, cluster roles, and the bindings that connect them to subjects
//
//  This is the authorisation graph as DECLARED, which is a different thing from
//  the SSRR/SSAR answers. SSRR says what the foothold may do; RBAC objects say
//  what EVERY identity may do — which is what makes multi-hop paths findable at
//  all. An identity that can read RBAC sees the whole map; one that cannot
//  still has its own permissions, and the report says which case it was.
// ─────────────────────────────────────────────────────────────────────────────

type rbacRule struct {
	Verbs           []string `json:"verbs"`
	APIGroups       []string `json:"apiGroups"`
	Resources       []string `json:"resources"`
	ResourceNames   []string `json:"resourceNames"`
	NonResourceURLs []string `json:"nonResourceURLs"`
}

func toPolicyRules(in []rbacRule) []PolicyRule {
	if len(in) == 0 {
		return nil
	}
	out := make([]PolicyRule, 0, len(in))
	for _, r := range in {
		out = append(out, PolicyRule{
			Verbs: r.Verbs, APIGroups: r.APIGroups, Resources: r.Resources,
			ResourceNames: r.ResourceNames, NonResource: r.NonResourceURLs,
		})
	}
	return out
}

// Roles lists Roles and ClusterRoles into one slice, distinguished by
// ClusterScope. ClusterRoles are tried first because they are where the
// dangerous permissions almost always live.
func (c *Client) Roles(ctx context.Context, namespaces []string, clusterWide bool) []Role {
	const g, v = "rbac.authorization.k8s.io", "v1"
	var all []Role

	decode := func(clusterScope bool, b []byte) []Role {
		var out struct {
			Items []struct {
				Metadata        objectMeta `json:"metadata"`
				Rules           []rbacRule `json:"rules"`
				AggregationRule *struct {
					ClusterRoleSelectors []struct {
						MatchLabels map[string]string `json:"matchLabels"`
					} `json:"clusterRoleSelectors"`
				} `json:"aggregationRule"`
			} `json:"items"`
		}
		if err := json.Unmarshal(b, &out); err != nil {
			return nil
		}
		res := make([]Role, 0, len(out.Items))
		for _, it := range out.Items {
			r := Role{
				Name: it.Metadata.Name, Namespace: it.Metadata.Namespace, UID: it.Metadata.UID,
				ClusterScope: clusterScope, Rules: toPolicyRules(it.Rules),
			}
			if it.AggregationRule != nil {
				for _, s := range it.AggregationRule.ClusterRoleSelectors {
					if len(s.MatchLabels) > 0 {
						// An aggregated ClusterRole GROWS when someone labels a
						// new role to match. Controlling that label is therefore
						// a way to extend the aggregate without touching it.
						r.AggregationLabels = append(r.AggregationLabels, s.MatchLabels)
					}
				}
			}
			res = append(res, r)
		}
		return res
	}

	if b, err := c.get(ctx, "list clusterroles", listPath(g, v, "", "clusterroles")); err == nil {
		all = append(all, decode(true, b)...)
	}
	if clusterWide {
		if b, err := c.get(ctx, "list roles (cluster-wide)", listPath(g, v, "", "roles")); err == nil {
			return append(all, decode(false, b)...)
		}
	}
	for _, ns := range namespaces {
		if b, err := c.get(ctx, "list roles ("+ns+")", listPath(g, v, ns, "roles")); err == nil {
			all = append(all, decode(false, b)...)
		}
	}
	return all
}

// Bindings lists RoleBindings and ClusterRoleBindings.
func (c *Client) Bindings(ctx context.Context, namespaces []string, clusterWide bool) []Binding {
	const g, v = "rbac.authorization.k8s.io", "v1"
	var all []Binding

	decode := func(clusterScope bool, b []byte) []Binding {
		var out struct {
			Items []struct {
				Metadata objectMeta `json:"metadata"`
				RoleRef  struct {
					Kind string `json:"kind"`
					Name string `json:"name"`
				} `json:"roleRef"`
				Subjects []struct {
					Kind      string `json:"kind"`
					Name      string `json:"name"`
					Namespace string `json:"namespace"`
				} `json:"subjects"`
			} `json:"items"`
		}
		if err := json.Unmarshal(b, &out); err != nil {
			return nil
		}
		res := make([]Binding, 0, len(out.Items))
		for _, it := range out.Items {
			bd := Binding{
				Name: it.Metadata.Name, Namespace: it.Metadata.Namespace, UID: it.Metadata.UID,
				ClusterScope: clusterScope,
				RoleKind:     it.RoleRef.Kind, RoleName: it.RoleRef.Name,
			}
			for _, s := range it.Subjects {
				bd.Subjects = append(bd.Subjects, Subject{Kind: s.Kind, Name: s.Name, Namespace: s.Namespace})
			}
			res = append(res, bd)
		}
		return res
	}

	if b, err := c.get(ctx, "list clusterrolebindings", listPath(g, v, "", "clusterrolebindings")); err == nil {
		all = append(all, decode(true, b)...)
	}
	if clusterWide {
		if b, err := c.get(ctx, "list rolebindings (cluster-wide)", listPath(g, v, "", "rolebindings")); err == nil {
			return append(all, decode(false, b)...)
		}
	}
	for _, ns := range namespaces {
		if b, err := c.get(ctx, "list rolebindings ("+ns+")", listPath(g, v, ns, "rolebindings")); err == nil {
			all = append(all, decode(false, b)...)
		}
	}
	return all
}

// ─────────────────────────────────────────────────────────────────────────────
//  Admission webhooks
// ─────────────────────────────────────────────────────────────────────────────

// Webhooks lists mutating and validating webhook configurations.
//
// Control over a MUTATING webhook is injection into every future workload it
// matches — persistence plus cluster-wide reach in one object, and it survives
// everything short of someone reading the configuration. A VALIDATING webhook
// matters in the other direction: deleting it removes the control that would
// have blocked a privileged pod.
func (c *Client) Webhooks(ctx context.Context) []Webhook {
	const g, v = "admissionregistration.k8s.io", "v1"
	var all []Webhook

	for _, kind := range []struct{ resource, kind string }{
		{"mutatingwebhookconfigurations", "MutatingWebhookConfiguration"},
		{"validatingwebhookconfigurations", "ValidatingWebhookConfiguration"},
	} {
		b, err := c.get(ctx, "list "+kind.resource, listPath(g, v, "", kind.resource))
		if err != nil {
			continue
		}
		var out struct {
			Items []struct {
				Metadata objectMeta `json:"metadata"`
				Webhooks []struct {
					Name          string `json:"name"`
					FailurePolicy string `json:"failurePolicy"`
					SideEffects   string `json:"sideEffects"`
					ClientConfig  struct {
						URL     string `json:"url"`
						Service *struct {
							Namespace string `json:"namespace"`
							Name      string `json:"name"`
						} `json:"service"`
					} `json:"clientConfig"`
					Rules []struct {
						Operations  []string `json:"operations"`
						APIGroups   []string `json:"apiGroups"`
						APIVersions []string `json:"apiVersions"`
						Resources   []string `json:"resources"`
					} `json:"rules"`
				} `json:"webhooks"`
			} `json:"items"`
		}
		if err := json.Unmarshal(b, &out); err != nil {
			continue
		}
		for _, it := range out.Items {
			w := Webhook{Name: it.Metadata.Name, Kind: kind.kind, UID: it.Metadata.UID}
			for _, h := range it.Webhooks {
				e := WebhookEntry{
					Name: h.Name, FailurePolicy: h.FailurePolicy, SideEffects: h.SideEffects,
					ClientURL: h.ClientConfig.URL,
				}
				if h.ClientConfig.Service != nil {
					e.ServiceNS = h.ClientConfig.Service.Namespace
					e.ServiceName = h.ClientConfig.Service.Name
				}
				for _, r := range h.Rules {
					e.Operations = append(e.Operations, r.Operations...)
					e.Resources = append(e.Resources, r.Resources...)
					// A rule matching "*" on groups AND resources fires on
					// everything, which is what makes a mutating webhook a
					// cluster-wide injection point rather than a narrow one.
					if containsStr(r.APIGroups, "*") && containsStr(r.Resources, "*") {
						e.MatchesAll = true
					}
				}
				w.Hooks = append(w.Hooks, e)
			}
			all = append(all, w)
		}
	}
	return all
}

func containsStr(hay []string, needle string) bool {
	for _, h := range hay {
		if h == needle {
			return true
		}
	}
	return false
}

// ─────────────────────────────────────────────────────────────────────────────
//  CRDs, and the operators worth abusing
// ─────────────────────────────────────────────────────────────────────────────

// knownOperators maps a CRD group to the platform it belongs to. These are the
// operators that hold cluster-wide credentials or can create arbitrary
// workloads, so reaching their CRs is frequently a shorter path than RBAC:
// ArgoCD and Flux apply manifests as a privileged controller, External Secrets
// and Vault hand out credentials by design.
var knownOperators = map[string]string{
	"argoproj.io":                     "ArgoCD — an Application CR is applied by a privileged controller",
	"source.toolkit.fluxcd.io":        "Flux — a GitRepository/Kustomization is reconciled with controller privileges",
	"kustomize.toolkit.fluxcd.io":     "Flux — a Kustomization applies arbitrary manifests",
	"helm.toolkit.fluxcd.io":          "Flux — a HelmRelease installs arbitrary charts",
	"external-secrets.io":             "External Secrets — a CR pulls credentials out of a cloud secret store",
	"secrets-store.csi.x-k8s.io":      "Secrets Store CSI — mounts cloud secrets into a pod of your choosing",
	"vault.hashicorp.com":             "Vault — the agent injector reads credentials for annotated pods",
	"cert-manager.io":                 "cert-manager — can issue certificates, including for identities you pick",
	"crd.projectcalico.org":           "Calico — network policy control, which can disable segmentation",
	"cilium.io":                       "Cilium — network policy control, which can disable segmentation",
	"operator.tigera.io":              "Tigera — Calico operator, cluster-wide network control",
	"kyverno.io":                      "Kyverno — policy control; a mutating policy is an injection point",
	"constraints.gatekeeper.sh":       "Gatekeeper — policy control; deleting a constraint removes a guard",
	"velero.io":                       "Velero — backups contain every secret in the cluster",
	"postgresql.cnpg.io":              "CloudNativePG — database credentials and backups",
	"rbac.authorization.k8s.io":       "RBAC — not an operator, listed so an aggregated CRD group is never mistaken for one",
	"apps.kubeblocks.io":              "KubeBlocks — provisions databases with stored credentials",
	"serving.knative.dev":             "Knative — can run arbitrary images on demand",
	"tekton.dev":                      "Tekton — a TaskRun executes arbitrary steps with the pipeline's identity",
	"pipelines.kubeflow.org":          "Kubeflow Pipelines — arbitrary container execution",
	"minio.min.io":                    "MinIO operator — object storage credentials",
	"ceph.rook.io":                    "Rook/Ceph — storage admin credentials",
	"monitoring.coreos.com":           "Prometheus operator — can mount secrets and scrape internal endpoints",
	"elasticsearch.k8s.elastic.co":    "ECK — Elasticsearch credentials",
	"cluster.x-k8s.io":                "Cluster API — creates and controls whole clusters",
	"infrastructure.cluster.x-k8s.io": "Cluster API infrastructure — cloud credentials to build nodes",
}

// CRDs lists CustomResourceDefinitions and flags the ones belonging to an
// operator this tool knows how to abuse.
func (c *Client) CRDs(ctx context.Context) []CRD {
	b, err := c.get(ctx, "list customresourcedefinitions",
		listPath("apiextensions.k8s.io", "v1", "", "customresourcedefinitions"))
	if err != nil {
		return nil
	}
	var out struct {
		Items []struct {
			Metadata objectMeta `json:"metadata"`
			Spec     struct {
				Group string `json:"group"`
				Scope string `json:"scope"`
				Names struct {
					Kind   string `json:"kind"`
					Plural string `json:"plural"`
				} `json:"names"`
				Versions []struct {
					Name   string `json:"name"`
					Served bool   `json:"served"`
				} `json:"versions"`
			} `json:"spec"`
		} `json:"items"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return nil
	}
	res := make([]CRD, 0, len(out.Items))
	for _, it := range out.Items {
		d := CRD{
			Name: it.Metadata.Name, Group: it.Spec.Group, Scope: it.Spec.Scope,
			Kind: it.Spec.Names.Kind, Plural: it.Spec.Names.Plural,
		}
		for _, v := range it.Spec.Versions {
			if v.Served {
				d.Versions = append(d.Versions, v.Name)
			}
		}
		// Match on the group itself or any parent of it, so
		// "source.toolkit.fluxcd.io" and a future "foo.fluxcd.io" both land.
		for g, note := range knownOperators {
			if it.Spec.Group == g || strings.HasSuffix(it.Spec.Group, "."+g) {
				d.Operator = note
				break
			}
		}
		res = append(res, d)
	}
	return res
}

// ─────────────────────────────────────────────────────────────────────────────
//  Cloud identity: the bridges out of the cluster
// ─────────────────────────────────────────────────────────────────────────────

// cloudSAAnnotations maps the annotation (or label) a provider keys on to the
// provider and its mechanism. These are the real keys the three workload
// identity systems read — not a heuristic.
var cloudSAAnnotations = []struct {
	key, provider, mechanism string
	isLabel                  bool
}{
	{key: "eks.amazonaws.com/role-arn", provider: "aws", mechanism: "IRSA (IAM Roles for Service Accounts)"},
	{key: "iam.gke.io/gcp-service-account", provider: "gcp", mechanism: "GKE Workload Identity"},
	{key: "azure.workload.identity/client-id", provider: "azure", mechanism: "Azure Workload Identity"},
	{key: "azure.workload.identity/tenant-id", provider: "azure", mechanism: "Azure Workload Identity (tenant)"},
	// The label is what actually ENABLES the Azure mutating webhook, so an SA
	// with the client-id annotation but without this label is configured and
	// inert — a distinction worth reporting rather than flattening.
	{key: "azure.workload.identity/use", provider: "azure", mechanism: "Azure Workload Identity (webhook enabled)", isLabel: true},
}

// cloudTokenAudiences are the audiences a projected token carries when it is
// meant for a cloud STS rather than for the API server.
var cloudTokenAudiences = map[string]struct{ provider, mechanism string }{
	"sts.amazonaws.com":          {"aws", "projected token with the AWS STS audience — exchangeable for role credentials"},
	"api://AzureADTokenExchange": {"azure", "projected token with the Entra ID exchange audience"},
	"gcp":                        {"gcp", "projected token with a GCP audience"},
}

// CloudIdentities finds every bridge out of the cluster, from the material
// already enumerated plus the foothold's own token. No network calls of its
// own: a cloud-identity probe would touch the provider's metadata service,
// which is a separate, louder decision (pkg/cloud does that deliberately).
func CloudIdentities(f Foothold, sas []ServiceAccount, pods []Pod, nodes []Node) []CloudIdentity {
	var out []CloudIdentity
	seen := map[string]bool{}
	add := func(ci CloudIdentity) {
		key := ci.Provider + "|" + ci.Mechanism + "|" + ci.Namespace + "/" + ci.ServiceAccount + "|" + ci.Identity
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, ci)
	}

	for _, sa := range sas {
		for _, m := range cloudSAAnnotations {
			src := sa.Annotations
			if m.isLabel {
				src = sa.Labels
			}
			if v, ok := src[m.key]; ok {
				kind := "annotation"
				if m.isLabel {
					kind = "label"
				}
				add(CloudIdentity{
					Provider: m.provider, Mechanism: m.mechanism,
					ServiceAccount: sa.Name, Namespace: sa.Namespace, Identity: v,
					Evidence: kind + " " + m.key + "=" + v,
				})
			}
		}
	}

	// A projected token volume with a cloud audience is the other half of the
	// same mechanism, and it is visible even when the SA's annotations are not.
	for _, p := range pods {
		for _, v := range p.Volumes {
			for _, aud := range v.Audiences {
				if info, ok := cloudTokenAudiences[aud]; ok {
					add(CloudIdentity{
						Provider: info.provider, Mechanism: info.mechanism,
						ServiceAccount: p.ServiceAccount, Namespace: p.Namespace,
						Audiences: []string{aud},
						Evidence:  "pod " + p.Namespace + "/" + p.Name + " projects a token for audience " + aud,
					})
				}
			}
		}
	}

	// The foothold's OWN token audiences, which is the one case that needs no
	// permission whatsoever.
	for _, aud := range f.Audiences {
		if info, ok := cloudTokenAudiences[aud]; ok {
			add(CloudIdentity{
				Provider: info.provider, Mechanism: info.mechanism,
				ServiceAccount: f.ServiceAccount, Namespace: f.Namespace,
				Audiences: []string{aud},
				Evidence:  "the foothold's own token carries audience " + aud,
			})
		}
	}

	// A node's providerID says which cloud a node escape lands in, and node
	// instance credentials are usually broader than any workload identity.
	for _, n := range nodes {
		switch {
		case strings.HasPrefix(n.ProviderID, "aws://"):
			add(CloudIdentity{Provider: "aws",
				Mechanism: "node instance profile — reachable after a node escape, via IMDS",
				Identity:  n.ProviderID, Evidence: "node " + n.Name + " providerID=" + n.ProviderID})
		case strings.HasPrefix(n.ProviderID, "gce://"):
			add(CloudIdentity{Provider: "gcp",
				Mechanism: "node service account — reachable after a node escape, via the metadata server",
				Identity:  n.ProviderID, Evidence: "node " + n.Name + " providerID=" + n.ProviderID})
		case strings.HasPrefix(n.ProviderID, "azure://"):
			add(CloudIdentity{Provider: "azure",
				Mechanism: "node managed identity — reachable after a node escape, via Azure IMDS",
				Identity:  n.ProviderID, Evidence: "node " + n.Name + " providerID=" + n.ProviderID})
		}
	}
	return out
}
