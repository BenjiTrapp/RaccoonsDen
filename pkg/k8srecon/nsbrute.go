package k8srecon

import (
	"context"
	"sort"
	"strings"
	"sync"
)

// ─────────────────────────────────────────────────────────────────────────────
//  Finding namespaces without the permission to list namespaces
//
//  THE OBVIOUS MECHANISM DOES NOT WORK, and this is measured, not assumed.
//
//  The intuitive probe — GET an object every namespace has (its `default`
//  ServiceAccount, the kube-root-ca.crt ConfigMap, the Namespace object) and
//  treat 404 as "absent" and 403 as "present but unreadable" — is wrong.
//  Measured against k3s v1.31 with an identity holding no permission in the
//  target namespace:
//
//      GET /api/v1/namespaces/rd-prod/serviceaccounts/default                 403
//      GET /api/v1/namespaces/definitely-not-real-xyz99/serviceaccounts/default 403
//
//  A real namespace and a nonexistent one answer IDENTICALLY, because RBAC is
//  evaluated BEFORE the object is looked up. Treating 403 as confirmation
//  produced 108 "confirmed" namespaces in a cluster that has 8 — a 100% false
//  positive rate on everything it added. The first version of this file did
//  exactly that.
//
//  WHAT DOES WORK is SelfSubjectRulesReview, for two reasons. It is granted to
//  every authenticated identity (system:basic-user), so it never answers 403;
//  and it answers the question that actually matters here — not "does this
//  namespace exist" but "do I hold any permission in it". A namespace we cannot
//  touch contributes no edge to an attack path, so its existence is not
//  interesting. Measured, as the foothold:
//
//      SSRR rd-prod                     → pods/exec [create get]   ← a real hop
//      SSRR rd-secrets                  → baseline only
//      SSRR tenant-a                    → baseline only
//      SSRR definitely-not-real-xyz99   → baseline only
//
//  So the probe below reports REACHABLE namespaces, and says so in those words.
//  A 200 on the object probe is still used as a second, weaker signal, because
//  it does prove both existence and readability — but a 403 is discarded.
// ─────────────────────────────────────────────────────────────────────────────

// defaultNamespaceWordlist is the built-in guess list: Kubernetes' own
// namespaces, the ones every major platform installs, and the conventional
// application names. Ordered roughly by how likely a hit is, so a truncated
// run still covers the useful ones.
var defaultNamespaceWordlist = []string{
	// Kubernetes itself
	"default", "kube-system", "kube-public", "kube-node-lease",
	// Platform / add-ons that hold credentials or run privileged
	"ingress-nginx", "cert-manager", "monitoring", "logging", "observability",
	"prometheus", "grafana", "loki", "tempo", "jaeger", "elastic-system",
	"argocd", "argo", "argo-rollouts", "flux-system", "tekton-pipelines",
	"external-secrets", "vault", "sealed-secrets", "kyverno", "gatekeeper-system",
	"velero", "cattle-system", "rancher", "longhorn-system", "rook-ceph",
	"istio-system", "linkerd", "cilium", "calico-system", "tigera-operator",
	"kubernetes-dashboard", "metallb-system", "openebs", "local-path-storage",
	"kube-flannel", "traefik", "kong", "contour-system", "knative-serving",
	"keda", "karpenter", "cluster-autoscaler", "aws-load-balancer-controller",
	"amazon-cloudwatch", "gmp-system", "gke-managed-system", "azure-system",
	"crossplane-system", "capi-system", "cluster-api",
	// Conventional application namespaces
	"prod", "production", "staging", "stage", "dev", "development", "test",
	"testing", "qa", "uat", "preprod", "pre-prod", "sandbox", "demo",
	"app", "apps", "api", "backend", "frontend", "web", "data", "db",
	"database", "cache", "queue", "jobs", "workers", "internal", "shared",
	"platform", "infra", "infrastructure", "core", "services", "tools",
	"ci", "cd", "cicd", "build", "registry", "harbor", "gitlab", "jenkins",
	"security", "secops", "audit", "compliance", "backup", "ops", "hidden-ops",
	"secrets", "foothold", "tenant-a", "tenant-b", "customer", "customers",
}

// DefaultNamespaceWordlistSize lets a caller state the real number.
func DefaultNamespaceWordlistSize() int { return len(defaultNamespaceWordlist) }

// universalResources are the rules EVERY authenticated identity holds through
// the system:basic-user ClusterRole. A namespace whose SSRR answer contains
// nothing else is not reachable, so these have to be subtracted or every
// candidate looks like a hit.
var universalResources = map[string]bool{
	"selfsubjectaccessreviews":  true,
	"selfsubjectrulesreviews":   true,
	"selfsubjectreviews":        true,
	"localsubjectaccessreviews": true,
}

// namespaceCandidates builds the guess list.
//
// WHY IT IS NOT JUST A WORDLIST. Measured against the lab: the foothold sits in
// "rd-foothold" and the namespace holding the next hop is "rd-prod". A fixed
// wordlist contains "prod" and therefore finds NOTHING — and with it the whole
// exec → token → cluster-admin chain stays invisible, because SSRR is
// per-namespace and we never think to ask about a name we cannot guess.
//
// But one real namespace name is always known: our own. Namespaces in a cluster
// almost always share a convention, so the own name is split on its separators
// and each part is used as a prefix AND a suffix for every wordlist entry.
// "rd-foothold" therefore yields "rd-prod", "rd-secrets", "prod-rd" and so on,
// which is what makes the lab's chain findable.
//
// Cost is bounded and reported: len(words) × (1 + 2×parts) candidates, one
// SSRR each.
func namespaceCandidates(ownNS string, words []string) []string {
	if len(words) == 0 {
		words = defaultNamespaceWordlist
	}
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		// 63 characters is the DNS label limit a namespace name must satisfy, so
		// anything longer cannot exist and is not worth a request.
		if s == "" || len(s) > 63 || seen[s] {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	for _, w := range words {
		add(w)
	}
	for _, sep := range []string{"-", "_", "."} {
		for _, part := range strings.Split(ownNS, sep) {
			// Single characters generate noise without plausibility.
			if len(part) < 2 || part == ownNS {
				continue
			}
			for _, w := range words {
				add(part + "-" + w)
				add(w + "-" + part)
			}
		}
	}
	return out
}

// nsProbePaths are objects every namespace has. Only a 200 from one of these is
// used — see the file header for why a 403 proves nothing.
func nsProbePaths(ns string) []string {
	return []string{
		listPath("", "v1", ns, "serviceaccounts") + "/default",
		listPath("", "v1", ns, "configmaps") + "/kube-root-ca.crt",
		listPath("", "v1", "", "namespaces") + "/" + ns,
	}
}

// NamespaceHit is one discovered namespace and the evidence for it, because
// "guessed" and "listed" must never look the same in a report.
type NamespaceHit struct {
	Name string `json:"name"`
	// Via is "ssrr" (a permission was found there — strong, and the useful kind)
	// or "read" (an object was readable — proves existence).
	Via string `json:"via"`
	// Rules is what SSRR returned beyond the universal baseline.
	Rules []PolicyRule `json:"rules,omitempty"`
}

// DiscoverReachableNamespaces probes candidate names and returns the ones where
// this identity either holds a permission (SSRR) or can read a well-known
// object (HTTP 200).
//
// It does NOT claim to enumerate namespaces: a namespace that exists and that
// this identity cannot touch is invisible here, by design and by necessity.
func (c *Client) DiscoverReachableNamespaces(ctx context.Context, ownNS string, words []string, known map[string]bool) []NamespaceHit {
	candidates := namespaceCandidates(ownNS, words)

	var todo []string
	for _, ns := range candidates {
		if !known[ns] {
			todo = append(todo, ns)
		}
	}
	if len(todo) == 0 {
		return nil
	}

	var (
		mu    sync.Mutex
		hits  []NamespaceHit
		wg    sync.WaitGroup
		sem   = make(chan struct{}, c.opts.Concurrency)
		reads int
	)
	for _, ns := range todo {
		wg.Add(1)
		go func(ns string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			// SSRR first: always permitted, one request, and it answers the
			// question that matters.
			if rules, err := c.selfSubjectRulesQuiet(ctx, ns); err == nil {
				if interesting := beyondBaseline(rules); len(interesting) > 0 {
					mu.Lock()
					hits = append(hits, NamespaceHit{Name: ns, Via: "ssrr", Rules: interesting})
					mu.Unlock()
					return
				}
			}
			// Then the read probe. ONLY a 200 counts; a 403 is discarded
			// because a nonexistent namespace answers 403 just the same.
			for _, path := range nsProbePaths(ns) {
				if _, err := c.getQuiet(ctx, path); err == nil {
					mu.Lock()
					hits = append(hits, NamespaceHit{Name: ns, Via: "read"})
					reads++
					mu.Unlock()
					return
				}
			}
		}(ns)
	}
	wg.Wait()
	sort.Slice(hits, func(i, j int) bool { return hits[i].Name < hits[j].Name })

	c.Note("namespace discovery: " + fmtInt(len(todo)) + " candidate names probed (wordlist of " +
		fmtInt(len(words0(words))) + " plus names derived from this pod's own namespace convention); " +
		fmtInt(len(hits)) + " reachable. Probed with SelfSubjectRulesReview, which every identity may " +
		"call, so there are no permission-shaped false positives. A 403 on an object read is " +
		"DISCARDED as evidence: measured on this cluster, a nonexistent namespace answers 403 " +
		"exactly like a real one, because RBAC runs before the object lookup. These namespaces " +
		"were REACHED, not listed — one that exists but this identity cannot touch is invisible here.")
	return hits
}

func words0(w []string) []string {
	if len(w) == 0 {
		return defaultNamespaceWordlist
	}
	return w
}

// beyondBaseline strips the rules every authenticated identity holds, leaving
// only what is specific to this namespace.
func beyondBaseline(rules []PolicyRule) []PolicyRule {
	var out []PolicyRule
	for _, r := range rules {
		// Non-resource rules (the /.well-known/… paths) are part of the
		// baseline for every identity and say nothing about a namespace.
		if len(r.Resources) == 0 {
			continue
		}
		keep := false
		for _, res := range r.Resources {
			if !universalResources[res] {
				keep = true
				break
			}
		}
		if keep {
			out = append(out, r)
		}
	}
	return out
}

// selfSubjectRulesQuiet is SelfSubjectRules without recording a degradation,
// for the discovery sweep where a failure per candidate is unremarkable.
func (c *Client) selfSubjectRulesQuiet(ctx context.Context, namespace string) ([]PolicyRule, error) {
	body := map[string]any{
		"kind":       "SelfSubjectRulesReview",
		"apiVersion": "authorization.k8s.io/v1",
		"spec":       map[string]any{"namespace": namespace},
	}
	b, err := c.postQuiet(ctx, "/apis/authorization.k8s.io/v1/selfsubjectrulesreviews", body)
	if err != nil {
		return nil, err
	}
	return decodeSSRR(b)
}
