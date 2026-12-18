package k8srecon

import (
	"context"
	"errors"
	"sort"
	"time"
)

// Run performs the enumeration and returns the report.
//
// ORDER MATTERS AND IS NOT ARBITRARY:
//
//  1. The foothold is identified from the token's own claims, with no API call
//     and no permission. If everything after this is denied, the report still
//     names who we are — which is the single most useful fact.
//  2. Permissions come next, because SSRR/SSAR are always allowed and they say
//     which of the later steps are worth attempting at all.
//  3. Object enumeration last, each step degrading on its own.
//
// Run never returns an error for a denied step. It returns one only when the
// client cannot be built at all (no token, no CA), because that is the one case
// where there is nothing to report.
func Run(ctx context.Context, opts Options) (*Report, error) {
	opts.withDefaults()

	rep := &Report{
		Mode:        opts.Mode,
		CollectedAt: time.Now().UTC(),
	}

	// ── 1. identity, for free ────────────────────────────────────────────
	rep.Foothold = DetectFoothold(opts)
	if !rep.Foothold.InCluster && opts.Token == "" && opts.Bearer == "" {
		return rep, errors.New("not running in a Kubernetes pod and no token supplied " +
			"(looked for " + opts.SADir + "/token)")
	}

	c, err := NewClient(opts, rep)
	if err != nil {
		return rep, err
	}
	rep.APIServer = c.BaseURL()

	if v, err := c.ServerVersion(ctx); err == nil {
		rep.ServerVersion = v
	}

	// ── 2. which namespaces are in scope ────────────────────────────────
	ownNS := rep.Foothold.Namespace
	nsSet := map[string]bool{}
	var scope []string
	addNS := func(ns string) {
		if ns == "" || nsSet[ns] {
			return
		}
		nsSet[ns] = true
		scope = append(scope, ns)
	}
	addNS(ownNS)
	for _, ns := range opts.Namespaces {
		addNS(ns)
	}

	// Recon mode stops before object enumeration — it is the "what does this
	// token actually have?" answer and nothing more.
	if opts.Mode == ModeRecon {
		if opts.BruteforceNamespaces {
			hits := c.DiscoverReachableNamespaces(ctx, ownNS, opts.NamespaceWordlist, nsSet)
			rep.Cluster.ReachableNamespaces = hits
			for _, h := range hits {
				addNS(h.Name)
			}
		}
		// Namespaces are listed if permitted, because knowing them changes the
		// SSRR scope — but nothing else is enumerated.
		for _, n := range c.Namespaces(ctx, ownNS) {
			addNS(n.Name)
		}
		rep.Permissions = c.CollectPermissions(ctx, scope)
		if rep.Foothold.PodName != "" {
			rep.Foothold.SelfPod = c.Pod(ctx, ownNS, rep.Foothold.PodName)
		}
		rep.CloudID = CloudIdentities(rep.Foothold, nil, podsOf(rep.Foothold), nil)
		rep.Notes = append(rep.Notes,
			"recon mode: identity, effective permissions and the capability matrix only. "+
				"No object enumeration, no graph — so an empty Cluster section here means "+
				"\"not collected\", not \"not present\".")
		sortReport(rep)
		return rep, nil
	}

	// ── 3. namespaces, then everything else ─────────────────────────────
	nsList := c.Namespaces(ctx, ownNS)
	rep.Cluster.Namespaces = nsList
	for _, n := range nsList {
		addNS(n.Name)
	}
	// Listing namespaces either worked (we now have them all) or did not. When
	// it did not, the bruteforce is the only way to see past our own namespace —
	// so it is worth running even when the operator did not ask, and the report
	// says it was done for that reason.
	if opts.BruteforceNamespaces || (len(nsList) <= 1 && opts.Mode == ModeOffensive) {
		if !opts.BruteforceNamespaces {
			c.Note("namespace listing was denied, so the built-in wordlist was probed to find " +
				"namespaces this identity can reach anyway. Pass BruteforceNamespaces to control this.")
		}
		hits := c.DiscoverReachableNamespaces(ctx, ownNS, opts.NamespaceWordlist, nsSet)
		rep.Cluster.ReachableNamespaces = hits
		for _, h := range hits {
			addNS(h.Name)
		}
	}

	rep.Permissions = c.CollectPermissions(ctx, scope)

	// Cluster-wide listing is attempted first and falls back per namespace.
	// Reviewer mode always wants the whole cluster; offensive mode tries it
	// because one allowed cluster-wide list is both cheaper and quieter than N
	// namespaced ones.
	clusterWide := opts.AllNamespaces || opts.Mode == ModeReviewer || opts.Mode == ModeOffensive

	rep.Cluster.ServiceAccounts = c.ServiceAccounts(ctx, scope, clusterWide)
	rep.Cluster.Pods = c.Pods(ctx, scope, clusterWide)
	rep.Cluster.Workloads = c.Workloads(ctx, scope, clusterWide)
	rep.Cluster.Secrets = c.Secrets(ctx, scope, clusterWide)
	rep.Cluster.ConfigMaps = c.ConfigMaps(ctx, scope, clusterWide)
	rep.Cluster.Nodes = c.Nodes(ctx)
	rep.Cluster.Roles = c.Roles(ctx, scope, clusterWide)
	rep.Cluster.Bindings = c.Bindings(ctx, scope, clusterWide)
	rep.Cluster.Webhooks = c.Webhooks(ctx)
	rep.Cluster.CRDs = c.CRDs(ctx)

	// The foothold's own pod is read by name even when listing failed: a pod
	// can usually read itself, and its spec is what the node-escape edges need.
	if rep.Foothold.PodName != "" {
		if p := findPod(rep.Cluster.Pods, ownNS, rep.Foothold.PodName); p != nil {
			rep.Foothold.SelfPod = p
		} else {
			rep.Foothold.SelfPod = c.Pod(ctx, ownNS, rep.Foothold.PodName)
		}
	}

	rep.CloudID = CloudIdentities(rep.Foothold, rep.Cluster.ServiceAccounts, rep.Cluster.Pods, rep.Cluster.Nodes)

	if opts.DumpSecrets {
		c.Note("DumpSecrets was set: secret VALUES are in this report. They are also in the " +
			"API server's audit log as individual reads, one per secret.")
	}
	if rep.Foothold.SelfPod == nil {
		c.Note("the foothold's own pod object could not be read, so its security context and " +
			"mounts are unknown — node-escape findings about THIS pod cannot be made.")
	}

	sortReport(rep)
	return rep, nil
}

// podsOf returns the foothold's own pod as a one-element slice, so the
// cloud-identity scan has something to look at in recon mode.
func podsOf(f Foothold) []Pod {
	if f.SelfPod == nil {
		return nil
	}
	return []Pod{*f.SelfPod}
}

func findPod(pods []Pod, ns, name string) *Pod {
	for i := range pods {
		if pods[i].Namespace == ns && pods[i].Name == name {
			return &pods[i]
		}
	}
	return nil
}

// sortReport makes the output deterministic. Not cosmetic: a report that
// reorders between runs cannot be diffed, and diffing two runs is how an
// operator sees what changed after they did something.
func sortReport(r *Report) {
	sort.Slice(r.Cluster.Namespaces, func(i, j int) bool {
		return r.Cluster.Namespaces[i].Name < r.Cluster.Namespaces[j].Name
	})
	sort.Slice(r.Cluster.ServiceAccounts, func(i, j int) bool {
		a, b := r.Cluster.ServiceAccounts[i], r.Cluster.ServiceAccounts[j]
		if a.Namespace != b.Namespace {
			return a.Namespace < b.Namespace
		}
		return a.Name < b.Name
	})
	sort.Slice(r.Cluster.Pods, func(i, j int) bool {
		a, b := r.Cluster.Pods[i], r.Cluster.Pods[j]
		if a.Namespace != b.Namespace {
			return a.Namespace < b.Namespace
		}
		return a.Name < b.Name
	})
	sort.Slice(r.Cluster.Workloads, func(i, j int) bool {
		a, b := r.Cluster.Workloads[i], r.Cluster.Workloads[j]
		if a.Namespace != b.Namespace {
			return a.Namespace < b.Namespace
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.Name < b.Name
	})
	sort.Slice(r.Cluster.Secrets, func(i, j int) bool {
		a, b := r.Cluster.Secrets[i], r.Cluster.Secrets[j]
		if a.Namespace != b.Namespace {
			return a.Namespace < b.Namespace
		}
		return a.Name < b.Name
	})
	sort.Slice(r.Cluster.ConfigMaps, func(i, j int) bool {
		a, b := r.Cluster.ConfigMaps[i], r.Cluster.ConfigMaps[j]
		if a.Namespace != b.Namespace {
			return a.Namespace < b.Namespace
		}
		return a.Name < b.Name
	})
	sort.Slice(r.Cluster.Nodes, func(i, j int) bool {
		return r.Cluster.Nodes[i].Name < r.Cluster.Nodes[j].Name
	})
	sort.Slice(r.Cluster.Roles, func(i, j int) bool {
		a, b := r.Cluster.Roles[i], r.Cluster.Roles[j]
		if a.ClusterScope != b.ClusterScope {
			return a.ClusterScope && !b.ClusterScope
		}
		if a.Namespace != b.Namespace {
			return a.Namespace < b.Namespace
		}
		return a.Name < b.Name
	})
	sort.Slice(r.Cluster.Bindings, func(i, j int) bool {
		a, b := r.Cluster.Bindings[i], r.Cluster.Bindings[j]
		if a.ClusterScope != b.ClusterScope {
			return a.ClusterScope && !b.ClusterScope
		}
		if a.Namespace != b.Namespace {
			return a.Namespace < b.Namespace
		}
		return a.Name < b.Name
	})
	sort.Slice(r.Cluster.Webhooks, func(i, j int) bool {
		return r.Cluster.Webhooks[i].Name < r.Cluster.Webhooks[j].Name
	})
	sort.Slice(r.Cluster.CRDs, func(i, j int) bool {
		return r.Cluster.CRDs[i].Name < r.Cluster.CRDs[j].Name
	})
	sort.Slice(r.CloudID, func(i, j int) bool {
		a, b := r.CloudID[i], r.CloudID[j]
		if a.Provider != b.Provider {
			return a.Provider < b.Provider
		}
		return a.Identity < b.Identity
	})
	sort.Slice(r.Degraded, func(i, j int) bool {
		return r.Degraded[i].Step < r.Degraded[j].Step
	})
}

// Summary is a one-screen text rendering, for the implant's own command output
// where a 400 KB JSON report is not what an operator wants to read first.
func (r *Report) Summary() string {
	var b stringsBuilder
	b.line("Kubernetes attack surface — mode %s, collected %s",
		string(r.Mode), r.CollectedAt.Format(time.RFC3339))
	if r.ServerVersion != "" {
		b.line("  API server      %s (%s)", r.APIServer, r.ServerVersion)
	}
	f := r.Foothold
	if !f.InCluster && f.Subject == "" {
		b.line("  NOT in a cluster: no ServiceAccount token was found.")
		return b.String()
	}
	b.line("  Foothold        %s", f.Subject)
	b.line("                  pod %s/%s on node %s", f.Namespace, f.PodName, orDash(f.NodeName))
	if len(f.Audiences) > 0 {
		b.line("                  token audiences: %v", f.Audiences)
	}
	if !f.ExpiresAt.IsZero() {
		b.line("                  token expires %s", f.ExpiresAt.Format(time.RFC3339))
	}

	allowed := 0
	for _, chk := range r.Permissions.Checks {
		if chk.Allowed {
			allowed++
		}
	}
	if r.Permissions.SSARSkipped {
		b.line("  Permissions     SSAR skipped by request — the matrix is UNKNOWN, not empty")
	} else {
		b.line("  Permissions     %d allowed capabilities out of %d checks per namespace scope",
			allowed, EscalationCheckCount())
	}
	for _, chk := range r.Permissions.Checks {
		if !chk.Allowed {
			continue
		}
		res := chk.Resource
		if chk.Subresource != "" {
			res += "/" + chk.Subresource
		}
		where := chk.Namespace
		if where == "" {
			where = "cluster-wide"
		}
		if why := WhyAllowed(chk); why != "" {
			b.line("    %-10s %-34s %s", chk.Verb, res+" ("+where+")", why)
		} else {
			b.line("    %-10s %-34s", chk.Verb, res+" ("+where+")")
		}
	}

	c := r.Cluster
	b.line("  Inventory       %d ns, %d sa, %d pods, %d workloads, %d secrets, %d nodes, %d roles, %d bindings, %d webhooks, %d crds",
		len(c.Namespaces), len(c.ServiceAccounts), len(c.Pods), len(c.Workloads),
		len(c.Secrets), len(c.Nodes), len(c.Roles), len(c.Bindings), len(c.Webhooks), len(c.CRDs))
	if len(c.ReachableNamespaces) > 0 {
		b.line("  Reached ns      %d namespace(s) found without listing them:", len(c.ReachableNamespaces))
		for _, h := range c.ReachableNamespaces {
			b.line("                  %-22s via %s", h.Name, h.Via)
			for _, r := range h.Rules {
				b.line("                    %v → %v", r.Verbs, r.Resources)
			}
		}
	}
	for _, ci := range r.CloudID {
		b.line("  Cloud bridge    [%s] %s", ci.Provider, ci.Mechanism)
		b.line("                  %s/%s → %s", ci.Namespace, ci.ServiceAccount, ci.Identity)
	}
	if len(r.Degraded) > 0 {
		b.line("  Denied          %d collection step(s) — listed in the report, because a cluster", len(r.Degraded))
		b.line("                  that could not be read is not the same as a clean one:")
		shown := 0
		for _, d := range r.Degraded {
			if shown >= 8 {
				b.line("                  … and %d more", len(r.Degraded)-shown)
				break
			}
			b.line("                  %-42s HTTP %d", d.Step, d.Status)
			shown++
		}
	}
	for _, n := range r.Notes {
		b.line("  note            %s", n)
	}
	b.line("")
	b.line("  This report is the INPUT to the attack-path engine; it contains no paths or")
	b.line("  findings of its own. Graph building and the inference rules run in the operator")
	b.line("  console (pkg/k8sgraph), which is why the implant does not carry them.")
	return b.String()
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}
