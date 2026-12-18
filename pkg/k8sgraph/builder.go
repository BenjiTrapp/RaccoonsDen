package k8sgraph

import (
	"strings"

	"internal/sync-mesh/pkg/k8srecon"
)

// Build turns a report into a graph.
//
// Clean-room: built from the documented BEHAVIOUR of this class of tool and
// from the Kubernetes authorisation model, not from another implementation's
// source. The same approach this repo took with the ZAP-style crawler.
//
// The builder states FACTS and nothing else. It never scores, never calls
// anything dangerous, and never infers a finding — that is the rules' job in
// inference.go. Keeping the two apart is what makes a path auditable: every
// edge here can be checked against `kubectl get -o yaml`.
func Build(rep *k8srecon.Report) *Graph {
	g := &Graph{}
	if rep == nil {
		return g
	}

	// Carry the blind spots through verbatim. A graph built from a report that
	// could not read RBAC will have few paths BECAUSE it is blind, and saying so
	// is the difference between a finding and a false reassurance.
	for _, d := range rep.Degraded {
		g.Blind = append(g.Blind, d.Step+" ("+httpStatus(d.Status)+")")
	}

	addNamespaces(g, rep)
	foothold := addFoothold(g, rep)
	g.FootholdID = foothold

	addServiceAccounts(g, rep)
	addPods(g, rep)
	addWorkloads(g, rep)
	addNodes(g, rep)
	addSecrets(g, rep)
	addConfigMaps(g, rep)
	addRBAC(g, rep)
	addWebhooks(g, rep)
	addCloud(g, rep)

	// Capabilities and the movement edges they enable come last: they need every
	// object node to already exist, so an exec capability can point at the pods
	// it actually reaches.
	addCapabilities(g, rep)
	// Effective permissions from RBAC come after the foothold's own, so a
	// capability node already carries its SSAR-confirmed consequence before the
	// derived pass merges "granted via" into it.
	addEffectivePermissions(g, rep)
	addGoals(g, rep)

	if g.FootholdID != "" {
		noteIfBlindToRBAC(g, rep)
	}

	g.sortGraph()
	g.buildIndex()
	return g
}

func httpStatus(code int) string {
	if code == 0 {
		return "no response"
	}
	switch code {
	case 401:
		return "HTTP 401 unauthenticated"
	case 403:
		return "HTTP 403 denied"
	case 404:
		return "HTTP 404 absent"
	}
	return "HTTP " + itoa(code)
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	neg := i < 0
	if neg {
		i = -i
	}
	var b [12]byte
	p := len(b)
	for i > 0 {
		p--
		b[p] = byte('0' + i%10)
		i /= 10
	}
	if neg {
		p--
		b[p] = '-'
	}
	return string(b[p:])
}

func addNamespaces(g *Graph, rep *k8srecon.Report) {
	seen := map[string]bool{}
	add := func(name, via string) {
		if name == "" || seen[name] {
			return
		}
		seen[name] = true
		g.addNode(Node{
			ID: idNamespace(name), Kind: KindNamespace, Name: name,
			Label: name, Attrs: map[string]string{"discovered_via": via},
		})
	}
	for _, n := range rep.Cluster.Namespaces {
		add(n.Name, "listed")
	}
	// Reached namespaces are marked as such: they were never listed, and a
	// report that blurs the two overstates what the identity can see.
	for _, h := range rep.Cluster.ReachableNamespaces {
		add(h.Name, "reached by probe ("+h.Via+"), never listed")
	}
	add(rep.Foothold.Namespace, "the foothold's own namespace, from its token")
}

// addFoothold creates the origin. It is the foothold's ServiceAccount and not
// its pod, because every capability and every binding attaches to the identity:
// an attacker who leaves the pod keeps the SA.
func addFoothold(g *Graph, rep *k8srecon.Report) string {
	f := rep.Foothold
	if f.Namespace == "" || f.ServiceAccount == "" {
		// Nothing to anchor on. A graph with no origin is still worth returning
		// (the objects are informative) but no path can be found in it.
		g.Notes = append(g.Notes,
			"the foothold's identity could not be determined, so there is no origin and no path "+
				"can be computed. The object graph below is still what the report contained.")
		return ""
	}
	id := idSA(f.Namespace, f.ServiceAccount)
	attrs := map[string]string{
		"subject":      f.Subject,
		"token_source": f.TokenSource,
	}
	if len(f.Audiences) > 0 {
		attrs["token_audiences"] = strings.Join(f.Audiences, ", ")
	}
	if !f.ExpiresAt.IsZero() {
		attrs["token_expires"] = f.ExpiresAt.Format("2006-01-02T15:04:05Z")
	}
	g.addNode(Node{
		ID: id, Kind: KindSA, Name: f.ServiceAccount, Namespace: f.Namespace,
		Label: f.ServiceAccount, Attrs: attrs, Foothold: true,
	})
	if f.PodName != "" {
		pid := g.addNode(Node{
			ID: idPod(f.Namespace, f.PodName), Kind: KindPod,
			Name: f.PodName, Namespace: f.Namespace, Label: f.PodName,
			Attrs: map[string]string{"role": "the compromised pod"},
		})
		g.addEdge(Edge{From: pid, To: id, Kind: EdgeRunsAs, Weight: weightFor(EdgeRunsAs),
			Why: "pod " + f.Namespace + "/" + f.PodName + " runs as this ServiceAccount"})
	}
	return id
}

func addServiceAccounts(g *Graph, rep *k8srecon.Report) {
	for _, sa := range rep.Cluster.ServiceAccounts {
		attrs := map[string]string{}
		if sa.AutomountServiceAccountToken != nil && !*sa.AutomountServiceAccountToken {
			// An SA whose token is not automounted cannot be stolen out of a
			// pod, however powerful it is — a distinction the path search must
			// keep or it invents a step that does not work.
			attrs["automount_token"] = "false — its token is NOT mounted into pods by default"
		}
		for k, v := range sa.Annotations {
			if strings.Contains(k, "role-arn") || strings.Contains(k, "gcp-service-account") ||
				strings.Contains(k, "client-id") {
				attrs[k] = v
			}
		}
		if len(sa.Secrets) > 0 {
			attrs["legacy_token_secrets"] = strings.Join(sa.Secrets, ", ")
		}
		id := g.addNode(Node{
			ID: idSA(sa.Namespace, sa.Name), Kind: KindSA,
			Name: sa.Name, Namespace: sa.Namespace, Label: sa.Name, Attrs: attrs,
		})
		if sa.Namespace != "" {
			g.addEdge(Edge{From: id, To: idNamespace(sa.Namespace), Kind: EdgeInNamespace,
				Weight: weightFor(EdgeInNamespace)})
		}
	}
}

// skipIfPrivileged returns the added capabilities worth reporting. For a
// privileged container that is none of them: it already holds every capability,
// so listing SYS_ADMIN separately would be the same finding twice.
func skipIfPrivileged(c k8srecon.Container) []string {
	if c.Privileged {
		return nil
	}
	return c.AddedCaps
}

// podEscapeEdges returns the escape routes a pod spec actually offers, with the
// reason. A pod is not "privileged or not": the four routes differ in cost and
// in what they need, so they are separate edges.
func podEscapeEdges(p k8srecon.Pod) []struct {
	weight float64
	why    string
} {
	var out []struct {
		weight float64
		why    string
	}
	for _, c := range p.Containers {
		// privileged:true implies every capability, so the capability scan below
		// is skipped for it — but NOT the host-mount scan. A privileged
		// container that also mounts the host filesystem offers TWO routes with
		// different costs, and an early `continue` here dropped the second one
		// (caught by a test against the lab's node-escape pod, which has both).
		if c.Privileged {
			out = append(out, struct {
				weight float64
				why    string
			}{wEscapePrivileged,
				"container " + c.Name + " is privileged:true — it holds every capability and can " +
					"mount the host filesystem directly"})
		}
		for _, cap := range skipIfPrivileged(c) {
			switch strings.ToUpper(cap) {
			case "SYS_ADMIN":
				out = append(out, struct {
					weight float64
					why    string
				}{wEscapePrivileged,
					"container " + c.Name + " adds CAP_SYS_ADMIN, which permits mount() and is " +
						"escape-equivalent to privileged"})
			case "SYS_PTRACE":
				if p.HostPID {
					out = append(out, struct {
						weight float64
						why    string
					}{wEscapeHostPID,
						"container " + c.Name + " adds CAP_SYS_PTRACE and the pod shares the host " +
							"PID namespace — a host process can be attached to directly"})
				}
			case "SYS_MODULE":
				out = append(out, struct {
					weight float64
					why    string
				}{wEscapePrivileged,
					"container " + c.Name + " adds CAP_SYS_MODULE — it can load a kernel module"})
			case "DAC_READ_SEARCH", "DAC_OVERRIDE":
				out = append(out, struct {
					weight float64
					why    string
				}{wEscapeHostMount,
					"container " + c.Name + " adds CAP_" + strings.ToUpper(cap) +
						", which defeats file permissions on any mounted host path"})
			}
		}
		for _, hp := range c.MountedHostPath {
			host := strings.SplitN(hp, " → ", 2)[0]
			why := "container " + c.Name + " mounts host path " + hp
			switch {
			case host == "/" || host == "/etc" || strings.HasPrefix(host, "/etc/"):
				why += " — the host filesystem is writable from inside the container"
			case strings.Contains(host, "docker.sock") || strings.Contains(host, "containerd") ||
				strings.Contains(host, "crio"):
				why += " — the container runtime socket, which can start a privileged container"
			case strings.HasPrefix(host, "/var/log"):
				why += " — a known symlink route to arbitrary host file reads via the kubelet"
			}
			out = append(out, struct {
				weight float64
				why    string
			}{wEscapeHostMount, why})
		}
	}
	if p.HostPID && len(out) == 0 {
		out = append(out, struct {
			weight float64
			why    string
		}{wEscapeHostPID,
			"the pod shares the host PID namespace — host processes and their /proc are visible, " +
				"which leaks command lines and environment variables"})
	}
	return out
}

func addPods(g *Graph, rep *k8srecon.Report) {
	pods := rep.Cluster.Pods
	if rep.Foothold.SelfPod != nil {
		pods = append(pods, *rep.Foothold.SelfPod)
	}
	for _, p := range pods {
		attrs := map[string]string{}
		if p.Phase != "" {
			attrs["phase"] = p.Phase
		}
		var hostNS []string
		if p.HostPID {
			hostNS = append(hostNS, "hostPID")
		}
		if p.HostIPC {
			hostNS = append(hostNS, "hostIPC")
		}
		if p.HostNetwork {
			hostNS = append(hostNS, "hostNetwork")
		}
		if len(hostNS) > 0 {
			attrs["host_namespaces"] = strings.Join(hostNS, ", ")
		}
		var imgs []string
		for _, c := range p.Containers {
			if c.Image != "" {
				imgs = append(imgs, c.Image)
			}
			if c.Privileged {
				attrs["privileged"] = "container " + c.Name
			}
			if len(c.AddedCaps) > 0 {
				attrs["added_caps"] = strings.Join(c.AddedCaps, ", ")
			}
			if len(c.MountedHostPath) > 0 {
				attrs["host_mounts"] = strings.Join(c.MountedHostPath, "; ")
			}
			for k, v := range c.EnvPlaintext {
				// The VALUE is the finding, so it is carried. An operator who
				// has to go back to the cluster to read it has been given a
				// lead, not a credential.
				attrs["env:"+k] = v
			}
		}
		if len(imgs) > 0 {
			attrs["images"] = strings.Join(imgs, ", ")
		}
		if p.AutomountToken != nil && !*p.AutomountToken {
			attrs["automount_token"] = "false — this pod does NOT carry its SA token"
		}

		pid := g.addNode(Node{
			ID: idPod(p.Namespace, p.Name), Kind: KindPod,
			Name: p.Name, Namespace: p.Namespace, Label: p.Name, Attrs: attrs,
		})
		if p.Namespace != "" {
			g.addEdge(Edge{From: pid, To: idNamespace(p.Namespace), Kind: EdgeInNamespace,
				Weight: weightFor(EdgeInNamespace)})
		}
		if p.ServiceAccount != "" {
			said := g.addNode(Node{ID: idSA(p.Namespace, p.ServiceAccount), Kind: KindSA,
				Name: p.ServiceAccount, Namespace: p.Namespace, Label: p.ServiceAccount})
			g.addEdge(Edge{From: pid, To: said, Kind: EdgeRunsAs, Weight: weightFor(EdgeRunsAs),
				Why: "pod " + p.Namespace + "/" + p.Name + " runs as " + p.ServiceAccount})
			// THE token-theft edge: standing in a pod means reading the token it
			// mounts. Gated on automount, because a pod without the token
			// mounted offers nothing to steal.
			if p.AutomountToken == nil || *p.AutomountToken {
				g.addEdge(Edge{From: pid, To: said, Kind: EdgeStealsToken,
					Weight: weightFor(EdgeStealsToken), Loud: loudFor(EdgeStealsToken),
					Why: "read /var/run/secrets/kubernetes.io/serviceaccount/token inside this pod " +
						"to become " + p.ServiceAccount})
			}
		}
		if p.NodeName != "" {
			nid := g.addNode(Node{ID: idNode(p.NodeName), Kind: KindNode,
				Name: p.NodeName, Label: p.NodeName})
			g.addEdge(Edge{From: pid, To: nid, Kind: EdgeRunsOn, Weight: weightFor(EdgeRunsOn),
				Why: "scheduled on node " + p.NodeName})
			for _, esc := range podEscapeEdges(p) {
				g.addEdge(Edge{From: pid, To: nid, Kind: EdgeEscapesTo,
					Weight: esc.weight, Loud: loudFor(EdgeEscapesTo), Why: esc.why})
			}
		}
		for _, v := range p.Volumes {
			switch v.Type {
			case "secret":
				if v.SecretName == "" {
					continue
				}
				sid := g.addNode(Node{ID: idSecret(p.Namespace, v.SecretName), Kind: KindSecret,
					Name: v.SecretName, Namespace: p.Namespace, Label: v.SecretName})
				g.addEdge(Edge{From: pid, To: sid, Kind: EdgeMounts, Weight: weightFor(EdgeMounts),
					Why: "mounts secret " + v.SecretName + " as volume " + v.Name})
			case "configMap":
				if v.SecretName == "" {
					continue
				}
				cid := g.addNode(Node{ID: idConfigMap(p.Namespace, v.SecretName), Kind: KindConfigMap,
					Name: v.SecretName, Namespace: p.Namespace, Label: v.SecretName})
				g.addEdge(Edge{From: pid, To: cid, Kind: EdgeMounts, Weight: weightFor(EdgeMounts),
					Why: "mounts configmap " + v.SecretName + " as volume " + v.Name})
			}
		}
		for _, c := range p.Containers {
			for _, sn := range c.EnvFromSecret {
				sid := g.addNode(Node{ID: idSecret(p.Namespace, sn), Kind: KindSecret,
					Name: sn, Namespace: p.Namespace, Label: sn})
				g.addEdge(Edge{From: pid, To: sid, Kind: EdgeMounts, Weight: weightFor(EdgeMounts),
					Why: "container " + c.Name + " takes environment variables from secret " + sn})
			}
		}
	}
}

func addWorkloads(g *Graph, rep *k8srecon.Report) {
	for _, w := range rep.Cluster.Workloads {
		attrs := map[string]string{"kind": w.Kind}
		if w.Replicas != nil {
			attrs["replicas"] = itoa(int(*w.Replicas))
		}
		wid := g.addNode(Node{
			ID: idWorkload(w.Kind, w.Namespace, w.Name), Kind: KindWorkload,
			Name: w.Name, Namespace: w.Namespace,
			Label: w.Kind + " " + w.Name, Attrs: attrs,
		})
		if w.Namespace != "" {
			g.addEdge(Edge{From: wid, To: idNamespace(w.Namespace), Kind: EdgeInNamespace,
				Weight: weightFor(EdgeInNamespace)})
		}
		if w.ServiceAccount != "" {
			said := g.addNode(Node{ID: idSA(w.Namespace, w.ServiceAccount), Kind: KindSA,
				Name: w.ServiceAccount, Namespace: w.Namespace, Label: w.ServiceAccount})
			g.addEdge(Edge{From: wid, To: said, Kind: EdgeInheritsSA, Weight: weightFor(EdgeInheritsSA),
				Why: "its pod template runs as " + w.ServiceAccount +
					", so anyone who can change the template inherits that identity"})
		}
		// A DaemonSet runs on EVERY node, which makes it the widest foothold a
		// single workload can give. Recorded as an attribute because the
		// consequence belongs to the rules, not to the edge.
		if w.Kind == "DaemonSet" {
			if n := g.NodeByID(wid); n != nil {
				n.Attrs["spread"] = "a DaemonSet schedules a pod on every node"
			}
		}
	}
}

func addNodes(g *Graph, rep *k8srecon.Report) {
	for _, n := range rep.Cluster.Nodes {
		attrs := map[string]string{}
		if n.ProviderID != "" {
			attrs["provider_id"] = n.ProviderID
		}
		if n.KubeletVersion != "" {
			attrs["kubelet"] = n.KubeletVersion
		}
		if n.OSImage != "" {
			attrs["os"] = n.OSImage
		}
		if n.ContainerRT != "" {
			attrs["runtime"] = n.ContainerRT
		}
		if _, ok := n.Labels["node-role.kubernetes.io/control-plane"]; ok {
			attrs["control_plane"] = "true — this node runs the API server and holds its certificates"
		}
		g.addNode(Node{ID: idNode(n.Name), Kind: KindNode, Name: n.Name, Label: n.Name, Attrs: attrs})
	}

	// Root on a node can read every token mounted on it. This is what makes a
	// node escape worth its high price, and it has to be an EDGE or the path
	// stops at the node and never shows what the node buys.
	byNode := map[string][]k8srecon.Pod{}
	for _, p := range rep.Cluster.Pods {
		if p.NodeName != "" {
			byNode[p.NodeName] = append(byNode[p.NodeName], p)
		}
	}
	for nodeName, pods := range byNode {
		for _, p := range pods {
			if p.ServiceAccount == "" {
				continue
			}
			if p.AutomountToken != nil && !*p.AutomountToken {
				continue
			}
			g.addEdge(Edge{
				From: idNode(nodeName), To: idSA(p.Namespace, p.ServiceAccount),
				Kind: EdgeNodeOwnsPods, Weight: weightFor(EdgeNodeOwnsPods),
				Why: "root on " + nodeName + " reads the token of pod " + p.Namespace + "/" + p.Name +
					" from the kubelet's volume directory — no API call needed",
			})
		}
	}
}

func addSecrets(g *Graph, rep *k8srecon.Report) {
	for _, s := range rep.Cluster.Secrets {
		attrs := map[string]string{"type": s.Type}
		if len(s.Keys) > 0 {
			attrs["keys"] = strings.Join(s.Keys, ", ")
		}
		if len(s.Data) > 0 {
			attrs["values_pulled"] = "yes — this report contains the secret's contents"
		}
		sid := g.addNode(Node{ID: idSecret(s.Namespace, s.Name), Kind: KindSecret,
			Name: s.Name, Namespace: s.Namespace, Label: s.Name, Attrs: attrs})
		if s.Namespace != "" {
			g.addEdge(Edge{From: sid, To: idNamespace(s.Namespace), Kind: EdgeInNamespace,
				Weight: weightFor(EdgeInNamespace)})
		}
		// An SA-token secret IS that identity: holding its bytes is holding the
		// credential, with no expiry to wait out.
		if s.ForServiceAccount != "" {
			said := g.addNode(Node{ID: idSA(s.Namespace, s.ForServiceAccount), Kind: KindSA,
				Name: s.ForServiceAccount, Namespace: s.Namespace, Label: s.ForServiceAccount})
			g.addEdge(Edge{From: sid, To: said, Kind: EdgeTokenFor, Weight: weightFor(EdgeTokenFor),
				Why: "this is a long-lived ServiceAccount token for " + s.ForServiceAccount +
					" — reading it is becoming that identity, and it does not expire"})
		}
	}
}

func addConfigMaps(g *Graph, rep *k8srecon.Report) {
	for _, cm := range rep.Cluster.ConfigMaps {
		// Only configmaps with credential-shaped keys become nodes. Every
		// cluster has dozens of ordinary ones, and adding them all would bury
		// the graph in noise that has no edge to anything.
		if len(cm.SuspectKeys) == 0 {
			continue
		}
		attrs := map[string]string{
			"suspect_keys": strings.Join(cm.SuspectKeys, ", "),
			"why":          "a configmap is not a secret store, so these keys are readable by anything that can get configmaps",
		}
		cid := g.addNode(Node{ID: idConfigMap(cm.Namespace, cm.Name), Kind: KindConfigMap,
			Name: cm.Name, Namespace: cm.Namespace, Label: cm.Name, Attrs: attrs})
		if cm.Namespace != "" {
			g.addEdge(Edge{From: cid, To: idNamespace(cm.Namespace), Kind: EdgeInNamespace,
				Weight: weightFor(EdgeInNamespace)})
		}
	}
}

func addRBAC(g *Graph, rep *k8srecon.Report) {
	// Roles first, so bindings can point at nodes that exist.
	for _, r := range rep.Cluster.Roles {
		attrs := map[string]string{}
		if r.ClusterScope {
			attrs["scope"] = "cluster"
		} else {
			attrs["scope"] = "namespace " + r.Namespace
		}
		if w := wildcardSummary(r.Rules); w != "" {
			attrs["wildcard"] = w
		}
		if d := dangerousVerbs(r.Rules); len(d) > 0 {
			attrs["dangerous"] = strings.Join(d, "; ")
		}
		if len(r.AggregationLabels) > 0 {
			attrs["aggregated"] = "this ClusterRole aggregates others by label, so labelling a new " +
				"role extends it without touching this object"
		}
		attrs["rules"] = summariseRules(r.Rules)
		id := g.addNode(Node{
			ID: idRole(r.ClusterScope, r.Namespace, r.Name), Kind: KindRole,
			Name: r.Name, Namespace: r.Namespace, Label: r.Name, Attrs: attrs,
		})
		_ = id
	}

	for _, b := range rep.Cluster.Bindings {
		attrs := map[string]string{"role": b.RoleKind + " " + b.RoleName}
		if b.ClusterScope {
			attrs["scope"] = "cluster"
		} else {
			attrs["scope"] = "namespace " + b.Namespace
		}
		bid := g.addNode(Node{
			ID: idBinding(b.ClusterScope, b.Namespace, b.Name), Kind: KindBinding,
			Name: b.Name, Namespace: b.Namespace, Label: b.Name, Attrs: attrs,
		})

		// The role the binding grants. A ClusterRoleBinding always references a
		// ClusterRole; a RoleBinding may reference either, and getting that
		// wrong silently detaches half the graph.
		roleClusterScope := b.RoleKind == "ClusterRole"
		roleNS := b.Namespace
		if roleClusterScope {
			roleNS = ""
		}
		rid := g.addNode(Node{
			ID: idRole(roleClusterScope, roleNS, b.RoleName), Kind: KindRole,
			Name: b.RoleName, Namespace: roleNS, Label: b.RoleName,
		})
		g.addEdge(Edge{From: bid, To: rid, Kind: EdgeGrants, Weight: weightFor(EdgeGrants),
			Why: "grants " + b.RoleKind + " " + b.RoleName})

		for _, s := range b.Subjects {
			sid := subjectID(struct{ Kind, Name, Namespace string }{s.Kind, s.Name, s.Namespace})
			kind := KindSA
			label := s.Name
			if s.Kind != "ServiceAccount" {
				kind = KindSA // rendered the same; the ID prefix carries the distinction
				label = s.Kind + " " + s.Name
			}
			g.addNode(Node{ID: sid, Kind: kind, Name: s.Name, Namespace: s.Namespace, Label: label})
			g.addEdge(Edge{From: sid, To: bid, Kind: EdgeGrantedBy, Weight: weightFor(EdgeGrantedBy),
				Why: "bound by " + bindingKindName(b.ClusterScope) + " " + b.Name})
		}
	}
}

func bindingKindName(clusterScope bool) string {
	if clusterScope {
		return "ClusterRoleBinding"
	}
	return "RoleBinding"
}

func addWebhooks(g *Graph, rep *k8srecon.Report) {
	for _, w := range rep.Cluster.Webhooks {
		attrs := map[string]string{"kind": w.Kind}
		var all bool
		var ops, res []string
		for _, h := range w.Hooks {
			ops = append(ops, h.Operations...)
			res = append(res, h.Resources...)
			if h.MatchesAll {
				all = true
			}
			if h.FailurePolicy != "" {
				attrs["failure_policy"] = h.FailurePolicy
			}
		}
		if len(ops) > 0 {
			attrs["operations"] = strings.Join(dedup(ops), ", ")
		}
		if len(res) > 0 {
			attrs["resources"] = strings.Join(dedup(res), ", ")
		}
		if all {
			attrs["matches_all"] = "true — this webhook sees every object, so controlling it is " +
				"cluster-wide injection"
		}
		g.addNode(Node{ID: idWebhook(w.Name), Kind: KindWebhook, Name: w.Name,
			Label: w.Name, Attrs: attrs})
	}
}

func addCloud(g *Graph, rep *k8srecon.Report) {
	for _, ci := range rep.CloudID {
		cid := g.addNode(Node{
			ID: idCloud(ci.Provider, ci.Identity), Kind: KindCloud,
			Name: ci.Identity, Label: ci.Provider + ": " + shortCloud(ci.Identity),
			Attrs: map[string]string{
				"provider":  ci.Provider,
				"mechanism": ci.Mechanism,
				"evidence":  ci.Evidence,
			},
		})
		switch {
		case ci.ServiceAccount != "":
			said := g.addNode(Node{ID: idSA(ci.Namespace, ci.ServiceAccount), Kind: KindSA,
				Name: ci.ServiceAccount, Namespace: ci.Namespace, Label: ci.ServiceAccount})
			g.addEdge(Edge{From: said, To: cid, Kind: EdgeAssumesCloud, Weight: weightFor(EdgeAssumesCloud),
				Why: ci.Mechanism + " — holding this ServiceAccount's token is enough to exchange it " +
					"for " + ci.Identity + ", and that exchange leaves the cluster's audit log entirely"})
		case strings.Contains(ci.Mechanism, "node"):
			// A node identity is reached only AFTER a node escape, so the edge
			// starts at the node and not at any ServiceAccount.
			for _, n := range rep.Cluster.Nodes {
				if n.ProviderID == ci.Identity {
					g.addEdge(Edge{From: idNode(n.Name), To: cid, Kind: EdgeAssumesCloud,
						Weight: weightFor(EdgeAssumesCloud),
						Why: ci.Mechanism + " — reachable from the node's metadata service once " +
							"root on " + n.Name})
				}
			}
		}
	}
}

func shortCloud(s string) string {
	if i := strings.LastIndex(s, "/"); i >= 0 && i < len(s)-1 {
		return s[i+1:]
	}
	if i := strings.Index(s, "@"); i > 0 {
		return s[:i]
	}
	if len(s) > 28 {
		return s[:25] + "…"
	}
	return s
}

func dedup(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// noteIfBlindToRBAC explains the one case that otherwise reads as good news:
// zero paths because nothing could be read.
//
// Without RBAC objects the graph can trace as far as "become this other
// identity" and no further, because what THAT identity may do is written in
// bindings and roles. Saying so is the difference between "no escalation path
// exists" and "no escalation path is visible from here".
func noteIfBlindToRBAC(g *Graph, rep *k8srecon.Report) {
	if len(rep.Cluster.Bindings) > 0 && len(rep.Cluster.Roles) > 0 {
		return
	}
	g.Notes = append(g.Notes,
		"RBAC objects were NOT readable from this foothold, so paths stop at the identities that "+
			"can be reached and cannot continue through what those identities may do — that is "+
			"written in RoleBindings and Roles. A short path list here means limited VISIBILITY, "+
			"not a sound cluster. Steal one of the reachable tokens and re-run from there, or run "+
			"reviewer mode with a read-only audit identity.")
}

// Merge combines a foothold's report with a richer one, keeping the IDENTITY
// and the capabilities of the foothold and taking the object inventory from the
// other.
//
// WHY THIS IS A REAL OPERATION AND NOT A TEST CONVENIENCE. The two halves of an
// escalation path routinely come from two different identities: the compromised
// pod knows what IT may do but usually cannot read RBAC, while a read-only
// audit identity can read all of RBAC but holds no escalation primitive of its
// own. Neither report alone can trace a chain — measured on the lab, the
// foothold produced 0 paths and the reviewer 1 trivial one. Together they
// produce the chain the lab was built to contain.
//
// The result is explicitly labelled: a merged report is evidence from two
// vantage points, and presenting it as one run would overstate what the
// implant could see.
func Merge(foothold, inventory *k8srecon.Report) *k8srecon.Report {
	if foothold == nil {
		return inventory
	}
	if inventory == nil {
		return foothold
	}
	out := *foothold
	out.Cluster = inventory.Cluster
	// The foothold's own namespace discovery is kept: it was established from a
	// position the inventory identity may not share.
	if len(foothold.Cluster.ReachableNamespaces) > 0 {
		out.Cluster.ReachableNamespaces = foothold.Cluster.ReachableNamespaces
	}
	// Cloud bridges from both: the inventory sees every SA annotation, the
	// foothold sees its own token's audiences.
	out.CloudID = append(append([]k8srecon.CloudIdentity{}, inventory.CloudID...), foothold.CloudID...)
	// Degradations from BOTH, because each identity was blind somewhere and the
	// merged picture must not hide either blindness.
	out.Degraded = append(append([]k8srecon.Degradation{}, foothold.Degraded...), inventory.Degraded...)
	out.Notes = append(append([]string{}, foothold.Notes...), inventory.Notes...)
	out.Notes = append(out.Notes,
		"MERGED REPORT: the identity, token and capability matrix are "+foothold.Foothold.Subject+
			"'s, taken from the implant in the pod. The object inventory is from a second run as "+
			inventory.Foothold.Subject+". Paths below therefore combine what the foothold may do "+
			"with what the second identity could see — which is more than the foothold alone could "+
			"establish, and the two vantage points are named here so that is never mistaken for one run.")
	return &out
}
