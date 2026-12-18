package k8sgraph

import (
	"strings"

	"internal/sync-mesh/pkg/k8srecon"
)

// Workload, node, credential and cloud rules. Everything here is read from a
// pod spec, a secret's metadata or a ServiceAccount annotation — facts in the
// report, judged here.

var workloadRules = []Rule{
	{
		ID: "RD-K8S-030", Title: "Privileged container",
		Severity: SevCritical, ATTACK: []string{"T1611"}, Needs: []string{"pods"},
		Check: func(c *ruleCtx) []Finding {
			var out []Finding
			forEachPodLike(c, func(p k8srecon.Pod, origin string) {
				for _, ct := range p.Containers {
					if !ct.Privileged {
						continue
					}
					out = append(out, c.find(
						origin+" runs container "+ct.Name+" as privileged:true",
						[]string{idPod(p.Namespace, p.Name), idNode(p.NodeName)},
						[]string{"container " + ct.Name + " image " + ct.Image,
							"securityContext.privileged: true",
							"this disables every container isolation the kernel offers: all " +
								"capabilities, device access, and the ability to mount the host filesystem"},
						"Remove privileged. Where a specific capability is genuinely needed, add "+
							"that capability instead — the list is almost always SYS_ADMIN for a "+
							"mount, NET_ADMIN for networking, or nothing at all."))
				}
			})
			return out
		},
	},
	{
		ID: "RD-K8S-031", Title: "Container mounts the host filesystem root",
		Severity: SevCritical, ATTACK: []string{"T1611", "T1552.001"}, Needs: []string{"pods"},
		Check: func(c *ruleCtx) []Finding {
			var out []Finding
			forEachPodLike(c, func(p k8srecon.Pod, origin string) {
				for _, v := range p.Volumes {
					if v.Type != "hostPath" {
						continue
					}
					sev := ""
					switch {
					case v.HostPath == "/":
						sev = "the entire host filesystem"
					case v.HostPath == "/etc" || strings.HasPrefix(v.HostPath, "/etc/"):
						sev = "host configuration, including kubelet credentials under /etc/kubernetes"
					case strings.Contains(v.HostPath, "docker.sock") ||
						strings.Contains(v.HostPath, "containerd.sock") ||
						strings.Contains(v.HostPath, "crio.sock"):
						sev = "the container runtime socket, which can start a privileged container " +
							"on the host without any Kubernetes permission at all"
					case v.HostPath == "/var/run" || v.HostPath == "/run":
						sev = "the host's runtime directory, which normally contains the runtime socket"
					case strings.HasPrefix(v.HostPath, "/var/lib/kubelet"):
						sev = "the kubelet's directory, where every pod's projected ServiceAccount " +
							"token on this node is stored as a file"
					case strings.HasPrefix(v.HostPath, "/var/log"):
						sev = "the host log directory — a known route to arbitrary host file reads " +
							"through symlinks followed by the kubelet"
					}
					if sev == "" {
						continue
					}
					out = append(out, c.find(
						origin+" mounts hostPath "+v.HostPath+" — "+sev,
						[]string{idPod(p.Namespace, p.Name), idNode(p.NodeName)},
						[]string{"volume " + v.Name + " hostPath " + v.HostPath +
							" (type " + orNone(v.HostPathTy) + ")"},
						"Remove the host mount. If the workload genuinely needs host data, mount "+
							"the narrowest possible path read-only, and enforce it with a Pod Security "+
							"Admission policy rather than by review."))
				}
			})
			return out
		},
	},
	{
		ID: "RD-K8S-032", Title: "Escape-equivalent capability added",
		Severity: SevHigh, ATTACK: []string{"T1611"}, Needs: []string{"pods"},
		Check: func(c *ruleCtx) []Finding {
			dangerous := map[string]string{
				"SYS_ADMIN":          "permits mount(), which is container escape by itself",
				"SYS_MODULE":         "can load a kernel module, i.e. execute in the kernel",
				"SYS_PTRACE":         "can attach to other processes; with hostPID that means host processes",
				"SYS_BOOT":           "can reboot the host",
				"SYS_RAWIO":          "raw device access, including the host's disks",
				"DAC_READ_SEARCH":    "bypasses file read permissions on every mounted path",
				"DAC_OVERRIDE":       "bypasses file permission checks entirely",
				"NET_ADMIN":          "can reconfigure host networking when combined with hostNetwork",
				"BPF":                "can load eBPF programs, which read kernel memory",
				"PERFMON":            "performance counters, which leak across the container boundary",
				"CHECKPOINT_RESTORE": "can restore a process image, which permits arbitrary memory contents",
			}
			var out []Finding
			forEachPodLike(c, func(p k8srecon.Pod, origin string) {
				for _, ct := range p.Containers {
					if ct.Privileged {
						continue // RD-K8S-030 already says it holds everything
					}
					for _, cap := range ct.AddedCaps {
						why, bad := dangerous[strings.ToUpper(strings.TrimPrefix(strings.ToUpper(cap), "CAP_"))]
						if !bad {
							continue
						}
						out = append(out, c.find(
							origin+" adds CAP_"+strings.ToUpper(cap)+" to container "+ct.Name+
								" — "+why,
							[]string{idPod(p.Namespace, p.Name), idNode(p.NodeName)},
							[]string{"container " + ct.Name + " capabilities.add: " +
								strings.Join(ct.AddedCaps, ", ")},
							"Drop the capability. Most workloads that request one do not use it; "+
								"verify with a run under `drop: [ALL]` before adding anything back."))
					}
				}
			})
			return out
		},
	},
	{
		ID: "RD-K8S-033", Title: "Pod shares a host namespace",
		Severity: SevHigh, ATTACK: []string{"T1611"}, Needs: []string{"pods"},
		Check: func(c *ruleCtx) []Finding {
			var out []Finding
			forEachPodLike(c, func(p k8srecon.Pod, origin string) {
				var which []string
				var why []string
				if p.HostPID {
					which = append(which, "hostPID")
					why = append(why, "host process list and /proc — command lines and environment "+
						"variables of every process on the node, which routinely contain credentials")
				}
				if p.HostNetwork {
					which = append(which, "hostNetwork")
					why = append(why, "the host's network namespace — localhost-only services such as "+
						"the kubelet's read-only port and the cloud metadata endpoint become reachable")
				}
				if p.HostIPC {
					which = append(which, "hostIPC")
					why = append(why, "host shared memory, which can expose other processes' data")
				}
				if len(which) == 0 {
					return
				}
				out = append(out, c.find(
					origin+" shares "+strings.Join(which, " + ")+" with the node",
					[]string{idPod(p.Namespace, p.Name), idNode(p.NodeName)},
					append([]string{"pod spec: " + strings.Join(which, ", ") + ": true"}, why...),
					"Host namespaces exist for node agents. For anything else, remove them and "+
						"enforce with Pod Security Admission `baseline` at minimum."))
			})
			return out
		},
	},
	{
		ID: "RD-K8S-034", Title: "Credential in a pod's inline environment",
		Severity: SevHigh, ATTACK: []string{"T1552.001", "T1552.007"}, Needs: []string{"pods"},
		Check: func(c *ruleCtx) []Finding {
			var out []Finding
			forEachPodLike(c, func(p k8srecon.Pod, origin string) {
				for _, ct := range p.Containers {
					for name, val := range ct.EnvPlaintext {
						if !looksLikeCredentialName(name) && !looksLikeCredentialValue(val) {
							continue
						}
						out = append(out, c.find(
							origin+" has "+name+" inline in its pod spec",
							[]string{idPod(p.Namespace, p.Name)},
							[]string{"container " + ct.Name + " env " + name + " = " + maskTail(val),
								"an inline env value is readable by anything that can `get pods` in " +
									"this namespace — it is not a secret, it is public to that audience"},
							"Move it to a Secret and reference it with secretKeyRef, or better to an "+
								"external secret store. Note that a Secret is only base64, not "+
								"encrypted — the gain is the separate RBAC surface, not confidentiality."))
					}
				}
			})
			return out
		},
	},
	{
		ID: "RD-K8S-035", Title: "Credential-shaped key in a ConfigMap",
		Severity: SevMedium, ATTACK: []string{"T1552.001"}, Needs: []string{"configmap"},
		Check: func(c *ruleCtx) []Finding {
			var out []Finding
			for _, cm := range c.rep.Cluster.ConfigMaps {
				if len(cm.SuspectKeys) == 0 {
					continue
				}
				out = append(out, c.find(
					"ConfigMap "+cm.Namespace+"/"+cm.Name+" has credential-shaped keys",
					[]string{idConfigMap(cm.Namespace, cm.Name)},
					[]string{"keys: " + strings.Join(cm.SuspectKeys, ", "),
						"a ConfigMap is not a secret store: it is readable by anything with `get " +
							"configmaps`, it appears in `kubectl describe`, and it is usually in git"},
					"Move the values to a Secret or an external store. The VALUES were not read by "+
						"this tool — only the key names — so confirm before treating it as a leak."))
			}
			return out
		},
	},
	{
		ID: "RD-K8S-036", Title: "Orphaned long-lived ServiceAccount token",
		Severity: SevHigh, ATTACK: []string{"T1528", "T1098.001"}, Needs: []string{"secrets"},
		Check: func(c *ruleCtx) []Finding {
			var out []Finding
			inUse := map[string]bool{}
			for _, p := range c.rep.Cluster.Pods {
				for _, v := range p.Volumes {
					if v.Type == "secret" && v.SecretName != "" {
						inUse[p.Namespace+"/"+v.SecretName] = true
					}
				}
			}
			for _, s := range c.rep.Cluster.Secrets {
				if s.Type != "kubernetes.io/service-account-token" {
					continue
				}
				used := inUse[s.Namespace+"/"+s.Name]
				sev := "it is not mounted by any pod that was visible"
				if used {
					sev = "it is mounted by a pod, and it also exists as a standalone credential"
				}
				out = append(out, c.find(
					"Secret "+s.Namespace+"/"+s.Name+" is a long-lived token for ServiceAccount "+
						orNone(s.ForServiceAccount)+" — "+sev,
					[]string{idSecret(s.Namespace, s.Name), idSA(s.Namespace, s.ForServiceAccount)},
					[]string{"type kubernetes.io/service-account-token",
						"annotation kubernetes.io/service-account.name: " + orNone(s.ForServiceAccount),
						"unlike a projected token this one NEVER EXPIRES and survives the pod, the " +
							"deployment and the node"},
					"Delete it and let the kubelet project short-lived tokens, which has been the "+
						"default since 1.24. Where a long-lived token is genuinely required (an "+
						"external CI system), rotate it on a schedule and bind it to the narrowest "+
						"possible role."))
			}
			return out
		},
	},
	{
		ID: "RD-K8S-037", Title: "ServiceAccount token automounted where it is not needed",
		Severity: SevLow, ATTACK: []string{"T1552.001"}, Needs: []string{"pods", "sa"},
		Check: func(c *ruleCtx) []Finding {
			var out []Finding
			// Only reported for pods whose SA has NO bindings at all: the token
			// is then pure attack surface with no legitimate use. Reporting
			// every automounted token would be a wall of noise, since it is the
			// default everywhere.
			bound := map[string]bool{}
			for _, b := range c.rep.Cluster.Bindings {
				for _, s := range b.Subjects {
					if s.Kind == "ServiceAccount" {
						ns := s.Namespace
						if ns == "" {
							ns = b.Namespace
						}
						bound[ns+"/"+s.Name] = true
					}
				}
			}
			for _, p := range c.rep.Cluster.Pods {
				if p.ServiceAccount == "" {
					continue
				}
				if p.AutomountToken != nil && !*p.AutomountToken {
					continue
				}
				if bound[p.Namespace+"/"+p.ServiceAccount] {
					continue
				}
				out = append(out, c.find(
					"pod "+p.Namespace+"/"+p.Name+" mounts a token for "+p.ServiceAccount+
						", which holds no RBAC grants at all",
					[]string{idPod(p.Namespace, p.Name), idSA(p.Namespace, p.ServiceAccount)},
					[]string{"automountServiceAccountToken is not disabled",
						"no RoleBinding or ClusterRoleBinding names this ServiceAccount"},
					"Set automountServiceAccountToken: false on the pod or the ServiceAccount. A "+
						"token with no permissions is still an authenticated identity, which is "+
						"enough to read SelfSubjectRulesReview and enumerate the cluster's own API."))
			}
			return out
		},
	},
	{
		ID: "RD-K8S-038", Title: "Container runs as root",
		Severity: SevMedium, ATTACK: []string{"T1611"}, Needs: []string{"pods"},
		Check: func(c *ruleCtx) []Finding {
			var out []Finding
			forEachPodLike(c, func(p k8srecon.Pod, origin string) {
				for _, ct := range p.Containers {
					runsRoot := (ct.RunAsUser != nil && *ct.RunAsUser == 0) ||
						(ct.RunAsNonRoot != nil && !*ct.RunAsNonRoot)
					if !runsRoot {
						continue
					}
					out = append(out, c.find(
						origin+" runs container "+ct.Name+" as uid 0",
						[]string{idPod(p.Namespace, p.Name)},
						[]string{"runAsUser: 0 or runAsNonRoot: false"},
						"Root in a container is not root on the host, so this is not an escape by "+
							"itself — it is what makes every other weakness exploitable. Set "+
							"runAsNonRoot: true and a numeric runAsUser."))
				}
			})
			return out
		},
	},
	{
		ID: "RD-K8S-039", Title: "Privilege escalation not blocked",
		Severity: SevLow, ATTACK: []string{"T1611"}, Needs: []string{"pods"},
		Check: func(c *ruleCtx) []Finding {
			var out []Finding
			forEachPodLike(c, func(p k8srecon.Pod, origin string) {
				for _, ct := range p.Containers {
					if ct.Privileged || (ct.AllowPrivEsc != nil && !*ct.AllowPrivEsc) {
						continue
					}
					if ct.AllowPrivEsc != nil && *ct.AllowPrivEsc {
						out = append(out, c.find(
							origin+" sets allowPrivilegeEscalation: true on "+ct.Name,
							[]string{idPod(p.Namespace, p.Name)},
							[]string{"securityContext.allowPrivilegeEscalation: true",
								"setuid binaries inside the image can then gain capabilities the " +
									"container was not given"},
							"Set allowPrivilegeEscalation: false. It is the single cheapest "+
								"hardening setting and almost nothing legitimate needs it."))
					}
				}
			})
			return out
		},
	},
	{
		ID: "RD-K8S-040", Title: "Cloud identity bound to a ServiceAccount",
		Severity: SevHigh, ATTACK: []string{"T1078.004", "T1550.001"}, Needs: []string{"cloud"},
		Check: func(c *ruleCtx) []Finding {
			var out []Finding
			for _, ci := range c.rep.CloudID {
				if ci.ServiceAccount == "" {
					continue
				}
				out = append(out, c.find(
					"ServiceAccount "+ci.Namespace+"/"+ci.ServiceAccount+" can assume "+
						ci.Provider+" identity "+ci.Identity,
					[]string{idSA(ci.Namespace, ci.ServiceAccount), idCloud(ci.Provider, ci.Identity)},
					[]string{ci.Evidence, "mechanism: " + ci.Mechanism,
						"whoever holds this ServiceAccount's token can exchange it for cloud " +
							"credentials, and that exchange is audited in the CLOUD, not in the cluster"},
					"Scope the cloud role to the minimum the workload needs, and condition the "+
						"trust policy on the exact namespace AND ServiceAccount name — a trust "+
						"policy that accepts any SA in the cluster turns one compromised pod into "+
						"cloud access."))
			}
			return out
		},
	},
	{
		ID: "RD-K8S-041", Title: "Node instance credentials reachable after an escape",
		Severity: SevHigh, ATTACK: []string{"T1552.005"}, Needs: []string{"nodes", "cloud"},
		Check: func(c *ruleCtx) []Finding {
			var out []Finding
			for _, ci := range c.rep.CloudID {
				if !strings.Contains(ci.Mechanism, "node") {
					continue
				}
				out = append(out, c.find(
					"node credentials are available in "+ci.Provider+": "+ci.Identity,
					[]string{idCloud(ci.Provider, ci.Identity)},
					[]string{ci.Evidence,
						"node instance credentials are usually broader than any workload identity, " +
							"because they must pull images, attach volumes and register the node"},
					"Block pod access to the metadata endpoint (a NetworkPolicy or the provider's "+
						"own setting, e.g. IMDSv2 with a hop limit of 1 on AWS), and keep the node "+
						"role separate from anything application-shaped."))
			}
			return out
		},
	},
	{
		ID: "RD-K8S-042", Title: "Mutating webhook matches every object",
		Severity: SevHigh, ATTACK: []string{"T1554"}, Needs: []string{"webhooks"},
		Check: func(c *ruleCtx) []Finding {
			var out []Finding
			for _, w := range c.rep.Cluster.Webhooks {
				if w.Kind != "MutatingWebhookConfiguration" {
					continue
				}
				for _, h := range w.Hooks {
					if !h.MatchesAll {
						continue
					}
					where := h.ServiceNS + "/" + h.ServiceName
					if h.ClientURL != "" {
						where = h.ClientURL
					}
					out = append(out, c.find(
						"MutatingWebhookConfiguration "+w.Name+" rewrites EVERY admitted object, "+
							"served by "+where,
						[]string{idWebhook(w.Name)},
						[]string{"rules match apiGroups [*] and resources [*]",
							"failurePolicy: " + orNone(h.FailurePolicy),
							"whoever controls the endpoint controls every object created from now on"},
						"Narrow the rules to the resources the webhook actually needs. Whoever can "+
							"write this object, or reach the service behind it, has cluster-wide "+
							"injection — review both."))
				}
			}
			return out
		},
	},
	{
		ID: "RD-K8S-043", Title: "Webhook with failurePolicy: Ignore",
		Severity: SevMedium, ATTACK: []string{"T1562.001"}, Needs: []string{"webhooks"},
		Check: func(c *ruleCtx) []Finding {
			var out []Finding
			for _, w := range c.rep.Cluster.Webhooks {
				if w.Kind != "ValidatingWebhookConfiguration" {
					continue
				}
				for _, h := range w.Hooks {
					if !strings.EqualFold(h.FailurePolicy, "Ignore") {
						continue
					}
					out = append(out, c.find(
						"ValidatingWebhookConfiguration "+w.Name+" has failurePolicy: Ignore",
						[]string{idWebhook(w.Name)},
						[]string{"failurePolicy: Ignore",
							"if the webhook's service is unreachable the request is ADMITTED — so " +
								"the control can be removed by making it unavailable rather than by " +
								"deleting it"},
						"Use failurePolicy: Fail for anything enforcing security, and give the "+
							"webhook enough replicas that availability is not the reason it was set "+
							"to Ignore."))
				}
			}
			return out
		},
	},
	{
		ID: "RD-K8S-044", Title: "Operator CRD with cluster-wide reach",
		Severity: SevMedium, ATTACK: []string{"T1610", "T1552.007"}, Needs: []string{"crds"},
		Check: func(c *ruleCtx) []Finding {
			var out []Finding
			for _, d := range c.rep.Cluster.CRDs {
				if d.Operator == "" {
					continue
				}
				out = append(out, c.find(
					"CRD "+d.Name+" belongs to an operator worth abusing: "+d.Operator,
					nil,
					[]string{"group " + d.Group + ", kind " + d.Kind + ", scope " + d.Scope,
						"creating one of these custom resources makes a PRIVILEGED controller act " +
							"on your behalf, which routinely needs no RBAC beyond the CR itself"},
					"Check who may create this kind. Permission on a CR is permission to use the "+
						"controller's identity, and that identity is usually far stronger than the "+
						"RBAC on the CR suggests."))
			}
			return out
		},
	},
	{
		ID: "RD-K8S-045", Title: "Foothold token does not expire",
		Severity: SevMedium, ATTACK: []string{"T1528"}, Needs: nil,
		Check: func(c *ruleCtx) []Finding {
			f := c.rep.Foothold
			if f.Subject == "" || !f.ExpiresAt.IsZero() {
				return nil
			}
			return []Finding{c.find(
				"the compromised pod's own token has no expiry",
				[]string{c.g.FootholdID},
				[]string{"token source: " + f.TokenSource,
					"a token with no exp claim is a legacy Secret-based credential: it stays valid " +
						"after the pod, the deployment and the node are gone"},
				"Move the workload to projected tokens (the default since 1.24) and delete the "+
					"Secret.")}
		},
	},
	{
		ID: "RD-K8S-046", Title: "Foothold token carries a cloud audience",
		Severity: SevHigh, ATTACK: []string{"T1550.001", "T1078.004"}, Needs: nil,
		Check: func(c *ruleCtx) []Finding {
			var out []Finding
			for _, aud := range c.rep.Foothold.Audiences {
				if strings.Contains(aud, "kubernetes") || aud == "" {
					continue
				}
				out = append(out, c.find(
					"the compromised pod's token is also valid for audience "+aud,
					[]string{c.g.FootholdID},
					[]string{"token aud: " + strings.Join(c.rep.Foothold.Audiences, ", "),
						"a non-cluster audience means this credential was issued to be exchanged " +
							"somewhere else — which is reachable from this pod with no further access"},
					"Audience-scope each projected token to exactly the one consumer that needs "+
						"it, and never reuse one token for both the API server and a cloud STS."))
			}
			return out
		},
	},
	{
		ID: "RD-K8S-047", Title: "Control-plane node runs schedulable workloads",
		Severity: SevHigh, ATTACK: []string{"T1611"}, Needs: []string{"nodes", "pods"},
		Check: func(c *ruleCtx) []Finding {
			var out []Finding
			for _, n := range c.rep.Cluster.Nodes {
				if _, ok := n.Labels["node-role.kubernetes.io/control-plane"]; !ok {
					if _, ok2 := n.Labels["node-role.kubernetes.io/master"]; !ok2 {
						continue
					}
				}
				var guests []string
				for _, p := range c.rep.Cluster.Pods {
					if p.NodeName != n.Name {
						continue
					}
					if strings.HasPrefix(p.Namespace, "kube-") {
						continue
					}
					guests = append(guests, p.Namespace+"/"+p.Name)
				}
				if len(guests) == 0 {
					continue
				}
				out = append(out, c.find(
					"control-plane node "+n.Name+" also runs "+itoa(len(guests))+
						" non-system pod(s)",
					[]string{idNode(n.Name)},
					append([]string{"node labels mark it as control-plane"}, guests...),
					"A control-plane node holds the API server's certificates and etcd's data. An "+
						"escape from any application pod scheduled there is a full cluster "+
						"compromise. Taint it NoSchedule."))
			}
			return out
		},
	},
	{
		ID: "RD-K8S-048", Title: "Workload template more privileged than its running pods",
		Severity: SevMedium, ATTACK: []string{"T1611"}, Needs: []string{"workloads"},
		Check: func(c *ruleCtx) []Finding {
			var out []Finding
			for _, w := range c.rep.Cluster.Workloads {
				if w.PodTemplate == nil {
					continue
				}
				esc := podEscapeEdges(*w.PodTemplate)
				if len(esc) == 0 {
					continue
				}
				var why []string
				for _, e := range esc {
					why = append(why, e.why)
				}
				out = append(out, c.find(
					w.Kind+" "+w.Namespace+"/"+w.Name+" has a template that escapes to the node",
					[]string{idWorkload(w.Kind, w.Namespace, w.Name)},
					why,
					"The template is what will run next, so this is a standing condition rather "+
						"than a current state — a pod deleted now comes back with the same "+
						"privileges. Fix the template, not the pod."))
			}
			return out
		},
	},
	{
		ID: "RD-K8S-049", Title: "Namespace reachable but not listable",
		Severity: SevInfo, ATTACK: []string{"T1613"}, Needs: nil,
		Check: func(c *ruleCtx) []Finding {
			if len(c.rep.Cluster.ReachableNamespaces) == 0 {
				return nil
			}
			var names, ev []string
			for _, h := range c.rep.Cluster.ReachableNamespaces {
				names = append(names, h.Name)
				ev = append(ev, h.Name+" (found via "+h.Via+")")
			}
			return []Finding{c.find(
				itoa(len(names))+" namespace(s) were reached without the permission to list them: "+
					strings.Join(names, ", "),
				nil, ev,
				"Not a misconfiguration in itself — reported because it shows that denying "+
					"`list namespaces` does not hide a namespace from an identity that holds any "+
					"permission inside it. Treat namespace names as discoverable.")}
		},
	},
	{
		ID: "RD-K8S-050", Title: "Enumeration was blind in places",
		Severity: SevInfo, ATTACK: nil, Needs: nil,
		Check: func(c *ruleCtx) []Finding {
			if len(c.rep.Degraded) == 0 {
				return nil
			}
			var ev []string
			for i, d := range c.rep.Degraded {
				if i >= 12 {
					ev = append(ev, "… and "+itoa(len(c.rep.Degraded)-12)+" more")
					break
				}
				ev = append(ev, d.Step+": "+httpStatus(d.Status))
			}
			return []Finding{c.find(
				itoa(len(c.rep.Degraded))+" collection step(s) were denied, so every count in this "+
					"report is a LOWER BOUND",
				nil, ev,
				"This is the finding that qualifies all the others. A rule that needs data which "+
					"was not readable reported nothing, and 'nothing' is not 'clean' — the checks "+
					"that could not run are listed separately as not_run.")}
		},
	},
}

// ── helpers ──────────────────────────────────────────────────────────────────

// forEachPodLike visits every running pod and every workload POD TEMPLATE,
// labelling which it was. Templates matter as much as pods: a template is what
// will run next, so a privileged template is a standing condition that
// deleting the pod does not fix.
func forEachPodLike(c *ruleCtx, fn func(p k8srecon.Pod, origin string)) {
	seen := map[string]bool{}
	for _, p := range c.rep.Cluster.Pods {
		key := "pod:" + p.Namespace + "/" + p.Name
		if seen[key] {
			continue
		}
		seen[key] = true
		fn(p, "pod "+p.Namespace+"/"+p.Name)
	}
	if sp := c.rep.Foothold.SelfPod; sp != nil {
		key := "pod:" + sp.Namespace + "/" + sp.Name
		if !seen[key] {
			seen[key] = true
			fn(*sp, "the compromised pod "+sp.Namespace+"/"+sp.Name)
		}
	}
}

func orNone(s string) string {
	if s == "" {
		return "(unset)"
	}
	return s
}

// maskTail keeps a credential finding actionable without printing the whole
// value into every log the report passes through. The first characters are
// enough to identify which credential it is.
func maskTail(v string) string {
	if len(v) <= 6 {
		return strings.Repeat("•", len(v))
	}
	keep := 4
	if len(v) > 24 {
		keep = 8
	}
	return v[:keep] + strings.Repeat("•", min(len(v)-keep, 16))
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

var credentialNameHints = []string{
	"password", "passwd", "pwd", "secret", "token", "apikey", "api_key",
	"access_key", "accesskey", "private_key", "privatekey", "credential",
	"client_secret", "clientsecret", "auth", "bearer", "session", "dsn",
	"connection_string", "connectionstring",
}

func looksLikeCredentialName(name string) bool {
	l := strings.ToLower(name)
	for _, h := range credentialNameHints {
		if strings.Contains(l, h) {
			return true
		}
	}
	return false
}

// looksLikeCredentialValue catches the values whose SHAPE gives them away even
// when the variable name does not — an AWS key id, a JWT, a private key header.
func looksLikeCredentialValue(v string) bool {
	switch {
	case strings.HasPrefix(v, "AKIA") || strings.HasPrefix(v, "ASIA"):
		return true // AWS access key id
	case strings.HasPrefix(v, "eyJ") && strings.Count(v, ".") >= 2:
		return true // a JWT
	case strings.Contains(v, "-----BEGIN") && strings.Contains(v, "PRIVATE KEY"):
		return true
	case strings.HasPrefix(v, "ghp_") || strings.HasPrefix(v, "github_pat_"):
		return true
	case strings.HasPrefix(v, "xoxb-") || strings.HasPrefix(v, "xoxp-"):
		return true
	case strings.HasPrefix(v, "sk-") && len(v) > 20:
		return true
	}
	return false
}

// allRules is every rule, in one list so the engine and the catalogue cannot
// disagree about what exists.
var allRules = func() []Rule {
	out := make([]Rule, 0, len(rbacRules)+len(workloadRules))
	out = append(out, rbacRules...)
	out = append(out, workloadRules...)
	return out
}()
