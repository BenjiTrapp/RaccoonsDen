package k8srecon

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
)

// ─────────────────────────────────────────────────────────────────────────────
//  Object enumeration
//
//  Every function here follows the same contract: on denial it records a
//  Degradation and returns what it has, never an error that aborts the run. A
//  minimal ServiceAccount is the NORMAL case, so "could not read this" has to
//  be ordinary control flow — and it ends up in the report, because a report
//  that silently omits what it could not see makes a cluster look cleaner than
//  it is.
// ─────────────────────────────────────────────────────────────────────────────

// objectMeta is the metadata every Kubernetes object carries.
type objectMeta struct {
	Name            string            `json:"name"`
	Namespace       string            `json:"namespace"`
	UID             string            `json:"uid"`
	Labels          map[string]string `json:"labels"`
	Annotations     map[string]string `json:"annotations"`
	OwnerReferences []struct {
		Kind       string `json:"kind"`
		Name       string `json:"name"`
		UID        string `json:"uid"`
		Controller *bool  `json:"controller"`
	} `json:"ownerReferences"`
}

func (m objectMeta) owners() []OwnerRef {
	if len(m.OwnerReferences) == 0 {
		return nil
	}
	out := make([]OwnerRef, 0, len(m.OwnerReferences))
	for _, o := range m.OwnerReferences {
		out = append(out, OwnerRef{Kind: o.Kind, Name: o.Name, UID: o.UID, Controller: o.Controller})
	}
	return out
}

// listPath builds a list URL for a core (group "") or grouped resource.
func listPath(group, version, namespace, resource string) string {
	var b strings.Builder
	if group == "" {
		b.WriteString("/api/" + version)
	} else {
		b.WriteString("/apis/" + group + "/" + version)
	}
	if namespace != "" {
		b.WriteString("/namespaces/" + namespace)
	}
	b.WriteString("/" + resource)
	return b.String()
}

// Namespaces lists namespaces. When listing is denied the foothold's own
// namespace is still returned — it is known from the token and does not need
// the API — so enumeration can continue in exactly the scope the identity has.
func (c *Client) Namespaces(ctx context.Context, ownNS string) []Namespace {
	b, err := c.get(ctx, "list namespaces", listPath("", "v1", "", "namespaces"))
	if err != nil {
		if ownNS != "" {
			return []Namespace{{Name: ownNS}}
		}
		return nil
	}
	var out struct {
		Items []struct {
			Metadata objectMeta `json:"metadata"`
		} `json:"items"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		c.degrade(false, "list namespaces", "", 0, "decode: "+err.Error())
		return nil
	}
	res := make([]Namespace, 0, len(out.Items))
	for _, it := range out.Items {
		res = append(res, Namespace{
			Name: it.Metadata.Name, UID: it.Metadata.UID,
			Labels: it.Metadata.Labels, Annotations: it.Metadata.Annotations,
		})
	}
	return res
}

// podSpec is the slice of a PodSpec this tool reads. Kept as its own type
// because a Pod and a workload's pod TEMPLATE have the same spec, and the
// escalation primitives live in the spec either way.
type podSpec struct {
	ServiceAccountName           string `json:"serviceAccountName"`
	DeprecatedServiceAccount     string `json:"serviceAccount"`
	NodeName                     string `json:"nodeName"`
	HostPID                      bool   `json:"hostPID"`
	HostIPC                      bool   `json:"hostIPC"`
	HostNetwork                  bool   `json:"hostNetwork"`
	AutomountServiceAccountToken *bool  `json:"automountServiceAccountToken"`
	Containers                   []struct {
		Name            string `json:"name"`
		Image           string `json:"image"`
		SecurityContext *struct {
			Privileged               *bool  `json:"privileged"`
			AllowPrivilegeEscalation *bool  `json:"allowPrivilegeEscalation"`
			RunAsUser                *int64 `json:"runAsUser"`
			RunAsNonRoot             *bool  `json:"runAsNonRoot"`
			ReadOnlyRootFilesystem   *bool  `json:"readOnlyRootFilesystem"`
			Capabilities             *struct {
				Add  []string `json:"add"`
				Drop []string `json:"drop"`
			} `json:"capabilities"`
		} `json:"securityContext"`
		VolumeMounts []struct {
			Name      string `json:"name"`
			MountPath string `json:"mountPath"`
			ReadOnly  bool   `json:"readOnly"`
		} `json:"volumeMounts"`
		Env []struct {
			Name      string `json:"name"`
			Value     string `json:"value"`
			ValueFrom *struct {
				SecretKeyRef *struct {
					Name string `json:"name"`
					Key  string `json:"key"`
				} `json:"secretKeyRef"`
				ConfigMapKeyRef *struct {
					Name string `json:"name"`
				} `json:"configMapKeyRef"`
			} `json:"valueFrom"`
		} `json:"env"`
		EnvFrom []struct {
			SecretRef *struct {
				Name string `json:"name"`
			} `json:"secretRef"`
		} `json:"envFrom"`
	} `json:"containers"`
	InitContainers []json.RawMessage `json:"initContainers"`
	Volumes        []struct {
		Name     string `json:"name"`
		HostPath *struct {
			Path string `json:"path"`
			Type string `json:"type"`
		} `json:"hostPath"`
		Secret *struct {
			SecretName string `json:"secretName"`
		} `json:"secret"`
		ConfigMap *struct {
			Name string `json:"name"`
		} `json:"configMap"`
		Projected *struct {
			Sources []struct {
				ServiceAccountToken *struct {
					Audience string `json:"audience"`
					Path     string `json:"path"`
				} `json:"serviceAccountToken"`
				Secret *struct {
					Name string `json:"name"`
				} `json:"secret"`
			} `json:"sources"`
		} `json:"projected"`
	} `json:"volumes"`
}

// toPod flattens a spec into the report's Pod. The mapping is mechanical on
// purpose: judgement about what is dangerous belongs to pkg/k8sgraph, so the
// raw material here stays auditable against `kubectl get -o yaml`.
func toPod(meta objectMeta, spec podSpec, phase string) Pod {
	sa := spec.ServiceAccountName
	if sa == "" {
		// The pre-1.9 field name is still populated by the API server, and a pod
		// that sets only the deprecated one would otherwise look identity-less.
		sa = spec.DeprecatedServiceAccount
	}
	p := Pod{
		Name: meta.Name, Namespace: meta.Namespace, UID: meta.UID,
		ServiceAccount: sa, NodeName: spec.NodeName,
		Labels: meta.Labels, Annotations: meta.Annotations, Phase: phase,
		HostPID: spec.HostPID, HostIPC: spec.HostIPC, HostNetwork: spec.HostNetwork,
		OwnerRefs: meta.owners(), AutomountToken: spec.AutomountServiceAccountToken,
	}

	// Map volume name → host path, so a container's mounts can be resolved to
	// the host paths they actually expose.
	hostVols := map[string]string{}
	for _, v := range spec.Volumes {
		vol := Volume{Name: v.Name}
		switch {
		case v.HostPath != nil:
			vol.Type = "hostPath"
			vol.HostPath = v.HostPath.Path
			vol.HostPathTy = v.HostPath.Type
			hostVols[v.Name] = v.HostPath.Path
		case v.Secret != nil:
			vol.Type = "secret"
			vol.SecretName = v.Secret.SecretName
		case v.ConfigMap != nil:
			vol.Type = "configMap"
			vol.SecretName = v.ConfigMap.Name
		case v.Projected != nil:
			vol.Type = "projected"
			for _, s := range v.Projected.Sources {
				if s.ServiceAccountToken != nil && s.ServiceAccountToken.Audience != "" {
					// A projected token with a NON-default audience is the
					// cloud-identity bridge (sts.amazonaws.com and friends), so
					// the audience is kept rather than noted as "a token".
					vol.Audiences = append(vol.Audiences, s.ServiceAccountToken.Audience)
				}
				if s.Secret != nil && s.Secret.Name != "" {
					vol.SecretName = s.Secret.Name
				}
			}
		default:
			vol.Type = "other"
		}
		p.Volumes = append(p.Volumes, vol)
	}

	for _, ct := range spec.Containers {
		c := Container{Name: ct.Name, Image: ct.Image}
		if sc := ct.SecurityContext; sc != nil {
			if sc.Privileged != nil {
				c.Privileged = *sc.Privileged
			}
			c.AllowPrivEsc = sc.AllowPrivilegeEscalation
			c.RunAsUser = sc.RunAsUser
			c.RunAsNonRoot = sc.RunAsNonRoot
			c.ReadOnlyRootFS = sc.ReadOnlyRootFilesystem
			if sc.Capabilities != nil {
				c.AddedCaps = sc.Capabilities.Add
				c.DroppedCaps = sc.Capabilities.Drop
			}
		}
		for _, m := range ct.VolumeMounts {
			if hp, ok := hostVols[m.Name]; ok {
				c.MountedHostPath = append(c.MountedHostPath, hp+" → "+m.MountPath)
			}
		}
		for _, e := range ct.Env {
			switch {
			case e.ValueFrom != nil && e.ValueFrom.SecretKeyRef != nil:
				c.EnvFromSecret = append(c.EnvFromSecret, e.ValueFrom.SecretKeyRef.Name)
			case e.Value != "":
				// INLINE value: readable by anything that can `get pods`. Both
				// name and value are kept, because the value IS the finding —
				// recording only the name would make a report that cannot be
				// acted on without a second request.
				if c.EnvPlaintext == nil {
					c.EnvPlaintext = map[string]string{}
				}
				c.EnvPlaintext[e.Name] = e.Value
			}
		}
		for _, ef := range ct.EnvFrom {
			if ef.SecretRef != nil && ef.SecretRef.Name != "" {
				c.EnvFromSecret = append(c.EnvFromSecret, ef.SecretRef.Name)
			}
		}
		p.Containers = append(p.Containers, c)
	}
	return p
}

// Pods lists pods, cluster-wide when permitted and otherwise namespace by
// namespace. The fallback is the point: an identity that may read pods in its
// own namespace but not cluster-wide still gets a usable inventory.
func (c *Client) Pods(ctx context.Context, namespaces []string, clusterWide bool) []Pod {
	decode := func(b []byte) []Pod {
		var out struct {
			Items []struct {
				Metadata objectMeta `json:"metadata"`
				Spec     podSpec    `json:"spec"`
				Status   struct {
					Phase string `json:"phase"`
				} `json:"status"`
			} `json:"items"`
		}
		if err := json.Unmarshal(b, &out); err != nil {
			c.degrade(false, "list pods", "", 0, "decode: "+err.Error())
			return nil
		}
		res := make([]Pod, 0, len(out.Items))
		for _, it := range out.Items {
			res = append(res, toPod(it.Metadata, it.Spec, it.Status.Phase))
		}
		return res
	}

	if clusterWide {
		if b, err := c.get(ctx, "list pods (cluster-wide)", listPath("", "v1", "", "pods")); err == nil {
			return decode(b)
		}
	}
	var all []Pod
	for _, ns := range namespaces {
		b, err := c.get(ctx, "list pods ("+ns+")", listPath("", "v1", ns, "pods"))
		if err != nil {
			continue
		}
		all = append(all, decode(b)...)
	}
	return all
}

// Pod reads one pod by name — used for the foothold's own pod, which is often
// readable even when listing is not.
func (c *Client) Pod(ctx context.Context, namespace, name string) *Pod {
	b, err := c.get(ctx, "get pod ("+namespace+"/"+name+")",
		listPath("", "v1", namespace, "pods")+"/"+name)
	if err != nil {
		return nil
	}
	var it struct {
		Metadata objectMeta `json:"metadata"`
		Spec     podSpec    `json:"spec"`
		Status   struct {
			Phase string `json:"phase"`
		} `json:"status"`
	}
	if err := json.Unmarshal(b, &it); err != nil {
		return nil
	}
	p := toPod(it.Metadata, it.Spec, it.Status.Phase)
	return &p
}

// ServiceAccounts lists ServiceAccounts. Their ANNOTATIONS are the single most
// valuable field here: IRSA, GKE and Azure Workload Identity all bind a cloud
// role to an SA with one.
func (c *Client) ServiceAccounts(ctx context.Context, namespaces []string, clusterWide bool) []ServiceAccount {
	decode := func(b []byte) []ServiceAccount {
		var out struct {
			Items []struct {
				Metadata                     objectMeta `json:"metadata"`
				AutomountServiceAccountToken *bool      `json:"automountServiceAccountToken"`
				Secrets                      []struct {
					Name string `json:"name"`
				} `json:"secrets"`
			} `json:"items"`
		}
		if err := json.Unmarshal(b, &out); err != nil {
			return nil
		}
		res := make([]ServiceAccount, 0, len(out.Items))
		for _, it := range out.Items {
			sa := ServiceAccount{
				Name: it.Metadata.Name, Namespace: it.Metadata.Namespace, UID: it.Metadata.UID,
				Labels: it.Metadata.Labels, Annotations: it.Metadata.Annotations,
				AutomountServiceAccountToken: it.AutomountServiceAccountToken,
			}
			for _, s := range it.Secrets {
				sa.Secrets = append(sa.Secrets, s.Name)
			}
			res = append(res, sa)
		}
		return res
	}
	if clusterWide {
		if b, err := c.get(ctx, "list serviceaccounts (cluster-wide)",
			listPath("", "v1", "", "serviceaccounts")); err == nil {
			return decode(b)
		}
	}
	var all []ServiceAccount
	for _, ns := range namespaces {
		if b, err := c.get(ctx, "list serviceaccounts ("+ns+")",
			listPath("", "v1", ns, "serviceaccounts")); err == nil {
			all = append(all, decode(b)...)
		}
	}
	return all
}

// credentialKeyHints are key names that usually hold a credential. Used for
// ConfigMaps, where the VALUE is deliberately not read: a configmap is not a
// secret store, so the finding is that something credential-shaped lives in
// one, and an operator can fetch it deliberately.
var credentialKeyHints = []string{
	"password", "passwd", "secret", "token", "apikey", "api_key", "api-key",
	"private_key", "privatekey", "credential", "access_key", "accesskey",
	"client_secret", "clientsecret", "connectionstring", "connection_string",
	"kubeconfig", "htpasswd", ".dockerconfigjson", "bearer", "session",
}

func suspectKeys(keys []string) []string {
	var out []string
	for _, k := range keys {
		lk := strings.ToLower(k)
		for _, h := range credentialKeyHints {
			if strings.Contains(lk, h) {
				out = append(out, k)
				break
			}
		}
	}
	return out
}

// Secrets lists secrets. METADATA ONLY unless the caller asked for values and
// the API allowed the read — pulling every secret is loud in the audit log and
// a data-handling problem on a real engagement, so it is never speculative.
func (c *Client) Secrets(ctx context.Context, namespaces []string, clusterWide bool) []Secret {
	decode := func(b []byte) []Secret {
		var out struct {
			Items []struct {
				Metadata objectMeta        `json:"metadata"`
				Type     string            `json:"type"`
				Data     map[string]string `json:"data"`
			} `json:"items"`
		}
		if err := json.Unmarshal(b, &out); err != nil {
			return nil
		}
		res := make([]Secret, 0, len(out.Items))
		for _, it := range out.Items {
			s := Secret{
				Name: it.Metadata.Name, Namespace: it.Metadata.Namespace,
				UID: it.Metadata.UID, Type: it.Type, Annotations: it.Metadata.Annotations,
			}
			for k := range it.Data {
				s.Keys = append(s.Keys, k)
			}
			sort.Strings(s.Keys)
			if it.Type == "kubernetes.io/service-account-token" {
				s.ForServiceAccount = it.Metadata.Annotations["kubernetes.io/service-account.name"]
			}
			if c.opts.DumpSecrets {
				s.Data = it.Data
			}
			res = append(res, s)
		}
		return res
	}
	if clusterWide {
		if b, err := c.get(ctx, "list secrets (cluster-wide)", listPath("", "v1", "", "secrets")); err == nil {
			return decode(b)
		}
	}
	var all []Secret
	for _, ns := range namespaces {
		if b, err := c.get(ctx, "list secrets ("+ns+")", listPath("", "v1", ns, "secrets")); err == nil {
			all = append(all, decode(b)...)
		}
	}
	return all
}

// ConfigMaps lists configmaps, keys only.
func (c *Client) ConfigMaps(ctx context.Context, namespaces []string, clusterWide bool) []ConfigMap {
	decode := func(b []byte) []ConfigMap {
		var out struct {
			Items []struct {
				Metadata objectMeta        `json:"metadata"`
				Data     map[string]string `json:"data"`
			} `json:"items"`
		}
		if err := json.Unmarshal(b, &out); err != nil {
			return nil
		}
		res := make([]ConfigMap, 0, len(out.Items))
		for _, it := range out.Items {
			cm := ConfigMap{Name: it.Metadata.Name, Namespace: it.Metadata.Namespace}
			for k := range it.Data {
				cm.Keys = append(cm.Keys, k)
			}
			sort.Strings(cm.Keys)
			cm.SuspectKeys = suspectKeys(cm.Keys)
			res = append(res, cm)
		}
		return res
	}
	if clusterWide {
		if b, err := c.get(ctx, "list configmaps (cluster-wide)", listPath("", "v1", "", "configmaps")); err == nil {
			return decode(b)
		}
	}
	var all []ConfigMap
	for _, ns := range namespaces {
		if b, err := c.get(ctx, "list configmaps ("+ns+")", listPath("", "v1", ns, "configmaps")); err == nil {
			all = append(all, decode(b)...)
		}
	}
	return all
}

// Nodes lists nodes. ProviderID is the field that matters most: it names the
// cloud and instance a node escape would land on, which decides whether the
// next step is IMDS, the GCP metadata server or Azure IMDS.
func (c *Client) Nodes(ctx context.Context) []Node {
	b, err := c.get(ctx, "list nodes", listPath("", "v1", "", "nodes"))
	if err != nil {
		return nil
	}
	var out struct {
		Items []struct {
			Metadata objectMeta `json:"metadata"`
			Spec     struct {
				ProviderID string `json:"providerID"`
			} `json:"spec"`
			Status struct {
				NodeInfo struct {
					KubeletVersion   string `json:"kubeletVersion"`
					OSImage          string `json:"osImage"`
					ContainerRuntime string `json:"containerRuntimeVersion"`
				} `json:"nodeInfo"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return nil
	}
	res := make([]Node, 0, len(out.Items))
	for _, it := range out.Items {
		res = append(res, Node{
			Name: it.Metadata.Name, UID: it.Metadata.UID,
			Labels: it.Metadata.Labels, Annotations: it.Metadata.Annotations,
			ProviderID:     it.Spec.ProviderID,
			KubeletVersion: it.Status.NodeInfo.KubeletVersion,
			OSImage:        it.Status.NodeInfo.OSImage,
			ContainerRT:    it.Status.NodeInfo.ContainerRuntime,
		})
	}
	return res
}

// workloadKinds is every mutable workload type whose pod template names a
// ServiceAccount. ReplicaSet is included because patching one is a quieter
// route than patching its Deployment.
var workloadKinds = []struct {
	group, version, resource, kind string
}{
	{"apps", "v1", "deployments", "Deployment"},
	{"apps", "v1", "daemonsets", "DaemonSet"},
	{"apps", "v1", "statefulsets", "StatefulSet"},
	{"apps", "v1", "replicasets", "ReplicaSet"},
	{"batch", "v1", "jobs", "Job"},
	{"batch", "v1", "cronjobs", "CronJob"},
}

// Workloads lists every workload kind. The pod TEMPLATE is kept, not just the
// SA name: patching a workload is an escalation primitive, so the template's
// security posture matters as much as a running pod's.
func (c *Client) Workloads(ctx context.Context, namespaces []string, clusterWide bool) []Workload {
	var all []Workload

	decode := func(kind string, b []byte) []Workload {
		var out struct {
			Items []struct {
				Metadata objectMeta `json:"metadata"`
				Spec     struct {
					Replicas *int32 `json:"replicas"`
					Template *struct {
						Metadata objectMeta `json:"metadata"`
						Spec     podSpec    `json:"spec"`
					} `json:"template"`
					// CronJob nests the template one level deeper.
					JobTemplate *struct {
						Spec struct {
							Template *struct {
								Metadata objectMeta `json:"metadata"`
								Spec     podSpec    `json:"spec"`
							} `json:"template"`
						} `json:"spec"`
					} `json:"jobTemplate"`
				} `json:"spec"`
			} `json:"items"`
		}
		if err := json.Unmarshal(b, &out); err != nil {
			return nil
		}
		res := make([]Workload, 0, len(out.Items))
		for _, it := range out.Items {
			w := Workload{
				Kind: kind, Name: it.Metadata.Name, Namespace: it.Metadata.Namespace,
				UID: it.Metadata.UID, Labels: it.Metadata.Labels, Replicas: it.Spec.Replicas,
			}
			tmpl := it.Spec.Template
			if tmpl == nil && it.Spec.JobTemplate != nil {
				tmpl = it.Spec.JobTemplate.Spec.Template
			}
			if tmpl != nil {
				meta := tmpl.Metadata
				// A template carries no name of its own; give it the workload's
				// so the graph can refer to it.
				meta.Name = it.Metadata.Name + " (template)"
				meta.Namespace = it.Metadata.Namespace
				p := toPod(meta, tmpl.Spec, "")
				w.PodTemplate = &p
				w.ServiceAccount = p.ServiceAccount
			}
			res = append(res, w)
		}
		return res
	}

	for _, wk := range workloadKinds {
		if clusterWide {
			if b, err := c.get(ctx, "list "+wk.resource+" (cluster-wide)",
				listPath(wk.group, wk.version, "", wk.resource)); err == nil {
				all = append(all, decode(wk.kind, b)...)
				continue
			}
		}
		for _, ns := range namespaces {
			if b, err := c.get(ctx, "list "+wk.resource+" ("+ns+")",
				listPath(wk.group, wk.version, ns, wk.resource)); err == nil {
				all = append(all, decode(wk.kind, b)...)
			}
		}
	}
	return all
}
