// Package k8srecon maps the attack surface reachable from a compromised
// Kubernetes pod: who this workload is, what its ServiceAccount may do, what
// objects it can see, and which of those are bridges out of the cluster.
//
// WHERE THIS RUNS AND WHY THAT IS SPLIT. This package runs on the IMPLANT, in
// the pod. It enumerates and reports; it does not build the attack graph or run
// inference rules — those live in pkg/k8sgraph on the operator console. The
// split is deliberate: the graph engine and its rule set are large, and the
// implant pays for every byte it carries. The console also already has D3 for
// rendering, so the graph is nearly free there.
//
// GO-NATIVE, NO client-go. The Kubernetes API is plain REST/JSON over TLS, and
// the in-pod ServiceAccount provides the bearer token and the CA. Importing
// k8s.io/client-go would drag in hundreds of modules for the same HTTP calls —
// the same measurement that kept subfinder and katana out of this repo.
//
// GRACEFUL DEGRADATION IS THE NORMAL CASE, not an error path. A minimal SA
// cannot list pods or RBAC objects; k8scout's own README makes the same point.
// Every collection step therefore records WHY it failed in Report.Degraded
// instead of aborting, because "the foothold could not see this" is itself a
// finding — and a report that silently omits what it could not read would
// overstate how clean a cluster is.
package k8srecon

import "time"

// Mode selects how much the enumerator does. The names mirror the three ways
// this tool is actually used, not an abstract hierarchy.
type Mode string

const (
	// ModeOffensive is the default: full enumeration from the foothold's own
	// identity, which is what a compromised pod has.
	ModeOffensive Mode = "offensive"
	// ModeRecon is the fast, low-footprint look: identity, effective
	// permissions, and a per-resource capability matrix. No object listing.
	ModeRecon Mode = "recon"
	// ModeReviewer is the defender's run with a read-only audit SA: enumerate
	// everything for ALL identities rather than only what the foothold reaches.
	ModeReviewer Mode = "reviewer"
)

// Report is everything this package produces. It is the ONLY input to
// pkg/k8sgraph, so it has to carry enough for the graph to be built without a
// second round trip to the cluster — including the fields that look redundant
// (object UIDs, owner references), because those are what let the graph tie a
// pod to its workload and a binding to its subject.
type Report struct {
	Mode        Mode      `json:"mode"`
	CollectedAt time.Time `json:"collected_at"`
	// APIServer is the base URL actually used, so an operator can tell an
	// in-cluster run from one driven through a tunnel.
	APIServer     string `json:"api_server,omitempty"`
	ServerVersion string `json:"server_version,omitempty"`

	Foothold    Foothold        `json:"foothold"`
	Permissions Permissions     `json:"permissions"`
	Cluster     Cluster         `json:"cluster"`
	CloudID     []CloudIdentity `json:"cloud_identities,omitempty"`

	// Degraded lists every collection step that was denied or failed, with the
	// reason. This is a first-class part of the report: the graph uses it to
	// mark areas it cannot reason about, rather than presenting a partial
	// cluster as a complete one.
	Degraded []Degradation `json:"degraded,omitempty"`
	// Notes are honest caveats about THIS run (stealth mode skipped checks,
	// a wordlist was truncated, …).
	Notes []string `json:"notes,omitempty"`
}

// Foothold is the compromised workload's own identity.
//
// All of it except NodeFromAPI comes from the projected ServiceAccount token's
// own claims — which costs NO API call and needs NO permission at all. That is
// a deliberate improvement over the TokenReview + downward-API route: a minimal
// SA frequently cannot create TokenReviews, and the downward API only exposes
// the node if the pod spec asked for it. The claims always carry both.
type Foothold struct {
	InCluster      bool   `json:"in_cluster"`
	Namespace      string `json:"namespace,omitempty"`
	PodName        string `json:"pod_name,omitempty"`
	PodUID         string `json:"pod_uid,omitempty"`
	ServiceAccount string `json:"service_account,omitempty"`
	SAUID          string `json:"sa_uid,omitempty"`
	NodeName       string `json:"node_name,omitempty"`
	NodeUID        string `json:"node_uid,omitempty"`
	// Subject is the RBAC subject string ("system:serviceaccount:ns:name"),
	// which is how bindings refer to this identity.
	Subject string `json:"subject,omitempty"`
	// Audiences and Issuer come from the token. A non-default audience is the
	// signal that this token is ALSO meant for something outside the cluster —
	// sts.amazonaws.com for IRSA, the GCP/Azure equivalents — which is why it is
	// recorded here and cross-referenced in CloudIdentity.
	Audiences []string  `json:"audiences,omitempty"`
	Issuer    string    `json:"issuer,omitempty"`
	ExpiresAt time.Time `json:"expires_at,omitempty"`
	// TokenSource records WHERE the credential came from, because a token
	// mounted from a legacy Secret behaves differently from a projected one:
	// it does not expire.
	TokenSource string `json:"token_source,omitempty"`
	// SelfPod is the foothold's own pod object, when readable. It carries the
	// security context and mounts the graph needs for node-escape edges.
	SelfPod *Pod `json:"self_pod,omitempty"`
}

// Permissions is what the identity may actually do.
type Permissions struct {
	// Rules is SelfSubjectRulesReview per namespace: namespace → rules. SSRR is
	// always permitted (no RBAC needed), which is why it is the backbone of the
	// permission picture rather than a nice-to-have.
	Rules map[string][]PolicyRule `json:"rules,omitempty"`
	// Checks is the SelfSubjectAccessReview matrix. SSRR answers "what rules
	// apply"; SSAR answers "may I do THIS, here" — including subresources like
	// pods/exec that an operator cares about most. Both are needed: SSRR can be
	// empty for an identity whose access comes via a wildcard the API does not
	// expand, and SSAR is the only way to probe a specific namespace.
	Checks []AccessCheck `json:"checks,omitempty"`
	// SSARSkipped records that the spot-checks were deliberately not run
	// (stealth / skip-ssar), so an empty matrix is never mistaken for "denied".
	SSARSkipped bool `json:"ssar_skipped,omitempty"`
}

// PolicyRule is one SSRR resource rule.
type PolicyRule struct {
	Verbs         []string `json:"verbs,omitempty"`
	APIGroups     []string `json:"api_groups,omitempty"`
	Resources     []string `json:"resources,omitempty"`
	ResourceNames []string `json:"resource_names,omitempty"`
	NonResource   []string `json:"non_resource_urls,omitempty"`
}

// AccessCheck is one SelfSubjectAccessReview answer.
//
// Resource and Subresource are SEPARATE fields, and that is not cosmetic:
// measured against k3s v1.31, a review for resource "pods/exec" is answered
// "no" while resource "pods" + subresource "exec" is answered "yes". Joining
// them with a slash makes every exec/attach/portforward permission invisible —
// which is exactly the permission an operator is looking for.
type AccessCheck struct {
	Namespace   string `json:"namespace,omitempty"` // "" = cluster-scoped
	Group       string `json:"group,omitempty"`
	Resource    string `json:"resource"`
	Subresource string `json:"subresource,omitempty"`
	Verb        string `json:"verb"`
	Allowed     bool   `json:"allowed"`
	// Reason is the API's own explanation when it gives one. Kept because a
	// denial with a reason ("RBAC: …") tells an operator which binding to go
	// after next.
	Reason string `json:"reason,omitempty"`
}

// Cluster is the enumerated object inventory. Every slice may be empty with a
// matching entry in Report.Degraded — absence here means "not readable", never
// "not present".
type Cluster struct {
	Namespaces      []Namespace      `json:"namespaces,omitempty"`
	ServiceAccounts []ServiceAccount `json:"service_accounts,omitempty"`
	Pods            []Pod            `json:"pods,omitempty"`
	Workloads       []Workload       `json:"workloads,omitempty"`
	Secrets         []Secret         `json:"secrets,omitempty"`
	ConfigMaps      []ConfigMap      `json:"config_maps,omitempty"`
	Nodes           []Node           `json:"nodes,omitempty"`
	Roles           []Role           `json:"roles,omitempty"`
	Bindings        []Binding        `json:"bindings,omitempty"`
	Webhooks        []Webhook        `json:"webhooks,omitempty"`
	CRDs            []CRD            `json:"crds,omitempty"`
	// ReachableNamespaces are namespaces found WITHOUT listing them, by probing
	// candidate names with SelfSubjectRulesReview. Kept separate from
	// Namespaces so a report never implies the identity could list them — and
	// named "reachable" rather than "existing" because that is all the probe
	// can honestly establish (see nsbrute.go for the measurement that rules out
	// the existence claim).
	ReachableNamespaces []NamespaceHit `json:"reachable_namespaces,omitempty"`
}

type Namespace struct {
	Name        string            `json:"name"`
	UID         string            `json:"uid,omitempty"`
	Labels      map[string]string `json:"labels,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

type ServiceAccount struct {
	Name        string            `json:"name"`
	Namespace   string            `json:"namespace"`
	UID         string            `json:"uid,omitempty"`
	Labels      map[string]string `json:"labels,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
	// Secrets are legacy token secrets referenced by the SA. On modern clusters
	// this is empty (tokens are projected), so a non-empty list is itself worth
	// noticing: a long-lived credential that does not expire.
	Secrets                      []string `json:"secrets,omitempty"`
	AutomountServiceAccountToken *bool    `json:"automount_token,omitempty"`
}

// Pod carries the fields the graph needs for node-escape and token-theft edges.
// Everything here is read from the pod spec; nothing is inferred at this layer —
// inference is the console's job, so that the raw material stays auditable.
type Pod struct {
	Name           string            `json:"name"`
	Namespace      string            `json:"namespace"`
	UID            string            `json:"uid,omitempty"`
	ServiceAccount string            `json:"service_account,omitempty"`
	NodeName       string            `json:"node_name,omitempty"`
	Labels         map[string]string `json:"labels,omitempty"`
	Annotations    map[string]string `json:"annotations,omitempty"`
	Phase          string            `json:"phase,omitempty"`
	HostPID        bool              `json:"host_pid,omitempty"`
	HostIPC        bool              `json:"host_ipc,omitempty"`
	HostNetwork    bool              `json:"host_network,omitempty"`
	Containers     []Container       `json:"containers,omitempty"`
	Volumes        []Volume          `json:"volumes,omitempty"`
	OwnerRefs      []OwnerRef        `json:"owner_refs,omitempty"`
	// AutomountToken mirrors the pod spec's automountServiceAccountToken. A
	// pod with the token NOT mounted cannot be used for token theft even if
	// its SA is powerful, which is a distinction the graph must keep.
	AutomountToken *bool `json:"automount_token,omitempty"`
}

type Container struct {
	Name            string   `json:"name"`
	Image           string   `json:"image,omitempty"`
	Privileged      bool     `json:"privileged,omitempty"`
	AllowPrivEsc    *bool    `json:"allow_privilege_escalation,omitempty"`
	RunAsUser       *int64   `json:"run_as_user,omitempty"`
	RunAsNonRoot    *bool    `json:"run_as_non_root,omitempty"`
	ReadOnlyRootFS  *bool    `json:"read_only_root_fs,omitempty"`
	AddedCaps       []string `json:"added_caps,omitempty"`
	DroppedCaps     []string `json:"dropped_caps,omitempty"`
	MountedHostPath []string `json:"mounted_host_paths,omitempty"`
	// EnvPlaintext holds env vars whose VALUE is inline in the spec (not a
	// secretKeyRef). Names and values both, because a credential in a pod spec
	// is readable by anything that can get pods — and the value is the finding.
	EnvPlaintext map[string]string `json:"env_plaintext,omitempty"`
	// EnvFromSecret records which secrets the container pulls env from, which
	// is a graph edge (container → secret) without reading the secret.
	EnvFromSecret []string `json:"env_from_secret,omitempty"`
}

type Volume struct {
	Name string `json:"name"`
	Type string `json:"type,omitempty"` // hostPath | secret | projected | configMap | …
	// HostPath / SecretName / Audiences are populated per type; only one is
	// meaningful at a time, which is why Type is not optional.
	HostPath   string   `json:"host_path,omitempty"`
	HostPathTy string   `json:"host_path_type,omitempty"`
	SecretName string   `json:"secret_name,omitempty"`
	Audiences  []string `json:"audiences,omitempty"`
}

type OwnerRef struct {
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	UID        string `json:"uid,omitempty"`
	Controller *bool  `json:"controller,omitempty"`
}

// Workload is a Deployment/DaemonSet/StatefulSet/Job/CronJob/ReplicaSet. They
// are one type because the graph treats them identically: a mutable object
// whose pod template names a ServiceAccount.
type Workload struct {
	Kind           string            `json:"kind"`
	Name           string            `json:"name"`
	Namespace      string            `json:"namespace"`
	UID            string            `json:"uid,omitempty"`
	ServiceAccount string            `json:"service_account,omitempty"`
	Labels         map[string]string `json:"labels,omitempty"`
	Replicas       *int32            `json:"replicas,omitempty"`
	// PodTemplate is the spec that WILL run. Patching a workload is an
	// escalation primitive, so the template's security posture matters as much
	// as a live pod's.
	PodTemplate *Pod `json:"pod_template,omitempty"`
}

// Secret deliberately defaults to METADATA ONLY. Values are included solely
// when the caller asked for them AND the API allowed the read — never
// speculatively, because pulling every secret is both loud in the audit log and
// a data-handling problem on a real engagement.
type Secret struct {
	Name        string            `json:"name"`
	Namespace   string            `json:"namespace"`
	UID         string            `json:"uid,omitempty"`
	Type        string            `json:"type,omitempty"`
	Keys        []string          `json:"keys,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
	// ForServiceAccount is set for kubernetes.io/service-account-token secrets:
	// the SA whose credential this is. A secret like that with no pod using it
	// is an orphaned long-lived token.
	ForServiceAccount string `json:"for_service_account,omitempty"`
	// Data is base64 as the API returned it, present only with DumpSecrets.
	Data map[string]string `json:"data,omitempty"`
}

type ConfigMap struct {
	Name      string   `json:"name"`
	Namespace string   `json:"namespace"`
	Keys      []string `json:"keys,omitempty"`
	// SuspectKeys are keys whose NAME suggests a credential. The value is not
	// included: a configmap is not a secret store, so the finding is that
	// something credential-shaped is in one, and an operator can fetch it.
	SuspectKeys []string `json:"suspect_keys,omitempty"`
}

type Node struct {
	Name        string            `json:"name"`
	UID         string            `json:"uid,omitempty"`
	Labels      map[string]string `json:"labels,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
	// ProviderID encodes the cloud and instance ("aws:///eu-central-1a/i-…"),
	// which tells the graph which cloud's metadata service a node escape would
	// reach.
	ProviderID     string `json:"provider_id,omitempty"`
	KubeletVersion string `json:"kubelet_version,omitempty"`
	OSImage        string `json:"os_image,omitempty"`
	ContainerRT    string `json:"container_runtime,omitempty"`
}

// Role is a Role or ClusterRole. ClusterScoped distinguishes them, rather than
// two types, because every consumer treats them the same apart from scope.
type Role struct {
	Name         string       `json:"name"`
	Namespace    string       `json:"namespace,omitempty"` // "" for ClusterRole
	UID          string       `json:"uid,omitempty"`
	ClusterScope bool         `json:"cluster_scope,omitempty"`
	Rules        []PolicyRule `json:"rules,omitempty"`
	// AggregationLabels is a ClusterRole's aggregationRule selector. An
	// aggregated role grows when someone labels a new role, so controlling a
	// label is a way to extend it.
	AggregationLabels []map[string]string `json:"aggregation_labels,omitempty"`
}

type Binding struct {
	Name         string    `json:"name"`
	Namespace    string    `json:"namespace,omitempty"` // "" for ClusterRoleBinding
	UID          string    `json:"uid,omitempty"`
	ClusterScope bool      `json:"cluster_scope,omitempty"`
	RoleKind     string    `json:"role_kind"` // Role | ClusterRole
	RoleName     string    `json:"role_name"`
	Subjects     []Subject `json:"subjects,omitempty"`
}

type Subject struct {
	Kind      string `json:"kind"` // ServiceAccount | User | Group
	Name      string `json:"name"`
	Namespace string `json:"namespace,omitempty"`
}

type Webhook struct {
	Name string `json:"name"`
	Kind string `json:"kind"` // MutatingWebhookConfiguration | ValidatingWebhookConfiguration
	UID  string `json:"uid,omitempty"`
	// Hooks is the individual webhook entries. Control over a MUTATING webhook
	// is injection into every future workload it matches, which is why the
	// rules and failure policy are kept.
	Hooks []WebhookEntry `json:"hooks,omitempty"`
}

type WebhookEntry struct {
	Name          string   `json:"name"`
	FailurePolicy string   `json:"failure_policy,omitempty"`
	SideEffects   string   `json:"side_effects,omitempty"`
	ServiceNS     string   `json:"service_namespace,omitempty"`
	ServiceName   string   `json:"service_name,omitempty"`
	ClientURL     string   `json:"client_url,omitempty"`
	Operations    []string `json:"operations,omitempty"`
	Resources     []string `json:"resources,omitempty"`
	MatchesAll    bool     `json:"matches_all,omitempty"`
}

type CRD struct {
	Name     string   `json:"name"`
	Group    string   `json:"group,omitempty"`
	Kind     string   `json:"kind,omitempty"`
	Plural   string   `json:"plural,omitempty"`
	Scope    string   `json:"scope,omitempty"`
	Versions []string `json:"versions,omitempty"`
	// Operator names the platform this CRD belongs to when it is one the graph
	// knows how to abuse (ArgoCD, Flux, External Secrets, Vault, …).
	Operator string `json:"operator,omitempty"`
}

// CloudIdentity is a bridge out of the cluster into a cloud account.
type CloudIdentity struct {
	Provider string `json:"provider"` // aws | gcp | azure
	// Mechanism names HOW the binding works, because the exploitation differs:
	// an IRSA annotation needs a projected token with the right audience, while
	// a node instance profile needs a node escape first.
	Mechanism      string   `json:"mechanism"`
	ServiceAccount string   `json:"service_account,omitempty"`
	Namespace      string   `json:"namespace,omitempty"`
	Identity       string   `json:"identity,omitempty"` // role ARN / GSA email / client id
	Audiences      []string `json:"audiences,omitempty"`
	// Evidence is the exact annotation, label or env var this was read from, so
	// an operator can verify the claim instead of trusting it.
	Evidence string `json:"evidence,omitempty"`
}

// Degradation is one thing the run could NOT do. Steps are named with the API
// path so a reader can reproduce the denial by hand.
type Degradation struct {
	Step   string `json:"step"`
	Path   string `json:"path,omitempty"`
	Status int    `json:"status,omitempty"`
	Reason string `json:"reason,omitempty"`
}
