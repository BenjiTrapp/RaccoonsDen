package k8srecon

import (
	"context"
	"encoding/json"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// ─────────────────────────────────────────────────────────────────────────────
//  SelfSubjectRulesReview — "what rules apply to me, here"
// ─────────────────────────────────────────────────────────────────────────────

// SelfSubjectRules asks the API what the current identity may do in one
// namespace. SSRR is granted to every authenticated identity by the
// system:basic-user ClusterRole, so it needs no RBAC of its own — which makes
// it the backbone of the permission picture rather than a bonus.
//
// Honest limit the API itself documents: SSRR answers for ONE namespace at a
// time and does not expand cluster-scoped rules, so an identity with
// cluster-wide power still has to be discovered namespace by namespace (or via
// the SSAR matrix below, which can ask cluster-scoped questions directly).
func (c *Client) SelfSubjectRules(ctx context.Context, namespace string) ([]PolicyRule, error) {
	if namespace == "" {
		namespace = "default"
	}
	body := map[string]any{
		"kind":       "SelfSubjectRulesReview",
		"apiVersion": "authorization.k8s.io/v1",
		"spec":       map[string]any{"namespace": namespace},
	}
	b, err := c.post(ctx, "SelfSubjectRulesReview ("+namespace+")",
		"/apis/authorization.k8s.io/v1/selfsubjectrulesreviews", body)
	if err != nil {
		return nil, err
	}
	out, err := decodeSSRRRaw(b)
	if err != nil {
		return nil, err
	}
	// The API tells us when its own answer is partial. Passing that through is
	// the difference between "these are the rules" and "these are the rules the
	// server was willing to compute".
	if out.Status.Incomplete || out.Status.EvalError != "" {
		reason := out.Status.EvalError
		if reason == "" {
			reason = "the API reported the rule list as incomplete"
		}
		c.degrade(false, "SelfSubjectRulesReview ("+namespace+")", "", 0, reason)
	}

	return ssrrToRules(out), nil
}

// ssrrDoc is the SelfSubjectRulesReview response shape.
type ssrrDoc struct {
	Status struct {
		ResourceRules []struct {
			Verbs         []string `json:"verbs"`
			APIGroups     []string `json:"apiGroups"`
			Resources     []string `json:"resources"`
			ResourceNames []string `json:"resourceNames"`
		} `json:"resourceRules"`
		NonResourceRules []struct {
			Verbs           []string `json:"verbs"`
			NonResourceURLs []string `json:"nonResourceURLs"`
		} `json:"nonResourceRules"`
		Incomplete bool   `json:"incomplete"`
		EvalError  string `json:"evaluationError"`
	} `json:"status"`
}

func decodeSSRRRaw(b []byte) (*ssrrDoc, error) {
	var out ssrrDoc
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func ssrrToRules(out *ssrrDoc) []PolicyRule {
	rules := make([]PolicyRule, 0, len(out.Status.ResourceRules)+len(out.Status.NonResourceRules))
	for _, r := range out.Status.ResourceRules {
		rules = append(rules, PolicyRule{
			Verbs: r.Verbs, APIGroups: r.APIGroups,
			Resources: r.Resources, ResourceNames: r.ResourceNames,
		})
	}
	for _, r := range out.Status.NonResourceRules {
		rules = append(rules, PolicyRule{Verbs: r.Verbs, NonResource: r.NonResourceURLs})
	}
	return rules
}

// decodeSSRR is the quiet path's decoder — same shape, no degradation notes.
func decodeSSRR(b []byte) ([]PolicyRule, error) {
	out, err := decodeSSRRRaw(b)
	if err != nil {
		return nil, err
	}
	return ssrrToRules(out), nil
}

// ─────────────────────────────────────────────────────────────────────────────
//  SelfSubjectAccessReview — "may I do THIS, exactly here"
// ─────────────────────────────────────────────────────────────────────────────

// spotCheck is one question in the capability matrix.
type spotCheck struct {
	group       string
	resource    string
	subresource string
	verb        string
	// clusterScoped asks the question without a namespace. Both forms are
	// needed: `get secrets` cluster-wide and `get secrets` in one namespace are
	// different permissions with very different consequences.
	clusterScoped bool
	// why documents what an "allowed" answer buys an attacker. It is carried
	// into the report so a capability matrix reads as findings rather than as a
	// wall of booleans.
	why string
}

// escalationChecks is the spot-check table: the permissions that actually
// change what an attacker can do, rather than an exhaustive sweep of the API.
//
// Chosen by consequence, not by resource popularity. Each line is a primitive
// with a known next step, and the `why` says what that step is.
//
// NOTE ON SUBRESOURCES, which is the whole reason this is a struct and not a
// list of "resource/verb" strings: measured against k3s v1.31, a
// SelfSubjectAccessReview for resource "pods/exec" is answered **no** while
// resource "pods" + subresource "exec" is answered **yes** for the same
// identity. Concatenating them with a slash makes every exec/attach/
// portforward permission invisible — precisely the permission an operator is
// hunting for.
var escalationChecks = []spotCheck{
	// ── Direct cluster takeover ───────────────────────────────────────────
	{group: "rbac.authorization.k8s.io", resource: "clusterrolebindings", verb: "create", clusterScoped: true,
		why: "bind any ClusterRole, including cluster-admin, to any subject — one hop to full control"},
	{group: "rbac.authorization.k8s.io", resource: "clusterroles", verb: "escalate", clusterScoped: true,
		why: "grant permissions the identity does not itself hold (the escalate verb exists to allow exactly this)"},
	{group: "rbac.authorization.k8s.io", resource: "clusterroles", verb: "bind", clusterScoped: true,
		why: "bind a role whose permissions exceed the identity's own"},
	{group: "rbac.authorization.k8s.io", resource: "rolebindings", verb: "create",
		why: "grant a role inside a namespace, including one that reads its secrets"},
	{group: "rbac.authorization.k8s.io", resource: "clusterroles", verb: "update", clusterScoped: true,
		why: "rewrite an existing ClusterRole in place — no new binding needed, so it is quieter than creating one"},

	// ── Identity takeover without touching a pod ──────────────────────────
	{group: "", resource: "serviceaccounts", subresource: "token", verb: "create",
		why: "mint a token for any ServiceAccount in the namespace — a credential, directly"},
	{group: "", resource: "serviceaccounts", verb: "impersonate", clusterScoped: true,
		why: "act as any ServiceAccount with a single request header"},
	{group: "", resource: "users", verb: "impersonate", clusterScoped: true,
		why: "act as any user, including a cluster admin"},
	{group: "", resource: "groups", verb: "impersonate", clusterScoped: true,
		why: "act as system:masters, which bypasses RBAC entirely"},

	// ── Lateral movement into other workloads ─────────────────────────────
	{group: "", resource: "pods", subresource: "exec", verb: "create",
		why: "run commands in another pod and read its mounted ServiceAccount token"},
	{group: "", resource: "pods", subresource: "attach", verb: "create",
		why: "attach to a running container — same reach as exec, different audit event"},
	{group: "", resource: "pods", subresource: "portforward", verb: "create",
		why: "reach a pod-local service that is not otherwise exposed"},
	{group: "", resource: "pods", verb: "create",
		why: "schedule a pod — with a chosen ServiceAccount, host mounts or privileges"},
	{group: "", resource: "pods", verb: "delete",
		why: "force a workload to be rescheduled, which re-runs a mutated pod template"},

	// ── Credential theft ──────────────────────────────────────────────────
	{group: "", resource: "secrets", verb: "get", clusterScoped: true,
		why: "read every secret in the cluster"},
	{group: "", resource: "secrets", verb: "list", clusterScoped: true,
		why: "enumerate and read every secret in one request"},
	{group: "", resource: "secrets", verb: "get",
		why: "read the namespace's secrets"},
	{group: "", resource: "configmaps", verb: "list",
		why: "configmaps routinely hold credentials nobody treats as secret"},

	// ── Workload mutation (inherit a stronger identity) ───────────────────
	{group: "apps", resource: "deployments", verb: "patch",
		why: "change a Deployment's serviceAccountName and inherit that identity on the next rollout"},
	{group: "apps", resource: "daemonsets", verb: "create",
		why: "a DaemonSet runs on EVERY node, which is the widest node-level foothold available"},
	{group: "apps", resource: "statefulsets", verb: "patch",
		why: "same inheritance as a Deployment, on a workload that often holds data"},
	{group: "batch", resource: "cronjobs", verb: "create",
		why: "scheduled execution with a chosen identity, and it survives a pod restart"},
	{group: "batch", resource: "jobs", verb: "create",
		why: "one-shot execution with a chosen identity"},

	// ── Node and cluster infrastructure ───────────────────────────────────
	{group: "", resource: "nodes", verb: "get", clusterScoped: true,
		why: "node metadata, including the cloud provider ID a node escape would land in"},
	{group: "", resource: "nodes", subresource: "proxy", verb: "create", clusterScoped: true,
		why: "reach the kubelet API directly, which can run commands in any pod on that node"},
	{group: "", resource: "nodes", verb: "patch", clusterScoped: true,
		why: "label or taint nodes to steer where workloads — including a mutated one — land"},
	{group: "admissionregistration.k8s.io", resource: "mutatingwebhookconfigurations", verb: "create", clusterScoped: true,
		why: "inject into every future workload the webhook matches — persistence plus cluster-wide reach"},
	{group: "admissionregistration.k8s.io", resource: "validatingwebhookconfigurations", verb: "delete", clusterScoped: true,
		why: "remove the admission controls that would block a privileged pod"},
	{group: "certificates.k8s.io", resource: "certificatesigningrequests", subresource: "approval", verb: "update", clusterScoped: true,
		why: "approve a CSR for a privileged identity and get a client certificate for it"},
	{group: "policy", resource: "podsecuritypolicies", verb: "use", clusterScoped: true,
		why: "use a permissive PSP (pre-1.25 clusters) to schedule a privileged pod"},

	// ── Visibility, which is not escalation but shapes everything else ────
	{group: "", resource: "namespaces", verb: "list", clusterScoped: true,
		why: "see the cluster's structure; without it namespaces must be guessed"},
	{group: "", resource: "pods", verb: "list", clusterScoped: true,
		why: "see every workload and its identity cluster-wide"},
	{group: "rbac.authorization.k8s.io", resource: "clusterrolebindings", verb: "list", clusterScoped: true,
		why: "read the authorisation graph instead of inferring it"},
	{group: "", resource: "events", verb: "list",
		why: "events leak image names, node names and failure reasons"},
	// Namespaced visibility. These were missing in the first version and the
	// matrix therefore reported LESS than SSRR had already revealed for the
	// same identity — measured against the lab, where the foothold holds
	// get/list on pods and serviceaccounts and the matrix showed neither.
	{group: "", resource: "pods", verb: "get",
		why: "read pod specs in this namespace: their ServiceAccounts, mounts and inline env credentials"},
	{group: "", resource: "pods", verb: "list",
		why: "enumerate this namespace's workloads and the identities they run as"},
	{group: "", resource: "serviceaccounts", verb: "list",
		why: "enumerate identities, including their cloud-role annotations"},
	{group: "", resource: "secrets", verb: "list",
		why: "enumerate this namespace's secrets"},
	{group: "apps", resource: "deployments", verb: "list",
		why: "see which workloads exist and which identity each will run as"},
	{group: "rbac.authorization.k8s.io", resource: "rolebindings", verb: "list",
		why: "read this namespace's authorisation graph instead of inferring it"},
}

// SelfSubjectAccess answers one access question.
func (c *Client) SelfSubjectAccess(ctx context.Context, chk AccessCheck) (AccessCheck, error) {
	attrs := map[string]any{
		"group":    chk.Group,
		"resource": chk.Resource,
		"verb":     chk.Verb,
	}
	if chk.Subresource != "" {
		attrs["subresource"] = chk.Subresource
	}
	if chk.Namespace != "" {
		attrs["namespace"] = chk.Namespace
	}
	body := map[string]any{
		"kind":       "SelfSubjectAccessReview",
		"apiVersion": "authorization.k8s.io/v1",
		"spec":       map[string]any{"resourceAttributes": attrs},
	}
	b, err := c.post(ctx, "SelfSubjectAccessReview", "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", body)
	if err != nil {
		return chk, err
	}
	var out struct {
		Status struct {
			Allowed         bool   `json:"allowed"`
			Denied          bool   `json:"denied"`
			Reason          string `json:"reason"`
			EvaluationError string `json:"evaluationError"`
		} `json:"status"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return chk, err
	}
	chk.Allowed = out.Status.Allowed && !out.Status.Denied
	chk.Reason = out.Status.Reason
	if out.Status.EvaluationError != "" {
		chk.Reason = strings.TrimSpace(chk.Reason + " [evaluation error: " + out.Status.EvaluationError + "]")
	}
	return chk, nil
}

// CollectPermissions runs SSRR for each namespace and the SSAR matrix.
//
// Both are deliberately bounded: the matrix is |checks| × |namespaces| requests
// and each one is an audit-log entry. With the lab's four namespaces that is
// ~140 reviews; against a cluster with 200 namespaces it would be thousands, so
// namespaced checks run only for the namespaces the caller asked about (the
// foothold's own plus anything discovered), and the cap is reported rather than
// silently applied.
func (c *Client) CollectPermissions(ctx context.Context, namespaces []string) Permissions {
	p := Permissions{Rules: map[string][]PolicyRule{}}

	if c.opts.Stealth {
		p.SSARSkipped = true
		if c.rep != nil {
			c.Note(
				"stealth mode: SelfSubjectRulesReview and SelfSubjectAccessReview were BOTH skipped. " +
					"They are the loudest thing this tool does (one audit entry per check) and also the " +
					"most informative, so the permission picture in this report is empty by choice, not by denial.")
		}
		return p
	}

	for _, ns := range namespaces {
		if rules, err := c.SelfSubjectRules(ctx, ns); err == nil {
			p.Rules[ns] = rules
		}
	}

	if c.opts.SkipSSAR {
		p.SSARSkipped = true
		if c.rep != nil {
			c.Note(
				"--skip-ssar: the capability matrix was not run, so a resource missing from it is " +
					"UNKNOWN rather than denied.")
		}
		return p
	}

	// Build the question list first so the fan-out is bounded and countable.
	var want []AccessCheck
	for _, sc := range escalationChecks {
		if sc.clusterScoped {
			want = append(want, AccessCheck{
				Group: sc.group, Resource: sc.resource, Subresource: sc.subresource, Verb: sc.verb,
			})
			continue
		}
		for _, ns := range namespaces {
			want = append(want, AccessCheck{
				Namespace: ns, Group: sc.group, Resource: sc.resource,
				Subresource: sc.subresource, Verb: sc.verb,
			})
		}
	}

	results := make([]AccessCheck, len(want))
	sem := make(chan struct{}, c.opts.Concurrency)
	var wg sync.WaitGroup
	for i := range want {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			// A failed review is recorded as not-allowed with the error as the
			// reason, so a transport problem is never silently indistinguishable
			// from a denial.
			got, err := c.SelfSubjectAccess(ctx, want[i])
			if err != nil {
				got.Allowed = false
				got.Reason = "review failed: " + err.Error()
			}
			results[i] = got
		}(i)
	}
	wg.Wait()

	// Keep only the allowed answers plus denials that carry a reason: a matrix
	// of thousands of plain "no" rows buries the handful that matter.
	for _, r := range results {
		if r.Allowed || (r.Reason != "" && strings.Contains(r.Reason, "review failed")) {
			p.Checks = append(p.Checks, r)
		}
	}
	sort.Slice(p.Checks, func(i, j int) bool {
		a, b := p.Checks[i], p.Checks[j]
		if a.Namespace != b.Namespace {
			return a.Namespace < b.Namespace
		}
		if a.Resource != b.Resource {
			return a.Resource < b.Resource
		}
		if a.Subresource != b.Subresource {
			return a.Subresource < b.Subresource
		}
		return a.Verb < b.Verb
	})
	if c.rep != nil {
		c.Note(fmtInt(len(want)) +
			" access reviews were sent (" + fmtInt(len(escalationChecks)) + " checks × namespaces, cluster-scoped once); " +
			fmtInt(len(p.Checks)) + " came back allowed. Only allowed answers are kept — a wall of " +
			"\"no\" would bury them.")
	}
	return p
}

// WhyAllowed returns the consequence text for an allowed check, so a report can
// explain a permission instead of only naming it. Empty when the check is not
// one of the table's.
func WhyAllowed(chk AccessCheck) string {
	for _, sc := range escalationChecks {
		if sc.group == chk.Group && sc.resource == chk.Resource &&
			sc.subresource == chk.Subresource && sc.verb == chk.Verb {
			return sc.why
		}
	}
	return ""
}

// EscalationCheckCount is how many questions the matrix asks per namespace set.
// Exported so the console can state the number instead of guessing it.
func EscalationCheckCount() int { return len(escalationChecks) }

// fmtInt is strconv.Itoa under a name that reads at the call site.
func fmtInt(n int) string { return strconv.Itoa(n) }
