package k8srecon

// Tests for the parts that are decidable without a cluster. The in-cluster
// behaviour is verified end-to-end against the k3s lab from inside a real pod
// (scripts/lib/k8s-lab.sh, docs/E2E_TESTLOG.md) — these cover the logic that a
// cluster cannot judge: parsing, candidate generation, and the two inferences
// that were WRONG in the first version.

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

// mkJWT builds an unsigned JWT with the given claims payload. The signature is
// deliberately garbage: nothing here verifies it, and nothing should — the
// token is our own credential read from our own filesystem, and the cluster's
// signing key is not available in a pod anyway.
func mkJWT(t *testing.T, claims map[string]any) string {
	t.Helper()
	body, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"RS256"}`)) + "." + enc(body) + ".not-a-signature"
}

// The whole foothold comes from the token's claims, with no API call and no
// permission. This is the measured shape of a k3s v1.31 projected token.
func TestFootholdComesEntirelyFromTheTokenClaims(t *testing.T) {
	tok := mkJWT(t, map[string]any{
		"aud": []string{"https://kubernetes.default.svc.cluster.local", "k3s"},
		"iss": "https://kubernetes.default.svc.cluster.local",
		"sub": "system:serviceaccount:rd-foothold:rd-foothold-sa",
		"exp": 1823163426,
		"kubernetes.io": map[string]any{
			"namespace":      "rd-foothold",
			"pod":            map[string]any{"name": "rd-foothold", "uid": "pod-uid"},
			"node":           map[string]any{"name": "node-1", "uid": "node-uid"},
			"serviceaccount": map[string]any{"name": "rd-foothold-sa", "uid": "sa-uid"},
		},
	})

	f := DetectFoothold(Options{Token: tok, SADir: t.TempDir()})

	for _, tc := range []struct{ got, want, what string }{
		{f.Namespace, "rd-foothold", "namespace"},
		{f.PodName, "rd-foothold", "pod name"},
		{f.PodUID, "pod-uid", "pod uid"},
		{f.NodeName, "node-1", "node name"},
		{f.NodeUID, "node-uid", "node uid"},
		{f.ServiceAccount, "rd-foothold-sa", "service account"},
		{f.SAUID, "sa-uid", "sa uid"},
		{f.Subject, "system:serviceaccount:rd-foothold:rd-foothold-sa", "rbac subject"},
	} {
		if tc.got != tc.want {
			t.Errorf("%s = %q, want %q", tc.what, tc.got, tc.want)
		}
	}
	if len(f.Audiences) != 2 {
		t.Errorf("audiences = %v, want both the API server and the cluster id", f.Audiences)
	}
	if f.ExpiresAt.IsZero() {
		t.Error("the expiry was not read, so a long-lived legacy token cannot be told apart " +
			"from a rotating projected one")
	}
}

// RFC 7519 allows `aud` to be a bare string. A cluster emitting that form must
// not take the whole identity down with it.
func TestTokenAudienceAcceptsBothAStringAndAnArray(t *testing.T) {
	one := DetectFoothold(Options{SADir: t.TempDir(), Token: mkJWT(t, map[string]any{
		"aud": "sts.amazonaws.com",
		"sub": "system:serviceaccount:ns:sa",
	})})
	if len(one.Audiences) != 1 || one.Audiences[0] != "sts.amazonaws.com" {
		t.Errorf("scalar aud = %v, want one element", one.Audiences)
	}
	if one.Subject == "" {
		t.Error("a scalar aud broke the rest of the parse")
	}
}

// A token with no expiry is a legacy, long-lived credential — it does not
// rotate and stays valid after the pod is gone. The report has to say so.
func TestATokenWithoutAnExpiryIsCalledOut(t *testing.T) {
	f := DetectFoothold(Options{SADir: t.TempDir(), Token: mkJWT(t, map[string]any{
		"sub": "system:serviceaccount:ns:sa",
	})})
	if !strings.Contains(f.TokenSource, "long-lived") {
		t.Errorf("TokenSource = %q; a token with no exp must be named as long-lived", f.TokenSource)
	}
}

// THE candidate-generation property, and the reason the generator exists:
// a fixed wordlist cannot find a namespace that follows the cluster's own
// naming convention, and the lab's whole escalation chain hides behind one.
func TestNamespaceCandidatesDeriveNamesFromOurOwnNamespace(t *testing.T) {
	got := namespaceCandidates("rd-foothold", []string{"prod", "secrets"})
	idx := map[string]bool{}
	for _, c := range got {
		idx[c] = true
	}
	for _, want := range []string{"prod", "secrets", "rd-prod", "rd-secrets", "prod-rd", "secrets-rd"} {
		if !idx[want] {
			t.Errorf("candidate %q missing. Without it a cluster that prefixes its namespaces "+
				"is invisible: the lab's next hop is rd-prod and the wordlist only has 'prod'", want)
		}
	}
	// The own namespace is not re-probed as a derived name, and single-character
	// parts generate noise without plausibility.
	for _, unwanted := range []string{"rd-foothold-prod", "r-prod"} {
		if idx[unwanted] {
			t.Errorf("candidate %q should not be generated", unwanted)
		}
	}
	// Names longer than a DNS label cannot exist, so they must not cost a request.
	long := strings.Repeat("x", 60)
	for _, c := range namespaceCandidates("a-"+long, []string{long}) {
		if len(c) > 63 {
			t.Errorf("candidate %q is %d chars, over the 63-char DNS label limit", c, len(c))
		}
	}
}

// The universal baseline every authenticated identity holds must be subtracted,
// or every candidate namespace looks like a hit. Measured on the lab: a
// reachable namespace answered 20 rules and an unreachable one 18, and the
// difference was the only signal.
func TestBaselineRulesAreSubtractedFromReachability(t *testing.T) {
	baseline := []PolicyRule{
		{Verbs: []string{"create"}, Resources: []string{"selfsubjectaccessreviews", "selfsubjectrulesreviews"}},
		{Verbs: []string{"create"}, Resources: []string{"selfsubjectreviews"}},
		{Verbs: []string{"get"}, NonResource: []string{"/.well-known/openid-configuration"}},
	}
	if got := beyondBaseline(baseline); len(got) != 0 {
		t.Errorf("an identity with only the universal rules looks reachable: %+v", got)
	}

	withReal := append([]PolicyRule{}, baseline...)
	withReal = append(withReal, PolicyRule{Verbs: []string{"create", "get"}, Resources: []string{"pods/exec"}})
	got := beyondBaseline(withReal)
	if len(got) != 1 || len(got[0].Resources) != 1 || got[0].Resources[0] != "pods/exec" {
		t.Errorf("the real rule was not isolated: %+v", got)
	}
}

// The pod mapping has to carry every escalation primitive the graph reasons
// about. Built from the lab's node-escape pod, so a regression here is visible
// against a manifest that is in the repo.
func TestPodMappingKeepsEveryEscalationPrimitive(t *testing.T) {
	var spec podSpec
	raw := `{
      "serviceAccountName": "rd-node-agent",
      "nodeName": "node-1",
      "hostPID": true, "hostNetwork": true,
      "containers": [{
        "name": "agent", "image": "busybox:1.36",
        "securityContext": {"privileged": true, "capabilities": {"add": ["SYS_ADMIN","SYS_PTRACE"]}},
        "volumeMounts": [{"name": "hostroot", "mountPath": "/host"}],
        "env": [
          {"name": "DB_PASSWORD", "value": "hunter2"},
          {"name": "FROM_SECRET", "valueFrom": {"secretKeyRef": {"name": "db-creds", "key": "pw"}}}
        ],
        "envFrom": [{"secretRef": {"name": "bulk-creds"}}]
      }],
      "volumes": [
        {"name": "hostroot", "hostPath": {"path": "/", "type": "Directory"}},
        {"name": "tok", "projected": {"sources": [{"serviceAccountToken": {"audience": "sts.amazonaws.com"}}]}}
      ]
    }`
	if err := json.Unmarshal([]byte(raw), &spec); err != nil {
		t.Fatal(err)
	}
	p := toPod(objectMeta{Name: "rd-node-escape", Namespace: "rd-prod"}, spec, "Running")

	if p.ServiceAccount != "rd-node-agent" || !p.HostPID || !p.HostNetwork {
		t.Errorf("identity/host namespaces lost: sa=%q hostPID=%v hostNet=%v",
			p.ServiceAccount, p.HostPID, p.HostNetwork)
	}
	if len(p.Containers) != 1 {
		t.Fatalf("containers = %d", len(p.Containers))
	}
	c := p.Containers[0]
	if !c.Privileged {
		t.Error("privileged was dropped — the single most important escape primitive")
	}
	if len(c.AddedCaps) != 2 {
		t.Errorf("added caps = %v", c.AddedCaps)
	}
	if len(c.MountedHostPath) != 1 || !strings.Contains(c.MountedHostPath[0], "/ → /host") {
		t.Errorf("the host mount was not resolved through the volume name: %v", c.MountedHostPath)
	}
	// An INLINE env value is the finding itself, so the value is kept; a
	// secretKeyRef is an edge, so only the secret name is.
	if c.EnvPlaintext["DB_PASSWORD"] != "hunter2" {
		t.Errorf("the inline credential value was lost: %v", c.EnvPlaintext)
	}
	if _, leaked := c.EnvPlaintext["FROM_SECRET"]; leaked {
		t.Error("a secretKeyRef was recorded as a plaintext value")
	}
	if len(c.EnvFromSecret) != 2 {
		t.Errorf("secret references = %v, want both the keyRef and the envFrom", c.EnvFromSecret)
	}
	var sawAud bool
	for _, v := range p.Volumes {
		if v.Type == "projected" && len(v.Audiences) == 1 && v.Audiences[0] == "sts.amazonaws.com" {
			sawAud = true
		}
	}
	if !sawAud {
		t.Error("the projected token's AUDIENCE was dropped; it is the IRSA bridge and the only " +
			"thing distinguishing a cloud token from an API-server one")
	}
}

// A pod that sets only the pre-1.9 `serviceAccount` field must not look
// identity-less: the API server still populates it.
func TestDeprecatedServiceAccountFieldIsHonoured(t *testing.T) {
	var spec podSpec
	if err := json.Unmarshal([]byte(`{"serviceAccount":"legacy-sa"}`), &spec); err != nil {
		t.Fatal(err)
	}
	if got := toPod(objectMeta{Name: "p"}, spec, "").ServiceAccount; got != "legacy-sa" {
		t.Errorf("service account = %q, want legacy-sa", got)
	}
}

// Cloud identities come from the three real annotation/label keys, from a
// projected token audience, and from a node's providerID — four mechanisms with
// four different exploitation routes, which is why they are reported separately
// rather than as "cloud: yes".
func TestCloudIdentitiesFindAllFourBridgeKinds(t *testing.T) {
	sas := []ServiceAccount{
		{Name: "irsa", Namespace: "rd-prod", Annotations: map[string]string{
			"eks.amazonaws.com/role-arn": "arn:aws:iam::1:role/demo"}},
		{Name: "gke", Namespace: "rd-prod", Annotations: map[string]string{
			"iam.gke.io/gcp-service-account": "demo@p.iam.gserviceaccount.com"}},
		{Name: "az", Namespace: "rd-prod",
			Labels:      map[string]string{"azure.workload.identity/use": "true"},
			Annotations: map[string]string{"azure.workload.identity/client-id": "0000-1111"}},
		{Name: "plain", Namespace: "rd-prod"},
	}
	pods := []Pod{{Name: "p", Namespace: "rd-prod", ServiceAccount: "irsa",
		Volumes: []Volume{{Type: "projected", Audiences: []string{"sts.amazonaws.com"}}}}}
	nodes := []Node{{Name: "n1", ProviderID: "aws:///eu-central-1a/i-0123"}}
	f := Foothold{Namespace: "rd-prod", ServiceAccount: "irsa", Audiences: []string{"sts.amazonaws.com"}}

	got := CloudIdentities(f, sas, pods, nodes)

	providers := map[string]int{}
	for _, ci := range got {
		providers[ci.Provider]++
		if ci.Evidence == "" {
			t.Errorf("%s/%s has no evidence string, so the claim cannot be verified by hand",
				ci.Provider, ci.Mechanism)
		}
	}
	for _, p := range []string{"aws", "gcp", "azure"} {
		if providers[p] == 0 {
			t.Errorf("no %s bridge found", p)
		}
	}
	// The node instance profile is a DIFFERENT mechanism from a workload
	// identity — it needs a node escape first — so it must not be folded in.
	var sawNode bool
	for _, ci := range got {
		if strings.Contains(ci.Mechanism, "node instance profile") {
			sawNode = true
		}
	}
	if !sawNode {
		t.Error("the node's providerID did not produce its own bridge; node credentials are " +
			"usually broader than any workload identity and are reached differently")
	}
}

// The spot-check table's whole point is consequence, not coverage: an allowed
// answer has to come with what it buys.
func TestEveryEscalationCheckExplainsWhatItBuys(t *testing.T) {
	if len(escalationChecks) < 30 {
		t.Fatalf("only %d checks; the table is the recon mode's substance", len(escalationChecks))
	}
	seen := map[string]bool{}
	for _, sc := range escalationChecks {
		key := sc.group + "|" + sc.resource + "|" + sc.subresource + "|" + sc.verb + "|"
		if sc.clusterScoped {
			key += "cluster"
		}
		if seen[key] {
			t.Errorf("duplicate check %s — it would cost two audit entries for one answer", key)
		}
		seen[key] = true
		if sc.why == "" {
			t.Errorf("check %s has no consequence text, so an operator gets a boolean instead "+
				"of a finding", key)
		}
		if sc.resource == "" || sc.verb == "" {
			t.Errorf("check %s is incomplete", key)
		}
		// THE bug this guards: a subresource concatenated into the resource is
		// answered "no" by the API even when it is allowed.
		if strings.Contains(sc.resource, "/") {
			t.Errorf("check %q puts the subresource in the resource field. Measured on k3s "+
				"v1.31: resource \"pods/exec\" is answered NO while resource \"pods\" + "+
				"subresource \"exec\" is answered YES for the same identity", sc.resource)
		}
	}
	// And the exec permission — the one an operator hunts for — must be in there.
	var sawExec bool
	for _, sc := range escalationChecks {
		if sc.resource == "pods" && sc.subresource == "exec" && sc.verb == "create" {
			sawExec = true
		}
	}
	if !sawExec {
		t.Error("there is no check for creating pods/exec, which is the lateral-movement primitive")
	}
}

// WhyAllowed is what turns the matrix into prose; a check it cannot explain is
// a check that should not be in the table.
func TestWhyAllowedResolvesEveryTableEntry(t *testing.T) {
	for _, sc := range escalationChecks {
		chk := AccessCheck{Group: sc.group, Resource: sc.resource, Subresource: sc.subresource, Verb: sc.verb}
		if WhyAllowed(chk) == "" {
			t.Errorf("no consequence text resolved for %s/%s %s", sc.resource, sc.subresource, sc.verb)
		}
	}
	if WhyAllowed(AccessCheck{Resource: "widgets", Verb: "frobnicate"}) != "" {
		t.Error("an unknown check resolved to a consequence, which would invent a finding")
	}
}

// The API base has to survive an IPv6-only cluster: KUBERNETES_SERVICE_HOST
// carries a bare address, and joining it with a colon unbracketed produces a
// URL that cannot be parsed.
func TestAPIBaseBracketsAnIPv6ServiceHost(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "fd00::1")
	t.Setenv("KUBERNETES_SERVICE_PORT", "443")
	if got := apiBase(Options{}); got != "https://[fd00::1]:443" {
		t.Errorf("apiBase = %q, want a bracketed IPv6 authority", got)
	}
	t.Setenv("KUBERNETES_SERVICE_HOST", "10.43.0.1")
	if got := apiBase(Options{}); got != "https://10.43.0.1:443" {
		t.Errorf("apiBase = %q", got)
	}
	if got := apiBase(Options{APIBase: "https://example:6443"}); got != "https://example:6443" {
		t.Errorf("an explicit base was overridden: %q", got)
	}
}

// Refusing to run without a CA is deliberate: silently skipping verification
// would make a man-in-the-middle invisible, and in a pod the CA is always there.
func TestNewClientRefusesToSkipTLSVerificationSilently(t *testing.T) {
	dir := t.TempDir()
	_, err := NewClient(Options{SADir: dir, Token: "t", APIBase: "https://x"}, &Report{})
	if err == nil {
		t.Fatal("a client was built with no CA and no explicit opt-out")
	}
	if !strings.Contains(err.Error(), "InsecureSkipVerify") {
		t.Errorf("the error does not name the opt-out: %v", err)
	}
	if _, err := NewClient(Options{SADir: dir, Token: "t", APIBase: "https://x",
		InsecureSkipVerify: true}, &Report{}); err != nil {
		t.Errorf("an explicit opt-out was still refused: %v", err)
	}
}

// Known operators are matched on the group and any sub-group of it, so a future
// "foo.fluxcd.io" lands on the same note as today's.
func TestKnownOperatorsMatchSubGroups(t *testing.T) {
	if len(knownOperators) < 20 {
		t.Fatalf("only %d operators known", len(knownOperators))
	}
	for _, g := range []string{"argoproj.io", "kustomize.toolkit.fluxcd.io", "external-secrets.io"} {
		if knownOperators[g] == "" {
			t.Errorf("%s is not in the operator table", g)
		}
	}
	for g, note := range knownOperators {
		if note == "" {
			t.Errorf("operator %s has no note explaining what it buys", g)
		}
	}
}
