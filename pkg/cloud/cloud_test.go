package cloud

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestSigV4_GetVanilla checks our SigV4 implementation against the canonical
// AWS "aws-sig-v4-test-suite" get-vanilla vector — the authoritative
// interoperability check. If this breaks, every signed AWS call breaks.
func TestSigV4_GetVanilla(t *testing.T) {
	req, _ := http.NewRequest(http.MethodGet, "https://example.amazonaws.com/", nil)
	creds := awsCreds{
		AccessKeyID:     "AKIDEXAMPLE",
		SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
	}
	when := time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC)
	signV4(req, nil, "service", "us-east-1", creds, when)

	got := req.Header.Get("Authorization")
	const wantSig = "Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
	const wantSH = "SignedHeaders=host;x-amz-date"
	if !strings.Contains(got, wantSig) {
		t.Errorf("signature mismatch\n got: %s\nwant substring: %s", got, wantSig)
	}
	if !strings.Contains(got, wantSH) {
		t.Errorf("signed-headers mismatch\n got: %s\nwant substring: %s", got, wantSH)
	}
}

func TestEnumerateAWS_IMDSFlow(t *testing.T) {
	// Force the IMDS path (ignore any ambient AWS env in CI).
	t.Setenv("AWS_ACCESS_KEY_ID", "")
	t.Setenv("AWS_REGION", "")
	t.Setenv("AWS_DEFAULT_REGION", "")

	imds := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPut && r.URL.Path == "/latest/api/token":
			w.Write([]byte("IMDS-TOKEN"))
		case r.URL.Path == "/latest/meta-data/iam/security-credentials/":
			w.Write([]byte("app-role"))
		case r.URL.Path == "/latest/meta-data/iam/security-credentials/app-role":
			w.Write([]byte(`{"AccessKeyId":"ASIAEXAMPLE","SecretAccessKey":"sekret","Token":"sess-tok"}`))
		case r.URL.Path == "/latest/dynamic/instance-identity/document":
			w.Write([]byte(`{"accountId":"111122223333","region":"us-west-2","instanceId":"i-abc","instanceType":"t3.micro","privateIp":"10.0.0.5"}`))
		default:
			http.Error(w, "not found", 404)
		}
	}))
	defer imds.Close()

	egress := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("X-Amz-Target") {
		case "secretsmanager.ListSecrets":
			w.Write([]byte(`{"SecretList":[{"Name":"prod/db","ARN":"arn:aws:secretsmanager:us-west-2:111122223333:secret:prod/db"}]}`))
		case "secretsmanager.GetSecretValue":
			w.Write([]byte(`{"SecretString":"hunter2"}`))
		default: // STS GetCallerIdentity
			w.Header().Set("Content-Type", "text/xml")
			w.Write([]byte(`<GetCallerIdentityResponse><GetCallerIdentityResult><Arn>arn:aws:sts::111122223333:assumed-role/app-role/i-abc</Arn><UserId>AROA:i-abc</UserId><Account>111122223333</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`))
		}
	}))
	defer egress.Close()

	opts := Options{
		AWS:          true,
		DumpSecrets:  true,
		imdsAWSBase:  imds.URL,
		stsBase:      egress.URL,
		smBase:       egress.URL,
		egressClient: egress.Client(),
	}
	rep, err := Enumerate(context.Background(), opts)
	if err != nil {
		t.Fatalf("Enumerate: %v", err)
	}
	if rep.AWS == nil {
		t.Fatal("no AWS report")
	}
	a := rep.AWS
	if a.CredSource != "imds" || a.RoleName != "app-role" {
		t.Errorf("cred source/role: %s / %s", a.CredSource, a.RoleName)
	}
	if a.InstanceDoc == nil || a.InstanceDoc.Region != "us-west-2" {
		t.Errorf("instance doc: %+v", a.InstanceDoc)
	}
	if a.Identity == nil || a.Identity.Account != "111122223333" {
		t.Errorf("identity: %+v", a.Identity)
	}
	if len(a.Secrets) != 1 || a.Secrets[0].Name != "prod/db" || a.Secrets[0].Value != "hunter2" {
		t.Errorf("secrets: %+v", a.Secrets)
	}
}

func TestEnumerateAzure_TokenAndKeyVault(t *testing.T) {
	t.Setenv("IDENTITY_ENDPOINT", "") // force the IMDS path, not App Service

	az := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/metadata/identity/oauth2/token":
			if r.Header.Get("Metadata") != "true" {
				http.Error(w, "missing Metadata header", 400)
				return
			}
			w.Write([]byte(`{"access_token":"az-bearer"}`))
		case "/metadata/instance":
			w.Write([]byte(`{"compute":{"name":"vm1","location":"eastus","resourceGroupName":"rg1","subscriptionId":"sub-123","vmId":"vm-guid"}}`))
		default:
			http.Error(w, "not found", 404)
		}
	}))
	defer az.Close()

	var kvURL string
	kv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer az-bearer" {
			http.Error(w, "unauthorized", 401)
			return
		}
		switch {
		case r.URL.Path == "/secrets":
			w.Write([]byte(`{"value":[{"id":"` + kvURL + `/secrets/apikey"}]}`))
		case strings.HasPrefix(r.URL.Path, "/secrets/"):
			w.Write([]byte(`{"value":"s3cr3t-value"}`))
		default:
			http.Error(w, "not found", 404)
		}
	}))
	defer kv.Close()
	kvURL = kv.URL

	opts := Options{
		Azure:        true,
		DumpSecrets:  true,
		imdsAzBase:   az.URL,
		KeyVaultURL:  kv.URL,
		egressClient: kv.Client(),
	}
	rep, err := Enumerate(context.Background(), opts)
	if err != nil {
		t.Fatalf("Enumerate: %v", err)
	}
	if rep.Azure == nil {
		t.Fatal("no Azure report")
	}
	z := rep.Azure
	if !z.TokenAcquired || z.IdentitySource != "imds" {
		t.Errorf("token/source: %v / %s", z.TokenAcquired, z.IdentitySource)
	}
	if z.Compute == nil || z.Compute.Name != "vm1" || z.Compute.SubscriptionID != "sub-123" {
		t.Errorf("compute: %+v", z.Compute)
	}
	if len(z.KeyVault) != 1 || z.KeyVault[0].Value != "s3cr3t-value" {
		t.Errorf("key vault: %+v (err=%s)", z.KeyVault, z.KeyVaultError)
	}
}

func TestEnumerateK8s_InClusterEnum(t *testing.T) {
	saDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(saDir, "token"), []byte("sa-jwt-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(saDir, "namespace"), []byte("prod"), 0o600); err != nil {
		t.Fatal(err)
	}

	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sa-jwt-token" {
			http.Error(w, "unauthorized", 401)
			return
		}
		switch {
		case r.URL.Path == "/version":
			w.Write([]byte(`{"gitVersion":"v1.29.1"}`))
		case r.URL.Path == "/apis/authorization.k8s.io/v1/selfsubjectrulesreviews":
			w.WriteHeader(201)
			w.Write([]byte(`{"status":{"resourceRules":[{"verbs":["get","list"],"resources":["secrets","pods"]}]}}`))
		case r.URL.Path == "/api/v1/namespaces":
			w.Write([]byte(`{"items":[{"metadata":{"name":"default"}},{"metadata":{"name":"prod"}}]}`))
		case r.URL.Path == "/api/v1/namespaces/prod/secrets":
			w.Write([]byte(`{"items":[{"metadata":{"name":"db-creds"},"data":{"password":"aHVudGVyMg=="}}]}`))
		default:
			http.Error(w, "not found", 404)
		}
	}))
	defer api.Close()

	opts := Options{
		K8s:         true,
		DumpSecrets: true,
		saDir:       saDir,
		k8sAPIBase:  api.URL,
		k8sClient:   api.Client(),
	}
	rep, err := Enumerate(context.Background(), opts)
	if err != nil {
		t.Fatalf("Enumerate: %v", err)
	}
	if rep.K8s == nil {
		t.Fatal("no K8s report")
	}
	k := rep.K8s
	if !k.InCluster || k.Namespace != "prod" || k.ServerVersion != "v1.29.1" {
		t.Errorf("basics: incluster=%v ns=%s ver=%s", k.InCluster, k.Namespace, k.ServerVersion)
	}
	if len(k.CanI) != 1 || !strings.Contains(k.CanI[0], "secrets") {
		t.Errorf("can-i: %+v", k.CanI)
	}
	if len(k.Namespaces) != 2 {
		t.Errorf("namespaces: %+v", k.Namespaces)
	}
	if len(k.Secrets) != 1 || k.Secrets[0] != "db-creds" {
		t.Errorf("secrets: %+v", k.Secrets)
	}
	if len(k.SecretData) != 1 || k.SecretData[0].Data["password"] != "aHVudGVyMg==" {
		t.Errorf("secret data: %+v", k.SecretData)
	}
	// The DaemonSet-deploy rest-gap must be surfaced, not silently omitted.
	if len(k.Notes) == 0 || !strings.Contains(strings.Join(k.Notes, " "), "DaemonSet") {
		t.Errorf("missing DaemonSet rest-gap note: %+v", k.Notes)
	}
}

func TestDetect_K8sMarker(t *testing.T) {
	saDir := t.TempDir()
	// No token yet → not present.
	if k8sPresent(Options{saDir: saDir}) {
		t.Fatal("k8s should not be present without a token file")
	}
	if err := os.WriteFile(filepath.Join(saDir, "token"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := Detect(Options{saDir: saDir})
	if !contains(got, PlatformK8s) {
		t.Fatalf("Detect should report k8s, got %v", got)
	}
}
