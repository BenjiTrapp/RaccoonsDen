package egress

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

// fakeAWS is a single httptest server standing in for the apigateway, lambda and iam
// control planes. Requests are routed by path/method; IAM is distinguished by the form
// body's Action. It asserts every request carries a SigV4 Authorization header.
type fakeAWS struct {
	srv *httptest.Server

	// call counters
	restApiCreate  int32
	methodPuts     int32
	integrationPut int32
	deployments    int32
	fnCreate       int32
	fnUrl          int32
	fnPolicy       int32
	iamCreateRole  int32
	iamAttach      int32
	iamDetach      int32
	iamDeleteRole  int32
	deleteApi      int32
	deleteFn       int32

	unsigned      int32 // requests missing Authorization
	failRolePropN int32 // return "cannot be assumed" this many times before succeeding
}

func newFakeAWS(t *testing.T) *fakeAWS {
	t.Helper()
	f := &fakeAWS{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			atomic.AddInt32(&f.unsigned, 1)
		}
		body, _ := io.ReadAll(r.Body)
		path := r.URL.Path
		method := r.Method

		// IAM: form POST to "/".
		if path == "/" && method == http.MethodPost {
			form, _ := url.ParseQuery(string(body))
			switch form.Get("Action") {
			case "CreateRole":
				atomic.AddInt32(&f.iamCreateRole, 1)
				io.WriteString(w, `<CreateRoleResponse><CreateRoleResult><Role>`+
					`<Arn>arn:aws:iam::123456789012:role/`+form.Get("RoleName")+`</Arn>`+
					`</Role></CreateRoleResult></CreateRoleResponse>`)
			case "AttachRolePolicy":
				atomic.AddInt32(&f.iamAttach, 1)
				io.WriteString(w, `<AttachRolePolicyResponse/>`)
			case "DetachRolePolicy":
				atomic.AddInt32(&f.iamDetach, 1)
				io.WriteString(w, `<DetachRolePolicyResponse/>`)
			case "DeleteRole":
				atomic.AddInt32(&f.iamDeleteRole, 1)
				io.WriteString(w, `<DeleteRoleResponse/>`)
			default:
				http.Error(w, "unknown iam action", http.StatusTeapot)
			}
			return
		}

		switch {
		// --- API Gateway ---
		case path == "/restapis" && method == http.MethodPost:
			atomic.AddInt32(&f.restApiCreate, 1)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "api123"})
		case path == "/restapis" && method == http.MethodGet:
			// List: one tagged, one untagged.
			_ = json.NewEncoder(w).Encode(map[string]any{"item": []map[string]any{
				{"id": "api123", "name": "rd-egress-aa", "tags": map[string]string{"rd-egress": "1"}},
				{"id": "other", "name": "prod", "tags": map[string]string{}},
			}})
		case strings.HasSuffix(path, "/resources") && method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{"item": []map[string]any{
				{"id": "root0", "path": "/"},
			}})
		case strings.Contains(path, "/resources/") && strings.Contains(path, "/methods/ANY/integration") && method == http.MethodPut:
			atomic.AddInt32(&f.integrationPut, 1)
			_ = json.NewEncoder(w).Encode(map[string]any{})
		case strings.Contains(path, "/resources/") && strings.HasSuffix(path, "/methods/ANY") && method == http.MethodPut:
			atomic.AddInt32(&f.methodPuts, 1)
			_ = json.NewEncoder(w).Encode(map[string]any{})
		case strings.Contains(path, "/resources/") && method == http.MethodPost:
			// create {proxy+} child under root
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "proxy9"})
		case strings.HasSuffix(path, "/deployments") && method == http.MethodPost:
			atomic.AddInt32(&f.deployments, 1)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "dep1"})
		case strings.HasPrefix(path, "/restapis/") && method == http.MethodDelete:
			atomic.AddInt32(&f.deleteApi, 1)
			w.WriteHeader(http.StatusAccepted)

		// --- Lambda ---
		case path == "/2015-03-31/functions" && method == http.MethodPost:
			if atomic.LoadInt32(&f.failRolePropN) > 0 {
				atomic.AddInt32(&f.failRolePropN, -1)
				http.Error(w, `{"Message":"The role defined for the function cannot be assumed by Lambda."}`, http.StatusBadRequest)
				return
			}
			atomic.AddInt32(&f.fnCreate, 1)
			_ = json.NewEncoder(w).Encode(map[string]any{"FunctionName": "fn", "State": "Pending"})
		case path == "/2015-03-31/functions" && method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{"Functions": []map[string]any{
				{"FunctionName": "rd-egress-bb11"},
				{"FunctionName": "unrelated"},
			}})
		case strings.HasSuffix(path, "/url") && method == http.MethodPost:
			atomic.AddInt32(&f.fnUrl, 1)
			_ = json.NewEncoder(w).Encode(map[string]any{"FunctionUrl": "https://abc.lambda-url.us-east-1.on.aws/"})
		case strings.HasSuffix(path, "/policy") && method == http.MethodPost:
			atomic.AddInt32(&f.fnPolicy, 1)
			_ = json.NewEncoder(w).Encode(map[string]any{"Statement": "{}"})
		case strings.HasPrefix(path, "/2015-03-31/functions/") && method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{"Configuration": map[string]any{"State": "Active"}})
		case strings.HasPrefix(path, "/2015-03-31/functions/") && method == http.MethodDelete:
			atomic.AddInt32(&f.deleteFn, 1)
			w.WriteHeader(http.StatusNoContent)

		default:
			http.Error(w, "unexpected "+method+" "+path, http.StatusTeapot)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func newTestAWS(t *testing.T, f *fakeAWS, opts AWSOptions) *AWSProvider {
	t.Helper()
	if opts.AccessKeyID == "" {
		opts.AccessKeyID = "AKIDTEST"
	}
	if opts.SecretAccessKey == "" {
		opts.SecretAccessKey = "SECRETTEST"
	}
	p, err := NewAWSProvider(opts)
	if err != nil {
		t.Fatalf("NewAWSProvider: %v", err)
	}
	// Route every service to the fake server; the handler distinguishes by path.
	p.endpointFor = func(service, region string) string { return f.srv.URL }
	p.regions = []string{"us-east-1"}
	p.poll = 1
	p.creds.now = fixedClock("2015-08-30T12:36:00Z")
	return p
}

func TestAWSDeployProxyPerRegion(t *testing.T) {
	f := newFakeAWS(t)
	p := newTestAWS(t, f, AWSOptions{})
	eps, err := p.Deploy(context.Background(), DeployOpts{
		Backend: BackendProxyPerRegion,
		Regions: []string{"us-east-1"},
		Target:  "https://api.victim.example",
	})
	if err != nil {
		t.Fatalf("Deploy: %v", err)
	}
	if len(eps) != 1 {
		t.Fatalf("got %d endpoints, want 1", len(eps))
	}
	ep := eps[0]
	if ep.Provider != "aws" || ep.Backend != BackendProxyPerRegion {
		t.Fatalf("bad endpoint: %+v", ep)
	}
	if ep.URL != "https://api123.execute-api.us-east-1.amazonaws.com/rd" {
		t.Fatalf("invoke url = %q", ep.URL)
	}
	if !strings.HasPrefix(ep.ID, "aws:apigw:us-east-1:api123") {
		t.Fatalf("id = %q", ep.ID)
	}
	if ep.Target != "https://api.victim.example" {
		t.Fatalf("target = %q", ep.Target)
	}
	if ep.Secret != "" {
		t.Fatalf("proxy-per-region must carry no secret, got %q", ep.Secret)
	}
	// root + {proxy+} → 2 methods, 2 integrations, 1 rest api, 1 deployment.
	if f.restApiCreate != 1 || f.methodPuts != 2 || f.integrationPut != 2 || f.deployments != 1 {
		t.Fatalf("apigw calls: api=%d methods=%d integ=%d deploy=%d",
			f.restApiCreate, f.methodPuts, f.integrationPut, f.deployments)
	}
	// proxy-per-region touches no container / IAM / lambda.
	if f.iamCreateRole != 0 || f.fnCreate != 0 {
		t.Fatalf("proxy-per-region should not touch iam/lambda: iam=%d fn=%d", f.iamCreateRole, f.fnCreate)
	}
	if f.unsigned != 0 {
		t.Fatalf("%d requests were unsigned", f.unsigned)
	}
}

func TestAWSDeployProxyPerRegionRequiresTarget(t *testing.T) {
	f := newFakeAWS(t)
	p := newTestAWS(t, f, AWSOptions{})
	if _, err := p.Deploy(context.Background(), DeployOpts{Backend: BackendProxyPerRegion, Regions: []string{"us-east-1"}}); err == nil {
		t.Fatal("expected error for missing target")
	}
}

func TestAWSDeployJumpHost(t *testing.T) {
	f := newFakeAWS(t)
	f.failRolePropN = 1 // exercise the IAM-propagation retry once
	p := newTestAWS(t, f, AWSOptions{Image: "123.dkr.ecr.us-east-1.amazonaws.com/egress:latest"})
	eps, err := p.Deploy(context.Background(), DeployOpts{
		Backend: BackendJumpHost,
		Regions: []string{"us-east-1"},
	})
	if err != nil {
		t.Fatalf("Deploy: %v", err)
	}
	if len(eps) != 1 {
		t.Fatalf("got %d endpoints, want 1", len(eps))
	}
	ep := eps[0]
	if ep.Provider != "aws" || ep.Backend != BackendJumpHost {
		t.Fatalf("bad endpoint: %+v", ep)
	}
	if ep.URL != "https://abc.lambda-url.us-east-1.on.aws" {
		t.Fatalf("function url = %q", ep.URL)
	}
	if ep.Secret == "" {
		t.Fatalf("jump-host must carry a generated secret")
	}
	// id encodes region:fn:role so Destroy can tear the role down.
	if !strings.HasPrefix(ep.ID, "aws:lambda:us-east-1:rd-egress-") {
		t.Fatalf("id = %q", ep.ID)
	}
	if c := strings.Count(ep.ID, ":"); c != 4 {
		t.Fatalf("id should have role segment: %q", ep.ID)
	}
	if f.iamCreateRole != 1 || f.iamAttach != 1 {
		t.Fatalf("iam: create=%d attach=%d, want 1/1", f.iamCreateRole, f.iamAttach)
	}
	if f.fnCreate != 1 || f.fnUrl != 1 || f.fnPolicy != 1 {
		t.Fatalf("lambda: create=%d url=%d policy=%d, want 1/1/1", f.fnCreate, f.fnUrl, f.fnPolicy)
	}
	if f.failRolePropN != 0 {
		t.Fatalf("propagation retry not consumed: %d", f.failRolePropN)
	}
	if f.unsigned != 0 {
		t.Fatalf("%d requests were unsigned", f.unsigned)
	}
}

func TestAWSDeployJumpHostRequiresImage(t *testing.T) {
	f := newFakeAWS(t)
	p := newTestAWS(t, f, AWSOptions{}) // no image
	if _, err := p.Deploy(context.Background(), DeployOpts{Backend: BackendJumpHost, Regions: []string{"us-east-1"}}); err == nil {
		t.Fatal("expected error for missing --image on jump-host")
	}
}

func TestAWSDeployJumpHostSuppliedRole(t *testing.T) {
	f := newFakeAWS(t)
	p := newTestAWS(t, f, AWSOptions{
		Image:   "img:latest",
		RoleARN: "arn:aws:iam::123456789012:role/operator-supplied",
	})
	eps, err := p.Deploy(context.Background(), DeployOpts{Backend: BackendJumpHost, Regions: []string{"us-east-1"}})
	if err != nil {
		t.Fatalf("Deploy: %v", err)
	}
	if f.iamCreateRole != 0 {
		t.Fatalf("supplied --role-arn must not create a role, got %d", f.iamCreateRole)
	}
	// role segment empty → Destroy leaves the operator's role alone.
	if !strings.HasSuffix(eps[0].ID, ":") {
		t.Fatalf("supplied-role id should have empty role segment: %q", eps[0].ID)
	}
}

func TestAWSDestroyAPIGateway(t *testing.T) {
	f := newFakeAWS(t)
	p := newTestAWS(t, f, AWSOptions{})
	if err := p.Destroy(context.Background(), []string{"aws:apigw:us-east-1:api123"}); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	if f.deleteApi != 1 {
		t.Fatalf("deleteApi = %d, want 1", f.deleteApi)
	}
	if f.iamDeleteRole != 0 {
		t.Fatalf("apigw destroy should not touch iam")
	}
}

func TestAWSDestroyLambdaWithRole(t *testing.T) {
	f := newFakeAWS(t)
	p := newTestAWS(t, f, AWSOptions{})
	if err := p.Destroy(context.Background(), []string{"aws:lambda:us-east-1:rd-egress-bb11:rd-egress-bb11-role"}); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	if f.deleteFn != 1 {
		t.Fatalf("deleteFn = %d, want 1", f.deleteFn)
	}
	if f.iamDetach != 1 || f.iamDeleteRole != 1 {
		t.Fatalf("iam teardown: detach=%d delete=%d, want 1/1", f.iamDetach, f.iamDeleteRole)
	}
}

func TestAWSDestroyLambdaNoRole(t *testing.T) {
	f := newFakeAWS(t)
	p := newTestAWS(t, f, AWSOptions{})
	// empty role segment → operator-supplied role, leave it intact.
	if err := p.Destroy(context.Background(), []string{"aws:lambda:us-east-1:rd-egress-bb11:"}); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	if f.deleteFn != 1 {
		t.Fatalf("deleteFn = %d, want 1", f.deleteFn)
	}
	if f.iamDeleteRole != 0 {
		t.Fatalf("must not delete an operator-supplied role, got %d", f.iamDeleteRole)
	}
}

func TestAWSList(t *testing.T) {
	f := newFakeAWS(t)
	p := newTestAWS(t, f, AWSOptions{})
	eps, err := p.List(context.Background())
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	// one tagged apigw + one prefixed lambda (untagged/unrelated filtered out).
	if len(eps) != 2 {
		t.Fatalf("List = %d, want 2", len(eps))
	}
	var gotApi, gotLambda bool
	for _, ep := range eps {
		switch ep.Backend {
		case BackendProxyPerRegion:
			gotApi = true
			if ep.ID != "aws:apigw:us-east-1:api123" {
				t.Errorf("apigw id = %q", ep.ID)
			}
		case BackendJumpHost:
			gotLambda = true
			if ep.ID != "aws:lambda:us-east-1:rd-egress-bb11:" {
				t.Errorf("lambda id = %q", ep.ID)
			}
		}
	}
	if !gotApi || !gotLambda {
		t.Fatalf("missing endpoints: api=%v lambda=%v", gotApi, gotLambda)
	}
}
