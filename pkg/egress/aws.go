package egress

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// AWSProvider deploys egress proxies on AWS, one per region, using tmt's two backends:
//
//   - proxy-per-region → an API Gateway REST API with a greedy {proxy+} HTTP_PROXY
//     integration to a baked target (the classic fireprox model). No container, no IAM,
//     no Lambda — pure apigateway control-plane calls. This is AWS's true per-request IP
//     rotation.
//   - jump-host → a Lambda function per region (running the same egress-proxyfn container
//     image as the GCP/Azure jump-host) fronted by a public Function URL, plus a per-
//     function IAM execution role (created unless the operator supplies --role-arn). One
//     generic fleet routes arbitrary targets via the X-Egress-Target header.
//
// It is go-native: pure REST + SigV4 request signing (aws_auth.go), no aws-sdk-go.
//
// NOTE (jump-host prereq, surfaced in RestGaps/help/wiki): a Lambda Function URL invokes
// the function through the Lambda Runtime API, so the egress-proxyfn image used for the
// AWS jump-host must embed the AWS Lambda Web Adapter (or otherwise speak the runtime
// interface) for the plain HTTP handler to work behind the URL. API Gateway needs no such
// adapter.
type AWSProvider struct {
	creds   *awsCreds
	image   string // ECR image ref for the Lambda jump-host (required only for jump-host)
	roleARN string // optional pre-existing Lambda execution role; empty → create per function

	client      *http.Client
	regions     []string                            // curated deployable set (Regions())
	endpointFor func(service, region string) string // control-plane host resolver (overridable in tests)
	poll        time.Duration
	maxPolls    int
}

// AWSOptions configure an AWSProvider. Secrets arrive via -env, never argv.
type AWSOptions struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string // optional (STS)
	Image           string // ECR ref for the Lambda jump-host; ignored by proxy-per-region
	RoleARN         string // optional; if empty, jump-host creates a role per function
}

// NewAWSProvider builds an AWS provider from static credentials. Image/role are only
// required for the jump-host backend and are validated at Deploy time.
func NewAWSProvider(opts AWSOptions) (*AWSProvider, error) {
	creds, err := newAWSCreds(opts.AccessKeyID, opts.SecretAccessKey, opts.SessionToken)
	if err != nil {
		return nil, err
	}
	return &AWSProvider{
		creds:       creds,
		image:       opts.Image,
		roleARN:     opts.RoleARN,
		regions:     awsCommonRegions(),
		endpointFor: defaultAWSEndpoint,
		poll:        3 * time.Second,
		maxPolls:    40,
	}, nil
}

// Name implements Provider.
func (a *AWSProvider) Name() string { return "aws" }

// Regions returns a curated list of commonly-deployable AWS regions. AWS has more
// (and opt-in regions must be enabled on the account); this is a display/List aid — the
// operator's --regions are used verbatim at deploy and are not validated against this.
func (a *AWSProvider) Regions(ctx context.Context) ([]string, error) {
	return append([]string(nil), a.regions...), nil
}

func awsCommonRegions() []string {
	return []string{
		"us-east-1", "us-east-2", "us-west-1", "us-west-2",
		"eu-west-1", "eu-west-2", "eu-west-3", "eu-central-1", "eu-north-1",
		"ap-south-1", "ap-southeast-1", "ap-southeast-2", "ap-northeast-1",
		"ap-northeast-2", "ca-central-1", "sa-east-1",
	}
}

func defaultAWSEndpoint(service, region string) string {
	if service == "iam" { // IAM is global, signed against us-east-1
		return "https://iam.amazonaws.com"
	}
	return fmt.Sprintf("https://%s.%s.amazonaws.com", service, region)
}

// Deploy provisions one proxy per region for the selected backend. Partial success is
// possible: returned endpoints are the ones that came up; err aggregates failures.
func (a *AWSProvider) Deploy(ctx context.Context, opts DeployOpts) ([]Endpoint, error) {
	if !opts.Backend.Valid() {
		return nil, fmt.Errorf("aws deploy: invalid backend %q", opts.Backend)
	}
	switch opts.Backend {
	case BackendProxyPerRegion:
		if opts.Target == "" {
			return nil, fmt.Errorf("aws deploy: proxy-per-region requires a target")
		}
	case BackendJumpHost:
		if a.image == "" {
			return nil, fmt.Errorf("aws deploy: jump-host requires --image (an ECR ref for a Lambda-runtime egress-proxyfn image)")
		}
	case BackendDropSink:
		if a.image == "" {
			return nil, fmt.Errorf("aws deploy: drop-sink requires --image (an ECR ref for a Lambda-runtime egress-proxyfn image)")
		}
		if opts.DropStore.Kind == "s3" && opts.DropStore.Bucket == "" {
			return nil, fmt.Errorf("aws deploy: drop-sink s3 store requires --drop-bucket")
		}
	}
	prefix := opts.Prefix
	if prefix == "" {
		prefix = "rd-egress"
	}
	// The jump-host container authenticates with a per-deploy shared secret; API Gateway
	// is inherently single-target (no open-relay risk), so it carries no secret.
	secret := opts.Secret
	if (opts.Backend == BackendJumpHost || opts.Backend == BackendDropSink) && secret == "" {
		s, err := randToken(16)
		if err != nil {
			return nil, err
		}
		secret = s
	}

	var (
		eps  []Endpoint
		errs []string
	)
	for _, region := range opts.Regions {
		suffix, err := randToken(4)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", region, err))
			continue
		}
		name := strings.ToLower(fmt.Sprintf("%s-%s", prefix, suffix))
		var ep *Endpoint
		if opts.Backend == BackendProxyPerRegion {
			ep, err = a.deployAPIGateway(ctx, region, name, opts.Target)
		} else {
			var extraEnv map[string]string
			if opts.Backend == BackendDropSink {
				extraEnv = opts.DropStore.env()
			}
			ep, err = a.deployLambda(ctx, region, name, secret, opts.Backend, extraEnv)
		}
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", region, err))
			continue
		}
		eps = append(eps, *ep)
	}
	if len(errs) > 0 {
		return eps, fmt.Errorf("aws deploy (%d/%d ok): %s", len(eps), len(opts.Regions), strings.Join(errs, "; "))
	}
	return eps, nil
}

// --- proxy-per-region: API Gateway (fireprox) ---

func (a *AWSProvider) deployAPIGateway(ctx context.Context, region, name, target string) (*Endpoint, error) {
	base := a.endpointFor("apigateway", region)
	target = strings.TrimRight(target, "/")

	// 1) Create the REST API (tagged for List/best-effort recovery).
	var api struct {
		ID string `json:"id"`
	}
	if err := a.apigwJSON(ctx, region, "POST", base+"/restapis",
		map[string]any{"name": name, "tags": map[string]string{"rd-egress": "1"}}, &api); err != nil {
		return nil, fmt.Errorf("create rest api: %w", err)
	}
	if api.ID == "" {
		return nil, fmt.Errorf("create rest api: empty id")
	}

	// 2) Find the root resource ("/").
	var res struct {
		Item []struct {
			ID   string `json:"id"`
			Path string `json:"path"`
		} `json:"item"`
	}
	if err := a.apigwJSON(ctx, region, "GET", fmt.Sprintf("%s/restapis/%s/resources", base, api.ID), nil, &res); err != nil {
		return nil, fmt.Errorf("get resources: %w", err)
	}
	var rootID string
	for _, r := range res.Item {
		if r.Path == "/" {
			rootID = r.ID
			break
		}
	}
	if rootID == "" {
		return nil, fmt.Errorf("no root resource on rest api %s", api.ID)
	}

	// 3) Greedy {proxy+} child under root, and wire ANY→HTTP_PROXY on both root and proxy.
	var proxyRes struct {
		ID string `json:"id"`
	}
	if err := a.apigwJSON(ctx, region, "POST", fmt.Sprintf("%s/restapis/%s/resources/%s", base, api.ID, rootID),
		map[string]any{"pathPart": "{proxy+}"}, &proxyRes); err != nil {
		return nil, fmt.Errorf("create proxy resource: %w", err)
	}
	// Root: ANY → target
	if err := a.apigwMethodAndIntegration(ctx, region, base, api.ID, rootID, target, false); err != nil {
		return nil, fmt.Errorf("root method/integration: %w", err)
	}
	// {proxy+}: ANY → target/{proxy}
	if err := a.apigwMethodAndIntegration(ctx, region, base, api.ID, proxyRes.ID, target+"/{proxy}", true); err != nil {
		return nil, fmt.Errorf("proxy method/integration: %w", err)
	}

	// 4) Deploy to a stage.
	const stage = "rd"
	if err := a.apigwJSON(ctx, region, "POST", fmt.Sprintf("%s/restapis/%s/deployments", base, api.ID),
		map[string]any{"stageName": stage}, nil); err != nil {
		return nil, fmt.Errorf("create deployment: %w", err)
	}

	return &Endpoint{
		ID:       fmt.Sprintf("aws:apigw:%s:%s", region, api.ID),
		Provider: "aws",
		Region:   region,
		URL:      fmt.Sprintf("https://%s.execute-api.%s.amazonaws.com/%s", api.ID, region, stage),
		Backend:  BackendProxyPerRegion,
		Target:   target,
		Created:  a.creds.now(),
	}, nil
}

// apigwMethodAndIntegration puts an ANY method + HTTP_PROXY integration on a resource.
// When proxyPath is true the {proxy} path parameter is mapped through to the integration.
func (a *AWSProvider) apigwMethodAndIntegration(ctx context.Context, region, base, apiID, resID, uri string, proxyPath bool) error {
	method := map[string]any{"authorizationType": "NONE", "apiKeyRequired": false}
	if proxyPath {
		method["requestParameters"] = map[string]bool{"method.request.path.proxy": true}
	}
	if err := a.apigwJSON(ctx, region, "PUT",
		fmt.Sprintf("%s/restapis/%s/resources/%s/methods/ANY", base, apiID, resID), method, nil); err != nil {
		return err
	}
	integ := map[string]any{
		"type":                "HTTP_PROXY",
		"httpMethod":          "ANY",
		"uri":                 uri,
		"passthroughBehavior": "WHEN_NO_MATCH",
	}
	if proxyPath {
		integ["requestParameters"] = map[string]string{"integration.request.path.proxy": "method.request.path.proxy"}
	}
	return a.apigwJSON(ctx, region, "PUT",
		fmt.Sprintf("%s/restapis/%s/resources/%s/methods/ANY/integration", base, apiID, resID), integ, nil)
}

// apigwJSON signs+executes an apigateway REST call, JSON-decoding into out (nil to ignore).
func (a *AWSProvider) apigwJSON(ctx context.Context, region, method, fullURL string, body, out any) error {
	return a.awsJSON(ctx, "apigateway", region, method, fullURL, body, out)
}

// --- jump-host: Lambda + IAM ---

// lambdaEnv builds the baked environment for the egress-proxyfn Lambda: the mode +
// shared secret, plus any backend-specific extras (drop-sink store config).
func lambdaEnv(backend Backend, secret string, extra map[string]string) map[string]string {
	env := map[string]string{
		"EGRESS_MODE":   string(backend),
		"EGRESS_SECRET": secret,
	}
	for k, v := range extra {
		env[k] = v
	}
	return env
}

func (a *AWSProvider) deployLambda(ctx context.Context, region, name, secret string, backend Backend, extraEnv map[string]string) (*Endpoint, error) {
	// 1) Execution role: reuse the operator's or create a dedicated one.
	roleARN := a.roleARN
	createdRole := ""
	if roleARN == "" {
		roleName := lambdaRoleName(name)
		arn, err := a.createLambdaRole(ctx, roleName)
		if err != nil {
			return nil, fmt.Errorf("create iam role: %w", err)
		}
		roleARN = arn
		createdRole = roleName
	}

	lb := a.endpointFor("lambda", region)

	// 2) Create the function from the container image. IAM propagation can briefly make
	// the fresh role unassumable, so retry a few times on that specific failure.
	fnBody := map[string]any{
		"FunctionName": name,
		"PackageType":  "Image",
		"Code":         map[string]any{"ImageUri": a.image},
		"Role":         roleARN,
		"Environment":  map[string]any{"Variables": lambdaEnv(backend, secret, extraEnv)},
		"Tags":         map[string]string{"rd-egress": "1"},
	}
	var created bool
	for attempt := 0; attempt < a.maxPolls; attempt++ {
		body, code, err := a.creds.awsDo(ctx, a.doer(), "POST", lb+"/2015-03-31/functions",
			"lambda", region, "application/json", mustJSON(fnBody))
		if err != nil {
			return nil, err
		}
		if code >= 200 && code < 300 {
			created = true
			break
		}
		if code == 400 && strings.Contains(string(body), "cannot be assumed") {
			if !a.sleep(ctx) {
				return nil, ctx.Err()
			}
			continue // role still propagating
		}
		return nil, apiError("create function", code, body)
	}
	if !created {
		return nil, fmt.Errorf("create function: role did not become assumable after %d attempts", a.maxPolls)
	}

	// 3) Wait until Active.
	if err := a.awaitLambdaActive(ctx, region, lb, name); err != nil {
		return nil, err
	}

	// 4) Public Function URL.
	var urlCfg struct {
		FunctionURL string `json:"FunctionUrl"`
	}
	if err := a.awsJSON(ctx, "lambda", region, "POST",
		fmt.Sprintf("%s/2021-10-31/functions/%s/url", lb, name),
		map[string]any{"AuthType": "NONE"}, &urlCfg); err != nil {
		return nil, fmt.Errorf("create function url: %w", err)
	}
	if urlCfg.FunctionURL == "" {
		return nil, fmt.Errorf("function url config returned no url")
	}

	// 5) Allow unauthenticated invoke of the Function URL.
	if err := a.awsJSON(ctx, "lambda", region, "POST",
		fmt.Sprintf("%s/2015-03-31/functions/%s/policy", lb, name),
		map[string]any{
			"StatementId":         "rd-egress-url",
			"Action":              "lambda:InvokeFunctionUrl",
			"Principal":           "*",
			"FunctionUrlAuthType": "NONE",
		}, nil); err != nil {
		return nil, fmt.Errorf("add invoke permission: %w", err)
	}

	return &Endpoint{
		ID:       fmt.Sprintf("aws:lambda:%s:%s:%s", region, name, createdRole),
		Provider: "aws",
		Region:   region,
		URL:      strings.TrimRight(urlCfg.FunctionURL, "/"),
		Backend:  backend,
		Secret:   secret,
		Created:  a.creds.now(),
	}, nil
}

func (a *AWSProvider) awaitLambdaActive(ctx context.Context, region, lb, name string) error {
	for i := 0; i < a.maxPolls; i++ {
		var cfg struct {
			Configuration struct {
				State string `json:"State"`
			} `json:"Configuration"`
			State string `json:"State"`
		}
		if err := a.awsJSON(ctx, "lambda", region, "GET",
			fmt.Sprintf("%s/2015-03-31/functions/%s", lb, name), nil, &cfg); err != nil {
			return fmt.Errorf("get function: %w", err)
		}
		state := cfg.Configuration.State
		if state == "" {
			state = cfg.State
		}
		switch state {
		case "Active":
			return nil
		case "Failed":
			return fmt.Errorf("lambda function entered Failed state")
		}
		if !a.sleep(ctx) {
			return ctx.Err()
		}
	}
	return fmt.Errorf("lambda function did not become Active after %d polls", a.maxPolls)
}

// createLambdaRole creates an IAM role assumable by Lambda and attaches the basic
// execution policy. IAM speaks the AWS Query protocol (form POST, XML response).
func (a *AWSProvider) createLambdaRole(ctx context.Context, roleName string) (string, error) {
	const trust = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}`
	form := url.Values{}
	form.Set("Action", "CreateRole")
	form.Set("Version", "2010-05-08")
	form.Set("RoleName", roleName)
	form.Set("Path", "/")
	form.Set("AssumeRolePolicyDocument", trust)
	body, code, err := a.creds.awsDo(ctx, a.doer(), "POST", a.endpointFor("iam", "")+"/",
		"iam", "us-east-1", "application/x-www-form-urlencoded; charset=utf-8", []byte(form.Encode()))
	if err != nil {
		return "", err
	}
	if code < 200 || code >= 300 {
		return "", apiError("iam CreateRole", code, body)
	}
	var r struct {
		Result struct {
			Role struct {
				Arn string `xml:"Arn"`
			} `xml:"Role"`
		} `xml:"CreateRoleResult"`
	}
	if err := xml.Unmarshal(body, &r); err != nil {
		return "", fmt.Errorf("parse CreateRole response: %w", err)
	}
	if r.Result.Role.Arn == "" {
		return "", fmt.Errorf("CreateRole returned no role ARN")
	}

	// Attach the managed basic-execution policy.
	af := url.Values{}
	af.Set("Action", "AttachRolePolicy")
	af.Set("Version", "2010-05-08")
	af.Set("RoleName", roleName)
	af.Set("PolicyArn", lambdaBasicExecPolicy)
	ab, acode, aerr := a.creds.awsDo(ctx, a.doer(), "POST", a.endpointFor("iam", "")+"/",
		"iam", "us-east-1", "application/x-www-form-urlencoded; charset=utf-8", []byte(af.Encode()))
	if aerr != nil {
		return "", aerr
	}
	if acode < 200 || acode >= 300 {
		return "", apiError("iam AttachRolePolicy", acode, ab)
	}
	return r.Result.Role.Arn, nil
}

const lambdaBasicExecPolicy = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"

// lambdaRoleName derives an IAM role name (≤64 chars) from a function name.
func lambdaRoleName(fn string) string {
	name := fn + "-role"
	if len(name) > 64 {
		name = name[:64]
	}
	return name
}

// --- Destroy / List ---

// Destroy tears down each endpoint by its encoded ID. Idempotent: an already-gone
// resource (NotFound / NoSuchEntity) is not an error.
func (a *AWSProvider) Destroy(ctx context.Context, ids []string) error {
	var errs []string
	for _, id := range ids {
		parts := strings.Split(id, ":")
		// aws:<kind>:<region>:<...>
		if len(parts) < 4 || parts[0] != "aws" {
			errs = append(errs, fmt.Sprintf("%s: unrecognized id", id))
			continue
		}
		kind, region := parts[1], parts[2]
		switch kind {
		case "apigw":
			if err := a.destroyAPIGateway(ctx, region, parts[3]); err != nil {
				errs = append(errs, fmt.Sprintf("%s: %v", id, err))
			}
		case "lambda":
			fn := parts[3]
			role := ""
			if len(parts) >= 5 {
				role = parts[4]
			}
			if err := a.destroyLambda(ctx, region, fn, role); err != nil {
				errs = append(errs, fmt.Sprintf("%s: %v", id, err))
			}
		default:
			errs = append(errs, fmt.Sprintf("%s: unknown kind %q", id, kind))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("aws destroy: %s", strings.Join(errs, "; "))
	}
	return nil
}

func (a *AWSProvider) destroyAPIGateway(ctx context.Context, region, apiID string) error {
	base := a.endpointFor("apigateway", region)
	body, code, err := a.creds.awsDo(ctx, a.doer(), "DELETE",
		fmt.Sprintf("%s/restapis/%s", base, apiID), "apigateway", region, "", nil)
	if err != nil {
		return err
	}
	if code == 404 {
		return nil
	}
	if code < 200 || code >= 300 {
		return apiError("delete rest api", code, body)
	}
	return nil
}

func (a *AWSProvider) destroyLambda(ctx context.Context, region, fn, role string) error {
	lb := a.endpointFor("lambda", region)
	body, code, err := a.creds.awsDo(ctx, a.doer(), "DELETE",
		fmt.Sprintf("%s/2015-03-31/functions/%s", lb, fn), "lambda", region, "", nil)
	if err != nil {
		return err
	}
	if code != 404 && (code < 200 || code >= 300) {
		return apiError("delete function", code, body)
	}
	// Only tear down a role WE created (name captured in the id); operator-supplied
	// roles (empty here) are left intact.
	if role == "" {
		return nil
	}
	return a.deleteLambdaRole(ctx, role)
}

func (a *AWSProvider) deleteLambdaRole(ctx context.Context, role string) error {
	iamURL := a.endpointFor("iam", "") + "/"
	// Detach the managed policy first (required before DeleteRole).
	df := url.Values{}
	df.Set("Action", "DetachRolePolicy")
	df.Set("Version", "2010-05-08")
	df.Set("RoleName", role)
	df.Set("PolicyArn", lambdaBasicExecPolicy)
	if _, code, err := a.creds.awsDo(ctx, a.doer(), "POST", iamURL, "iam", "us-east-1",
		"application/x-www-form-urlencoded; charset=utf-8", []byte(df.Encode())); err != nil {
		return err
	} else if code == 404 {
		return nil // role/policy already gone
	}
	rf := url.Values{}
	rf.Set("Action", "DeleteRole")
	rf.Set("Version", "2010-05-08")
	rf.Set("RoleName", role)
	body, code, err := a.creds.awsDo(ctx, a.doer(), "POST", iamURL, "iam", "us-east-1",
		"application/x-www-form-urlencoded; charset=utf-8", []byte(rf.Encode()))
	if err != nil {
		return err
	}
	if code == 404 {
		return nil
	}
	if code < 200 || code >= 300 {
		return apiError("iam DeleteRole", code, body)
	}
	return nil
}

// List queries each curated region for tagged API Gateway REST APIs and prefixed Lambda
// functions. Best-effort — the local ledger remains authoritative for teardown.
func (a *AWSProvider) List(ctx context.Context) ([]Endpoint, error) {
	var out []Endpoint
	for _, region := range a.regions {
		// API Gateway REST APIs (tags returned inline).
		var apis struct {
			Item []struct {
				ID   string            `json:"id"`
				Name string            `json:"name"`
				Tags map[string]string `json:"tags"`
			} `json:"item"`
		}
		if err := a.apigwJSON(ctx, region, "GET", a.endpointFor("apigateway", region)+"/restapis", nil, &apis); err == nil {
			for _, api := range apis.Item {
				if api.Tags["rd-egress"] != "1" {
					continue
				}
				out = append(out, Endpoint{
					ID:       fmt.Sprintf("aws:apigw:%s:%s", region, api.ID),
					Provider: "aws",
					Region:   region,
					URL:      fmt.Sprintf("https://%s.execute-api.%s.amazonaws.com/rd", api.ID, region),
					Backend:  BackendProxyPerRegion,
				})
			}
		}
		// Lambda functions (filter by our name prefix; tags need a per-fn call, skipped).
		var fns struct {
			Functions []struct {
				FunctionName string `json:"FunctionName"`
			} `json:"Functions"`
		}
		if err := a.awsJSON(ctx, "lambda", region, "GET",
			a.endpointFor("lambda", region)+"/2015-03-31/functions", nil, &fns); err == nil {
			for _, f := range fns.Functions {
				if !strings.HasPrefix(f.FunctionName, "rd-egress") {
					continue
				}
				out = append(out, Endpoint{
					ID:       fmt.Sprintf("aws:lambda:%s:%s:", region, f.FunctionName),
					Provider: "aws",
					Region:   region,
					Backend:  BackendJumpHost,
				})
			}
		}
	}
	return out, nil
}

// --- shared helpers ---

// awsJSON signs+executes a JSON control-plane call for service+region, decoding a 2xx
// body into out (nil to ignore).
func (a *AWSProvider) awsJSON(ctx context.Context, service, region, method, fullURL string, body, out any) error {
	var payload []byte
	ct := ""
	if body != nil {
		payload = mustJSON(body)
		ct = "application/json"
	}
	rb, code, err := a.creds.awsDo(ctx, a.doer(), method, fullURL, service, region, ct, payload)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return apiError(method+" "+trimURL(fullURL), code, rb)
	}
	if out != nil && len(rb) > 0 {
		if err := json.Unmarshal(rb, out); err != nil {
			return fmt.Errorf("decode response: %w", err)
		}
	}
	return nil
}

// doer returns the HTTP client to use (an injected one for tests, else the package default).
func (a *AWSProvider) doer() *http.Client {
	if a.client != nil {
		return a.client
	}
	return httpClient
}

// sleep waits one poll interval, returning false if the context is cancelled.
func (a *AWSProvider) sleep(ctx context.Context) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(a.poll):
		return true
	}
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil { // only unencodable types (programmer error); control-plane bodies are plain maps
		panic("egress/aws: marshal control-plane body: " + err.Error())
	}
	return b
}

func trimURL(u string) string {
	if i := strings.Index(u, "amazonaws.com"); i >= 0 {
		return u[i+len("amazonaws.com"):]
	}
	return u
}

// compile-time check
var _ Provider = (*AWSProvider)(nil)
