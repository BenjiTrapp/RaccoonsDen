package cloud

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// AWSReport captures what the attached AWS identity could reach.
type AWSReport struct {
	CredSource   string      `json:"cred_source"`             // "imds" | "env" | "ecs" | "none"
	RoleName     string      `json:"role_name,omitempty"`     // IMDS instance-profile role
	Identity     *awsIdent   `json:"identity,omitempty"`      // STS GetCallerIdentity result
	InstanceDoc  *awsInstDoc `json:"instance_doc,omitempty"`  // IMDS instance-identity document
	Secrets      []awsSecret `json:"secrets,omitempty"`       // Secrets Manager (names, optional values)
	SecretsError string      `json:"secrets_error,omitempty"` // why secret enumeration failed, if it did
	haveCreds    bool
}

type awsIdent struct {
	Account string `json:"account,omitempty"`
	Arn     string `json:"arn,omitempty"`
	UserID  string `json:"user_id,omitempty"`
}

type awsInstDoc struct {
	AccountID    string `json:"accountId,omitempty"`
	Region       string `json:"region,omitempty"`
	InstanceID   string `json:"instanceId,omitempty"`
	InstanceType string `json:"instanceType,omitempty"`
	PrivateIP    string `json:"privateIp,omitempty"`
}

type awsSecret struct {
	Name  string `json:"name"`
	ARN   string `json:"arn,omitempty"`
	Value string `json:"value,omitempty"` // populated only with DumpSecrets
}

// awsPresent reports AWS markers using LOCAL signals only (env vars / ECS creds
// URI). An EC2 host that exposes only IMDS with no env hints is not auto-detected
// here — force it with the explicit AWS selector (Detect's no-packet contract).
func awsPresent(opts Options) bool {
	for _, k := range []string{
		"AWS_ACCESS_KEY_ID", "AWS_ROLE_ARN", "AWS_WEB_IDENTITY_TOKEN_FILE",
		"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_CONTAINER_CREDENTIALS_FULL_URI",
		"AWS_EXECUTION_ENV", "AWS_REGION", "AWS_DEFAULT_REGION",
	} {
		if os.Getenv(k) != "" {
			return true
		}
	}
	return false
}

func (o Options) awsIMDSBase() string {
	if o.imdsAWSBase != "" {
		return o.imdsAWSBase
	}
	return "http://169.254.169.254"
}

func enumerateAWS(ctx context.Context, opts Options) (*AWSReport, error) {
	rep := &AWSReport{CredSource: "none"}

	// 1) Resolve credentials: env first (cheap, no packets), then IMDSv2.
	creds, source, role := resolveAWSCreds(ctx, opts, rep)
	rep.CredSource = source
	rep.RoleName = role
	rep.haveCreds = creds.AccessKeyID != ""

	// Region: explicit > env > instance doc > us-east-1.
	region := firstNonEmpty(opts.Region, os.Getenv("AWS_REGION"), os.Getenv("AWS_DEFAULT_REGION"))
	if rep.InstanceDoc != nil && region == "" {
		region = rep.InstanceDoc.Region
	}
	if region == "" {
		region = "us-east-1"
	}

	if !rep.haveCreds {
		return rep, fmt.Errorf("no usable AWS credentials (no env creds and IMDS unreachable)")
	}

	// 2) Confirm identity via STS GetCallerIdentity (signed). This is the honest
	// "whose creds did we actually get" check and is low-noise (a read).
	if id, err := stsGetCallerIdentity(ctx, opts, region, creds); err == nil {
		rep.Identity = id
	} else {
		rep.SecretsError = "" // don't clobber; identity failure is soft
	}

	// 3) Enumerate Secrets Manager (names by default; values only if DumpSecrets).
	secrets, err := smListSecrets(ctx, opts, region, creds, opts.DumpSecrets)
	if err != nil {
		rep.SecretsError = err.Error()
	} else {
		rep.Secrets = secrets
	}

	return rep, nil
}

// resolveAWSCreds returns credentials plus their source. It fills rep.InstanceDoc
// as a side effect when IMDS is used (single round of metadata calls).
func resolveAWSCreds(ctx context.Context, opts Options, rep *AWSReport) (awsCreds, string, string) {
	if ak := os.Getenv("AWS_ACCESS_KEY_ID"); ak != "" {
		return awsCreds{
			AccessKeyID:     ak,
			SecretAccessKey: os.Getenv("AWS_SECRET_ACCESS_KEY"),
			SessionToken:    os.Getenv("AWS_SESSION_TOKEN"),
		}, "env", ""
	}

	// IMDSv2: fetch a session token, then the role creds + instance document.
	token, err := imdsToken(ctx, opts)
	if err != nil {
		return awsCreds{}, "none", ""
	}
	role, creds, err := imdsRoleCreds(ctx, opts, token)
	if err != nil {
		return awsCreds{}, "none", ""
	}
	if doc, err := imdsInstanceDoc(ctx, opts, token); err == nil {
		rep.InstanceDoc = doc
	}
	return creds, "imds", role
}

// imdsToken performs the IMDSv2 PUT to obtain a session token.
func imdsToken(ctx context.Context, opts Options) (string, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodPut, opts.awsIMDSBase()+"/latest/api/token", nil)
	req.Header.Set("X-aws-ec2-metadata-token-ttl-seconds", "21600")
	body, _, err := doHTTP(opts.metaClient, req)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(body)), nil
}

func imdsGet(ctx context.Context, opts Options, token, path string) ([]byte, int, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, opts.awsIMDSBase()+path, nil)
	if token != "" {
		req.Header.Set("X-aws-ec2-metadata-token", token)
	}
	return doHTTP(opts.metaClient, req)
}

func imdsRoleCreds(ctx context.Context, opts Options, token string) (string, awsCreds, error) {
	body, code, err := imdsGet(ctx, opts, token, "/latest/meta-data/iam/security-credentials/")
	if err != nil || code != 200 {
		return "", awsCreds{}, fmt.Errorf("imds role list (status %d): %w", code, err)
	}
	role := strings.TrimSpace(strings.SplitN(string(body), "\n", 2)[0])
	if role == "" {
		return "", awsCreds{}, fmt.Errorf("no instance-profile role attached")
	}
	body, code, err = imdsGet(ctx, opts, token, "/latest/meta-data/iam/security-credentials/"+role)
	if err != nil || code != 200 {
		return role, awsCreds{}, fmt.Errorf("imds role creds (status %d): %w", code, err)
	}
	var raw struct {
		AccessKeyID     string `json:"AccessKeyId"`
		SecretAccessKey string `json:"SecretAccessKey"`
		Token           string `json:"Token"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return role, awsCreds{}, fmt.Errorf("parse imds creds: %w", err)
	}
	return role, awsCreds{AccessKeyID: raw.AccessKeyID, SecretAccessKey: raw.SecretAccessKey, SessionToken: raw.Token}, nil
}

func imdsInstanceDoc(ctx context.Context, opts Options, token string) (*awsInstDoc, error) {
	body, code, err := imdsGet(ctx, opts, token, "/latest/dynamic/instance-identity/document")
	if err != nil || code != 200 {
		return nil, fmt.Errorf("imds identity doc (status %d): %w", code, err)
	}
	var doc awsInstDoc
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	return &doc, nil
}

// stsGetCallerIdentity issues a SigV4-signed STS GetCallerIdentity call.
func stsGetCallerIdentity(ctx context.Context, opts Options, region string, creds awsCreds) (*awsIdent, error) {
	base := opts.stsBase
	if base == "" {
		base = fmt.Sprintf("https://sts.%s.amazonaws.com", region)
	}
	form := "Action=GetCallerIdentity&Version=2011-06-15"
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, base+"/", strings.NewReader(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	signV4(req, []byte(form), "sts", region, creds, nowUTC())

	body, code, err := doHTTP(opts.egressClientOrDefault(), req)
	if err != nil {
		return nil, err
	}
	if code != 200 {
		return nil, fmt.Errorf("sts GetCallerIdentity status %d: %s", code, snippet(body))
	}
	var parsed struct {
		Result struct {
			Account string `xml:"Account"`
			Arn     string `xml:"Arn"`
			UserID  string `xml:"UserId"`
		} `xml:"GetCallerIdentityResult"`
	}
	if err := xml.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("parse sts response: %w", err)
	}
	return &awsIdent{Account: parsed.Result.Account, Arn: parsed.Result.Arn, UserID: parsed.Result.UserID}, nil
}

// smListSecrets enumerates Secrets Manager. Names/ARNs are always listed; values
// are fetched (per-secret GetSecretValue) only when dumpValues is set (loud).
func smListSecrets(ctx context.Context, opts Options, region string, creds awsCreds, dumpValues bool) ([]awsSecret, error) {
	base := opts.smBase
	if base == "" {
		base = fmt.Sprintf("https://secretsmanager.%s.amazonaws.com", region)
	}
	body, code, err := smCall(ctx, opts, base, region, creds, "secretsmanager.ListSecrets", `{"MaxResults":100}`)
	if err != nil {
		return nil, err
	}
	if code != 200 {
		return nil, fmt.Errorf("ListSecrets status %d: %s", code, snippet(body))
	}
	var listed struct {
		SecretList []struct {
			Name string `json:"Name"`
			ARN  string `json:"ARN"`
		} `json:"SecretList"`
	}
	if err := json.Unmarshal(body, &listed); err != nil {
		return nil, fmt.Errorf("parse ListSecrets: %w", err)
	}

	out := make([]awsSecret, 0, len(listed.SecretList))
	for _, s := range listed.SecretList {
		sec := awsSecret{Name: s.Name, ARN: s.ARN}
		if dumpValues {
			if v, err := smGetValue(ctx, opts, base, region, creds, s.ARN); err == nil {
				sec.Value = v
			} else {
				sec.Value = "<error: " + err.Error() + ">"
			}
		}
		out = append(out, sec)
	}
	return out, nil
}

func smGetValue(ctx context.Context, opts Options, base, region string, creds awsCreds, secretID string) (string, error) {
	body, code, err := smCall(ctx, opts, base, region, creds, "secretsmanager.GetSecretValue",
		fmt.Sprintf(`{"SecretId":%q}`, secretID))
	if err != nil {
		return "", err
	}
	if code != 200 {
		return "", fmt.Errorf("status %d", code)
	}
	var v struct {
		SecretString string `json:"SecretString"`
	}
	if err := json.Unmarshal(body, &v); err != nil {
		return "", err
	}
	return v.SecretString, nil
}

func smCall(ctx context.Context, opts Options, base, region string, creds awsCreds, target, jsonBody string) ([]byte, int, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, base+"/", strings.NewReader(jsonBody))
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", target)
	signV4(req, []byte(jsonBody), "secretsmanager", region, creds, nowUTC())
	return doHTTP(opts.egressClientOrDefault(), req)
}

// String renders the AWS section.
func (r *AWSReport) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "credentials: %s", r.CredSource)
	if r.RoleName != "" {
		fmt.Fprintf(&b, " (role %s)", r.RoleName)
	}
	b.WriteString("\n")
	if r.InstanceDoc != nil {
		fmt.Fprintf(&b, "instance: %s %s in %s (%s)\n",
			r.InstanceDoc.InstanceID, r.InstanceDoc.InstanceType, r.InstanceDoc.Region, r.InstanceDoc.PrivateIP)
	}
	if r.Identity != nil {
		fmt.Fprintf(&b, "identity: %s (account %s)\n", r.Identity.Arn, r.Identity.Account)
	}
	if len(r.Secrets) > 0 {
		fmt.Fprintf(&b, "secrets manager (%d):\n", len(r.Secrets))
		for _, s := range r.Secrets {
			if s.Value != "" {
				fmt.Fprintf(&b, "  - %s = %s\n", s.Name, s.Value)
			} else {
				fmt.Fprintf(&b, "  - %s\n", s.Name)
			}
		}
	}
	if r.SecretsError != "" {
		fmt.Fprintf(&b, "secrets manager: not enumerable (%s)\n", r.SecretsError)
	}
	return b.String()
}

// --- shared HTTP helpers ---

// doHTTP runs a request and returns (body, statusCode, err). It caps the body to
// guard against a hostile/huge response.
func doHTTP(client *http.Client, req *http.Request) ([]byte, int, error) {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return body, resp.StatusCode, err
}

func snippet(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 200 {
		return s[:200] + "…"
	}
	return s
}
