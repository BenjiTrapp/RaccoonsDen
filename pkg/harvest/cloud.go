package harvest

import (
	"context"
	"fmt"
	"regexp"
	"strings"
)

// maxCloudBytes caps how large a credential file we read. These are all small.
const maxCloudBytes = 1024 * 1024

// cloudTarget is one well-known credential file location.
type cloudTarget struct {
	rel    string // path relative to $HOME
	typ    string // finding type label
	detail string // human note
}

// cloudTargets are CLI/SDK credential files that live in a predictable place.
var cloudTargets = []cloudTarget{
	{".aws/credentials", "aws_credentials", "AWS access keys"},
	{".aws/config", "aws_config", "AWS config (may contain sso/role info)"},
	{".config/gcloud/application_default_credentials.json", "gcp_adc", "GCP application default credentials"},
	{".config/gcloud/credentials.db", "gcp_credentials_db", "GCP gcloud credential store"},
	{".config/gcloud/access_tokens.db", "gcp_access_tokens", "GCP cached access tokens"},
	{".kube/config", "kube_config", "Kubernetes cluster credentials"},
	{".docker/config.json", "docker_config", "Docker registry auth"},
	{".azure/accessTokens.json", "azure_tokens", "Azure CLI access tokens"},
	{".azure/msal_token_cache.json", "azure_msal_cache", "Azure MSAL token cache"},
	{".netrc", "netrc", "netrc machine credentials"},
	{"_netrc", "netrc", "netrc machine credentials (Windows)"},
	{".npmrc", "npmrc", "npm auth tokens"},
	{".pypirc", "pypirc", "PyPI upload credentials"},
	{".git-credentials", "git_credentials", "git stored credentials"},
	{".config/rclone/rclone.conf", "rclone_conf", "rclone remote credentials"},
	{".config/hub", "github_hub", "GitHub hub token"},
	{".terraform.d/credentials.tfrc.json", "terraform_credentials", "Terraform Cloud token"},
	{".s3cfg", "s3cfg", "s3cmd credentials"},
	{".boto", "boto", "boto/GCS credentials"},
}

// awsKeyIDRe extracts an AWS access key id so we can show a masked, non-secret
// identifier in the preview.
var awsKeyIDRe = regexp.MustCompile(`(?i)aws_access_key_id\s*=\s*(\S+)`)

// collectCloud reports the presence of well-known CLI/SDK credential files. The
// preview stays safe (size + a masked identifier where cheap to extract); the
// full file content is attached only when Full is set.
func collectCloud(ctx context.Context, opt Options) ([]Finding, error) {
	home := homeDir()
	if home == "" {
		return nil, nil
	}
	var out []Finding
	for _, t := range cloudTargets {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		path := join(home, t.rel)
		if !fileExists(path) {
			continue
		}
		data, err := readFileCapped(path, maxCloudBytes)
		if err != nil {
			continue
		}
		f := Finding{
			Collector: CollectorCloud,
			Type:      t.typ,
			Path:      path,
			Preview:   cloudPreview(t.typ, data),
			Detail:    t.detail,
		}
		if opt.Full {
			f.Value = string(data)
		}
		out = append(out, f)
	}
	return out, nil
}

// cloudPreview produces a safe summary of a credential file.
func cloudPreview(typ string, data []byte) string {
	if typ == "aws_credentials" {
		if m := awsKeyIDRe.FindSubmatch(data); m != nil {
			return fmt.Sprintf("access_key_id=%s, %d bytes", mask(string(m[1])), len(data))
		}
	}
	// Count profile/section headers for INI-ish files.
	sections := strings.Count(string(data), "[")
	if sections > 0 {
		return fmt.Sprintf("%d section(s), %d bytes", sections, len(data))
	}
	return fmt.Sprintf("%d bytes", len(data))
}
