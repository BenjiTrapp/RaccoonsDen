package loginclone

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"internal/sync-mesh/pkg/tunnel"
)

// BrandedCloneOptions extends Options with brand-specific awareness.
type BrandedCloneOptions struct {
	Options

	// BrandHint is an optional hint for which brand skin (from webweapon) to
	// use when wrapping the clone in a BITB frame. Not used during cloning
	// itself, but returned in the result for the caller to pass to the BITB
	// builder.
	BrandHint string
}

// BrandedResult extends Result with brand metadata.
type BrandedResult struct {
	Result

	// DetectedBrand is the brand identified from the login page (microsoft,
	// google, okta, etc.).
	DetectedBrand string `json:"detected_brand,omitempty"`

	// TenantBranding holds custom branding elements found on the login page
	// (company logo URL, background image, display name).
	TenantBranding *TenantBranding `json:"tenant_branding,omitempty"`
}

// TenantBranding captures the custom branding that Microsoft Entra allows
// tenants to configure on their login pages.
type TenantBranding struct {
	CompanyName    string `json:"company_name,omitempty"`
	LogoURL        string `json:"logo_url,omitempty"`
	BackgroundURL  string `json:"background_url,omitempty"`
	BannerLogoURL  string `json:"banner_logo_url,omitempty"`
	SignInPageText string `json:"signin_page_text,omitempty"`
	UsernameHint   string `json:"username_hint,omitempty"`
}

// CloneBranded runs Clone and then extracts brand-specific metadata from the
// rendered page.
func CloneBranded(ctx context.Context, o BrandedCloneOptions) (*BrandedResult, error) {
	res, err := Clone(ctx, o.Options)
	if err != nil {
		return nil, err
	}

	br := &BrandedResult{Result: *res}

	// Detect brand from the final URL.
	br.DetectedBrand = detectBrand(res.FinalURL, res.PageTitle)

	// Extract tenant branding via a second CDP pass if we still have time.
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) > 5*time.Second {
		branding, err := extractTenantBranding(ctx, o.Options)
		if err != nil {
			br.Warnings = append(br.Warnings, "branding extraction: "+err.Error())
		} else {
			br.TenantBranding = branding
		}
	}

	return br, nil
}

// detectBrand identifies the login provider from the URL and page title.
func detectBrand(finalURL, title string) string {
	u, err := url.Parse(finalURL)
	if err != nil {
		return ""
	}
	host := strings.ToLower(u.Host)
	titleLower := strings.ToLower(title)

	switch {
	case strings.Contains(host, "microsoftonline.com") ||
		strings.Contains(host, "microsoft.com") ||
		strings.Contains(host, "live.com") ||
		strings.Contains(host, "office.com") ||
		strings.Contains(host, "sharepoint.com"):
		return "microsoft"
	case strings.Contains(host, "accounts.google.com") ||
		strings.Contains(host, "google.com/accounts"):
		return "google"
	case strings.Contains(host, "okta.com") ||
		strings.Contains(host, "oktapreview.com"):
		return "okta"
	case strings.Contains(host, "github.com"):
		return "github"
	case strings.Contains(host, "gitlab.com") || strings.Contains(titleLower, "gitlab"):
		return "gitlab"
	case strings.Contains(host, "slack.com"):
		return "slack"
	case strings.Contains(host, "login.salesforce.com") || strings.Contains(host, "force.com"):
		return "salesforce"
	case strings.Contains(host, "adfs") || strings.Contains(host, "sts.") ||
		strings.Contains(titleLower, "ad fs"):
		return "adfs"
	case strings.Contains(host, "ping") || strings.Contains(titleLower, "pingone"):
		return "pingone"
	default:
		return ""
	}
}

// extractTenantBranding launches a fresh headless instance to read tenant
// branding metadata from the Microsoft login page. This uses the undocumented
// tenant branding API that the Entra login page loads at render time.
func extractTenantBranding(ctx context.Context, o Options) (*TenantBranding, error) {
	if o.TargetURL == "" && o.TenantID == "" && o.Company == "" {
		return nil, nil
	}

	// Use the already-resolved target URL to call the branding API.
	targetURL := o.TargetURL
	if targetURL == "" {
		resolved, _, err := resolveTarget(ctx, o)
		if err != nil {
			return nil, err
		}
		targetURL = resolved
	}

	// Extract the tenant domain or ID from the URL path.
	u, err := url.Parse(targetURL)
	if err != nil {
		return nil, err
	}

	// Only works for Microsoft login pages.
	if !strings.Contains(u.Host, "microsoftonline.com") {
		return nil, nil
	}

	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) == 0 {
		return nil, nil
	}
	tenant := parts[0]

	// Launch a quick headless session to extract branding from the rendered
	// Microsoft login page.
	chromePath := o.ChromeBin
	if chromePath == "" {
		chromePath, err = tunnel.FindChrome()
		if err != nil {
			return nil, err
		}
	}

	debugPort, proc, profileDir, err := tunnel.LaunchHeadlessWithBrowser(chromePath, "rd-branding")
	if err != nil {
		return nil, err
	}
	defer func() {
		proc.Kill()
		proc.Wait()
		removeDir(profileDir)
	}()

	cdp := tunnel.NewCDPClient(debugPort)
	if err := cdp.Connect(ctx); err != nil {
		return nil, err
	}
	defer cdp.Close()

	// Navigate to the login page.
	loginURL := fmt.Sprintf("https://login.microsoftonline.com/%s/oauth2/v2.0/authorize?client_id=00000003-0000-0ff1-ce00-000000000000&response_type=code&scope=openid&redirect_uri=%s",
		url.PathEscape(tenant),
		url.QueryEscape("https://login.microsoftonline.com/common/oauth2/nativeclient"),
	)
	if err := cdp.NavigateTo(ctx, loginURL); err != nil {
		return nil, err
	}

	// Wait for the branding to load.
	select {
	case <-time.After(3 * time.Second):
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	// Extract branding elements from the rendered page.
	raw, err := cdp.Execute(ctx, extractBrandingJS)
	if err != nil {
		return nil, fmt.Errorf("branding extraction JS: %w", err)
	}

	var branding TenantBranding
	if err := json.Unmarshal([]byte(raw), &branding); err != nil {
		return nil, fmt.Errorf("parse branding: %w", err)
	}

	if branding.CompanyName == "" && branding.LogoURL == "" {
		return nil, nil // no custom branding configured
	}

	return &branding, nil
}

const extractBrandingJS = `
(function() {
  var b = {};

  // Company display name from the page title or banner.
  var banner = document.querySelector('[data-tenant-branding-name]');
  if (banner) b.company_name = banner.getAttribute('data-tenant-branding-name');
  if (!b.company_name) {
    var title = document.querySelector('.title, #loginHeader, [role="heading"]');
    if (title) b.company_name = title.textContent.trim();
  }

  // Logo from the branding area.
  var logo = document.querySelector('.logo-container img, #bannerLogo, .ext-banner-logo img');
  if (logo && logo.src) b.logo_url = logo.src;
  if (!b.logo_url) {
    var brandLogo = document.querySelector('img[alt*="logo"], img[alt*="Logo"]');
    if (brandLogo && brandLogo.src) b.logo_url = brandLogo.src;
  }

  // Banner logo (usually smaller, in the header).
  var bannerLogo = document.querySelector('#bannerLogo');
  if (bannerLogo && bannerLogo.src) b.banner_logo_url = bannerLogo.src;

  // Background image.
  var bg = document.querySelector('.background-image, #backgroundImage, .ext-background-image');
  if (bg) {
    var style = getComputedStyle(bg);
    if (style.backgroundImage && style.backgroundImage !== 'none') {
      b.background_url = style.backgroundImage.replace(/^url\(["']?/, '').replace(/["']?\)$/, '');
    }
  }
  // Also check the body itself.
  if (!b.background_url) {
    var bodyBg = getComputedStyle(document.body).backgroundImage;
    if (bodyBg && bodyBg !== 'none' && bodyBg !== 'initial') {
      b.background_url = bodyBg.replace(/^url\(["']?/, '').replace(/["']?\)$/, '');
    }
  }

  // Sign-in page text (custom message some tenants configure).
  var pageText = document.querySelector('.text-body, .ext-sign-in-text, #customDescription');
  if (pageText) b.signin_page_text = pageText.textContent.trim();

  // Username hint.
  var userHint = document.querySelector('input[name="loginfmt"]');
  if (userHint && userHint.placeholder) b.username_hint = userHint.placeholder;

  return JSON.stringify(b);
})()
`

func removeDir(dir string) {
	if dir != "" {
		_ = osRemoveAll(dir)
	}
}

var osRemoveAll = os.RemoveAll
