package osint

// ProviderInfo describes one OSINT source's availability for the UI. It never
// carries secret values — only whether the source is enabled and, if not, a
// hint naming the env var(s) that would enable it.
type ProviderInfo struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Keyless bool   `json:"keyless"`
	Enabled bool   `json:"enabled"`
	Applies string `json:"applies"` // "domain" | "ip" | "domain,ip"
	Hint    string `json:"hint,omitempty"`
}

// Available reports each provider's state given the resolved key options.
// Keyless providers are always enabled; keyed ones are enabled only when their
// env-derived credentials are present.
func Available(opts Options) []ProviderInfo {
	shodanKeyed := opts.ShodanKey != ""
	censysKeyed := opts.CensysID != "" && opts.CensysKey != ""
	stKeyed := opts.STKey != ""
	ghKeyed := opts.GitHubToken != ""
	vtKeyed := opts.VTKey != ""
	hibpKeyed := opts.HIBPKey != ""
	return []ProviderInfo{
		{ID: "crtsh", Name: "crt.sh (Certificate Transparency)", Keyless: true, Enabled: true, Applies: "domain"},
		{ID: "certspotter", Name: "Cert Spotter (CT fallback for crt.sh 502)", Keyless: true, Enabled: true, Applies: "domain"},
		{ID: "internetdb", Name: "Shodan InternetDB", Keyless: true, Enabled: true, Applies: "ip"},
		{ID: "dnstriage", Name: "DNS / mail-posture triage (DoH)", Keyless: true, Enabled: true, Applies: "domain"},
		{
			ID: "shodan", Name: "Shodan (full API)", Keyless: false, Enabled: shodanKeyed, Applies: "domain,ip",
			Hint: hintIf(!shodanKeyed, "set $RD_SHODAN_KEY to enable"),
		},
		{
			ID: "censys", Name: "Censys Search", Keyless: false, Enabled: censysKeyed, Applies: "domain,ip",
			Hint: hintIf(!censysKeyed, "set $RD_CENSYS_ID and $RD_CENSYS_SECRET to enable"),
		},
		{
			ID: "securitytrails", Name: "SecurityTrails (passive DNS / subdomains)", Keyless: false, Enabled: stKeyed, Applies: "domain",
			Hint: hintIf(!stKeyed, "set $RD_SECURITYTRAILS_KEY to enable"),
		},
		{
			// Commit-email harvest works unauthenticated (rate-limited); code-search
			// dorks REQUIRE a token, so the chip tracks the token.
			ID: "github", Name: "GitHub (commit-email harvest + code dorks)", Keyless: false, Enabled: ghKeyed, Applies: "domain",
			Hint: hintIf(!ghKeyed, "set $RD_GITHUB_TOKEN to enable code-search dorks (commit harvest works without it)"),
		},
		{
			ID: "virustotal", Name: "VirusTotal (passive DNS / exposed files)", Keyless: false, Enabled: vtKeyed, Applies: "domain",
			Hint: hintIf(!vtKeyed, "set $RD_VT_KEY to enable"),
		},
		{
			// Domain breach list is keyless (always usable); the per-email account
			// breach/paste lookup needs a key, so the chip tracks the key.
			ID: "hibp", Name: "Have I Been Pwned (breach intel)", Keyless: false, Enabled: hibpKeyed, Applies: "domain",
			Hint: hintIf(!hibpKeyed, "domain breach list works keyless; set $RD_HIBP_KEY for per-email account breach + paste lookup"),
		},
	}
}

func hintIf(cond bool, s string) string {
	if cond {
		return s
	}
	return ""
}
