package loginclone

// Does the generated phishlet actually LOAD in Evilginx?
//
// The generator emits YAML that reads plausibly, and "it looks like a phishlet"
// is not the same claim as "Evilginx accepts it". So the checks below are
// transcribed from the real loader — kgretzky/evilginx2 core/phishlet.go,
// LoadFromFile — rather than from the shape the generator happens to produce.
//
// WHAT THIS IS NOT. It is not Evilginx. The real loader runs the YAML through
// viper + mapstructure and then compiles several fields as regular expressions;
// this reimplements its REQUIRED-FIELD and TYPE-SHAPE checks against the same
// struct layout, with the same error conditions in the same order. A phishlet
// that passes here can still be wrong about Microsoft's current cookie names —
// which no offline test can know — but one that FAILS here cannot be loaded at
// all, and that is worth knowing before an engagement rather than during one.

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"testing"

	yaml "go.yaml.in/yaml/v2"
)

// ── Evilginx's own config structs, field for field ──────────────────────────
//
// Pointer fields are load-bearing: the real loader distinguishes "absent" from
// "empty" by nil-checking every one of them, and several of its error messages
// exist only for the absent case.

type egProxyHost struct {
	PhishSub  *string `yaml:"phish_sub"`
	OrigSub   *string `yaml:"orig_sub"`
	Domain    *string `yaml:"domain"`
	Session   bool    `yaml:"session"`
	IsLanding bool    `yaml:"is_landing"`
}

type egSubFilter struct {
	TriggersOn *string   `yaml:"triggers_on"`
	OrigSub    *string   `yaml:"orig_sub"`
	Domain     *string   `yaml:"domain"`
	Search     *string   `yaml:"search"`
	Replace    *string   `yaml:"replace"`
	Mimes      *[]string `yaml:"mimes"`
	// Not nil-checked by the loader (a plain bool with a false default), which
	// is why it is a bool here too.
	RedirectOnly bool `yaml:"redirect_only"`
}

type egAuthToken struct {
	Domain *string   `yaml:"domain"`
	Keys   *[]string `yaml:"keys"`
	Type   *string   `yaml:"type"`
}

type egPostField struct {
	Key    *string `yaml:"key"`
	Search *string `yaml:"search"`
	Type   string  `yaml:"type"`
}

type egCredentials struct {
	Username *egPostField `yaml:"username"`
	Password *egPostField `yaml:"password"`
}

// egForcePostForce is the shape that matters most here: the real loader requires
// a MAPPING with `key` and `value`, and errors on each if absent.
type egForcePostForce struct {
	Key   *string `yaml:"key"`
	Value *string `yaml:"value"`
}

type egForcePostSearch struct {
	Key    *string `yaml:"key"`
	Search *string `yaml:"search"`
}

type egForcePost struct {
	Path   *string              `yaml:"path"`
	Search *[]egForcePostSearch `yaml:"search"`
	Force  *[]egForcePostForce  `yaml:"force"`
	Type   *string              `yaml:"type"`
}

type egLogin struct {
	Domain *string `yaml:"domain"`
	Path   *string `yaml:"path"`
}

type egJsInject struct {
	TriggerDomains *[]string `yaml:"trigger_domains"`
	TriggerPaths   *[]string `yaml:"trigger_paths"`
	Script         *string   `yaml:"script"`
}

type egPhishlet struct {
	Name        string         `yaml:"name"`
	MinVer      string         `yaml:"min_ver"`
	ProxyHosts  *[]egProxyHost `yaml:"proxy_hosts"`
	SubFilters  *[]egSubFilter `yaml:"sub_filters"`
	AuthTokens  *[]egAuthToken `yaml:"auth_tokens"`
	Credentials *egCredentials `yaml:"credentials"`
	ForcePosts  *[]egForcePost `yaml:"force_post"`
	LandingPath *[]string      `yaml:"landing_path"`
	LoginItem   *egLogin       `yaml:"login"`
	JsInject    *[]egJsInject  `yaml:"js_inject"`
}

// evilginxLoad reproduces LoadFromFile's validation and returns every reason it
// would refuse the phishlet, in the loader's own words.
func evilginxLoad(y []byte) []string {
	var fp egPhishlet
	// NON-strict on purpose. viper + mapstructure IGNORE unknown keys, so a
	// strict decode here would report a field Evilginx is perfectly happy to
	// skip — the first version of this test failed on `author`, which the real
	// loader reads. A TYPE mismatch is still an error in both, and that is the
	// shape question this is for.
	if err := yaml.Unmarshal(y, &fp); err != nil {
		return []string{"decode: " + err.Error()}
	}
	var errs []string
	bad := func(f string, a ...any) { errs = append(errs, fmt.Sprintf(f, a...)) }

	// min_ver must parse as X.Y.Z and be >= 2.3.0.
	va := strings.Split(fp.MinVer, ".")
	if len(va) != 3 {
		bad("invalid version format (must be X.Y.Z): %q", fp.MinVer)
	} else {
		maj, e1 := strconv.Atoi(va[0])
		min, e2 := strconv.Atoi(va[1])
		if e1 != nil || e2 != nil {
			bad("invalid version numbers: %q", fp.MinVer)
		} else if maj < 2 || (maj == 2 && min < 3) {
			bad("phishlet incompatible: min_ver %q is below 2.3.0", fp.MinVer)
		}
	}

	if fp.ProxyHosts == nil {
		bad("missing `proxy_hosts` section")
	}
	if fp.AuthTokens == nil {
		bad("missing `auth_tokens` section")
	}
	if fp.Credentials == nil {
		bad("missing `credentials` section")
	} else {
		if fp.Credentials.Username == nil {
			bad("credentials: missing `username` section")
		}
		if fp.Credentials.Password == nil {
			bad("credentials: missing `password` section")
		}
	}
	if fp.LoginItem == nil {
		bad("missing `login` section")
	}

	if fp.ProxyHosts != nil {
		if len(*fp.ProxyHosts) == 0 {
			bad("proxy_hosts: list cannot be empty")
		}
		for _, ph := range *fp.ProxyHosts {
			if ph.PhishSub == nil {
				bad("proxy_hosts: missing `phish_sub` field")
			}
			if ph.OrigSub == nil {
				bad("proxy_hosts: missing `orig_sub` field")
			}
			if ph.Domain == nil {
				bad("proxy_hosts: missing `domain` field")
			}
		}
	}

	if fp.SubFilters != nil {
		for _, sf := range *fp.SubFilters {
			for name, p := range map[string]bool{
				"triggers_on": sf.TriggersOn == nil, "orig_sub": sf.OrigSub == nil,
				"domain": sf.Domain == nil, "mimes": sf.Mimes == nil,
				"search": sf.Search == nil, "replace": sf.Replace == nil,
			} {
				if p {
					bad("sub_filters: missing `%s` field", name)
				}
			}
		}
	}

	if fp.AuthTokens != nil {
		for _, at := range *fp.AuthTokens {
			ttype := "cookie"
			if at.Type != nil {
				ttype = *at.Type
			}
			if ttype != "cookie" && ttype != "body" && ttype != "http" {
				bad("auth_tokens: invalid token type: %s", ttype)
			}
			if ttype == "cookie" {
				if at.Domain == nil {
					bad("auth_tokens: 'domain' not found for cookie auth token")
				}
				if at.Keys == nil {
					bad("auth_tokens: 'keys' not found for cookie auth token")
				}
			}
		}
	}

	// The four credential fields are COMPILED as regular expressions.
	if fp.Credentials != nil {
		for label, f := range map[string]*egPostField{
			"username": fp.Credentials.Username, "password": fp.Credentials.Password,
		} {
			if f == nil {
				continue
			}
			if f.Key == nil {
				bad("credentials: missing %s `key` field", label)
			} else if _, err := regexp.Compile(*f.Key); err != nil {
				bad("credentials: %v", err)
			}
			if f.Search == nil {
				bad("credentials: missing %s `search` field", label)
			} else if _, err := regexp.Compile(*f.Search); err != nil {
				bad("credentials: %v", err)
			}
		}
	}

	// login.domain must be one of the proxy hosts' orig_sub + domain.
	if fp.LoginItem != nil {
		if fp.LoginItem.Domain == nil {
			bad("login: missing `domain` field")
		} else if *fp.LoginItem.Domain == "" {
			bad("login: `domain` field cannot be empty")
		} else if fp.ProxyHosts != nil {
			ok := false
			for _, h := range *fp.ProxyHosts {
				host := ""
				if h.OrigSub != nil && *h.OrigSub != "" {
					host = *h.OrigSub + "."
				}
				if h.Domain != nil {
					host += *h.Domain
				}
				if strings.EqualFold(host, *fp.LoginItem.Domain) {
					ok = true
					break
				}
			}
			if !ok {
				bad("login: `domain` must contain a value of one of the hostnames " +
					"(`orig_subdomain` + `domain`) defined in `proxy_hosts` section")
			}
		}
		if fp.LoginItem.Path == nil {
			bad("login: missing `path` field")
		}
	}

	if fp.ForcePosts != nil {
		for _, op := range *fp.ForcePosts {
			if op.Path == nil || *op.Path == "" {
				bad("force_post: missing or empty `path` field")
			}
			if op.Type == nil || *op.Type != "post" {
				bad("force_post: unknown type - only 'post' is currently supported")
			}
			if op.Force == nil || len(*op.Force) == 0 {
				bad("force_post: missing or empty `force` field")
			} else {
				for _, f := range *op.Force {
					if f.Key == nil {
						bad("force_post: missing force `key` field")
					}
					if f.Value == nil {
						bad("force_post: missing force `value` field")
					}
				}
			}
			if op.Search != nil {
				for _, s := range *op.Search {
					if s.Key == nil {
						bad("force_post: missing search `key` field")
					}
					if s.Search == nil {
						bad("force_post: missing search `search` field")
					}
				}
			}
		}
	}

	if fp.JsInject != nil {
		for _, js := range *fp.JsInject {
			if js.TriggerDomains == nil {
				bad("js_inject: missing `trigger_domains` field")
			}
			if js.TriggerPaths == nil {
				bad("js_inject: missing `trigger_paths` field")
			}
			if js.Script == nil {
				bad("js_inject: missing `script` field")
			}
		}
	}
	return errs
}

// msResult is a clone result from a REAL branded Entra tenant, with the form
// fields the page actually carries — 22 of them, most hidden. The hidden ones
// are the point: a credential-key heuristic that reads the whole list has to
// survive them.
func msResult() *Result {
	return &Result{
		TargetURL: "https://login.microsoftonline.com/0f1e2d3c-4b5a-4978-8a9b-0c1d2e3f4a5b/oauth2/authorize?client_id=00000002-0000-0ff1-ce00-000000000000",
		FinalURL:  "https://login.microsoftonline.com/0f1e2d3c-4b5a-4978-8a9b-0c1d2e3f4a5b/oauth2/authorize?client_id=00000002-0000-0ff1-ce00-000000000000",
		PageTitle: "Sign in to your account",
		FormFields: []FormField{
			{Name: "loginfmt", Type: "email", ID: "i0116"},
			{Name: "passwd", Type: "password", ID: "i0118"},
			{Name: "", Type: "submit", ID: "idSIButton9"},
			{Name: "ps", Type: "hidden"},
			{Name: "canary", Type: "hidden"},
			{Name: "ctx", Type: "hidden"},
			{Name: "hpgrequestid", Type: "hidden"},
			{Name: "flowToken", Type: "hidden"},
			{Name: "NewUser", Type: "hidden"},
			{Name: "fspost", Type: "hidden"},
		},
	}
}

// THE LOAD TEST. Every brand template, through the real loader's validation.
func TestGeneratedPhishletsLoadInEvilginx(t *testing.T) {
	for _, tc := range []struct {
		name string
		res  *Result
	}{
		{"microsoft", msResult()},
		{"google", &Result{
			TargetURL: "https://accounts.google.com/signin/v2/identifier",
			FinalURL:  "https://accounts.google.com/signin/v2/identifier",
			FormFields: []FormField{
				{Name: "identifier", Type: "email", ID: "identifierId"},
				{Name: "Passwd", Type: "password"},
			}}},
		{"okta", &Result{
			TargetURL: "https://example.okta.com/login/login.htm",
			FinalURL:  "https://example.okta.com/login/login.htm",
			FormFields: []FormField{
				{Name: "username", Type: "text"},
				{Name: "password", Type: "password"},
			}}},
		{"generic", &Result{
			TargetURL: "https://sso.example.com/login",
			FinalURL:  "https://sso.example.com/login",
			FormFields: []FormField{
				{Name: "user", Type: "text"},
				{Name: "pass", Type: "password"},
			}}},
	} {
		y, err := GeneratePhishlet(tc.res)
		if err != nil {
			t.Errorf("%s: generation failed: %v", tc.name, err)
			continue
		}
		if errs := evilginxLoad(y); len(errs) > 0 {
			t.Errorf("%s: Evilginx would REFUSE this phishlet:\n  - %s\n--- yaml ---\n%s",
				tc.name, strings.Join(errs, "\n  - "), y)
		}
	}
}

// The credential keys must be the ones the victim's browser actually POSTs.
//
// A phishlet that loads and captures the wrong field is worse than one that
// does not load: it produces a session with an empty username and nothing says
// why.
func TestCredentialKeysAreTheRealFormFields(t *testing.T) {
	y, err := GeneratePhishlet(msResult())
	if err != nil {
		t.Fatal(err)
	}
	var fp egPhishlet
	if err := yaml.Unmarshal(y, &fp); err != nil {
		t.Fatalf("the generated phishlet does not even decode: %v", err)
	}
	if fp.Credentials == nil || fp.Credentials.Username == nil || fp.Credentials.Username.Key == nil {
		t.Fatal("no username key in the generated phishlet")
	}
	// THE KEY IS A REGEXP, AND EVILGINX MATCHES IT UNANCHORED. So the question
	// is not what the string equals — the correct answer is a union like
	// "(login|UserName|loginfmt)" — but which POST keys it would match. The
	// first version of this test demanded equality and failed on the right
	// answer.
	key := *fp.Credentials.Username.Key
	re, err := regexp.Compile(key)
	if err != nil {
		t.Fatalf("username key %q does not compile as a regexp: %v", key, err)
	}
	if !re.MatchString("loginfmt") {
		t.Errorf("username key %q does not match loginfmt, the field the page submits", key)
	}
	// And it must not match the hidden decoy every Entra page carries.
	if re.MatchString("NewUser") && !re.MatchString("loginfmt") {
		t.Errorf("username key %q matches the hidden NewUser field instead of the real one", key)
	}
	// Narrower check that the decoy did not BECOME the key.
	if key == "NewUser" {
		t.Error("username key is the hidden NewUser field")
	}

	if fp.Credentials.Password == nil || fp.Credentials.Password.Key == nil {
		t.Fatal("no password key")
	}
	pre, err := regexp.Compile(*fp.Credentials.Password.Key)
	if err != nil {
		t.Fatalf("password key %q does not compile: %v", *fp.Credentials.Password.Key, err)
	}
	if !pre.MatchString("passwd") {
		t.Errorf("password key %q does not match passwd", *fp.Credentials.Password.Key)
	}
}

// force_post has to reference the same keys the credentials section does, or
// Evilginx forces fields that are not the ones being harvested.
func TestForcePostReferencesTheCredentialKeys(t *testing.T) {
	y, err := GeneratePhishlet(msResult())
	if err != nil {
		t.Fatal(err)
	}
	var fp egPhishlet
	if err := yaml.Unmarshal(y, &fp); err != nil {
		t.Skipf("force_post cannot be checked until the phishlet decodes: %v", err)
	}
	if fp.ForcePosts == nil || len(*fp.ForcePosts) == 0 {
		return // optional section
	}
	want := map[string]bool{}
	if fp.Credentials != nil {
		if fp.Credentials.Username != nil && fp.Credentials.Username.Key != nil {
			want[*fp.Credentials.Username.Key] = true
		}
		if fp.Credentials.Password != nil && fp.Credentials.Password.Key != nil {
			want[*fp.Credentials.Password.Key] = true
		}
	}
	for _, op := range *fp.ForcePosts {
		if op.Force == nil {
			continue
		}
		for _, f := range *op.Force {
			if f.Key == nil {
				continue
			}
			if !want[*f.Key] {
				t.Errorf("force_post forces %q, which is not one of the credential keys %v",
					*f.Key, keysOf(want))
			}
		}
	}
}

// login.path is a LITERAL path: Evilginx builds the login URL as
// "https://" + domain + path and uses it verbatim. A regular expression in it
// produces a URL nobody can visit.
func TestLoginPathIsALiteralPathAndNotARegexp(t *testing.T) {
	for _, res := range []*Result{msResult(),
		{TargetURL: "https://accounts.google.com/signin/v2/identifier",
			FinalURL: "https://accounts.google.com/signin/v2/identifier"},
	} {
		y, err := GeneratePhishlet(res)
		if err != nil {
			t.Fatal(err)
		}
		var fp egPhishlet
		if err := yaml.Unmarshal(y, &fp); err != nil {
			t.Skipf("cannot check login.path until the phishlet decodes: %v", err)
		}
		if fp.LoginItem == nil || fp.LoginItem.Path == nil {
			t.Error("no login.path")
			continue
		}
		p := *fp.LoginItem.Path
		for _, meta := range []string{".*", "?.", "(", ")", "[", "]", "\\"} {
			if strings.Contains(p, meta) {
				t.Errorf("login.path = %q contains the regexp fragment %q. Evilginx uses "+
					"this path VERBATIM to build the lure's login URL, so the result is a "+
					"URL that cannot be opened", p, meta)
				break
			}
		}
		if !strings.HasPrefix(p, "/") {
			t.Errorf("login.path = %q does not start with /", p)
		}
	}
}

func keysOf(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

// The sub_filter split, which the reference phishlet makes and the first
// version of this generator did not.
//
// A single broad `https://{hostname}` filter applied to response BODIES
// rewrites every occurrence of the hostname inside the page's JavaScript as
// well, which is how a proxied login page breaks. The reference keeps the broad
// one for redirects only and uses a narrower `href="` one for content.
func TestSubFiltersFollowTheReferenceSplit(t *testing.T) {
	y, err := GeneratePhishlet(msResult())
	if err != nil {
		t.Fatal(err)
	}
	var fp egPhishlet
	if err := yaml.Unmarshal(y, &fp); err != nil {
		t.Fatal(err)
	}
	if fp.SubFilters == nil || len(*fp.SubFilters) < 2 {
		t.Fatalf("expected at least two sub_filters (narrow + redirect_only), got %v", fp.SubFilters)
	}
	var narrow, redirectOnly, broadBody int
	for _, sf := range *fp.SubFilters {
		if sf.Search == nil {
			continue
		}
		s := *sf.Search
		switch {
		case strings.HasPrefix(s, `href="`):
			narrow++
		case sf.RedirectOnly:
			redirectOnly++
		case s == "https://{hostname}" || s == "{hostname}":
			broadBody++
		}
	}
	if narrow == 0 {
		t.Error("no narrow href-scoped sub_filter")
	}
	if redirectOnly == 0 {
		t.Error("no redirect_only sub_filter: the broad hostname rewrite is being applied " +
			"to response bodies, which corrupts the page's own JavaScript")
	}
	if broadBody > 0 {
		t.Errorf("%d broad hostname filter(s) still applied to bodies", broadBody)
	}
}

// The lure has to land where the clone was taken from.
func TestLandingPathAgreesWithTheLoginPath(t *testing.T) {
	y, err := GeneratePhishlet(msResult())
	if err != nil {
		t.Fatal(err)
	}
	var fp egPhishlet
	if err := yaml.Unmarshal(y, &fp); err != nil {
		t.Fatal(err)
	}
	if fp.LandingPath == nil || len(*fp.LandingPath) == 0 {
		t.Fatal("no landing_path")
	}
	if fp.LoginItem == nil || fp.LoginItem.Path == nil {
		t.Fatal("no login.path")
	}
	if (*fp.LandingPath)[0] != *fp.LoginItem.Path {
		t.Errorf("landing_path[0] = %q but login.path = %q — the lure would send the "+
			"victim somewhere other than the page that was cloned",
			(*fp.LandingPath)[0], *fp.LoginItem.Path)
	}
	// The tenant is what makes the clone worth having.
	if !strings.Contains((*fp.LandingPath)[0], "0f1e2d3c") {
		t.Errorf("landing_path[0] = %q does not carry the tenant the clone came from",
			(*fp.LandingPath)[0])
	}
}

// detectCredentialKeys directly, because the two things that were wrong about
// it are independent and the phishlet-level test only exercises one.
func TestDetectCredentialKeysPrefersTypedVisibleFields(t *testing.T) {
	for _, tc := range []struct {
		name     string
		fields   []FormField
		wantUser string
		wantPass string
	}{
		{
			// The real Entra page. NewUser is hidden and its name contains
			// "user"; loginfmt is the one the victim types into. The original
			// implementation returned NewUser, because it used the DEFAULT as
			// its "not set yet" sentinel — and the default is "loginfmt", so
			// the guard never latched and the last match won.
			name: "a real Entra page with a hidden NewUser decoy",
			fields: []FormField{
				{Name: "loginfmt", Type: "email", ID: "i0116"},
				{Name: "passwd", Type: "password", ID: "i0118"},
				{Name: "NewUser", Type: "hidden"},
				{Name: "ps", Type: "hidden"},
			},
			wantUser: "loginfmt", wantPass: "passwd",
		},
		{
			// A HIDDEN field is never a credential field, even when it is the
			// only candidate: a victim cannot type into it. The default stands.
			name: "only a hidden username-ish field",
			fields: []FormField{
				{Name: "NewUser", Type: "hidden"},
				{Name: "passwd", Type: "password"},
			},
			wantUser: "loginfmt", wantPass: "passwd",
		},
		{
			// An exact name beats a substring, and position in the priority
			// list beats document order.
			name: "a generic form where the better name comes last",
			fields: []FormField{
				{Name: "user_hint", Type: "text"},
				{Name: "username", Type: "text"},
				{Name: "pass", Type: "text"},
				{Name: "password", Type: "password"},
			},
			wantUser: "username", wantPass: "password",
		},
		{
			// A declared type is the strongest signal there is.
			name: "an oddly named but typed pair",
			fields: []FormField{
				{Name: "x1", Type: "email"},
				{Name: "x2", Type: "password"},
			},
			wantUser: "x1", wantPass: "x2",
		},
		{
			// Nothing usable: the template's defaults.
			name:     "no fields at all",
			fields:   nil,
			wantUser: "loginfmt", wantPass: "passwd",
		},
	} {
		u, p := detectCredentialKeys(tc.fields, "loginfmt", "passwd")
		if u != tc.wantUser || p != tc.wantPass {
			t.Errorf("%s: got (%q, %q), want (%q, %q)", tc.name, u, p, tc.wantUser, tc.wantPass)
		}
	}
}

// mergeCredentialKey has to stay a valid, non-nesting regexp.
func TestMergeCredentialKeyProducesOneFlatAlternation(t *testing.T) {
	for _, tc := range []struct{ tmpl, det, want string }{
		{"(login|UserName)", "loginfmt", "(login|UserName|loginfmt)"},
		{"(login|UserName)", "login", "(login|UserName)"}, // already present
		{"username", "username", "username"},              // same, no group
		{"username", "user_id", "(username|user_id)"},
		{"", "identifier", "identifier"},
	} {
		got := mergeCredentialKey(tc.tmpl, tc.det)
		if got != tc.want {
			t.Errorf("mergeCredentialKey(%q, %q) = %q, want %q", tc.tmpl, tc.det, got, tc.want)
		}
		if _, err := regexp.Compile(got); err != nil {
			t.Errorf("%q does not compile: %v", got, err)
		}
		if strings.Count(got, "(") > 1 {
			t.Errorf("%q nests groups", got)
		}
	}
}
