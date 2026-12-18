package webweapon

// The frameless bundle is configuration, not a page, so "it looks right" is not
// verification. These tests do what can honestly be done here:
//
//   - unpack the bundle and assert its shape, reproducibility and that no template
//     placeholder leaked into any file,
//   - parse the generated JavaScript with `node --check`,
//   - and validate the generated Apache configuration — including the mod_substitute
//     rules — with a real `httpd -t`, loading the actual modules.
//
// WHAT THEY DO NOT PROVE: that the BITB window appears over a live proxied Microsoft
// login. That needs Apache + Evilginx + a phishlet + a tenant, and this repository has
// none of them. The E2E log says so in the same words.

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func unpackBundle(t *testing.T, b []byte) map[string]string {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatalf("bundle is not gzip: %v", err)
	}
	out := map[string]string{}
	tr := tar.NewReader(zr)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("bundle tar: %v", err)
		}
		body, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		out[strings.TrimPrefix(h.Name, "bitb-frameless/")] = string(body)
	}
	return out
}

func framelessOpts() BITBOptions {
	return BITBOptions{
		TargetURL:       "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
		Mode:            "frameless",
		FramelessDomain: "fake.com",
		Lang:            "de",
		Chrome:          ChromeWindows,
		DonePath:        "/complete",
	}
}

func TestFramelessBundleShape(t *testing.T) {
	b, err := BITB(framelessOpts())
	if err != nil {
		t.Fatal(err)
	}
	files := unpackBundle(t, b)
	for _, want := range []string{
		"README.txt", "apache-configs/000-default.conf", "custom-subs/bitb.conf",
		"secondary/bitb.css", "secondary/bitb.js", "primary/index.html",
	} {
		if files[want] == "" {
			t.Errorf("bundle is missing %s", want)
		}
	}
	if len(files) != 6 {
		t.Errorf("bundle has %d files, want 6: %v", len(files), files)
	}
	// Not one placeholder may survive into any file. framelessExtraCSS was concatenated
	// instead of rendered once, which shipped a literal "{{sel}}" in the stylesheet.
	for name, body := range files {
		if i := strings.Index(body, "{{"); i >= 0 {
			t.Errorf("%s: unresolved placeholder %q", name, body[i:min(len(body), i+40)])
		}
	}
}

// A build you cannot reproduce is one you cannot diff against what you deployed.
func TestFramelessBundleIsReproducible(t *testing.T) {
	a, err := BITB(framelessOpts())
	if err != nil {
		t.Fatal(err)
	}
	b, err := BITB(framelessOpts())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Error("two builds of the same options differ — a timestamp or map order leaked in")
	}
}

func TestFramelessRequiresADomain(t *testing.T) {
	o := framelessOpts()
	o.FramelessDomain = ""
	if _, err := BITB(o); err == nil {
		t.Error("frameless mode without a domain was accepted; the vhost and the cert paths need it")
	}
	o.FramelessDomain = "https://fake.com/x"
	if _, err := BITB(o); err == nil {
		t.Error("a URL was accepted where a bare hostname is required")
	}
}

// The Substitute pattern is double-quoted, so a double quote in the injected markup
// would terminate it and Apache would fail to start — at the worst possible moment.
func TestFramelessMarkupHasNoDoubleQuotes(t *testing.T) {
	for _, ck := range []ChromeKind{ChromeWindows, ChromeMac, ChromeAuto} {
		for _, obf := range []BITBObf{BITBObfNone, BITBObfRevB64, BITBObfCharCode} {
			o := framelessOpts()
			o.Chrome, o.Obfuscate = ck, obf
			b, err := BITB(o)
			if err != nil {
				t.Fatalf("%s/%s: %v", ck, obf, err)
			}
			_ = b
			// Assert the invariant at its source: the INJECTED MARKUP must be free of
			// double quotes. Scanning the finished .conf cannot distinguish the markup
			// from the directive's own closing delimiter, which is legitimately a quote.
			u, err := parseTarget(o.TargetURL)
			if err != nil {
				t.Fatal(err)
			}
			loc := LocaleFor(o.Lang)
			markup, err := framelessWindowMarkup(o, u, "t", loc, resolveChromeKind(ck))
			if err != nil {
				t.Fatalf("%s/%s: %v", ck, obf, err)
			}
			if strings.Contains(markup, `"`) {
				i := strings.Index(markup, `"`)
				t.Errorf("%s/%s: injected markup carries a double quote near %q",
					ck, obf, markup[max(0, i-40):i+10])
			}
		}
	}
}

// The content selector is the one value that breaks this deployment, so it must reach
// both the stylesheet and the script, and the README must warn about it.
func TestFramelessSelectorIsWiredAndWarnedAbout(t *testing.T) {
	o := framelessOpts()
	o.ContentSelector = "#acme-login-wrap"
	b, err := BITB(o)
	if err != nil {
		t.Fatal(err)
	}
	f := unpackBundle(t, b)
	if !strings.Contains(f["secondary/bitb.css"], "#acme-login-wrap{position:fixed!important") {
		t.Error("the operator's selector did not reach the stylesheet")
	}
	if !strings.Contains(f["secondary/bitb.js"], `"#acme-login-wrap"`) {
		t.Error("the operator's selector did not reach the script")
	}
	if !strings.Contains(f["README.txt"], "#acme-login-wrap") {
		t.Error("the README does not state which selector this build used")
	}
	// The default must be upstream's, and the warning must be unmissable.
	def, err := BITB(framelessOpts())
	if err != nil {
		t.Fatal(err)
	}
	rd := unpackBundle(t, def)["README.txt"]
	if !strings.Contains(rd, DefaultContentSelector) {
		t.Error("the README does not name the default selector")
	}
	if !strings.Contains(rd, "THE SELECTOR IS THE ONE VALUE THAT WILL BREAK THIS") {
		t.Error("the README does not warn about the selector")
	}
	for _, must := range []string{"blacklist noadd", "8443", "mod_substitute", "NOT exercised"} {
		if !strings.Contains(rd, must) {
			t.Errorf("the README omits %q", must)
		}
	}
}

// No jQuery, no third-party asset — the same rule as the iframe page. Upstream's subs
// file injects jQuery from ajax.googleapis.com on every single proxied response.
func TestFramelessInjectsNoThirdParty(t *testing.T) {
	b, err := BITB(framelessOpts())
	if err != nil {
		t.Fatal(err)
	}
	for name, body := range unpackBundle(t, b) {
		if name == "README.txt" {
			continue
		}
		// Comments are stripped first: the subs file DOCUMENTS that it deliberately
		// does not inject jQuery from googleapis, and that sentence must not make the
		// guard fire on itself.
		var live []string
		for _, line := range strings.Split(body, "\n") {
			s := strings.TrimSpace(line)
			if strings.HasPrefix(s, "#") || strings.HasPrefix(s, "//") || strings.HasPrefix(s, "/*") {
				continue
			}
			live = append(live, line)
		}
		code := strings.ToLower(strings.Join(live, "\n"))
		for _, bad := range []string{"ajax.googleapis.com", "jsdelivr", "jquery", "calendly"} {
			if strings.Contains(code, bad) {
				t.Errorf("%s references %q", name, bad)
			}
		}
	}
}

// ── node ─────────────────────────────────────────────────────────────────────

// The bundle's JavaScript runs on the victim's machine over a proxied login page. A
// syntax error there means a white window and a burned lure.
func TestFramelessJSParses(t *testing.T) {
	node := nodeBin(t)
	dir := t.TempDir()
	n := 0
	for _, ck := range []ChromeKind{ChromeWindows, ChromeMac, ChromeAuto} {
		for _, mode := range []string{"", "light", "dark", "auto"} {
			for _, obf := range []BITBObf{BITBObfNone, BITBObfRevB64, BITBObfCharCode} {
				o := framelessOpts()
				o.Chrome, o.ChromeMode, o.Obfuscate = ck, mode, obf
				b, err := BITB(o)
				if err != nil {
					t.Fatalf("%s/%s/%s: %v", ck, mode, obf, err)
				}
				f := filepath.Join(dir, "b.js")
				if err := os.WriteFile(f, []byte(unpackBundle(t, b)["secondary/bitb.js"]), 0o600); err != nil {
					t.Fatal(err)
				}
				if out, err := exec.Command(node, "--check", f).CombinedOutput(); err != nil {
					t.Errorf("%s/%s/%s: bundle JS does not parse: %s", ck, mode, obf, out)
				}
				n++
			}
		}
	}
	t.Logf("parsed %d bundle scripts", n)
}

// ── apache ───────────────────────────────────────────────────────────────────

// httpdModuleDir finds Apache's module directory. macOS keeps it in
// /usr/libexec/apache2, most Linux distributions in /usr/lib/apache2/modules.
func httpdModuleDir() (root, mods string, ok bool) {
	for _, c := range []struct{ root, mods string }{
		{"/usr", "libexec/apache2"},
		{"/usr", "lib/apache2/modules"},
		{"/usr", "lib64/httpd/modules"},
		{"/usr", "lib/httpd/modules"},
	} {
		if st, err := os.Stat(filepath.Join(c.root, c.mods, "mod_substitute.so")); err == nil && !st.IsDir() {
			return c.root, c.mods, true
		}
	}
	return "", "", false
}

// TestFramelessApacheConfigIsValid runs the generated vhost and substitution rules
// through a real Apache parser. This is the strongest claim available without a
// deployment: if `httpd -t` accepts it, the operator will not lose an engagement to a
// config typo.
func TestFramelessApacheConfigIsValid(t *testing.T) {
	httpd, err := exec.LookPath("httpd")
	if err != nil {
		if httpd, err = exec.LookPath("apache2"); err != nil {
			t.Skip("no httpd/apache2 on PATH; skipping the Apache config validation")
		}
	}
	root, mods, ok := httpdModuleDir()
	if !ok {
		t.Skip("mod_substitute.so not found; skipping the Apache config validation")
	}

	for _, ck := range []ChromeKind{ChromeWindows, ChromeMac} {
		o := framelessOpts()
		o.Chrome = ck
		o.Obfuscate = BITBObfRevB64
		b, err := BITB(o)
		if err != nil {
			t.Fatal(err)
		}
		files := unpackBundle(t, b)

		dir := t.TempDir()
		certDir := filepath.Join(dir, "certs", "fake.com")
		if err := os.MkdirAll(certDir, 0o755); err != nil {
			t.Fatal(err)
		}
		logs := filepath.Join(dir, "logs")
		if err := os.MkdirAll(logs, 0o755); err != nil {
			t.Fatal(err)
		}
		// SSLCertificateFile is checked for existence, so a throwaway pair is needed.
		if out, err := exec.Command("openssl", "req", "-x509", "-nodes", "-days", "1",
			"-newkey", "rsa:2048", "-subj", "/CN=fake.com",
			"-keyout", filepath.Join(certDir, "privkey.pem"),
			"-out", filepath.Join(certDir, "fullchain.pem")).CombinedOutput(); err != nil {
			t.Skipf("openssl unavailable (%s); skipping", out)
		}

		subsPath := filepath.Join(dir, "bitb.conf")
		if err := os.WriteFile(subsPath, []byte(files["custom-subs/bitb.conf"]), 0o600); err != nil {
			t.Fatal(err)
		}
		// Point the generated vhost at the throwaway cert dir and the unpacked subs
		// file instead of their install locations. Nothing else is rewritten, so what
		// Apache parses is the generated configuration.
		vhost := strings.ReplaceAll(files["apache-configs/000-default.conf"],
			"Define certsPathDir /etc/ssl/localcerts/", "Define certsPathDir "+filepath.Join(dir, "certs")+"/")
		vhost = strings.ReplaceAll(vhost, "/etc/apache2/custom-subs/bitb.conf", subsPath)
		vhostPath := filepath.Join(dir, "vhost.conf")
		if err := os.WriteFile(vhostPath, []byte(vhost), 0o600); err != nil {
			t.Fatal(err)
		}

		var cfg strings.Builder
		cfg.WriteString("ServerRoot \"" + root + "\"\nServerName bitb.test\n")
		cfg.WriteString("PidFile \"" + filepath.Join(dir, "httpd.pid") + "\"\nListen 127.0.0.1:18099\n")
		for _, m := range []string{
			"mpm_prefork_module:mod_mpm_prefork", "authz_core_module:mod_authz_core",
			"unixd_module:mod_unixd", "log_config_module:mod_log_config",
			"alias_module:mod_alias", "dir_module:mod_dir", "mime_module:mod_mime",
			"filter_module:mod_filter", "deflate_module:mod_deflate",
			"substitute_module:mod_substitute", "headers_module:mod_headers",
			"rewrite_module:mod_rewrite", "ssl_module:mod_ssl",
			"proxy_module:mod_proxy", "proxy_http_module:mod_proxy_http",
			"proxy_balancer_module:mod_proxy_balancer", "slotmem_shm_module:mod_slotmem_shm",
			"lbmethod_byrequests_module:mod_lbmethod_byrequests",
			"setenvif_module:mod_setenvif", "env_module:mod_env",
		} {
			parts := strings.SplitN(m, ":", 2)
			// <IfModule !name> because several of these are COMPILED IN on distribution
			// builds — Debian's apache2 has unixd_module built in and rejects a LoadModule
			// for it outright ("module unixd_module is built-in and can't be loaded"), which
			// is how this harness broke the CI while passing on a source-built httpd. The
			// guard loads the module only where it is actually missing.
			cfg.WriteString("<IfModule !" + parts[0] + ">\n")
			cfg.WriteString("LoadModule " + parts[0] + " " + mods + "/" + parts[1] + ".so\n")
			cfg.WriteString("</IfModule>\n")
		}
		cfg.WriteString("Define APACHE_LOG_DIR " + logs + "\n")
		cfg.WriteString("ErrorLog " + filepath.Join(logs, "error.log") + "\n")
		cfg.WriteString("Include " + vhostPath + "\n")

		cfgPath := filepath.Join(dir, "test.conf")
		if err := os.WriteFile(cfgPath, []byte(cfg.String()), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(httpd, "-t", "-f", cfgPath).CombinedOutput()
		s := string(out)
		if err != nil {
			t.Errorf("%s: the generated Apache config does not parse:\n%s", ck, s)
			continue
		}
		if !strings.Contains(s, "Syntax OK") {
			t.Errorf("%s: httpd did not report Syntax OK:\n%s", ck, s)
		}
		t.Logf("%s: httpd -t => Syntax OK", ck)
	}
}
