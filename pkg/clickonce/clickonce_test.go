package clickonce

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/xml"
	"strings"
	"testing"
	"unicode/utf16"
)

func build(t *testing.T, o Options) map[string][]byte {
	t.Helper()
	arts, err := Generate(o)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]byte{}
	for _, a := range arts {
		if strings.TrimSpace(a.Note) == "" {
			t.Errorf("%s has no note saying what it is for or where it goes", a.Name)
		}
		out[a.Name] = a.Data
	}
	return out
}

func demo() Options {
	return Options{
		Name:      "Updater",
		Publisher: "Contoso IT",
		Product:   "Contoso Update Service",
		DeployURL: "https://cdn.example.com/update/",
		Files: []File{
			{Name: "Updater.exe", Data: []byte("MZ-signed-host-supplied-by-operator"), EntryPoint: true},
			{Name: "Payload.dll", Data: []byte("CIL-assembly-supplied-by-operator")},
		},
	}
}

// Every manifest must parse. A malformed manifest is refused by ClickOnce with
// an error that says nothing useful, so "it is well-formed XML" is the floor.
func TestManifestsAreWellFormedXML(t *testing.T) {
	for n, d := range build(t, demo()) {
		if strings.HasSuffix(n, ".appref-ms") {
			continue // not XML
		}
		var v any
		if err := xml.Unmarshal(d, &v); err != nil {
			t.Errorf("%s does not parse: %v\n%s", n, err, d)
		}
	}
}

// ClickOnce verifies every file against the hash in the application manifest
// and the application manifest against the hash in the deployment manifest. A
// stale hash is the most common way a hand-built deployment fails.
func TestHashesMatchTheFilesAndChainUp(t *testing.T) {
	o := demo()
	arts := build(t, o)
	app := string(arts["Updater.exe.manifest"])

	for _, f := range o.Files {
		sum := sha256.Sum256(f.Data)
		want := base64.StdEncoding.EncodeToString(sum[:])
		if !strings.Contains(app, want) {
			t.Errorf("the application manifest has no SHA-256 for %s", f.Name)
		}
		if !strings.Contains(app, `size="`+itoa(len(f.Data))+`"`) {
			t.Errorf("the application manifest has no size for %s", f.Name)
		}
	}
	// SHA-256, not SHA-1: the old manifests used SHA-1 and a modern runtime
	// rejects them.
	if !strings.Contains(app, "xmlenc#sha256") {
		t.Error("the application manifest does not declare SHA-256 digests")
	}

	// And the deployment manifest must carry the hash OF the application
	// manifest — regenerating one without the other is the failure this guards.
	dep := string(arts["Updater.application"])
	appSum := sha256.Sum256(arts["Updater.exe.manifest"])
	if !strings.Contains(dep, base64.StdEncoding.EncodeToString(appSum[:])) {
		t.Error("the deployment manifest does not reference the application manifest by hash")
	}
	if !strings.Contains(dep, `size="`+itoa(len(arts["Updater.exe.manifest"]))+`"`) {
		t.Error("the deployment manifest has the wrong size for the application manifest")
	}
}

// The .appref-ms is read as one UTF-16LE line. UTF-8, or a trailing newline,
// and dfsvc rejects it.
func TestApprefMSIsUTF16LEOneLineNoNewline(t *testing.T) {
	d := build(t, demo())["Updater.appref-ms"]
	if len(d) < 4 || d[0] != 0xFF || d[1] != 0xFE {
		t.Fatalf("no UTF-16LE BOM: % x", d[:min(4, len(d))])
	}
	var u []uint16
	for i := 2; i+1 < len(d); i += 2 {
		u = append(u, uint16(d[i])|uint16(d[i+1])<<8)
	}
	s := string(utf16.Decode(u))
	if strings.ContainsAny(s, "\r\n") {
		t.Errorf("the .appref-ms contains a newline: %q", s)
	}
	// It has to resolve: the deployment URL, a '#', and the SAME identity the
	// deployment manifest declares.
	if !strings.HasPrefix(s, "https://cdn.example.com/update/Updater.application#") {
		t.Errorf("the .appref-ms does not point at the deployment: %q", s)
	}
	for _, want := range []string{"Updater.application,", "Culture=neutral", "PublicKeyToken=", "processorArchitecture=msil"} {
		if !strings.Contains(s, want) {
			t.Errorf("the identity in the .appref-ms has no %q: %q", want, s)
		}
	}
	// A double slash would come from naive concatenation and breaks resolution.
	if strings.Contains(strings.TrimPrefix(s, "https://"), "//") {
		t.Errorf("a doubled slash in the deployment URL: %q", s)
	}
}

// The deployment URL is given with and without a trailing slash by different
// operators; both must produce the same file.
func TestTrailingSlashInTheDeployURLDoesNotChangeTheResult(t *testing.T) {
	a := demo()
	a.DeployURL = "https://cdn.example.com/update"
	b := demo()
	b.DeployURL = "https://cdn.example.com/update/"
	if x, y := string(build(t, a)["Updater.appref-ms"]), string(build(t, b)["Updater.appref-ms"]); x != y {
		t.Errorf("the trailing slash changed the .appref-ms:\n%q\n%q", x, y)
	}
}

// The AppDomainManager config is the half of the technique that needs no
// ClickOnce, so it is only emitted when asked for — and needs both fields.
func TestAppDomainManagerConfigIsOptionalAndNeedsBothFields(t *testing.T) {
	if _, ok := build(t, demo())["Updater.exe.config"]; ok {
		t.Error("a .config was produced without being asked for")
	}

	o := demo()
	o.AppDomainManagerAssembly = "Payload, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null"
	if _, err := Generate(o); err == nil {
		t.Error("an assembly without a type name was accepted; the runtime needs both")
	}
	o.AppDomainManagerType = "Payload.Manager"
	cfg := string(build(t, o)["Updater.exe.config"])
	for _, want := range []string{"<appDomainManagerAssembly", "<appDomainManagerType", "Payload.Manager", "<runtime>"} {
		if !strings.Contains(cfg, want) {
			t.Errorf("the config has no %q:\n%s", want, cfg)
		}
	}
	var v any
	if err := xml.Unmarshal([]byte(cfg), &v); err != nil {
		t.Errorf("the config does not parse: %v", err)
	}
}

// XML injection through an operator-supplied string: the publisher and product
// go into the prompt the victim sees, and the assembly name into a config.
func TestOperatorStringsCannotBreakTheXML(t *testing.T) {
	o := demo()
	o.Publisher = `Contoso" /><script>x</script><x a="`
	o.Product = "A & B <C>"
	o.AppDomainManagerAssembly = `P" /><evil x="`
	o.AppDomainManagerType = "P.M"
	arts := build(t, o)
	for n, d := range arts {
		if strings.HasSuffix(n, ".appref-ms") {
			continue
		}
		var v any
		if err := xml.Unmarshal(d, &v); err != nil {
			t.Errorf("%s stopped parsing after an operator string: %v\n%s", n, err, d)
		}
		if strings.Contains(string(d), "<script>") || strings.Contains(string(d), "<evil") {
			t.Errorf("%s contains injected markup", n)
		}
	}
}

// What must be refused, because each produces a deployment that fails with an
// unhelpful error on the target rather than here.
func TestIncompleteDeploymentsAreRefusedWithAReason(t *testing.T) {
	for _, tc := range []struct {
		name string
		mut  func(*Options)
		want string
	}{
		{"no name", func(o *Options) { o.Name = "" }, "name"},
		{"no files", func(o *Options) { o.Files = nil }, "files"},
		{"no deploy url", func(o *Options) { o.DeployURL = "" }, "URL"},
		{"no entry point", func(o *Options) {
			for i := range o.Files {
				o.Files[i].EntryPoint = false
			}
		}, "entry point"},
		{"two entry points", func(o *Options) { o.Files[1].EntryPoint = true }, "two entry points"},
		{"short version", func(o *Options) { o.Version = "1.0" }, "four parts"},
	} {
		o := demo()
		tc.mut(&o)
		_, err := Generate(o)
		if err == nil {
			t.Errorf("%s was accepted", tc.name)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error %q does not mention %q", tc.name, err, tc.want)
		}
	}
}

// The spike's whole reason for existing has to be stated where an operator
// reads it, not only in a commit message.
func TestRestGapsSayTheManifestsAreUnsignedAndUntested(t *testing.T) {
	all := strings.ToLower(strings.Join(RestGaps(), " "))
	for _, want := range []string{
		"unsigned",           // the open question
		"not measured",       // and that it is open
		"no host executable", // what the operator must supply
		"no managed payload", // and the other thing
		"promptinglevel",     // one registry value turns it off
		"det0191",            // it is a catalogued technique
		"det0517",            //
	} {
		if !strings.Contains(all, want) {
			t.Errorf("the rest-gaps do not mention %q", want)
		}
	}
	if len(Techniques()) < 2 {
		t.Error("both halves of the technique should be declared")
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
