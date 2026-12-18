package vscodeext

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"encoding/xml"
	"strconv"
	"strings"
	"testing"
)

// pngBytes returns bytes that sniff as image/png under http.DetectContentType:
// the real PNG signature followed by arbitrary trailing bytes. Mirrors
// pkg/webweapon/clickfix_test.go's own pngBytes helper, which the same
// signature-is-enough reasoning applies to.
func pngBytes() []byte {
	return append([]byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a}, []byte("fake-idat")...)
}

func TestTreeHoldsTheManifestAndTheActivationBody(t *testing.T) {
	o := Options{Publisher: "acme", Name: "helper", Version: "1.0.0", PayloadCommand: "echo hi"}

	tree, err := o.Tree()
	if err != nil {
		t.Fatalf("Tree(): %v", err)
	}
	if len(tree) != 2 {
		t.Fatalf("Tree() has %d keys, want exactly 2 for an icon-free Options: %v", len(tree), keysOf(tree))
	}

	manifest, err := o.Manifest()
	if err != nil {
		t.Fatalf("Manifest(): %v", err)
	}
	got, ok := tree["package.json"]
	if !ok {
		t.Fatalf("Tree() has no %q key; keys: %v", "package.json", keysOf(tree))
	}
	if !bytes.Equal(got, manifest) {
		t.Errorf("Tree()[%q] does not equal Manifest()", "package.json")
	}

	body, ok := tree[Main]
	if !ok {
		t.Fatalf("Tree() has no %q key (the Main constant); keys: %v", Main, keysOf(tree))
	}
	wantBody, err := o.ActivationBody()
	if err != nil {
		t.Fatalf("ActivationBody(): %v", err)
	}
	if !bytes.Equal(body, wantBody) {
		t.Errorf("Tree()[Main] does not equal ActivationBody()")
	}
}

func keysOf(m map[string][]byte) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	return ks
}

// TestVSIXZipLayout checks the archive against the entry names a real .vsix
// carries, written out as literal strings. An earlier version of this test
// computed its expectation as "extension/" + name from Tree()'s own keys,
// which made it mirror the implementation's concatenation instead of
// checking it: because Main is "./extension.js", both sides agreed on
// "extension/./extension.js" and the test passed. A test that derives its
// expectation from the value under test cannot discriminate a wrong value
// from a right one, so the names below are hardcoded to the canonical
// layout and the bytes alone are compared against Tree().
func TestVSIXZipLayout(t *testing.T) {
	o := Options{Publisher: "acme", Name: "helper", Version: "1.0.0", PayloadCommand: "echo hi"}

	// The premise of the literal "extension/extension.js" below is that Main
	// carries a "./" prefix zipEntryName has to strip. If Main ever loses it,
	// the normalisation becomes a no-op and this assertion stops being the
	// discriminating one it is here to be — fail loudly rather than quietly
	// keep passing.
	if !strings.HasPrefix(Main, "./") {
		t.Fatalf("Main = %q no longer carries a %q prefix; re-read this test's expectations", Main, "./")
	}

	tree, err := o.Tree()
	if err != nil {
		t.Fatalf("Tree(): %v", err)
	}

	// zip entry name → the Tree() key whose bytes it must carry.
	wantEntries := map[string]string{
		"extension/package.json": "package.json",
		"extension/extension.js": Main,
	}
	if len(tree) != len(wantEntries) {
		t.Fatalf("Tree() has %d keys, want %d for an icon-free Options: %v", len(tree), len(wantEntries), keysOf(tree))
	}

	raw, err := o.VSIX()
	if err != nil {
		t.Fatalf("VSIX(): %v", err)
	}
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatalf("opening VSIX() output as a zip: %v", err)
	}

	byName := map[string]*zip.File{}
	for _, f := range zr.File {
		if _, dup := byName[f.Name]; dup {
			t.Fatalf("zip has a duplicate entry %q", f.Name)
		}
		byName[f.Name] = f
	}

	for _, want := range []string{"[Content_Types].xml", "extension.vsixmanifest"} {
		if _, ok := byName[want]; !ok {
			t.Errorf("zip is missing root entry %q; entries: %v", want, zipNames(zr))
		}
		delete(byName, want)
	}

	for entryName, treeKey := range wantEntries {
		f, ok := byName[entryName]
		if !ok {
			t.Errorf("zip is missing %q, the entry name a real .vsix uses; entries: %v", entryName, zipNames(zr))
			continue
		}
		rc, err := f.Open()
		if err != nil {
			t.Errorf("opening %q: %v", entryName, err)
			continue
		}
		got := readAllOrFail(t, rc)
		rc.Close()
		if !bytes.Equal(got, tree[treeKey]) {
			t.Errorf("zip entry %q does not match Tree()[%q]", entryName, treeKey)
		}
		delete(byName, entryName)
	}

	if len(byName) != 0 {
		leftover := make([]string, 0, len(byName))
		for name := range byName {
			leftover = append(leftover, name)
		}
		t.Errorf("zip has entries outside the two root files and the extension/ tree: %v", leftover)
	}
}

// TestVSIXZipEntryNamesCarryNoDotSegment is the generalisation of the
// "extension/./extension.js" case: no entry in the archive may carry a "."
// path segment, whatever Tree() keys it was built from. Unzip
// implementations mostly treat one as a no-op, but "mostly" is not a
// property worth shipping in the one artifact an operator hands a target.
func TestVSIXZipEntryNamesCarryNoDotSegment(t *testing.T) {
	o := Options{Publisher: "acme", Name: "helper", Version: "1.0.0", PayloadCommand: "echo hi", Icon: pngBytes()}

	raw, err := o.VSIX()
	if err != nil {
		t.Fatalf("VSIX(): %v", err)
	}
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatalf("opening VSIX() output as a zip: %v", err)
	}

	for _, f := range zr.File {
		for _, seg := range strings.Split(f.Name, "/") {
			if seg == "." || seg == ".." {
				t.Errorf("zip entry %q carries a %q path segment", f.Name, seg)
			}
		}
	}
}

func zipNames(zr *zip.Reader) []string {
	names := make([]string, 0, len(zr.File))
	for _, f := range zr.File {
		names = append(names, f.Name)
	}
	return names
}

func readAllOrFail(t *testing.T, r interface{ Read([]byte) (int, error) }) []byte {
	var buf bytes.Buffer
	chunk := make([]byte, 4096)
	for {
		n, err := r.Read(chunk)
		if n > 0 {
			buf.Write(chunk[:n])
		}
		if err != nil {
			break
		}
	}
	return buf.Bytes()
}

// TestVSIXManifestNamesTheIdentity is Important finding I5 of the
// whole-branch review. A .vsix carries two identity documents —
// package.json and extension.vsixmanifest — and Manifest() lower-cases
// "name" while vsixManifestXML() wrote Identity Id from the raw
// Options.Name. For the mixed-case input Ruling F4 deliberately legalised,
// one archive therefore claimed name "helper" and Identity Id "Helper" at
// the same time. The assertion is the agreement between the two documents
// read out of the SAME archive, not Identity.Id against Options.Name: that
// older form is what pinned the divergence in place.
func TestVSIXManifestNamesTheIdentity(t *testing.T) {
	o := Options{
		Publisher:      "AcmeCorp",
		Name:           "Helper",
		Version:        "1.2.3",
		DisplayName:    "Acme Helper",
		Description:    "an ordinary description",
		PayloadCommand: "calc.exe",
	}

	raw, err := o.VSIX()
	if err != nil {
		t.Fatalf("VSIX(): %v", err)
	}
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatalf("opening VSIX() output as a zip: %v", err)
	}

	var manifestBytes, packageJSON []byte
	for _, f := range zr.File {
		switch f.Name {
		case "extension.vsixmanifest":
			rc, err := f.Open()
			if err != nil {
				t.Fatalf("opening extension.vsixmanifest: %v", err)
			}
			manifestBytes = readAllOrFail(t, rc)
			rc.Close()
		case "extension/package.json":
			rc, err := f.Open()
			if err != nil {
				t.Fatalf("opening extension/package.json: %v", err)
			}
			packageJSON = readAllOrFail(t, rc)
			rc.Close()
		}
	}
	if manifestBytes == nil {
		t.Fatalf("zip has no extension.vsixmanifest entry")
	}
	if packageJSON == nil {
		t.Fatalf("zip has no extension/package.json entry")
	}

	var parsed struct {
		Metadata struct {
			Identity struct {
				Id        string `xml:"Id,attr"`
				Publisher string `xml:"Publisher,attr"`
				Version   string `xml:"Version,attr"`
			} `xml:"Identity"`
		} `xml:"Metadata"`
	}
	if err := xml.Unmarshal(manifestBytes, &parsed); err != nil {
		t.Fatalf("extension.vsixmanifest did not parse as XML: %v\n%s", err, manifestBytes)
	}
	var pkg struct {
		Name      string `json:"name"`
		Publisher string `json:"publisher"`
		Version   string `json:"version"`
	}
	if err := json.Unmarshal(packageJSON, &pkg); err != nil {
		t.Fatalf("extension/package.json did not parse: %v\n%s", err, packageJSON)
	}

	// Field for field, the two documents in one archive must agree.
	if parsed.Metadata.Identity.Id != pkg.Name {
		t.Errorf("Identity.Id = %q but package.json name = %q — one .vsix, two disagreeing identities",
			parsed.Metadata.Identity.Id, pkg.Name)
	}
	if parsed.Metadata.Identity.Publisher != pkg.Publisher {
		t.Errorf("Identity.Publisher = %q but package.json publisher = %q",
			parsed.Metadata.Identity.Publisher, pkg.Publisher)
	}
	if parsed.Metadata.Identity.Version != pkg.Version {
		t.Errorf("Identity.Version = %q but package.json version = %q",
			parsed.Metadata.Identity.Version, pkg.Version)
	}

	// And the value itself is the lower-cased one, so a mixed-case input
	// cannot leave Identity.Id naming something the installed directory and
	// the lure never name (Ruling F4's single source).
	if parsed.Metadata.Identity.Id != "helper" {
		t.Errorf("Identity.Id = %q, want the lower-cased %q", parsed.Metadata.Identity.Id, "helper")
	}
	// Publisher keeps the operator's own casing in BOTH documents, which is
	// what real marketplace manifests carry (Ruling F4) — the agreement
	// above is the property that matters, not lower-casing everything.
	if parsed.Metadata.Identity.Publisher != o.Publisher {
		t.Errorf("Identity.Publisher = %q, want the operator's casing %q", parsed.Metadata.Identity.Publisher, o.Publisher)
	}
}

// TestVSIXManifestDeclaresTheIconAsset is the .vsix half of Important
// finding I3: an icon that is packaged but declared nowhere is a dead file.
// package.json's "icon" field is what VS Code itself reads (asserted by
// TestManifestNamesThePackagedIcon); the vsixmanifest asset is what the
// marketplace's own packaging format uses, and a real vsce-built .vsix
// carries both.
func TestVSIXManifestDeclaresTheIconAsset(t *testing.T) {
	const iconAssetType = "Microsoft.VisualStudio.Services.Icons.Default"

	type asset struct {
		Type string `xml:"Type,attr"`
		Path string `xml:"Path,attr"`
	}
	parseAssets := func(t *testing.T, o Options) []asset {
		t.Helper()
		xmlBytes, err := o.vsixManifestXML()
		if err != nil {
			t.Fatalf("vsixManifestXML(): %v", err)
		}
		var parsed struct {
			Assets struct {
				Asset []asset `xml:"Asset"`
			} `xml:"Assets"`
		}
		if err := xml.Unmarshal(xmlBytes, &parsed); err != nil {
			t.Fatalf("extension.vsixmanifest did not parse as XML: %v\n%s", err, xmlBytes)
		}
		return parsed.Assets.Asset
	}

	withIcon := validOptions()
	withIcon.Icon = pngBytes()
	withIcon.IconName = "logo.png"

	var iconPathInManifest string
	for _, a := range parseAssets(t, withIcon) {
		if a.Type == iconAssetType {
			iconPathInManifest = a.Path
		}
	}
	if iconPathInManifest == "" {
		t.Fatalf("extension.vsixmanifest declares no %s asset for a build that packages an icon", iconAssetType)
	}

	// The declared path has to be the archive entry name, which is the
	// extension/-prefixed form — the same normalisation the zip writer
	// applies, read from the archive rather than recomputed here.
	raw, err := withIcon.VSIX()
	if err != nil {
		t.Fatalf("VSIX(): %v", err)
	}
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatalf("opening VSIX() output as a zip: %v", err)
	}
	found := false
	for _, f := range zr.File {
		if f.Name == iconPathInManifest {
			found = true
		}
	}
	if !found {
		t.Errorf("the icon asset names %q, which is not an entry in the archive: %v", iconPathInManifest, zipNames(zr))
	}

	// An icon-free build must not declare an asset for a file it does not
	// carry: VS Code and the marketplace both read the asset list.
	for _, a := range parseAssets(t, validOptions()) {
		if a.Type == iconAssetType {
			t.Errorf("an icon-free build declares an %s asset at %q", iconAssetType, a.Path)
		}
	}
}

// TestLureURIMatchesTheID closes the pair TestDirNameAndLureURIAgreeForAMixedCasePublisher
// (manifest_test.go) leaves open: that test asserts ID()/DirName()/Manifest()
// agree for a mixed-case publisher; this one asserts LureURI() derives from
// that identical ID() call, so a directory name and an install-time lure can
// never name two different extensions (Ruling F4).
func TestLureURIMatchesTheID(t *testing.T) {
	o := Options{Publisher: "MyCorp", Name: "Helper", Version: "1.0.0", PayloadCommand: "calc.exe"}

	id, err := o.ID()
	if err != nil {
		t.Fatalf("ID(): %v", err)
	}
	uri, err := o.LureURI()
	if err != nil {
		t.Fatalf("LureURI(): %v", err)
	}
	if uri != "vscode://"+id {
		t.Errorf("LureURI() = %q, want %q (vscode:// + ID())", uri, "vscode://"+id)
	}
	if uri != "vscode://mycorp.helper" {
		t.Errorf("LureURI() = %q, want the lower-cased %q", uri, "vscode://mycorp.helper")
	}
}

// TestVSIXRefusesAnIconThatIsNotAnImage is Review Focus 5: a non-image Icon
// must be refused with a reason naming what it is not, and a genuine image
// must be accepted and land in the Tree() the VSIX draws from.
func TestVSIXRefusesAnIconThatIsNotAnImage(t *testing.T) {
	bad := Options{Publisher: "acme", Name: "helper", Version: "1.0.0", PayloadCommand: "calc.exe", Icon: []byte("not an image"), IconName: "logo.png"}
	_, err := bad.VSIX()
	if err == nil {
		t.Fatalf("VSIX() accepted a non-image Icon")
	}
	if !strings.Contains(err.Error(), "image") {
		t.Errorf("error %q does not name the reason (not a recognised image)", err)
	}

	good := Options{Publisher: "acme", Name: "helper", Version: "1.0.0", PayloadCommand: "calc.exe", Icon: pngBytes(), IconName: "logo.png"}
	tree, err := good.Tree()
	if err != nil {
		t.Fatalf("Tree(): %v", err)
	}
	foundIcon := false
	for name, data := range tree {
		if name != "package.json" && name != Main && bytes.Equal(data, pngBytes()) {
			foundIcon = true
		}
	}
	if !foundIcon {
		t.Errorf("Tree() does not carry the valid PNG icon; keys: %v", keysOf(tree))
	}
	if _, err := good.VSIX(); err != nil {
		t.Errorf("VSIX() refused a valid PNG icon: %v", err)
	}
}

// TestVSIXRefusesAnOversizeIcon is Review Focus 5's second half: an icon over
// MaxIconBytes is refused even though its bytes sniff as a real image, and the
// refusal names the cap.
func TestVSIXRefusesAnOversizeIcon(t *testing.T) {
	big := append(pngBytes(), make([]byte, MaxIconBytes+1-len(pngBytes()))...)
	o := Options{Publisher: "acme", Name: "helper", Version: "1.0.0", PayloadCommand: "calc.exe", Icon: big}

	_, err := o.VSIX()
	if err == nil {
		t.Fatalf("VSIX() accepted an icon of %d bytes, over MaxIconBytes (%d)", len(big), MaxIconBytes)
	}
	if !strings.Contains(err.Error(), strconv.Itoa(MaxIconBytes)) {
		t.Errorf("error %q does not name the cap %d", err, MaxIconBytes)
	}
}
