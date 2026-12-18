package armory

import (
	"strings"
	"testing"
)

// The catalog lists the browser BOFs with Windows/x64 COFF metadata and the
// browser-attacks category tag.
func TestCatalogListsBrowserAttacks(t *testing.T) {
	p := NewCatalogProvider()
	entries, err := p.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	byName := map[string]Entry{}
	for _, e := range entries {
		byName[e.Name] = e
	}
	for _, want := range []string{"cookie-monster", "edge-dumper"} {
		e, ok := byName[want]
		if !ok {
			t.Fatalf("catalog missing %q", want)
		}
		if e.OS != OSWindows || e.Arch != ArchX64 || e.Format != FormatCOFF {
			t.Errorf("%s: want windows/x64/coff, got %s/%s/%s", want, e.OS, e.Arch, e.Format)
		}
		if !hasTag(e.Tags, CategoryBrowserAttacks) {
			t.Errorf("%s: missing category tag %q in %v", want, CategoryBrowserAttacks, e.Tags)
		}
	}
}

// Fetch never returns bytes; it returns an actionable error naming the source
// repo and the local drop location.
func TestCatalogFetchIsReferenceOnly(t *testing.T) {
	p := NewCatalogProvider()
	data, err := p.Fetch("cookie-monster")
	if data != nil {
		t.Errorf("catalog must not return bytes")
	}
	if err == nil || !strings.Contains(err.Error(), "github.com/KingOfTheNOPs") {
		t.Errorf("expected actionable error with source repo, got: %v", err)
	}
	if _, err := p.Fetch("nope"); err == nil {
		t.Errorf("unknown name should error")
	}
}

// Every catalog entry carries a license so we never accidentally treat a
// no-license tool as vendorable.
func TestCatalogEntriesHaveLicenseAndRepo(t *testing.T) {
	for _, ce := range BrowserAttacksCatalog() {
		if ce.License == "" || ce.Repo == "" {
			t.Errorf("%s: license/repo must be set (license=%q repo=%q)", ce.Name, ce.License, ce.Repo)
		}
		if ce.Category != CategoryBrowserAttacks {
			t.Errorf("%s: unexpected category %q", ce.Name, ce.Category)
		}
	}
	if _, ok := LookupCatalog("cookie-monster"); !ok {
		t.Errorf("LookupCatalog should find cookie-monster")
	}
	if got := EntriesByCategory(CategoryBrowserAttacks); len(got) != 2 {
		t.Errorf("expected 2 browser-attacks entries, got %d", len(got))
	}
}

// The catalog spans all the intended categories and every non-tooling entry is
// a windows/x64/coff object with its category tag.
func TestCatalogCategories(t *testing.T) {
	wantCats := []string{
		CategoryBrowserAttacks, CategoryProcessInjection, CategoryKerberos,
		CategorySurveillance, CategoryDatabase, CategorySituationalAwareness,
		CategoryBofTooling, CategoryPrivilegeEscalation,
	}
	for _, c := range wantCats {
		if len(EntriesByCategory(c)) == 0 {
			t.Errorf("category %q has no entries", c)
		}
	}
	// A few representative names must be present with the right category.
	cases := map[string]string{
		"threadless-inject": CategoryProcessInjection,
		"poolparty":         CategoryProcessInjection,
		"kerbeus":           CategoryKerberos,
		"screenshot-bof":    CategorySurveillance,
		"webcam-bof":        CategorySurveillance,
		"mssqlbof":          CategoryDatabase,
		"adrenaline":        CategorySituationalAwareness,
		"operatorskit":      CategorySituationalAwareness,
		"vs-bof-template":   CategoryBofTooling,
	}
	for name, cat := range cases {
		ce, ok := LookupCatalog(name)
		if !ok {
			t.Fatalf("catalog missing %q", name)
		}
		if ce.Category != cat {
			t.Errorf("%s: category = %q, want %q", name, ce.Category, cat)
		}
		if ce.OS != OSWindows || ce.Arch != ArchX64 || ce.Format != FormatCOFF {
			t.Errorf("%s: want windows/x64/coff", name)
		}
		if !hasTag(ce.Tags, cat) {
			t.Errorf("%s: missing category tag %q", name, cat)
		}
	}
}

// Every entry carries a license + repo, so no no-license tool is ever silently
// treated as vendorable.
func TestCatalogEntriesAllHaveLicenseAndRepo(t *testing.T) {
	for _, ce := range allCatalog() {
		if ce.License == "" || ce.Repo == "" {
			t.Errorf("%s: license/repo must be set (license=%q repo=%q)", ce.Name, ce.License, ce.Repo)
		}
	}
}

// The Visual Studio template is a build scaffold, not a runnable object: Fetch
// must say so rather than pointing at a drop location.
func TestCatalogToolingFetchExplainsItIsNotRunnable(t *testing.T) {
	p := NewCatalogProvider()
	data, err := p.Fetch("vs-bof-template")
	if data != nil {
		t.Errorf("tooling entry must not return bytes")
	}
	if err == nil || !strings.Contains(err.Error(), "development template") {
		t.Errorf("expected a development-template error, got: %v", err)
	}
}

// The privilege-escalation category holds the Windows Potato COERCION references
// (printspoofer/sweetpotato/godpotato). They are standalone upstream tools, NOT
// COFF BOFs — so unlike the BOF categories they are PE/.NET and must never be
// presented as `armory exec` targets. Fetch still fails with the source repo.
func TestCatalogPrivilegeEscalationCoercionReferences(t *testing.T) {
	got := EntriesByCategory(CategoryPrivilegeEscalation)
	if len(got) != 3 {
		t.Fatalf("expected 3 privilege-escalation references, got %d", len(got))
	}
	want := map[string]string{
		"printspoofer": "https://github.com/itm4n/PrintSpoofer",
		"godpotato":    "https://github.com/BeichenDream/GodPotato",
		"sweetpotato":  "https://github.com/CCob/SweetPotato",
	}
	for _, ce := range got {
		repo, ok := want[ce.Name]
		if !ok {
			t.Errorf("unexpected privilege-escalation entry %q", ce.Name)
			continue
		}
		if ce.Repo != repo {
			t.Errorf("%s: repo = %q, want %q", ce.Name, ce.Repo, repo)
		}
		if ce.License == "" {
			t.Errorf("%s: license must be set (even for no-license tools)", ce.Name)
		}
		if !hasTag(ce.Tags, CategoryPrivilegeEscalation) {
			t.Errorf("%s: missing category tag %q", ce.Name, CategoryPrivilegeEscalation)
		}
		delete(want, ce.Name)
	}
	for name := range want {
		t.Errorf("privilege-escalation catalog missing %q", name)
	}
}

func hasTag(tags []string, want string) bool {
	for _, t := range tags {
		if t == want {
			return true
		}
	}
	return false
}
