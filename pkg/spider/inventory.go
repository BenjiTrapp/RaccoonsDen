package spider

// Post-crawl classification and enrichment.
//
// A finished crawl is a flat list of pages and assets. Two derived views make it
// usable as attack surface:
//
//   - every URL is CLASSIFIED — a page, a script, a cloud bucket, a source repo,
//     an API endpoint, or a file nobody should be serving (.env, a DB dump);
//   - product VERSIONS are recovered from the response headers, the generator
//     meta and asset filenames, and handed to the VersionChecker for an EOL
//     verdict.
//
// Everything here is PURE, OFFLINE work over data the crawl already fetched:
// classifying a URL or reading a version out of a header makes no request. The
// only step that egresses is the operator pressing "check versions", which posts
// the recovered product/version pairs to this console's own /api/vuln/eol.

import (
	"hash/fnv"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// AssetClass is what a discovered URL IS. It is the vocabulary the graph and the
// Assets list group by.
type AssetClass string

const (
	ClassPage     AssetClass = "page"     // a document that was fetched
	ClassScript   AssetClass = "script"   // JavaScript
	ClassStyle    AssetClass = "style"    // CSS
	ClassImage    AssetClass = "image"    // raster/vector image
	ClassFont     AssetClass = "font"     // webfont
	ClassMedia    AssetClass = "media"    // audio/video
	ClassArchive  AssetClass = "archive"  // zip/sql/tar — something to download
	ClassEndpoint AssetClass = "endpoint" // a path with no file extension: an API
	ClassBucket   AssetClass = "bucket"   // cloud object storage
	ClassRepo     AssetClass = "repo"     // a source repository (github/gitlab/…)
	ClassOther    AssetClass = "other"    // a file, but nothing above
)

var classExts = map[string]AssetClass{
	".css": ClassStyle,
	".png": ClassImage, ".jpg": ClassImage, ".jpeg": ClassImage, ".gif": ClassImage,
	".svg": ClassImage, ".webp": ClassImage, ".avif": ClassImage, ".ico": ClassImage,
	".bmp": ClassImage, ".tif": ClassImage, ".tiff": ClassImage,
	".woff": ClassFont, ".woff2": ClassFont, ".ttf": ClassFont, ".otf": ClassFont, ".eot": ClassFont,
	".mp4": ClassMedia, ".webm": ClassMedia, ".ogg": ClassMedia, ".mp3": ClassMedia,
	".wav": ClassMedia, ".mov": ClassMedia, ".avi": ClassMedia,
	".zip": ClassArchive, ".gz": ClassArchive, ".tgz": ClassArchive, ".tar": ClassArchive,
	".rar": ClassArchive, ".7z": ClassArchive, ".bz2": ClassArchive, ".xz": ClassArchive,
	".sql": ClassArchive, ".dump": ClassArchive, ".bak": ClassArchive, ".old": ClassArchive,
	".map": ClassOther, ".json": ClassOther, ".xml": ClassOther, ".txt": ClassOther,
	".pdf": ClassOther, ".doc": ClassOther, ".docx": ClassOther, ".xls": ClassOther,
	".xlsx": ClassOther, ".csv": ClassOther,
}

// ClassifyURL answers "what is this" from the URL alone — no request, no DNS.
// Order matters: a github.com URL is a repo even though its path ends in a word
// with a dot; an S3 URL is a bucket even though it may end in ".js".
func ClassifyURL(raw string) AssetClass {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ClassOther
	}
	if isRepoHost(u.Hostname()) && repoPath(u.Path) {
		return ClassRepo
	}
	if isBucketHost(u.Hostname()) {
		return ClassBucket
	}
	p := strings.ToLower(u.Path)
	switch {
	case strings.HasSuffix(p, ".js"), strings.HasSuffix(p, ".mjs"), strings.HasSuffix(p, ".jsx"):
		return ClassScript
	}
	if ext := pathExt(p); ext != "" {
		if c, ok := classExts[ext]; ok {
			return c
		}
		return ClassOther
	}
	// A path with no file extension is an application route, which in practice
	// is an endpoint (or a clean-URL page). Either way it is not a static file.
	return ClassEndpoint
}

// pathExt returns the lowercased extension of the last path segment, or "" when
// there is none. It is deliberately narrow: a dot inside a segment that is not
// followed by 1–6 word characters (e.g. a version like "app.2") is not an
// extension, so "/api/v1.2/status" stays an endpoint rather than ".2".
func pathExt(p string) string {
	seg := p
	if i := strings.LastIndex(p, "/"); i >= 0 {
		seg = p[i+1:]
	}
	i := strings.LastIndex(seg, ".")
	if i < 0 || i == len(seg)-1 {
		return ""
	}
	ext := seg[i:]
	if len(ext) > 8 {
		return ""
	}
	for _, r := range ext[1:] {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9') {
			return ""
		}
	}
	return ext
}

var repoHosts = map[string]bool{
	"github.com": true, "gitlab.com": true, "bitbucket.org": true,
	"codeberg.org": true, "gitea.com": true, "sr.ht": true,
}

func isRepoHost(h string) bool { return repoHosts[strings.ToLower(h)] }

// repoPath is true for /owner/repo (two non-empty segments), which is what makes
// a github.com URL a repository rather than the site root or a user page.
func repoPath(path string) bool {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) < 2 {
		return false
	}
	return parts[0] != "" && parts[1] != ""
}

// isBucketHost recognises the object-storage endpoints that are worth flagging
// on their own: a bucket URL in a page usually means either public data or a
// world-writable upload target.
func isBucketHost(h string) bool {
	h = strings.ToLower(h)
	switch {
	case h == "s3.amazonaws.com", strings.HasSuffix(h, ".s3.amazonaws.com"):
		return true
	case strings.HasPrefix(h, "s3.") && strings.HasSuffix(h, ".amazonaws.com"):
		return true
	case strings.Contains(h, ".s3-") && strings.HasSuffix(h, ".amazonaws.com"):
		return true
	case h == "storage.googleapis.com", h == "storage.cloud.google.com":
		return true
	case strings.HasSuffix(h, ".blob.core.windows.net"):
		return true
	case strings.HasSuffix(h, ".r2.cloudflarestorage.com"):
		return true
	case strings.HasSuffix(h, ".digitaloceanspaces.com"):
		return true
	case strings.HasSuffix(h, ".backblazeb2.com"):
		return true
	case strings.HasSuffix(h, ".linodeobjects.com"):
		return true
	case strings.HasSuffix(h, ".wasabisys.com"):
		return true
	}
	return false
}

// sensitiveReasons flags a path that is interesting BECAUSE of what it is: a
// secret, source-control metadata, a database dump, a backup. A crawler that
// finds /.env has found something the site did not mean to publish, so it is
// tagged rather than buried in the asset list.
func sensitiveReason(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	p := strings.ToLower(u.Path)
	switch {
	case strings.HasSuffix(p, "/.env") || strings.Contains(p, "/.env."):
		return "dotenv file"
	case strings.Contains(p, "/.git/"):
		return "git metadata"
	case strings.Contains(p, "/.svn/"):
		return "svn metadata"
	case strings.HasSuffix(p, "/wp-config.php") || strings.Contains(p, "wp-config.php."):
		return "wp-config"
	case strings.HasSuffix(p, "/.htpasswd") || strings.HasSuffix(p, "/.htaccess"):
		return "apache auth file"
	case strings.HasSuffix(p, "/.ds_store"):
		return "directory listing"
	case strings.HasSuffix(p, ".sql") || strings.HasSuffix(p, ".dump"):
		return "database dump"
	case strings.HasSuffix(p, ".bak") || strings.HasSuffix(p, ".old") || strings.HasSuffix(p, ".orig"):
		return "backup file"
	case strings.HasSuffix(p, ".swp") || strings.HasSuffix(p, ".swo"):
		return "editor swap file"
	case strings.HasSuffix(p, "id_rsa") || strings.Contains(p, "/.ssh/"):
		return "private key"
	case strings.Contains(p, "/.aws/"):
		return "aws credentials"
	case strings.HasSuffix(p, "/docker-compose.yml") || strings.HasSuffix(p, "/docker-compose.yaml"):
		return "compose file"
	case strings.HasSuffix(p, "/.dockercfg") || strings.HasSuffix(p, "/.docker/config.json"):
		return "registry auth"
	case strings.HasSuffix(p, "/.npmrc") || strings.HasSuffix(p, "/.pypirc"):
		return "package-registry token"
	case strings.HasSuffix(p, "/.gitignore"):
		return "git ignore (path disclosure)"
	}
	return ""
}

// SensitiveReason is the exported form, so the console can label an asset without
// re-implementing the rule.
func SensitiveReason(raw string) string { return sensitiveReason(raw) }

// ── version recovery ───────────────────────────────────────────────────────

// TechVersion is one product version recovered from the crawl. It is the input
// to the VersionChecker: Product is normalised toward the slug endoflife.date
// uses, Version is the raw dotted version, and Source says where it was seen so
// the operator can judge the claim.
type TechVersion struct {
	Product string `json:"product"`
	Version string `json:"version"`
	Host    string `json:"host,omitempty"`
	Source  string `json:"source"`
}

// techSlug maps names that appear in headers to the product slug endoflife.date
// expects, for the cases where the naive lowercase-with-dashes is wrong.
var techSlug = map[string]string{
	"apache":               "apache-http-server",
	"httpd":                "apache-http-server",
	"apache http server":   "apache-http-server",
	"apache httpd":         "apache-http-server",
	"microsoft-iis":        "iis",
	"iis":                  "iis",
	"asp.net":              "aspnet",
	"aspnet":               "aspnet",
	"next.js":              "nextjs",
	"nextjs":               "nextjs",
	"node.js":              "nodejs",
	"nodejs":               "nodejs",
	"node":                 "nodejs",
	"ruby on rails":        "ruby-on-rails",
	"rails":                "ruby-on-rails",
	"typo3 cms":            "typo3",
	"typo3":                "typo3",
	"sql server":           "mssql",
	"microsoft sql server": "mssql",
	"mariadb":              "mariadb",
	"mysql":                "mysql",
	"postgres":             "postgresql",
	"postgresql":           "postgresql",
	"elastic":              "elasticsearch",
	"opensearch":           "opensearch",
	"openresty":            "openresty",
	"gunicorn":             "gunicorn",
	"jetty":                "jetty",
	"tomcat":               "tomcat",
	"apache tomcat":        "tomcat",
	"wordpress":            "wordpress",
	"drupal":               "drupal",
	"joomla":               "joomla",
	"hugo":                 "hugo",
	"ghost":                "ghost",
	"mediawiki":            "mediawiki",
	"prestashop":           "prestashop",
	"magento":              "magento",
	"contao":               "contao",
	"craft cms":            "craft-cms",
	"django":               "django",
	"flask":                "flask",
	"laravel":              "laravel",
	"express":              "express",
	"nuxt":                 "nuxt",
	"nuxt.js":              "nuxt",
	"angular":              "angular",
	"angularjs":            "angularjs",
	"vue":                  "vue",
	"vue.js":               "vue",
	"react":                "react",
	"bootstrap":            "bootstrap",
	"jquery":               "jquery",
	"jquery ui":            "jquery-ui",
	"jquery-ui":            "jquery-ui",
	"font awesome":         "font-awesome",
	"font-awesome":         "font-awesome",
	"php":                  "php",
	"nginx":                "nginx",
	"caddy":                "caddy",
	"lighttpd":             "lighttpd",
	"python":               "python",
	"perl":                 "perl",
	"ruby":                 "ruby",
	"go":                   "go",
	"golang":               "go",
	"java":                 "java",
	"openssl":              "openssl",
	"openssh":              "openssh",
	"redis":                "redis",
	"mongodb":              "mongodb",
	"windows server":       "windows-server",
	"ubuntu":               "ubuntu",
	"debian":               "debian",
	"centos":               "centos",
	"alpine":               "alpine",
}

func normalizeProduct(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	name = strings.Trim(name, " .-/")
	if name == "" {
		return ""
	}
	if s, ok := techSlug[name]; ok {
		return s
	}
	return strings.ReplaceAll(name, " ", "-")
}

// productVersionRe pulls "product" + "version" out of a header or generator
// string: "nginx/1.24.0", "Apache/2.4.57 (Debian)", "PHP/8.1.27",
// "WordPress 6.4.2", "Drupal 10 (https://…)", "TYPO3 CMS 12.4.5".
var productVersionRe = regexp.MustCompile(`(?i)^\s*([a-z][a-z0-9+._ -]{1,39}?)\s*[/ ]\s*v?(\d[\w.]*)`)

func productVersion(raw string) (product, version string, ok bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", false
	}
	m := productVersionRe.FindStringSubmatch(raw)
	if m == nil {
		return "", "", false
	}
	product = strings.TrimSpace(strings.TrimRight(m[1], " "))
	version = strings.TrimRight(strings.TrimSpace(m[2]), ".")
	if product == "" || version == "" {
		return "", "", false
	}
	return product, version, true
}

// assetVersions recovers a version from the FILENAME of a well-known library.
// This is the jquery-3.6.0.min.js signal: the version is in the name the site
// chose, so it is a fact about the site but still only as good as the site.
var assetVersions = []struct {
	product string
	re      *regexp.Regexp
}{
	{"jquery-ui", regexp.MustCompile(`(?i)jquery[-_]ui[-.]v?(\d+\.\d+(?:\.\d+)?)`)},
	{"jquery", regexp.MustCompile(`(?i)jquery[-.]v?(\d+\.\d+(?:\.\d+)?)`)},
	{"bootstrap", regexp.MustCompile(`(?i)bootstrap[-.]v?(\d+\.\d+(?:\.\d+)?)`)},
	{"angular", regexp.MustCompile(`(?i)angular[-.]v?(\d+\.\d+(?:\.\d+)?)`)},
	{"vue", regexp.MustCompile(`(?i)\bvue[-.]v?(\d+\.\d+(?:\.\d+)?)`)},
	{"moment", regexp.MustCompile(`(?i)moment[-.]v?(\d+\.\d+(?:\.\d+)?)`)},
	{"lodash", regexp.MustCompile(`(?i)lodash[-.]v?(\d+\.\d+(?:\.\d+)?)`)},
	{"d3", regexp.MustCompile(`(?i)\bd3[-.]v?(\d+\.\d+(?:\.\d+)?)`)},
	{"font-awesome", regexp.MustCompile(`(?i)font[-_]?awesome[-.]v?(\d+\.\d+(?:\.\d+)?)`)},
	{"tinymce", regexp.MustCompile(`(?i)tinymce[-.]v?(\d+\.\d+(?:\.\d+)?)`)},
	{"ckeditor", regexp.MustCompile(`(?i)ckeditor[-.]v?(\d+\.\d+(?:\.\d+)?)`)},
}

// wpVersionRe reads the ?ver= WordPress stamps onto its own assets — the common
// case where the generator meta is stripped but the version still leaks.
var wpVersionRe = regexp.MustCompile(`(?i)/wp-(?:includes|content)/[^"'\s]*[?&]ver=(\d+\.\d+(?:\.\d+)?)`)

// extractTech assembles the version list from everything the crawl observed.
// Same product+version seen twice is recorded once; the FIRST honest source wins
// (headers before filenames, because a filename can lie).
func extractTech(pages []Page, assets []string) []TechVersion {
	type key struct{ p, v string }
	seen := map[key]bool{}
	var out []TechVersion
	add := func(product, version, host, source string) {
		product = normalizeProduct(product)
		version = strings.TrimSpace(version)
		if product == "" || version == "" || !strings.ContainsAny(version, "0123456789") {
			return
		}
		k := key{product, version}
		if seen[k] {
			return
		}
		seen[k] = true
		out = append(out, TechVersion{Product: product, Version: version, Host: host, Source: source})
	}
	for _, p := range pages {
		host := hostOf(p.URL)
		if prod, ver, ok := productVersion(p.Server); ok {
			add(prod, ver, host, "Server header")
		}
		if prod, ver, ok := productVersion(p.PoweredBy); ok {
			add(prod, ver, host, "X-Powered-By header")
		}
		if prod, ver, ok := productVersion(p.Generator); ok {
			add(prod, ver, host, "generator meta")
		}
	}
	for _, a := range assets {
		host := hostOf(a)
		if m := wpVersionRe.FindStringSubmatch(a); m != nil {
			add("wordpress", m[1], host, a)
		}
		for _, av := range assetVersions {
			if m := av.re.FindStringSubmatch(a); m != nil {
				add(av.product, m[1], host, a)
				break
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Product != out[j].Product {
			return out[i].Product < out[j].Product
		}
		return out[i].Version < out[j].Version
	})
	return out
}

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// ── graph ──────────────────────────────────────────────────────────────────

// GraphEntity and GraphEdge mirror the OSINT graph's node/link document
// (static/graph.gohtml), so a crawl graph can be rendered and, deliberately, be
// merged into the persisted engagement graph without translation.
type GraphEntity struct {
	ID     string   `json:"id"`
	Type   string   `json:"type"` // domain | url | script | endpoint | bucket | repo | asset | tech
	Label  string   `json:"label"`
	Source string   `json:"source,omitempty"`
	Tags   []string `json:"tags,omitempty"`
}

type GraphEdge struct {
	From  string `json:"from"`
	To    string `json:"to"`
	Label string `json:"label,omitempty"`
}

// CrawlGraph is the derived view of a crawl.
type CrawlGraph struct {
	Entities []GraphEntity `json:"entities"`
	Edges    []GraphEdge   `json:"edges"`
}

// BuildGraph turns a Result into an entity/edge document. It records only what
// is worth a node: hosts, fetched pages, scripts, endpoints, buckets, repos,
// sensitive files, and recovered technologies. Stylesheets, images and fonts are
// surface but not graph-worthy, so they are left to the Assets list. A page's
// owner is taken from AssetSource, which is why a script is linked to the exact
// bundle that named it.
func BuildGraph(res *Result) *CrawlGraph {
	if res == nil {
		return nil
	}
	g := &CrawlGraph{}
	var ents []*GraphEntity
	byKey := map[string]*GraphEntity{}
	tagged := map[string]map[string]bool{}

	entity := func(typ, label, source string) *GraphEntity {
		label = strings.TrimSpace(label)
		if label == "" {
			return nil
		}
		k := typ + "|" + strings.ToLower(label)
		if e := byKey[k]; e != nil {
			if source != "" && e.Source == "" {
				e.Source = source
			}
			return e
		}
		e := &GraphEntity{ID: graphID(typ, label), Type: typ, Label: label, Source: source}
		byKey[k] = e
		ents = append(ents, e)
		return e
	}
	tag := func(e *GraphEntity, t string) {
		if e == nil || t == "" {
			return
		}
		if tagged[e.ID] == nil {
			tagged[e.ID] = map[string]bool{}
		}
		if tagged[e.ID][t] {
			return
		}
		tagged[e.ID][t] = true
		e.Tags = append(e.Tags, t)
	}
	linked := map[string]bool{}
	link := func(from, to *GraphEntity, label string) {
		if from == nil || to == nil || from.ID == to.ID {
			return
		}
		k := from.ID + "->" + to.ID
		if linked[k] {
			return
		}
		linked[k] = true
		g.Edges = append(g.Edges, GraphEdge{From: from.ID, To: to.ID, Label: label})
	}

	seedHosts := map[string]bool{}
	seedNodes := map[string]*GraphEntity{}
	for _, s := range res.Seeds {
		if h := hostOf(s); h != "" && !seedHosts[h] {
			seedHosts[h] = true
			n := entity("domain", h, "seed")
			tag(n, "seed")
			seedNodes[h] = n
		}
	}
	domainByHost := map[string]*GraphEntity{}
	for h, n := range seedNodes {
		domainByHost[h] = n
	}
	domainNode := func(h string) *GraphEntity {
		if h == "" {
			return nil
		}
		if n := domainByHost[h]; n != nil {
			return n
		}
		n := entity("domain", h, "spider")
		domainByHost[h] = n
		return n
	}
	isSub := func(h string) (string, bool) {
		for s := range seedHosts {
			if h != s && strings.HasSuffix(h, "."+s) {
				return s, true
			}
		}
		return "", false
	}

	for i := range res.Pages {
		p := &res.Pages[i]
		pg := entity("url", p.URL, "")
		if p.Status >= 400 {
			tag(pg, strconv.Itoa(p.Status))
		}
		if h := hostOf(p.URL); h != "" {
			d := domainNode(h)
			link(d, pg, "serves")
			if seedHosts[h] {
				tag(d, "in-scope")
			} else if s, ok := isSub(h); ok {
				tag(d, "subdomain")
				link(seedNodes[s], d, "subdomain")
			} else if len(seedHosts) > 0 {
				tag(d, "external")
			}
		}
		if p.From != "" {
			link(entity("url", p.From, ""), pg, "links")
		}
	}

	for _, a := range res.Assets {
		class := ClassifyURL(a)
		var typ string
		switch class {
		case ClassScript:
			typ = "script"
		case ClassBucket:
			typ = "bucket"
		case ClassRepo:
			typ = "repo"
		case ClassEndpoint:
			typ = "endpoint"
		case ClassArchive:
			typ = "asset"
		default:
			if sensitiveReason(a) != "" {
				typ = "asset"
			}
		}
		if typ == "" {
			continue // styles/images/fonts/media/other: Assets list, not graph
		}
		n := entity(typ, a, res.AssetSource[a])
		if r := sensitiveReason(a); r != "" {
			tag(n, "sensitive")
			tag(n, r)
		}
		if class == ClassArchive {
			tag(n, "archive")
		}
		if src := res.AssetSource[a]; src != "" {
			link(entity("url", src, ""), n, "references")
		}
		if h := hostOf(a); h != "" {
			link(domainNode(h), n, "serves")
		}
	}

	for _, t := range res.Techs {
		n := entity("tech", t.Product, "spider")
		tag(n, "version "+t.Version)
		link(domainNode(t.Host), n, "runs")
	}

	for _, e := range ents {
		g.Entities = append(g.Entities, *e)
	}
	return g
}

// graphID is a deterministic id from type+label, matching the console's "rx-"
// convention. It uses FNV (not a cryptographic hash — this is an identifier, not
// a security primitive) so the same crawl yields the same ids run to run, which
// is what lets a merge into the OSINT graph de-duplicate instead of stack.
func graphID(typ, label string) string {
	h := fnv.New64a()
	_, _ = h.Write([]byte(typ + "|" + strings.ToLower(label)))
	return "rx-" + strconv.FormatUint(h.Sum64(), 36)
}
