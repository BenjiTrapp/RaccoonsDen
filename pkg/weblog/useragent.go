package weblog

// Browser, operating-system and crawler classification from the User-Agent
// header.
//
// WHAT THIS IS, HONESTLY. A User-Agent string is a free-text field that clients
// choose, and every classifier for it is a table of conventions that goes out
// of date. This one is written from the documented conventions of the current
// major engines and verified against the fourteen distinct agents in this
// package's captured corpus. It reports "unknown" rather than guessing, because
// an OS panel that invents "Windows" for an unrecognised string is worse than
// one that admits it did not know — the whole point of the panel is to spot the
// client that does not look like a browser.
//
// ORDER IS THE WHOLE ALGORITHM, and getting it wrong is the classic failure
// here. Every mainstream agent LIES about being something else:
//
//	Edge        …Chrome/130… Safari/537.36 Edg/130…
//	Chrome      …Chrome/131… Safari/537.36
//	Safari      …Safari/604.1   (and no Chrome token)
//	Opera       …Chrome/… Safari/… OPR/…
//	Samsung     …SamsungBrowser/… Chrome/… Safari/…
//
// So the checks run most-specific first: Edge before Chrome, Chrome before
// Safari. A classifier that tested Chrome first would report every Edge user as
// Chrome, which is exactly what the string is designed to make it do.
//
// CRAWLERS ARE SPLIT THREE WAYS on purpose, following the distinction a current
// analyser makes: a search-engine crawler, an AI/LLM crawler, and a Fediverse
// (ActivityPub) fetcher are three different kinds of automated visitor, and
// collapsing them hides the one an operator most wants to see. A fourth
// category, TOOLS, covers curl/wget/python and the security scanners — those
// are not crawlers, and on a red-team engagement they are the interesting rows.

import (
	"strings"
)

// ClientClass is what kind of thing made the request.
type ClientClass string

const (
	ClassBrowser   ClientClass = "browser"
	ClassCrawler   ClientClass = "crawler"   // search engines
	ClassAICrawler ClientClass = "ai"        // LLM training and retrieval
	ClassFediverse ClientClass = "fediverse" // ActivityPub fetchers
	ClassTool      ClientClass = "tool"      // curl, wget, libraries
	ClassScanner   ClientClass = "scanner"   // security scanners that announce themselves
	ClassFeed      ClientClass = "feed"
	ClassUnknown   ClientClass = "unknown"
)

// IsAutomated reports whether this class is a non-human visitor. Used by the
// crawler filters, and deliberately NOT including ClassUnknown: an unknown
// agent may be a person with a hardened browser, and silently dropping it is
// how a real visitor disappears from a report.
func (c ClientClass) IsAutomated() bool {
	switch c {
	case ClassCrawler, ClassAICrawler, ClassFediverse, ClassTool, ClassScanner, ClassFeed:
		return true
	}
	return false
}

// Agent is a classified User-Agent.
type Agent struct {
	// Browser is the product name, with a version when one is readable.
	Browser string
	// BrowserFamily is the name without the version, for grouping.
	BrowserFamily string
	// OS is the operating system, at the most specific level available.
	OS string
	// OSFamily is the name without the version.
	OSFamily string
	Class    ClientClass
	// Mobile is a weak signal taken from the agent's own tokens.
	Mobile bool
}

// rule is one match: a token to look for, and what it means.
type rule struct {
	// token is matched case-insensitively.
	token string
	name  string
	// versionAfter, when set, is the token the version follows. Empty means
	// the version follows `token` itself.
	versionAfter string
	class        ClientClass
}

// browserRules run IN ORDER, most specific first. See the file header: every
// mainstream agent claims to be Chrome and Safari as well.
var browserRules = []rule{
	// ── things that are not browsers at all, checked first because several of
	// them embed a browser string to blend in. GPTBot's agent begins
	// "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible;
	// GPTBot/1.1", which a browser-first classifier reports as Safari.
	{token: "sqlmap", name: "sqlmap", class: ClassScanner},
	{token: "nikto", name: "Nikto", class: ClassScanner},
	{token: "nmap", name: "Nmap", class: ClassScanner},
	{token: "masscan", name: "masscan", class: ClassScanner},
	{token: "nuclei", name: "Nuclei", class: ClassScanner},
	{token: "wpscan", name: "WPScan", class: ClassScanner},
	{token: "dirbuster", name: "DirBuster", class: ClassScanner},
	{token: "gobuster", name: "gobuster", class: ClassScanner},
	{token: "feroxbuster", name: "feroxbuster", class: ClassScanner},
	{token: "zgrab", name: "zgrab", class: ClassScanner},
	{token: "nessus", name: "Nessus", class: ClassScanner},
	{token: "qualys", name: "Qualys", class: ClassScanner},
	{token: "acunetix", name: "Acunetix", class: ClassScanner},
	{token: "burp", name: "Burp Suite", class: ClassScanner},
	{token: "openvas", name: "OpenVAS", class: ClassScanner},
	{token: "metasploit", name: "Metasploit", class: ClassScanner},

	{token: "gptbot", name: "GPTBot", class: ClassAICrawler},
	{token: "oai-searchbot", name: "OAI-SearchBot", class: ClassAICrawler},
	{token: "chatgpt-user", name: "ChatGPT-User", class: ClassAICrawler},
	{token: "claudebot", name: "ClaudeBot", class: ClassAICrawler},
	{token: "claude-web", name: "Claude-Web", class: ClassAICrawler},
	{token: "anthropic-ai", name: "anthropic-ai", class: ClassAICrawler},
	{token: "perplexitybot", name: "PerplexityBot", class: ClassAICrawler},
	{token: "google-extended", name: "Google-Extended", class: ClassAICrawler},
	{token: "ccbot", name: "CCBot", class: ClassAICrawler},
	{token: "bytespider", name: "Bytespider", class: ClassAICrawler},
	{token: "amazonbot", name: "Amazonbot", class: ClassAICrawler},
	{token: "applebot-extended", name: "Applebot-Extended", class: ClassAICrawler},
	{token: "meta-externalagent", name: "Meta-ExternalAgent", class: ClassAICrawler},
	{token: "diffbot", name: "Diffbot", class: ClassAICrawler},
	{token: "cohere-ai", name: "cohere-ai", class: ClassAICrawler},

	{token: "mastodon", name: "Mastodon", class: ClassFediverse},
	{token: "pleroma", name: "Pleroma", class: ClassFediverse},
	{token: "misskey", name: "Misskey", class: ClassFediverse},
	{token: "akkoma", name: "Akkoma", class: ClassFediverse},
	{token: "friendica", name: "Friendica", class: ClassFediverse},
	{token: "lemmy", name: "Lemmy", class: ClassFediverse},
	{token: "peertube", name: "PeerTube", class: ClassFediverse},
	{token: "activitypub", name: "ActivityPub", class: ClassFediverse},

	{token: "googlebot-image", name: "Googlebot-Image", class: ClassCrawler},
	{token: "googlebot-news", name: "Googlebot-News", class: ClassCrawler},
	{token: "googlebot-video", name: "Googlebot-Video", class: ClassCrawler},
	{token: "mediapartners-google", name: "Mediapartners-Google", class: ClassCrawler},
	{token: "adsbot-google", name: "AdsBot-Google", class: ClassCrawler},
	{token: "googlebot", name: "Googlebot", class: ClassCrawler},
	{token: "bingbot", name: "bingbot", class: ClassCrawler},
	{token: "adidxbot", name: "adidxbot", class: ClassCrawler},
	{token: "slurp", name: "Yahoo! Slurp", class: ClassCrawler},
	{token: "duckduckbot", name: "DuckDuckBot", class: ClassCrawler},
	{token: "duckassistbot", name: "DuckAssistBot", class: ClassCrawler},
	{token: "baiduspider", name: "Baiduspider", class: ClassCrawler},
	{token: "yandexbot", name: "YandexBot", class: ClassCrawler},
	{token: "yandeximages", name: "YandexImages", class: ClassCrawler},
	{token: "sogou", name: "Sogou", class: ClassCrawler},
	{token: "exabot", name: "Exabot", class: ClassCrawler},
	{token: "facebookexternalhit", name: "facebookexternalhit", class: ClassCrawler},
	{token: "twitterbot", name: "Twitterbot", class: ClassCrawler},
	{token: "linkedinbot", name: "LinkedInBot", class: ClassCrawler},
	{token: "slackbot", name: "Slackbot", class: ClassCrawler},
	{token: "telegrambot", name: "TelegramBot", class: ClassCrawler},
	{token: "discordbot", name: "Discordbot", class: ClassCrawler},
	{token: "whatsapp", name: "WhatsApp", class: ClassCrawler},
	{token: "applebot", name: "Applebot", class: ClassCrawler},
	{token: "ahrefsbot", name: "AhrefsBot", class: ClassCrawler},
	{token: "semrushbot", name: "SemrushBot", class: ClassCrawler},
	{token: "mj12bot", name: "MJ12bot", class: ClassCrawler},
	{token: "dotbot", name: "DotBot", class: ClassCrawler},
	{token: "petalbot", name: "PetalBot", class: ClassCrawler},
	{token: "seznambot", name: "SeznamBot", class: ClassCrawler},
	{token: "archive.org_bot", name: "Internet Archive", class: ClassCrawler},
	{token: "uptimerobot", name: "UptimeRobot", class: ClassCrawler},
	{token: "pingdom", name: "Pingdom", class: ClassCrawler},
	{token: "censysinspect", name: "Censys", class: ClassCrawler},
	{token: "internet-measurement", name: "internet-measurement.com", class: ClassCrawler},
	{token: "paloaltonetworks", name: "Palo Alto Networks", class: ClassCrawler},
	{token: "expanse", name: "Expanse", class: ClassCrawler},
	{token: "shodan", name: "Shodan", class: ClassCrawler},

	{token: "feedly", name: "Feedly", class: ClassFeed},
	{token: "feedfetcher", name: "FeedFetcher", class: ClassFeed},
	{token: "newsblur", name: "NewsBlur", class: ClassFeed},
	{token: "tiny tiny rss", name: "Tiny Tiny RSS", class: ClassFeed},

	{token: "curl", name: "curl", class: ClassTool},
	{token: "wget", name: "Wget", class: ClassTool},
	{token: "python-requests", name: "python-requests", class: ClassTool},
	{token: "python-urllib", name: "urllib", class: ClassTool},
	{token: "aiohttp", name: "aiohttp", class: ClassTool},
	{token: "httpie", name: "HTTPie", class: ClassTool},
	{token: "go-http-client", name: "Go http.Client", class: ClassTool},
	{token: "java/", name: "Java", class: ClassTool},
	{token: "okhttp", name: "OkHttp", class: ClassTool},
	{token: "axios", name: "axios", class: ClassTool},
	{token: "node-fetch", name: "node-fetch", class: ClassTool},
	{token: "guzzlehttp", name: "Guzzle", class: ClassTool},
	{token: "libwww-perl", name: "libwww-perl", class: ClassTool},
	{token: "powershell", name: "PowerShell", class: ClassTool},
	{token: "winhttp", name: "WinHTTP", class: ClassTool},
	{token: "http.rb", name: "http.rb", class: ClassTool},
	{token: "restsharp", name: "RestSharp", class: ClassTool},
	{token: "postmanruntime", name: "Postman", class: ClassTool},
	{token: "insomnia", name: "Insomnia", class: ClassTool},
	{token: "zabbix", name: "Zabbix", class: ClassTool},
	{token: "nagios", name: "Nagios", class: ClassTool},
	{token: "ahc/", name: "AsyncHttpClient", class: ClassTool},

	// ── browsers, most specific first ──────────────────────────────────────
	{token: "edg/", name: "Edge", versionAfter: "Edg/", class: ClassBrowser},
	{token: "edga/", name: "Edge", versionAfter: "EdgA/", class: ClassBrowser},
	{token: "edgios/", name: "Edge", versionAfter: "EdgiOS/", class: ClassBrowser},
	{token: "edge/", name: "Edge (Legacy)", versionAfter: "Edge/", class: ClassBrowser},
	{token: "opr/", name: "Opera", versionAfter: "OPR/", class: ClassBrowser},
	{token: "opios/", name: "Opera", versionAfter: "OPiOS/", class: ClassBrowser},
	{token: "opera", name: "Opera", versionAfter: "Opera/", class: ClassBrowser},
	{token: "vivaldi", name: "Vivaldi", versionAfter: "Vivaldi/", class: ClassBrowser},
	{token: "brave", name: "Brave", versionAfter: "Brave/", class: ClassBrowser},
	{token: "yabrowser", name: "Yandex Browser", versionAfter: "YaBrowser/", class: ClassBrowser},
	{token: "samsungbrowser", name: "Samsung Internet",
		versionAfter: "SamsungBrowser/", class: ClassBrowser},
	{token: "ucbrowser", name: "UC Browser", versionAfter: "UCBrowser/", class: ClassBrowser},
	{token: "qqbrowser", name: "QQ Browser", versionAfter: "QQBrowser/", class: ClassBrowser},
	{token: "miuibrowser", name: "MIUI Browser", versionAfter: "MiuiBrowser/", class: ClassBrowser},
	{token: "huaweibrowser", name: "Huawei Browser",
		versionAfter: "HuaweiBrowser/", class: ClassBrowser},
	{token: "duckduckgo", name: "DuckDuckGo", versionAfter: "DuckDuckGo/", class: ClassBrowser},
	{token: "crios/", name: "Chrome", versionAfter: "CriOS/", class: ClassBrowser},
	{token: "fxios/", name: "Firefox", versionAfter: "FxiOS/", class: ClassBrowser},
	{token: "chromium", name: "Chromium", versionAfter: "Chromium/", class: ClassBrowser},
	{token: "chrome/", name: "Chrome", versionAfter: "Chrome/", class: ClassBrowser},
	{token: "firefox/", name: "Firefox", versionAfter: "Firefox/", class: ClassBrowser},
	{token: "seamonkey", name: "SeaMonkey", versionAfter: "SeaMonkey/", class: ClassBrowser},
	{token: "waterfox", name: "Waterfox", versionAfter: "Waterfox/", class: ClassBrowser},
	{token: "palemoon", name: "Pale Moon", versionAfter: "PaleMoon/", class: ClassBrowser},
	// Safari last among the engines: everything above also ships "Safari/".
	{token: "version/", name: "Safari", versionAfter: "Version/", class: ClassBrowser},
	{token: "safari/", name: "Safari", versionAfter: "Safari/", class: ClassBrowser},
	{token: "msie ", name: "Internet Explorer", versionAfter: "MSIE ", class: ClassBrowser},
	{token: "trident/", name: "Internet Explorer", versionAfter: "rv:", class: ClassBrowser},
	{token: "lynx", name: "Lynx", versionAfter: "Lynx/", class: ClassBrowser},
	{token: "w3m", name: "w3m", class: ClassBrowser},
	{token: "links", name: "Links", class: ClassBrowser},
}

// osRules also run most specific first: "Windows NT 10.0" has to be tested
// before "Windows", and "iPhone OS" before "Mac OS X" — iOS agents contain
// "like Mac OS X".
var osRules = []struct {
	token  string
	name   string
	family string
}{
	{"windows nt 10.0", "Windows 10/11", "Windows"},
	{"windows nt 6.3", "Windows 8.1", "Windows"},
	{"windows nt 6.2", "Windows 8", "Windows"},
	{"windows nt 6.1", "Windows 7", "Windows"},
	{"windows nt 6.0", "Windows Vista", "Windows"},
	{"windows nt 5.1", "Windows XP", "Windows"},
	{"windows phone", "Windows Phone", "Windows"},
	{"windows", "Windows", "Windows"},
	{"iphone os", "iOS", "iOS"},
	{"ipad; cpu os", "iPadOS", "iOS"},
	{"cpu os", "iOS", "iOS"},
	{"android", "Android", "Android"},
	{"cros ", "ChromeOS", "ChromeOS"},
	{"mac os x", "macOS", "macOS"},
	{"macintosh", "macOS", "macOS"},
	{"ubuntu", "Ubuntu", "Linux"},
	{"fedora", "Fedora", "Linux"},
	{"debian", "Debian", "Linux"},
	{"centos", "CentOS", "Linux"},
	{"arch linux", "Arch Linux", "Linux"},
	{"linux", "Linux", "Linux"},
	{"freebsd", "FreeBSD", "BSD"},
	{"openbsd", "OpenBSD", "BSD"},
	{"netbsd", "NetBSD", "BSD"},
	{"sunos", "SunOS", "Unix"},
	{"aix", "AIX", "Unix"},
}

// macVersionNames maps the Darwin version an agent reports to the marketing
// name, for the --real-os equivalent. Only the versions whose numbering is
// unambiguous are listed; a guess here would put the wrong product name in a
// report.
var macVersionNames = map[string]string{
	"10.13": "High Sierra", "10.14": "Mojave", "10.15": "Catalina",
	"11": "Big Sur", "12": "Monterey", "13": "Ventura",
	"14": "Sonoma", "15": "Sequoia", "26": "Tahoe",
}

// ClassifyAgent reads a User-Agent string.
//
// realOS adds the marketing name for a macOS version, which is what an operator
// recognises; without it the panel shows "macOS 14.6".
func ClassifyAgent(ua string, realOS bool) Agent {
	a := Agent{Class: ClassUnknown}
	if strings.TrimSpace(ua) == "" {
		a.Browser, a.BrowserFamily = "(no user agent)", "(no user agent)"
		a.OS, a.OSFamily = "(unknown)", "(unknown)"
		// An empty agent is NOT classified as automated. It is overwhelmingly
		// a tool or a scanner — but it is also what a privacy-hardened browser
		// and a broken proxy send, and dropping it under --ignore-crawlers
		// would remove real visitors.
		return a
	}
	low := strings.ToLower(ua)

	a.Mobile = strings.Contains(low, "mobile") || strings.Contains(low, "android") ||
		strings.Contains(low, "iphone") || strings.Contains(low, "ipad")

	for _, r := range browserRules {
		if !strings.Contains(low, r.token) {
			continue
		}
		a.Class = r.class
		a.BrowserFamily = r.name
		a.Browser = r.name
		if v := versionAfter(ua, r.versionAfter, r.token); v != "" {
			a.Browser = r.name + " " + v
		}
		break
	}
	if a.BrowserFamily == "" {
		// An agent nothing matched. Its first token is the most informative
		// thing available and is better than "unknown" — a line reading
		// "Mozilla/5.0" tells an operator something, and inventing a browser
		// name would not.
		a.BrowserFamily = firstToken(ua)
		a.Browser = a.BrowserFamily
	}

	a.OS, a.OSFamily = "(unknown)", "(unknown)"
	for _, r := range osRules {
		if !strings.Contains(low, r.token) {
			continue
		}
		a.OS, a.OSFamily = r.name, r.family
		if r.family == "macOS" {
			if v := darwinVersion(ua); v != "" {
				a.OS = "macOS " + v
				if realOS {
					if n, ok := macVersionNames[majorOf(v)]; ok {
						a.OS = "macOS " + n + " " + v
					}
				}
			}
		}
		if r.family == "iOS" {
			if v := iosVersion(ua); v != "" {
				a.OS = r.name + " " + v
			}
		}
		if r.family == "Android" {
			if v := versionAfter(ua, "Android ", "android"); v != "" {
				a.OS = "Android " + v
			}
		}
		break
	}
	// An automated client usually has no OS token at all, and "unknown" is the
	// honest answer rather than a blank row.
	if a.Class.IsAutomated() && a.OSFamily == "(unknown)" {
		a.OS, a.OSFamily = "(not a browser)", "(not a browser)"
	}
	return a
}

// versionAfter pulls the version that follows a token.
func versionAfter(ua, after, fallbackToken string) string {
	needle := after
	if needle == "" {
		needle = fallbackToken
	}
	i := indexFold(ua, needle)
	if i < 0 {
		return ""
	}
	rest := ua[i+len(needle):]
	// A version is digits, dots and nothing else; stopping at the first
	// non-version byte keeps "131.0.0.0 Safari/537.36" from becoming the
	// version.
	end := 0
	for end < len(rest) && (rest[end] == '.' || (rest[end] >= '0' && rest[end] <= '9')) {
		end++
	}
	v := strings.Trim(rest[:end], ".")
	if v == "" {
		return ""
	}
	// Only the major and minor are kept. A full "131.0.0.0" produces a panel
	// with one row per build, which is thousands of rows that say nothing.
	parts := strings.Split(v, ".")
	if len(parts) > 2 {
		parts = parts[:2]
	}
	// A trailing ".0" is noise on every Chromium build.
	if len(parts) == 2 && parts[1] == "0" {
		parts = parts[:1]
	}
	return strings.Join(parts, ".")
}

func indexFold(s, substr string) int {
	return strings.Index(strings.ToLower(s), strings.ToLower(substr))
}

func darwinVersion(ua string) string {
	i := indexFold(ua, "Mac OS X ")
	if i < 0 {
		return ""
	}
	rest := ua[i+len("Mac OS X "):]
	end := 0
	for end < len(rest) && (rest[end] == '.' || rest[end] == '_' ||
		(rest[end] >= '0' && rest[end] <= '9')) {
		end++
	}
	return strings.ReplaceAll(strings.Trim(rest[:end], "._"), "_", ".")
}

func iosVersion(ua string) string {
	for _, tok := range []string{"iPhone OS ", "CPU OS "} {
		i := indexFold(ua, tok)
		if i < 0 {
			continue
		}
		rest := ua[i+len(tok):]
		end := 0
		for end < len(rest) && (rest[end] == '_' || rest[end] == '.' ||
			(rest[end] >= '0' && rest[end] <= '9')) {
			end++
		}
		v := strings.ReplaceAll(strings.Trim(rest[:end], "._"), "_", ".")
		if v != "" {
			return v
		}
	}
	return ""
}

func majorOf(v string) string {
	parts := strings.Split(v, ".")
	if len(parts) == 0 {
		return v
	}
	if parts[0] == "10" && len(parts) > 1 {
		// Before Big Sur the major version was 10 and the minor identified the
		// release, so "10.15" is the key and "10" is meaningless.
		return "10." + parts[1]
	}
	return parts[0]
}

func firstToken(ua string) string {
	ua = strings.TrimSpace(ua)
	if i := strings.IndexAny(ua, " ("); i > 0 {
		ua = ua[:i]
	}
	if len(ua) > 40 {
		ua = ua[:40]
	}
	if ua == "" {
		return "(unknown)"
	}
	return ua
}
