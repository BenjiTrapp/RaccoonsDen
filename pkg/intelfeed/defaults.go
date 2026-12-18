package intelfeed

// The default feed set.
//
// CHOSEN HERE, NOT COPIED. Threat-Intel-Nom-Nom ships a curated list in its
// init_data.py; that repository has no license, so its list is not reproduced.
// These are canonical public sources picked for this file, and every one of them
// was fetched and parsed before being added — the count in each comment is what
// the source actually returned on first contact, not an expectation.
//
// WHAT IS NOT IN HERE, DELIBERATELY:
//   - No .onion sources. They need a Tor proxy this framework does not ship (see
//     the package comment); an operator who runs one points --socks at it and
//     adds the feed themselves.
//   - No paid/keyed intel APIs. Everything here is keyless, so the default set
//     cannot quietly spend somebody's quota.
//   - No vendor feed that requires an account, and nothing from a source whose
//     terms forbid automated reading.
//
// TWO CANDIDATES WERE DROPPED BY THE PROBE, which is the point of probing:
// cloud.google.com's threat-intelligence "RSS" path serves HTML (200, not a
// feed), and blog.google/threat-analysis-group/rss is a 404 that also returns
// HTML. Neither is in the list, because neither parses.
//
// EVERY ENABLED ONE EGRESSES FROM THE CONSOLE HOST on refresh — so the size of
// this list is itself an OPSEC decision: more sources means more requests from
// your address per refresh. That is the cost of the feature, it is stated in the
// UI as well as here, and switching a source off actually stops the request.

// DefaultFeeds returns the starting set. They are inserted ENABLED only on an
// explicitly empty corpus (see EnsureDefaults), so re-running never resurrects a
// feed the operator disabled on purpose.
func DefaultFeeds() []Feed {
	mk := func(name, url, category string, kind Kind, enabled bool) Feed {
		return Feed{
			ID:       ItemID("feed", url, name),
			Name:     name,
			URL:      url,
			Kind:     kind,
			Category: category,
			Enabled:  enabled,
		}
	}
	f := func(name, url, category string, kind Kind) Feed {
		return mk(name, url, category, kind, true)
	}
	// off() ships a source present but disabled: available to switch on, with no
	// egress until somebody decides to.
	off := func(name, url, category string, kind Kind) Feed {
		return mk(name, url, category, kind, false)
	}
	return []Feed{
		// ── authoritative advisories ──────────────────────────────────────
		f("CISA Cybersecurity Advisories", "https://www.cisa.gov/cybersecurity-advisories/all.xml",
			"advisory", KindAuto),
		f("CISA Known Exploited Vulnerabilities",
			"https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
			"advisory", KindJSON),
		f("NCSC-NL Advisories (EN)", "https://advisories.ncsc.nl/rss/advisories",
			"advisory", KindAuto),

		// ── vendor / research ─────────────────────────────────────────────
		f("Microsoft Security Blog", "https://www.microsoft.com/en-us/security/blog/feed/",
			"vendor", KindAuto),
		// The SUMMARY feed on purpose: Blogspot's default feed ships every post
		// in full and came back at 11 MB — over this package's 8 MiB body cap,
		// which is how the cap first proved it works.
		f("Google Project Zero", "https://googleprojectzero.blogspot.com/feeds/posts/summary?max-results=25",
			"research", KindAtom),
		f("Palo Alto Unit 42", "https://unit42.paloaltonetworks.com/feed/", "research", KindAuto),
		f("Rapid7 Blog", "https://blog.rapid7.com/rss/", "vendor", KindAuto),

		// ── operational / daily ───────────────────────────────────────────
		f("SANS Internet Storm Center", "https://isc.sans.edu/rssfeed.xml", "daily", KindAuto),
		f("BleepingComputer", "https://www.bleepingcomputer.com/feed/", "news", KindAuto),
		f("The Hacker News", "https://feeds.feedburner.com/TheHackersNews", "news", KindAuto),
		f("Krebs on Security", "https://krebsonsecurity.com/feed/", "news", KindAuto),

		// ── exploitation / offensive research ─────────────────────────────
		f("Exploit-DB (recent)", "https://www.exploit-db.com/rss.xml", "exploit", KindAuto),
		f("Zero Day Initiative — published advisories",
			"https://www.zerodayinitiative.com/rss/published/", "exploit", KindAuto),
		f("Full Disclosure (seclists)", "https://seclists.org/rss/fulldisclosure.rss",
			"disclosure", KindAuto),
		f("oss-security (seclists)", "https://seclists.org/rss/oss-sec.rss",
			"disclosure", KindAuto),

		// ── red-team / offensive tradecraft ───────────────────────────────
		// The category this framework is built for, so it is represented rather
		// than left to the operator to remember.
		f("SpecterOps", "https://specterops.io/feed/", "offensive", KindAuto),
		f("watchTowr Labs", "https://labs.watchtowr.com/rss/", "offensive", KindAuto),
		f("MDSec", "https://www.mdsec.co.uk/feed/", "offensive", KindAuto),
		f("TrustedSec", "https://trustedsec.com/feed", "offensive", KindAuto),

		// ── VX-Underground, via GitHub ────────────────────────────────────
		// Their own site answers 403 to every feed path (Cloudflare), so there is
		// no RSS to read there. Their repositories do expose Atom, which follows
		// the same material without scraping a protected site: new papers and new
		// source-code drops arrive as commits.
		f("VX-Underground — papers",
			"https://github.com/vxunderground/VXUG-Papers/commits/main.atom",
			"malware", KindAtom),
		f("VX-Underground — malware source code",
			"https://github.com/vxunderground/MalwareSourceCode/commits/main.atom",
			"malware", KindAtom),

		// ── incident / malware research ───────────────────────────────────
		f("Cisco Talos", "https://blog.talosintelligence.com/rss/", "research", KindAuto),
		f("Securelist (Kaspersky)", "https://securelist.com/feed/", "research", KindAuto),
		f("Volexity", "https://www.volexity.com/feed/", "research", KindAuto),
		f("The DFIR Report", "https://thedfirreport.com/feed/", "research", KindAuto),

		// ── more national CERTs ───────────────────────────────────────────
		f("CERT-FR (ANSSI)", "https://www.cert.ssi.gouv.fr/feed/", "advisory", KindAuto),
		f("NCSC-UK", "https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml",
			"advisory", KindAuto),
		// RSS 1.0 (RDF) — kept partly BECAUSE it is that format: probing it is
		// what revealed the parser could not read RDF at all.
		f("JPCERT/CC", "https://www.jpcert.or.jp/rss/jpcert.rdf", "advisory", KindAuto),

		// ── OFF by default ────────────────────────────────────────────────
		// A leak-site victim tracker. Public data, and useful intel — but it is a
		// list of named victims arriving a hundred at a time, which is both a lot
		// of noise and material an operator should choose to pull deliberately
		// rather than find already in their corpus. Available, switched off.
		off("ransomware.live — recent victims",
			"https://api.ransomware.live/v2/recentvictims", "ransomware", KindJSON),
	}
}

// DefaultKeywords is a deliberately SMALL starting watch list.
//
// A long default list is the fastest way to make an alert view worthless: forty
// generic terms produce hundreds of matches a day, the operator stops reading
// them, and the one that mattered scrolls past. These four are examples of the
// SHAPE a useful term has — a product you run, a technique you care about — and
// the UI says so rather than pretending the defaults are a monitoring strategy.
func DefaultKeywords() []Keyword {
	k := func(term string, c Criticality, note string) Keyword {
		return Keyword{
			ID:        ItemID("kw", "", term),
			Term:      term,
			Crit:      c,
			WholeWord: true,
			Enabled:   true,
			Note:      note,
		}
	}
	return []Keyword{
		k("actively exploited", CritCritical,
			"the phrase advisories use for in-the-wild exploitation — the one alert worth waking up for"),
		k("ransomware", CritHigh, "example: a campaign class to track"),
		k("Citrix", CritHigh, "example: replace with a product YOUR scope actually runs"),
		k("unauthenticated RCE", CritCritical, "example: an impact class, not a vendor"),
	}
}
