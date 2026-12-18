package main

// OSINT4ALL — a curated OSINT resource hub served into the Recon card.
//
// This is a controller-only, fully OFFLINE catalog: the handler ships a static,
// categorised list of public OSINT resources; the operator's browser is what
// opens any link. Nothing here phones home — unlike /api/recon/scan|hunt, this
// endpoint makes no outbound request of its own.
//
// Provenance (honesty contract): the catalog is ADAPTED from the public
// "OSINT4ALL" start.me board (start.me/p/L1rEYQ/osint4all) — a curated
// re-selection of its canonical, stable entries, NOT a byte-for-byte mirror.
// The live board is client-side rendered behind Cloudflare and cannot be
// scraped, so this is a hand-maintained adaptation. To track the board exactly,
// export it (start.me ▸ page ▸ Export) and replace osint4allCatalog below — the
// wire shape and the UI need no change. We deliberately keep only resources we
// can vouch are live and attribution-neutral; obscure/rotating links are left
// out rather than guessed.

import "net/http"

// o4aLink is one bookmark. Note is an optional one-line "what/why".
type o4aLink struct {
	Title string `json:"title"`
	URL   string `json:"url"`
	Note  string `json:"note,omitempty"`
}

// o4aCategory groups links under a heading, mirroring the board's columns.
type o4aCategory struct {
	Name  string    `json:"name"`
	Note  string    `json:"note,omitempty"`
	Links []o4aLink `json:"links"`
}

// osint4allCatalog is the curated adaptation. Keep entries canonical + stable;
// prefer the tool's own landing/search page over a deep link that rots.
var osint4allCatalog = []o4aCategory{
	{
		Name: "Frameworks & Portals",
		Note: "Jump-off boards and tool directories.",
		Links: []o4aLink{
			{"OSINT Framework", "https://osintframework.com/", "The classic tree of OSINT resources by goal."},
			{"Bellingcat Toolkit", "https://bellingcat.gitbook.io/toolkit/", "Investigator-maintained, categorised toolkit."},
			{"IntelTechniques Tools", "https://inteltechniques.com/tools/", "Michael Bazzell's search tool set."},
			{"Awesome OSINT", "https://github.com/jivoi/awesome-osint", "Community-curated GitHub list."},
			{"Start.me — OSINT4ALL", "https://start.me/p/L1rEYQ/osint4all", "The source board this hub adapts."},
			{"OSINT Dojo", "https://www.osintdojo.com/", "Learning paths + a resource diagram."},
		},
	},
	{
		Name: "Search Engines",
		Note: "General + privacy + regional search.",
		Links: []o4aLink{
			{"Google Advanced Search", "https://www.google.com/advanced_search", "Operator-driven dorking surface."},
			{"Bing", "https://www.bing.com/", "Different index; good for images + ip: operator."},
			{"DuckDuckGo", "https://duckduckgo.com/", "No-personalisation results, bang syntax."},
			{"Yandex", "https://yandex.com/search/", "Strong non-Latin + reverse-image coverage."},
			{"Brave Search", "https://search.brave.com/", "Independent index."},
			{"Mojeek", "https://www.mojeek.com/", "Independent crawler, no tracking."},
			{"Million Short", "https://millionshort.com/", "Drop the top-N popular sites to surface the long tail."},
		},
	},
	{
		Name: "Social Media",
		Note: "Account + post discovery across platforms.",
		Links: []o4aLink{
			{"X / Twitter Advanced Search", "https://twitter.com/search-advanced", "Field-scoped post search."},
			{"Social Searcher", "https://www.social-searcher.com/", "Cross-network mention search."},
			{"Instagram", "https://www.instagram.com/", "Profile + hashtag/location browsing."},
			{"Facebook", "https://www.facebook.com/", "People/pages; pair with URL-id tricks."},
			{"TikTok", "https://www.tiktok.com/", "Profile + sound/hashtag pivot."},
			{"Reddit Search", "https://www.reddit.com/search/", "author:/subreddit: scoping."},
			{"Telegram Search (tgstat)", "https://tgstat.com/", "Public channel/stat search."},
		},
	},
	{
		Name: "Username",
		Note: "One handle across many sites.",
		Links: []o4aLink{
			{"WhatsMyName", "https://whatsmyname.app/", "Web front-end for the WMN enumeration list."},
			{"Sherlock (GitHub)", "https://github.com/sherlock-project/sherlock", "CLI handle hunter."},
			{"Maigret (GitHub)", "https://github.com/soxoj/maigret", "Sherlock successor, richer parsing."},
			{"NameMC", "https://namemc.com/", "Minecraft handle + skin history."},
			{"Instant Username Search", "https://instantusername.com/", "Fast live availability check."},
		},
	},
	{
		Name: "Email & Breaches",
		Note: "Validate, enrich, and breach-check addresses.",
		Links: []o4aLink{
			{"Have I Been Pwned", "https://haveibeenpwned.com/", "Breach + paste exposure for an address."},
			{"Hunter.io", "https://hunter.io/", "Company email patterns + finder."},
			{"EmailRep", "https://emailrep.io/", "Reputation + profile signals for an address."},
			{"Epieos", "https://epieos.com/", "Email/phone → linked Google + account footprint."},
			{"DeHashed", "https://dehashed.com/", "Breach-corpus search (keyed)."},
			{"IntelX", "https://intelx.io/", "Leak/paste/darkweb selector search."},
		},
	},
	{
		Name: "People Search",
		Note: "Identity, records, and relationships.",
		Links: []o4aLink{
			{"Pipl-style — That'sThem", "https://thatsthem.com/", "Free US people/record lookup."},
			{"FastPeopleSearch", "https://www.fastpeoplesearch.com/", "US name/phone/address graph."},
			{"TruePeopleSearch", "https://www.truepeoplesearch.com/", "US people records."},
			{"WebMii", "https://webmii.com/", "Name → web presence aggregation."},
			{"Genealogy — FamilySearch", "https://www.familysearch.org/", "Free genealogical records."},
		},
	},
	{
		Name: "Phone Numbers",
		Note: "Carrier, type, and footprint.",
		Links: []o4aLink{
			{"NumVerify", "https://numverify.com/", "Validation + carrier/line-type (keyed API)."},
			{"PhoneInfoga (GitHub)", "https://github.com/sundowndev/phoneinfoga", "Footprint + format intelligence."},
			{"Truecaller", "https://www.truecaller.com/", "Caller-ID lookup."},
			{"Free Carrier Lookup", "https://freecarrierlookup.com/", "Carrier + SMS gateway."},
		},
	},
	{
		Name: "Domain / IP / DNS",
		Note: "Infrastructure footprinting.",
		Links: []o4aLink{
			{"Shodan", "https://www.shodan.io/", "Internet-exposed service search."},
			{"Censys Search", "https://search.censys.io/", "Hosts + certs + services."},
			{"ViewDNS.info", "https://viewdns.info/", "A toolbox of DNS/whois/reverse lookups."},
			{"SecurityTrails", "https://securitytrails.com/", "Historical DNS + subdomains."},
			{"DNSdumpster", "https://dnsdumpster.com/", "Passive DNS + map."},
			{"MXToolbox", "https://mxtoolbox.com/", "MX/SPF/blacklist diagnostics."},
			{"BGP.HE.net", "https://bgp.he.net/", "ASN/prefix routing view."},
			{"IPinfo", "https://ipinfo.io/", "IP → geo/ASN/company."},
		},
	},
	{
		Name: "Certificates & Subdomains",
		Note: "CT logs and attack-surface mapping.",
		Links: []o4aLink{
			{"crt.sh", "https://crt.sh/", "Certificate-transparency log search."},
			{"Censys Certs", "https://search.censys.io/certificates", "Cert search + pivots."},
			{"CertSpotter", "https://sslmate.com/certspotter/", "CT monitoring."},
			{"Subdomain Finder (crt.sh)", "https://crt.sh/?q=%25.example.com", "Wildcard CT query template."},
		},
	},
	{
		Name: "Companies & Business",
		Note: "Registries, filings, and ownership.",
		Links: []o4aLink{
			{"OpenCorporates", "https://opencorporates.com/", "World's largest open company database."},
			{"EU — e-Justice / BRIS", "https://e-justice.europa.eu/content_find_a_company-489-en.do", "EU business registers portal."},
			{"Germany — Unternehmensregister", "https://www.unternehmensregister.de/", "German company filings."},
			{"SEC EDGAR", "https://www.sec.gov/cgi-bin/browse-edgar", "US public-company filings."},
			{"Companies House (UK)", "https://find-and-update.company-information.service.gov.uk/", "UK registry."},
			{"Aleph (OCCRP)", "https://aleph.occrp.org/", "Investigative data + leaks search."},
		},
	},
	{
		Name: "Images & Reverse Image",
		Note: "Find source, copies, and context.",
		Links: []o4aLink{
			{"Google Lens / Images", "https://images.google.com/", "Reverse image + object search."},
			{"Yandex Images", "https://yandex.com/images/", "Best-in-class for faces/places."},
			{"TinEye", "https://tineye.com/", "Oldest reverse-image, finds earliest copy."},
			{"Bing Visual Search", "https://www.bing.com/visualsearch", "Alternate index."},
			{"PimEyes", "https://pimeyes.com/", "Face-based image search (sensitive)."},
			{"Forensically", "https://29a.ch/photo-forensics/", "Error-level + metadata image forensics."},
		},
	},
	{
		Name: "Geolocation & Maps",
		Note: "Place, verify, and chronolocate.",
		Links: []o4aLink{
			{"Google Maps", "https://www.google.com/maps", "Street View + satellite + places."},
			{"Google Earth (web)", "https://earth.google.com/web/", "Historical imagery + measure."},
			{"Bing Maps (Bird's eye)", "https://www.bing.com/maps", "Oblique angles Google lacks."},
			{"OpenStreetMap", "https://www.openstreetmap.org/", "Editable map + raw tag data."},
			{"SunCalc", "https://www.suncalc.org/", "Shadow/sun position for time-of-day."},
			{"Wikimapia", "https://wikimapia.org/", "Crowd-labelled places."},
			{"Overpass Turbo", "https://overpass-turbo.eu/", "Query OSM features (benches, cameras…)."},
		},
	},
	{
		Name: "Archives & Cache",
		Note: "Recover deleted or changed pages.",
		Links: []o4aLink{
			{"Wayback Machine", "https://web.archive.org/", "Historical page snapshots."},
			{"archive.today", "https://archive.ph/", "On-demand frozen snapshots."},
			{"Google Cache (via search)", "https://www.google.com/search?q=cache:example.com", "Cache operator template."},
			{"CachedView", "https://cachedview.nl/", "Multi-source cache lookup."},
		},
	},
	{
		Name: "Dark Web & Paste",
		Note: "Leak sites, paste sinks, onion search.",
		Links: []o4aLink{
			{"Ahmia", "https://ahmia.fi/", "Clearnet search of .onion services."},
			{"Pastebin Dump Search (psbdmp)", "https://psbdmp.ws/", "Search dumped/expired Pastebin content."},
			{"Pastebin Search (Google)", "https://www.google.com/search?q=site:pastebin.com", "Dork template for pastes."},
			{"Dark.fail", "https://dark.fail/", "Verified onion directory."},
		},
	},
	{
		Name: "Threat Intel & Malware",
		Note: "IOC lookup and sample intel.",
		Links: []o4aLink{
			{"VirusTotal", "https://www.virustotal.com/", "File/URL/domain/IP reputation + pivots."},
			{"URLScan.io", "https://urlscan.io/", "Sandboxed URL render + resources."},
			{"AbuseIPDB", "https://www.abuseipdb.com/", "IP abuse reports."},
			{"ThreatFox (abuse.ch)", "https://threatfox.abuse.ch/", "IOC feed + search."},
			{"MalwareBazaar (abuse.ch)", "https://bazaar.abuse.ch/", "Malware sample search."},
			{"GreyNoise", "https://viz.greynoise.io/", "Is this IP mass-scanning noise?"},
			{"AlienVault OTX", "https://otx.alienvault.com/", "Community threat pulses."},
		},
	},
	{
		Name: "Code & Repos",
		Note: "Leaked secrets and dev footprint.",
		Links: []o4aLink{
			{"GitHub Code Search", "https://github.com/search", "Scoped code/repo/user search."},
			{"grep.app", "https://grep.app/", "Fast regex across public repos."},
			{"GitLab Search", "https://gitlab.com/search", "Second major host."},
			{"SearchCode", "https://searchcode.com/", "Cross-forge code search."},
			{"Sourcegraph", "https://sourcegraph.com/search", "Structural code search."},
		},
	},
	{
		Name: "Documents & Metadata",
		Note: "Find files; strip the hidden fields.",
		Links: []o4aLink{
			{"Google filetype dork", "https://www.google.com/search?q=site:example.com+filetype:pdf", "Exposed-document template."},
			{"Metadata2Go", "https://www.metadata2go.com/", "Online EXIF/metadata viewer."},
			{"Jimpl (image EXIF)", "https://jimpl.com/", "Image metadata + map."},
			{"DocumentCloud", "https://www.documentcloud.org/", "Public document corpus search."},
		},
	},
	{
		Name: "Learning",
		Note: "Sharpen tradecraft.",
		Links: []o4aLink{
			{"OSINT Curious", "https://osintcurio.us/", "Tips, 10-min tradecraft videos."},
			{"Bellingcat Guides", "https://www.bellingcat.com/category/resources/", "How-to case walkthroughs."},
			{"SANS OSINT Resources", "https://www.sans.org/posters/", "Reference posters/cheat sheets."},
			{"TraceLabs", "https://www.tracelabs.org/", "Missing-persons OSINT CTFs."},
		},
	},
}

// handleReconOSINT4All serves the curated catalog. GET only; no store gate (it
// is static reference data, like the Attack-Flow preset list). It makes no
// outbound request — purely a payload the browser renders.
func handleReconOSINT4All(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "GET")
		return
	}
	n := 0
	for _, c := range osint4allCatalog {
		n += len(c.Links)
	}
	writeJSON(w, map[string]interface{}{
		"categories": osint4allCatalog,
		"meta": map[string]interface{}{
			"name":        "OSINT4ALL",
			"source":      "https://start.me/p/L1rEYQ/osint4all",
			"adapted":     true,
			"offline":     true,
			"categoryCnt": len(osint4allCatalog),
			"linkCnt":     n,
			"note":        "Curated adaptation of the public OSINT4ALL board — canonical, stable entries only, not a 1:1 mirror. Links open from your browser (your attribution).",
		},
	})
}
