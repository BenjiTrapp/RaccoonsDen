# Web Traffic Analysis

Read a web server's access log and get back what a traffic analyser gives you — visitors, requested files, 404s, hosts, browsers, referrers, status codes, twenty panels in all — plus one thing no traffic analyser does: point it at **your own redirector's** log and ask whether the thing that fetched the beacon URI was actually the implant.

Three packages, split the way everything else in this tree is:

| | runs | does |
|---|---|---|
| `pkg/weblogfind` | **on the implant** | reads the server's configuration, finds where the logs are, samples a few lines |
| `pkg/weblog` | **in the operator console** | the format language, 20 formats, 20 panels, the redirector sentry |
| `controller/weblogapi.go` + Log Explorer | **console** | `/api/weblog/{formats,analyze,sentry,demo}` and two views on the card |

**Why the split.** The format table, the user-agent signature list and the sentry's reasoning are the large half, and the implant pays for every byte it carries. More importantly, none of it belongs on a target: a detection string on an implant is a detection string a defender can find. The host-side footprint is file opens — no writes, no network, no processes spawned.

---

## Two jobs, two logs

This is the part worth getting straight before using it, because they are different questions:

**A target's log.** The cheapest inventory of that application there is. Which admin endpoints exist, which answered 200, who authenticated (`%e` — a list of accounts with working credentials), what moved through query strings. `pkg/logmark` already finds secrets in log *text*; this finds the **structure** around them.

**Your redirector's log.** Who is poking at the C2. A sandbox replaying a captured request, a scanner that found the domain, an uptime monitor somebody pointed at the URL, an analyst who pulled the implant's configuration apart. That is `sentry.go`, and the panels do not answer it.

---

## Finding the logs (on the target)

```
weblogs                    read the server configurations, then the known paths
weblogs <path> …           read these configuration files instead
weblogs --no-sample        stat only; read no file content at all
weblogs --lines N          sample N lines from each end (default 3)
weblogs json               machine-readable, for the console
```

**Configuration first, path list second** — and that order is the whole design. A known-path list is a guess: it misses the vhost whose log the administrator put on another volume, it misses the container whose httpd writes to `/usr/local/apache2/logs`, and on Windows it is **wrong by default**, because IIS's log directory is a configuration setting, set per site as well as globally, and on any carefully built server it has been moved off the system volume.

So the server's own configuration is read: Apache's `CustomLog`/`TransferLog`, nginx's `access_log`, Caddy's `output file`, with `LogFormat`/`log_format` nicknames resolved to the actual format string and one level of `Include` followed — without which nothing is found on any Debian box, where the vhosts are all in `sites-enabled`. Every candidate records **which** of the two found it, because "the server was told to write here" and "a file exists where I looked" are different levels of confidence.

### Verified against real servers

The discovery binary was run **inside** the Apache 2.4 and nginx 1.27 containers this module's corpus was captured from:

```
wl-apache   14 configurations read → all 5 configured logs, each with its
            format string resolved from its LogFormat nickname
wl-nginx     2 configurations read → all 5 configured logs, with all five
            log_format bodies reconstructed byte for byte
```

### What it reports instead of a path

Four configurations have no filename, and each tells the operator something the absence of a file does not:

| directive | what the report says |
|---|---|
| `CustomLog "\|/usr/bin/rotatelogs …"` | logs are **piped to a program**; the directive's own directory argument is surfaced |
| `access_log /var/log/nginx/$host.log` | the path contains a **variable** — one file per vhost; the containing directory is given |
| `access_log syslog:server=…` | logs go somewhere that is not a file |
| `access_log off` | **logging is off for this block** — on a target that means the traffic left no trace; on a redirector it is the most important line in the file |

### Per platform

**Linux.** Both distribution families, because they disagree on everything: Debian/Ubuntu use `/etc/apache2/apache2.conf` writing `access.log`, RHEL/Fedora use `/etc/httpd/conf/httpd.conf` writing `access_log`. Plus the official container images, Bitnami, Tomcat, LiteSpeed, GitLab's bundled nginx.

**macOS.** **Both Homebrew prefixes** — that is the one thing a macOS path list gets wrong. `/usr/local` is Intel, `/opt/homebrew` is Apple silicon, and a list with only the first finds nothing on any current Mac. The system Apache is covered too: present on every install, disabled by default, writing `access_log` with an **underscore** rather than Debian's `access.log` — and a populated one means somebody turned a web server on by hand.

**Windows.** `applicationHost.config` is read as XML and the directories it names are searched — `siteDefaults` plus each site's override, with `%VAR%` expanded (`os.ExpandEnv` only understands `$VAR`). Also:

- **HTTP.sys** (`%windir%\System32\LogFiles\HTTPERR`) — requests the kernel rejected before any site saw them. On a host whose application logs nothing useful, sometimes the only record that a connection happened.
- **Exchange** (`…\V15\Logging\HttpProxy`) — on a mail server, the most informative access log on the box by a wide margin.
- Apache/nginx/XAMPP/WAMP/Laragon as people actually install them: by unzipping.

### Nothing is read beyond a sample

The first and last few lines of each file — **both** ends, because a W3C file declares its columns at the top but may change them mid-file. The log itself is never shipped: a multi-gigabyte access log is not something to cat on a monitored host, and the console only needs a sample to identify the format. `--no-sample` turns even that off and the report says what it costs. Rotated siblings are listed alongside, because the history is usually worth more than the current file.

Streaming a chosen log is the existing, verified path: `logtap start file --path <p>`.

---

## The formats

The specifier language is goaccess's, documented in its manual page. Every predefined format is derived from the **server vendor's own documentation** — Apache's `LogFormat`, nginx's `log_format`, the W3C Extended Log File Format specification, AWS's published field lists — and not from reading another analyser's source.

### What is proven and what is not

That difference is in the API, the selector and the report, because it decides how much weight a panel deserves.

**Verified** — run against real output captured from the server that produces it, field by field:

`COMBINED` `COMBINED_USER` `COMMON` `VCOMBINED` `VCOMBINED_PORT` `VCOMMON` `VCOMMON_PORT` `APACHE_TIMED` `NGINX_RICH` `NGINX_TLS` `NGINX_XFF` `CADDY` `SQUID`

**Documentation only** — never run against a real log from that service, because producing one needs an account and a bill:

`CLOUDFRONT` `AWSELB` `AWSALB` `AWSS3` `CLOUDSTORAGE` `TRAEFIKCLF`

A format in the second group can produce panels shifted by one column that look entirely plausible. The selector renders it as `AWSALB  ⚠ unverified`.

### The corpus

473 lines captured from Apache 2.4, nginx 1.27, Caddy 2 and Squid 6 in containers, driven by: browsers on four platforms, search and AI crawlers, a Fediverse fetcher, Nikto and sqlmap against ten scanner paths, an authenticated request, POST/PUT/DELETE, HTTP/1.0, an X-Forwarded-For chain in v4 and v6, and TLS 1.2 and 1.3 with a real post-quantum key-exchange group. All eleven formats are detected as themselves and all 473 lines parse.

### W3C/IIS is not a format string

goaccess uses a fixed one. A W3C file **declares its own columns** in a `#Fields:` directive, the administrator picks them, and IIS writes a **fresh directive mid-file** after a configuration change — so a fixed column order is wrong twice over. The reader follows the directive, rebuilds the available panel set from it, and refuses a data line that precedes any directive rather than guessing IIS's defaults.

It also undoes the two substitutions IIS applies to text fields. Without turning `+` back into a space, **no user agent in an IIS log matches any browser signature at all**.

### Five findings the corpus forced

Every one of them was a fault in this code, found by running it against real output:

1. **Apache's `%D` is microseconds; nginx's `$request_time` is seconds.** Same column, same position, indistinguishable in the file. Detection read 733 µs as 733 seconds and reported twelve minutes. There is no way to tell from the format — only from the values — so the unit is inferred from their shape (whole → µs, fractional → s), the sibling preset is swapped in, and **the inference is declared**.

2. **Detection sampled the first 40 lines.** The two lines carrying a real forwarded-for chain were lines 60 and 61, so the column that distinguished two formats was never seen. The sample now spans the whole input.

3. **`COMMON` parses a `COMBINED` line perfectly** and drops the referrer and the user agent. "The first format that parses" therefore costs four panels silently. Candidates are ranked by how many **fields** they filled.

4. **A format with an empty client column beat the correct one**, producing a host panel with no hosts. A column that is literally `-` on most lines is not the client, and such a candidate is now rejected *with that reason reported*.

5. **An X-Forwarded-For list cannot be ended by the next literal** when its delimiter is `", "`: the field contains the character that would end it. It is consumed as a grammar instead.

Three smaller ones: a literal space matches a **run** of spaces (Squid column-aligns) but a literal tab matches exactly **one** (two tabs mean an empty field, and collapsing them shifts every later column while still parsing); a trailing specifier runs to end of line, or nginx's post-quantum group gets truncated; and the protocol is the **last** field of a request line, not the third, because `GET /a b HTTP/1.1` is ordinary scanner traffic.

### Date patterns that are refused rather than approximated

Go's layout language cannot express a day-of-year, an ISO week or a locale-dependent date, and an approximation there is wrong by days or months. Those patterns are **refused by name**. A literal digit in a date pattern is refused for the same reason: Go has no escape for one, and `1` means January. One extension beyond strftime, `%.`, maps optional fractional seconds — without which no cloud service's ISO-8601 timestamp can be described at all.

---

## The panels

Twenty: visitors per date, requested files, static requests, 404s, hosts with their agents nested, operating systems, browsers, time distribution, virtual hosts, referrer URLs, referring sites, keyphrases, UTM campaigns, geo, ASN, status codes, remote user, cache status, MIME types, encryption settings. Each row carries hits, unique visitors, both percentages, bandwidth, and average/cumulative/maximum time served plus the methods and protocols seen.

### An impossible panel explains itself

This is the rule the whole thing is built around. A Common Log Format log carries no user agent, so an **empty browser panel asserts that nobody used a browser** — a false statement about the server, and the default behaviour of a report generator. Every panel reports whether it can exist and, when it cannot, what is missing:

> ⚠ **Virtual hosts** — *unavailable*
> the NGINX_RICH format carries no %v field, so there is nothing to group on. This panel is UNAVAILABLE, not empty: an empty one would read as a statement about the server.

**And the contract caught its own author.** The UTM panel was gated on `%q`, and the first real run reported it unavailable on a log whose campaign parameters were visible in the requested-files panel one screen above — the query string arrives through `%r` as well, since a request line carries it. The gate is now a *set* of specifiers.

### Decisions that are not display options

Each is stated in the report's own notes:

- a **4xx does not count toward unique visitors** by default, or a scanner walking a thousand 404s reads as a thousand visits — and the visitor count is the number people quote
- the **time-served average is over the hits that carried a time**, not over all hits
- an **unrecognised user agent is not automated**. An unknown agent is also what a privacy-hardened browser and a broken proxy send; treating it as a crawler removes real visitors
- automated clients are classified in **five kinds** — search crawler, AI crawler, Fediverse fetcher, tool, security scanner — because collapsing them hides the one worth seeing. On an engagement the scanner rows are the interesting ones
- the date and hour panels sort **chronologically**. Sorted by hits they are not a time series, which is the only thing they are for
- a line that does not parse is **counted and sampled, never dropped**, and above ten percent the report says the format is probably wrong
- a client field that is not an address means the **wrong column was read**, so it is invalid rather than a host row

### The user-agent classifier runs most-specific first

That ordering *is* the algorithm. Every mainstream browser claims to be Chrome and Safari as well:

```
Edge      …Chrome/130… Safari/537.36 Edg/130…
Chrome    …Chrome/131… Safari/537.36
Safari    …Safari/604.1   (and no Chrome token)
```

A Chrome-first classifier reports every Edge user as Chrome, which is what the string is designed to make it do. Verified against the thirteen distinct agents in the corpus: Edge is not Chrome, GPTBot is not Safari despite carrying `AppleWebKit`, and an iPhone is not macOS despite "like Mac OS X".

### Geolocation and ASN

**Unavailable, with the licence situation stated.** A MaxMind-format database is licensed, is tens of megabytes, and belongs to whoever obtained it — the same reason no Microsoft binary is in this repository. Nothing is downloaded and nothing is bundled. `OpenGeo()` refuses with that reason rather than returning a stub that silently answers "unknown" for every address.

---

## The C2 sentry

A beacon is a very specific HTTP client: one user agent, one endpoint list, a bounded inter-poll fence, and **never a Referer** because nothing links to it. Anything on those URIs that does not match that shape is something else.

| check | why it is not a beacon |
|---|---|
| `referer-on-callback` | a beacon has no referrer. One means a person followed a link or a preview service fetched it |
| `agent-mismatch` | the implant sends exactly one agent |
| `automated-on-callback` | a crawler there means it is linked from somewhere; a scanner there means the host is being probed |
| `unexpected-method` | a HEAD or OPTIONS on the callback is a probe |
| `enumeration` | many paths, mostly 404 — a sweep. **Needs no profile** |
| `burst-on-callback` | requests with no gap: a replay, not something that sleeps between polls |
| `metronomic-polling` | a flat interval. The implant *cannot* produce one — its delay is drawn in a fence, smeared by a jitter percentage, then shaped by a log-normal model |
| `same-agent-many-addresses` | the classic replay shape — and also one roaming implant, which is why it is medium and says what would tell them apart |

### The test that matters most is the negative one

Verified against a captured redirector log: 60 lines of real nginx output from six clients driven simultaneously — the beacon itself (30 jittered polls), a person given the URL in a chat (browser agent plus a Teams Referer), a sandbox replaying the captured request (the **beacon's** agent, a different address, four requests in one second), an uptime monitor at exactly 1.0 s, a scanner (twelve wordlist paths then the callback then a HEAD), and Googlebot.

**The beacon's own 30 polls produce zero findings.** A sentry that flags the implant it was configured for is worse than no sentry: it trains the operator to ignore it, and then the replay goes unread too. All five planted intruders are named, each by the right check.

The capture also corrected a threshold: the metronomic check originally required a mean interval above one second, which excluded the monitor polling at exactly 1.0 s — the clearest case in the file, standard deviation 0.00. It now compares the **coefficient of variation**, so a timer is a timer whether it fires every second or every five minutes.

### What it cannot do

The gaps are what make the rest trustworthy.

- **No JA3/JA4.** The strongest available signal for this, and an access log does not carry it — it has to come from the TLS terminator. The negotiated protocol and cipher are used as a weaker proxy when logged.
- **No check-in correlation.** The decisive evidence is "a request arrived and no implant reported in", which needs the mesh's own records. This package deliberately does not reach for them.
- **No sandbox attribution** without an ASN database, which is licensed and not bundled.
- **Arbitrary cover headers cannot be checked** unless the redirector logs them. The report lists each header it could not see.
- **An access log timestamps to the second**, so a sub-second fence is declared unmeasurable rather than measured badly.

Every finding carries its reasoning and a way to confirm it. A report with no findings says **"NO FINDINGS IS NOT THE SAME AS ALL CLEAR"** and lists the checks that could not run.

---

## In the console

Log Explorer → **Traffic** and **C2 Sentry**. Two views on the same card, because they are three questions about one object.

![Traffic Bender — Burp/Hetty-style tabbed MITM workbench](../img/traffic-bender.png)

The log text comes from a paste, from the bundled capture, or from the raw lines the Events view already streamed over `logtap` (**Use streamed rows**). Nothing is sent to a target.

The same card's **Events** tab, the one `logtap` streams into directly — this is the host-telemetry side (credentials/hashes/IOCs/threat-intel) rather than the web-log side above:

![Log Explorer — host-telemetry marking for credentials, hashes, IOCs and threat-intel](../img/log-explorer.png)

Both captures ship embedded, so the views can be read without a target — the same reasoning as the Kubernetes card: a surface that needs a compromised web server to open is a surface nobody learns before they need it.

---

## Paired detection

| rule | catches |
|---|---|
| `detection/sigma/weblog_config_and_access_log_harvest_linux.yml` | a non-server process reading the web server's configuration, then its access logs |
| `detection/sigma/iis_applicationhost_config_read_windows.yml` | a non-IIS process reading `applicationHost.config` — the file that says where the logs are, and whether logging is on |

Both are **file-access** rules, because that is the entire host-side footprint: no command line to alert on, nothing spawned. The Windows rule needs Sysmon's FileAccess events (id 31) or a 4663 SACL; Sysmon's classic configuration does not cover reads and the rule is inert without one. Both say so, and the Windows rule states its own deliberate coverage gap: PowerShell is excluded because the IIS administration module reads that file routinely, so an implant executing through PowerShell will not be caught by *that* rule.

---

## Rest-gaps

- **Geolocation and ASN are not implemented.** The panels report why. A MaxMind-format reader is the next piece of work; the database itself will always be the operator's to supply.
- **Six formats are documentation-derived and unverified** against a real log from those services. Marked everywhere they appear.
- **W3C/IIS has not been run against a live IIS.** There is none here. It matters less for this format than any other, because the file declares its own columns and the reader follows the declaration — but it is still a gap.
- **The `weblogs` command has not been exercised over the mesh.** The discovery itself was run live in two containers; the mesh wrapper is compile- and unit-verified only, like the `cloud k8s` and `pegraph` wrappers, because the rascal takes commands from the mesh and has no single-shot flag.
- **No incremental/persistent processing.** Each analysis reads what it is given. A long engagement re-reads the log rather than appending to a stored dataset.
- **No `.gz` reading.** A rotated `access.log.2.gz` is listed as a sibling but has to be decompressed before it can be analysed.
