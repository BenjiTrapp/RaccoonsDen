# Web Traffic Analysis

Read a web server's access log and get the panels of a traffic analyser — visitors, requested files, 404s, hosts, browsers, referrers, status codes, twenty panels in all — plus one capability a traffic analyser lacks: point it at your own redirector's log and ask whether the client that fetched the beacon URI was actually the implant.

## Packages

| Component | Runs | Does |
|---|---|---|
| `pkg/weblogfind` | on the implant | reads the server's configuration, locates the logs, samples a few lines |
| `pkg/weblog` | in the operator console | the format language, 20 formats, 20 panels, the redirector sentry |
| `controller/weblogapi.go` + Log Explorer | console | `/api/weblog/{formats,analyze,sentry,demo}` and two card views |

The format table, user-agent signature list and sentry reasoning stay off the implant: they are the large half, and a detection string on an implant is a detection string a defender can find. Host-side footprint is file opens — no writes, no network, no processes spawned.

## Two jobs, two logs

**A target's log** — the cheapest inventory of that application: which admin endpoints exist, which answered 200, who authenticated (`%e`, a list of accounts with working credentials), what moved through query strings. `pkg/logmark` finds secrets in log text; this finds the structure around them.

**Your redirector's log** — who is probing the C2: a sandbox replaying a captured request, a scanner that found the domain, an uptime monitor, an analyst who pulled the implant's configuration apart. That is `sentry.go`; the panels do not answer it.

## Finding the logs (on the target)

```
weblogs                    read the server configurations, then the known paths
weblogs <path> …           read these configuration files instead
weblogs --no-sample        stat only; read no file content at all
weblogs --lines N          sample N lines from each end (default 3)
weblogs json               machine-readable, for the console
```

Configuration first, path list second. A known-path list is a guess: it misses a vhost whose log sits on another volume, misses containers whose httpd writes to `/usr/local/apache2/logs`, and is wrong by default on Windows, where IIS's log directory is a per-site and global configuration setting that is often moved off the system volume.

The reader parses Apache's `CustomLog`/`TransferLog`, nginx's `access_log`, Caddy's `output file`, resolves `LogFormat`/`log_format` nicknames to the actual format string, and follows one level of `Include` (required on Debian, where vhosts live in `sites-enabled`). Each candidate records which method found it: "the server was told to write here" and "a file exists where I looked" are different confidence levels.

### What it reports instead of a path

| Directive | Report |
|---|---|
| `CustomLog "\|/usr/bin/rotatelogs …"` | logs are piped to a program; the directive's own directory argument is surfaced |
| `access_log /var/log/nginx/$host.log` | path contains a variable (one file per vhost); the containing directory is given |
| `access_log syslog:server=…` | logs go somewhere that is not a file |
| `access_log off` | logging is off for this block — on a target that means the traffic left no trace |

### Per platform

- **Linux.** Both distribution families: Debian/Ubuntu (`/etc/apache2/apache2.conf` → `access.log`) and RHEL/Fedora (`/etc/httpd/conf/httpd.conf` → `access_log`). Plus official container images, Bitnami, Tomcat, LiteSpeed, GitLab's bundled nginx.
- **macOS.** Both Homebrew prefixes — `/usr/local` (Intel) and `/opt/homebrew` (Apple silicon). System Apache is covered too: disabled by default, writing `access_log` with an underscore; a populated one means a web server was enabled by hand.
- **Windows.** `applicationHost.config` is parsed as XML and its named directories searched — `siteDefaults` plus each site's override, with `%VAR%` expanded. Also HTTP.sys (`%windir%\System32\LogFiles\HTTPERR`, requests the kernel rejected before any site saw them), Exchange (`…\V15\Logging\HttpProxy`), and Apache/nginx/XAMPP/WAMP/Laragon as installed by unzipping.

### Sampling

Only the first and last few lines of each file are read — both ends, because a W3C file declares its columns at the top but may change them mid-file. The log itself is never shipped; the console needs only a sample to identify the format. `--no-sample` disables even that and the report states the cost. Rotated siblings are listed alongside. Streaming a chosen log is the existing verified path: `logtap start file --path <p>`.

## Formats

The specifier language is goaccess's. Every predefined format is derived from the server vendor's own documentation — Apache `LogFormat`, nginx `log_format`, the W3C Extended Log File Format spec, AWS field lists — not from another analyser's source.

| Status | Formats |
|---|---|
| **Verified** against real output, field by field | `COMBINED` `COMBINED_USER` `COMMON` `VCOMBINED` `VCOMBINED_PORT` `VCOMMON` `VCOMMON_PORT` `APACHE_TIMED` `NGINX_RICH` `NGINX_TLS` `NGINX_XFF` `CADDY` `SQUID` |
| **Documentation only** — never run against a real log from that service | `CLOUDFRONT` `AWSELB` `AWSALB` `AWSS3` `CLOUDSTORAGE` `TRAEFIKCLF` |

An unverified format can produce panels shifted by one column that still look plausible; the selector renders it as `AWSALB  ⚠ unverified`.

### Format details that matter

- **W3C/IIS is not a format string.** The file declares its own columns in a `#Fields:` directive, and IIS writes a fresh directive mid-file after a configuration change. The reader follows the directive, rebuilds the available panel set, and refuses a data line that precedes any directive. It also undoes IIS's two text substitutions: without turning `+` back into a space, no user agent in an IIS log matches any browser signature.
- **Apache `%D` is microseconds; nginx `$request_time` is seconds.** Indistinguishable in the file, so the unit is inferred from value shape (whole → µs, fractional → s), the sibling preset swapped in, and the inference declared.
- **Format detection samples the whole input** (not just the first lines), ranks candidates by how many fields they filled (`COMMON` parses a `COMBINED` line while silently dropping referrer and user agent), and rejects a candidate whose client column is empty on most lines, reporting that reason.
- **An X-Forwarded-For list is consumed as a grammar**, because its `", "` delimiter appears inside the field.
- **Date patterns that Go's layout language cannot express** (day-of-year, ISO week, locale-dependent dates, literal digits) are refused by name rather than approximated. One extension, `%.`, maps optional fractional seconds.

## Panels

Twenty: visitors per date, requested files, static requests, 404s, hosts with agents nested, operating systems, browsers, time distribution, virtual hosts, referrer URLs, referring sites, keyphrases, UTM campaigns, geo, ASN, status codes, remote user, cache status, MIME types, encryption settings. Each row carries hits, unique visitors, both percentages, bandwidth, and average/cumulative/maximum time served plus methods and protocols seen.

### An impossible panel explains itself

A Common Log Format log carries no user agent, so an empty browser panel would assert that nobody used a browser — a false statement about the server. Every panel reports whether it can exist and, when it cannot, what is missing:

> ⚠ **Virtual hosts** — *unavailable*
> the NGINX_RICH format carries no %v field, so there is nothing to group on. This panel is UNAVAILABLE, not empty.

Panel availability is gated on a set of specifiers, since a request line carries the query string through `%r` as well as `%q`.

### Report semantics

- A **4xx does not count toward unique visitors** by default, or a scanner walking a thousand 404s reads as a thousand visits.
- The **time-served average is over hits that carried a time**, not all hits.
- An **unrecognised user agent is not treated as automated** — privacy-hardened browsers and broken proxies also send unknown agents.
- Automated clients are classified in five kinds: search crawler, AI crawler, Fediverse fetcher, tool, security scanner.
- Date and hour panels sort chronologically.
- A line that does not parse is **counted and sampled, never dropped**; above ten percent the report says the format is probably wrong.
- A client field that is not an address means the wrong column was read, so it is invalid rather than a host row.

The user-agent classifier runs most-specific first, because every mainstream browser claims to be Chrome and Safari (`…Chrome/130… Safari/537.36 Edg/130…` is Edge, not Chrome; GPTBot is not Safari; an iPhone is not macOS).

### Geolocation and ASN

**Unavailable, with the licence situation stated.** A MaxMind-format database is licensed, is tens of megabytes, and belongs to whoever obtained it. Nothing is downloaded or bundled; `OpenGeo()` refuses with that reason rather than returning a stub that answers "unknown" for every address.

## C2 sentry

A beacon is a specific HTTP client: one user agent, one endpoint list, a bounded inter-poll fence, and never a Referer because nothing links to it. Anything on those URIs that does not match that shape is something else.

| Check | Why it is not a beacon |
|---|---|
| `referer-on-callback` | A beacon has no referrer; one means a person followed a link or a preview service fetched it. |
| `agent-mismatch` | The implant sends exactly one agent. |
| `automated-on-callback` | A crawler means the URI is linked; a scanner means the host is being probed. |
| `unexpected-method` | A HEAD or OPTIONS on the callback is a probe. |
| `enumeration` | Many paths, mostly 404 — a sweep. Needs no profile. |
| `burst-on-callback` | Requests with no gap: a replay, not something that sleeps between polls. |
| `metronomic-polling` | A flat interval. The implant cannot produce one: its delay is drawn in a fence, smeared by a jitter percentage, then shaped by a log-normal model. Compared by coefficient of variation. |
| `same-agent-many-addresses` | The classic replay shape — and also one roaming implant, hence medium severity, with what would tell them apart. |

Validation uses a captured redirector log (60 lines of real nginx output from six clients: the beacon with 30 jittered polls, a person given the URL, a sandbox replaying the request, an uptime monitor, a scanner, and Googlebot). The beacon's own polls must produce zero findings; all five planted intruders are named by the right check.

### Limits

- **No JA3/JA4.** An access log does not carry it; it must come from the TLS terminator. The negotiated protocol and cipher are used as a weaker proxy when logged.
- **No check-in correlation.** "A request arrived and no implant reported in" needs the mesh's own records, which this package deliberately does not read.
- **No sandbox attribution** without an ASN database.
- **Arbitrary cover headers cannot be checked** unless the redirector logs them; the report lists each header it could not see.
- **Access-log timestamps are per-second**, so a sub-second fence is declared unmeasurable.

Every finding carries its reasoning and a confirmation step. A report with no findings says **"NO FINDINGS IS NOT THE SAME AS ALL CLEAR"** and lists checks that could not run.

## In the console

Log Explorer → **Traffic** and **C2 Sentry**, two views on one card.

![Traffic Bender — Burp/Hetty-style tabbed MITM workbench](../img/traffic-bender.png)

Log text comes from a paste, the bundled capture, or raw lines already streamed by the Events view over `logtap` (**Use streamed rows**). Nothing is sent to a target.

![Log Explorer — host-telemetry marking for credentials, hashes, IOCs and threat-intel](../img/log-explorer.png)

The Events tab is the host-telemetry side (credentials/hashes/IOCs/threat-intel) rather than web logs. Both captures ship embedded so the views can be read without a target.

## Paired detection

| Rule | Catches |
|---|---|
| `detection/sigma/weblog_config_and_access_log_harvest_linux.yml` | a non-server process reading the web server's configuration, then its access logs |
| `detection/sigma/iis_applicationhost_config_read_windows.yml` | a non-IIS process reading `applicationHost.config` |

Both are file-access rules, because that is the entire host-side footprint. The Windows rule needs Sysmon FileAccess events (id 31) or a 4663 SACL — Sysmon's classic configuration does not cover reads. It excludes PowerShell because the IIS administration module reads that file routinely, so an implant executing through PowerShell will not be caught by that rule.

## Rest-gaps

- **Geolocation and ASN are not implemented.** A MaxMind-format reader is the next piece of work; the database will always be the operator's to supply.
- **Six formats are documentation-derived and unverified** against a real log from those services. Marked wherever they appear.
- **W3C/IIS has not been run against a live IIS.** Less critical because the file declares its own columns, but still a gap.
- **The `weblogs` command has not been exercised over the mesh.** Discovery was run live in two containers; the mesh wrapper is compile- and unit-verified only, like the `cloud k8s` and `pegraph` wrappers.
- **No incremental/persistent processing.** Each analysis reads what it is given.
- **No `.gz` reading.** A rotated `access.log.2.gz` is listed as a sibling but must be decompressed before analysis.
