package weblog

// The predefined formats, and picking one automatically.
//
// EVERY FORMAT STRING BELOW IS DERIVED FROM THE SERVER VENDOR'S OWN
// DOCUMENTATION — Apache's LogFormat directives, nginx's log_format defaults,
// the W3C Extended Log File Format specification, AWS's published field lists,
// Google's usage-log schema, Traefik's CLF description — and NOT from reading
// another analyser's source.
//
// WHICH ONES ARE PROVEN AND WHICH ARE NOT, because that is the difference
// between a tool and a claim. Verified means: run against real output captured
// from that server, and the fields checked one by one.
//
//	VERIFIED, against 473 lines from containers of Apache 2.4, nginx 1.27,
//	Caddy 2 and Squid 6:
//	  COMBINED  COMMON  VCOMBINED  VCOMBINED_PORT  VCOMMON  VCOMMON_PORT
//	  COMBINED_USER  NGINX_RICH  NGINX_TLS  NGINX_XFF  CADDY  SQUID
//
//	DERIVED FROM DOCUMENTATION ONLY, never run against a real log from the
//	service, because there is no way to produce one here without an account
//	and a bill:
//	  CLOUDFRONT  AWSELB  AWSALB  AWSS3  CLOUDSTORAGE  TRAEFIKCLF
//
//	W3C is a third case: it does not use a fixed format string at all. The
//	format declares its own columns in a "#Fields:" directive, so the reader
//	follows the directive (w3c.go). That is verified against the W3C
//	specification and against IIS's documented field names, but not against
//	output from a live IIS — which matters less here than anywhere else,
//	precisely because the file describes itself.

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// preset is a named format plus its date/time patterns.
type preset struct {
	name string
	// spec is the log-format string; "" means a non-delimited reader takes
	// over (JSON or the W3C directive reader).
	spec     string
	date     string
	tm       string
	datetime string
	// forceUTC pins the location for formats that are UTC by DEFINITION and
	// carry no zone — W3C says so in the spec, AWS writes a trailing Z. Using
	// the operator's local zone for those would shift every timestamp.
	forceUTC bool
	verified bool
	json     string
	w3c      bool
	// about is shown in the UI next to the name: an operator choosing a format
	// needs to know what produces it.
	about string
}

// Apache and nginx both default to this pair, and they are the reason a
// timestamp in these logs is unambiguous: the trailing offset is logged.
const (
	clfDate = "%d/%b/%Y"
	clfTime = "%H:%M:%S"
)

var presets = []preset{
	{
		name: "COMBINED", verified: true,
		spec: `%h %^[%d:%t %^] "%r" %s %b "%R" "%u"`,
		date: clfDate, tm: clfTime,
		about: `Apache/nginx combined. Apache: LogFormat "%h %l %u %t \"%r\" %>s %O ` +
			`\"%{Referer}i\" \"%{User-Agent}i\"". The %^ before the bracket swallows the ` +
			`ident and user fields, which is why this preset shows no remote user — use ` +
			`COMBINED_USER if the log has one.`,
	},
	{
		name: "COMBINED_USER", verified: true,
		spec: `%h %^ %e [%d:%t %^] "%r" %s %b "%R" "%u"`,
		date: clfDate, tm: clfTime,
		about: "Combined, but reading the HTTP-auth user instead of discarding it. NOT a " +
			"goaccess preset — added because on a compromised target that column is a list " +
			"of accounts with working credentials for the application, which is the single " +
			"most valuable thing in the file.",
	},
	{
		name: "COMMON", verified: true,
		spec: `%h %^[%d:%t %^] "%r" %s %b`,
		date: clfDate, tm: clfTime,
		about: "Common Log Format (CLF): no referrer, no user agent. The browser and OS " +
			"panels cannot exist for this format and say so rather than showing nothing.",
	},
	{
		name: "VCOMBINED", verified: true,
		spec: `%v %h %^[%d:%t %^] "%r" %s %b "%R" "%u"`,
		date: clfDate, tm: clfTime,
		about: `Combined with the virtual host first. Apache: LogFormat "%v %h %l %u %t …".`,
	},
	{
		name: "VCOMBINED_PORT", verified: true,
		spec: `%v:%^ %h %^[%d:%t %^] "%r" %s %b "%R" "%u"`,
		date: clfDate, tm: clfTime,
		about: `Combined with "vhost:port" first. Apache: LogFormat "%v:%p %h %l %u %t …". ` +
			"The port is split off so one host served on 80 and 443 is one virtual host.",
	},
	{
		name: "VCOMMON", verified: true,
		spec: `%v %h %^[%d:%t %^] "%r" %s %b`,
		date: clfDate, tm: clfTime,
		about: "Common Log Format with the virtual host first.",
	},
	{
		name: "VCOMMON_PORT", verified: true,
		spec: `%v:%^ %h %^[%d:%t %^] "%r" %s %b`,
		date: clfDate, tm: clfTime,
		about: `Common Log Format with "vhost:port" first.`,
	},
	{
		name: "NGINX_RICH", verified: true,
		spec: `%h %^ %e [%d:%t %^] "%r" %s %b "%R" "%u" %T %M`,
		date: clfDate, tm: clfTime,
		about: "Combined plus nginx's $request_time and $sent_http_content_type. Enables the " +
			"time-served metrics and the MIME-type panel. Add to log_format: " +
			"'$request_time $sent_http_content_type'.",
	},
	{
		name: "APACHE_TIMED", verified: true,
		spec: `%h %^ %e [%d:%t %^] "%r" %s %b "%R" "%u" %D %M`,
		date: clfDate, tm: clfTime,
		about: `Combined plus Apache's %D and %{Content-Type}o. Apache's %D is ` +
			"MICROSECONDS; nginx's $request_time, which looks identical in the file, is " +
			"SECONDS. Reading one as the other turns 733 µs into 12 minutes — measured, on " +
			"real output, by this package's own first attempt at detection.",
	},
	{
		name: "NGINX_TLS", verified: true,
		spec: `%h %^ %e [%d:%t %^] "%r" %s %b "%R" "%u" %K %k %g`,
		date: clfDate, tm: clfTime,
		about: "Combined plus $ssl_protocol, $ssl_cipher and $ssl_curve. Enables the " +
			"encryption panel — including the post-quantum key-exchange groups current " +
			"clients negotiate, which is a sharper client fingerprint than the user agent " +
			"because a scanner rarely bothers to match it.",
	},
	{
		name: "NGINX_XFF", verified: true,
		spec: `~h{, } %h %^ %^ [%d:%t %^] "%r" %s %b`,
		date: clfDate, tm: clfTime,
		about: "A log whose first field is $http_x_forwarded_for, followed by $remote_addr. " +
			"BOTH are read, and Record.Client() prefers the forwarded chain and falls back to " +
			"the socket peer — because the header is '-' for every direct client, and a " +
			"format reading only the header produces no client at all on those lines. My " +
			"first version of this preset did exactly that, and detection then rejected it " +
			"for having an empty client column, which was the correct verdict on a wrong " +
			"preset. The chain is client-supplied: it describes traffic shape, not identity.",
	},
	{
		name: "NGINX_XFF_COMBINED", verified: true,
		spec: `~h{, } %h %^ %^ [%d:%t %^] "%r" %s %b "%R" "%u"`,
		date: clfDate, tm: clfTime,
		about: "Combined behind a proxy: $http_x_forwarded_for first, then $remote_addr, then " +
			"the referrer and the agent. STRUCTURALLY IDENTICAL TO VCOMBINED and nothing in " +
			"the data distinguishes them — a first field holding a hostname or an address " +
			"fits both readings, and Apache writes an address for %v when ServerName is unset. " +
			"Detection therefore reports the ambiguity instead of resolving it; the difference " +
			"matters because VCOMBINED counts the PROXY as the client, which collapses every " +
			"visitor behind it into one.",
	},
	{
		name: "SQUID", verified: true,
		spec:     `%x %L %h %C/%s %b %m %U %e %^/%^ %M`,
		datetime: "%s",
		about: "Squid native. Fields: epoch.millis, elapsed ms, client, result/status, bytes, " +
			"method, URL, user, hierarchy/peer, content type. The RESULT CODE is read as the " +
			"cache status — TCP_MISS, TCP_HIT, TCP_REFRESH_MODIFIED are exactly what that " +
			"panel is for, and my first version of this preset discarded them. The elapsed " +
			"field is read as the time served, in milliseconds. Note that Squid strips query " +
			"strings by default (strip_query_terms), so a URL here may end in a bare '?' " +
			"and the query is simply not in the file.",
	},
	{
		name: "CADDY", verified: true,
		json: "caddy",
		about: "Caddy's JSON structured access log (the 'json' format). Read as JSON rather " +
			"than as a format string: its fields are nested and its timestamp is a float " +
			"epoch.",
	},
	{
		name: "W3C", w3c: true, forceUTC: true,
		about: "W3C Extended Log File Format — IIS, and anything else that writes a " +
			"'#Fields:' directive. The file DECLARES its own columns, so this reader follows " +
			"the directive instead of assuming a column order; a mid-file directive change " +
			"(IIS writes one after a configuration change) is picked up. Times are UTC by " +
			"specification. UNVERIFIED against output from a live IIS — there is none here — " +
			"but this is the format where that matters least, because the file declares its " +
			"own columns and the reader follows the declaration rather than guessing an order.",
	},
	// ── Derived from vendor documentation; NOT run against a real log ───────
	{
		name:     "CLOUDFRONT",
		spec:     "%d\\t%t\\t%^\\t%b\\t%h\\t%m\\t%v\\t%U\\t%s\\t%R\\t%u\\t%q\\t%^\\t%^\\t%^\\t%^\\t%^\\t%^\\t%T\\t~h{,}\\t%K\\t%k\\t%^\\t%H\\t%^\\t%^\\t%^\\t%^\\t%^\\t%M\\t%^\\t%^\\t%^",
		date:     "%Y-%m-%d",
		tm:       "%H:%M:%S",
		forceUTC: true,
		about: "Amazon CloudFront standard logs, tab-delimited, field order per AWS's " +
			"published schema. UNVERIFIED against a real distribution's log. Values in " +
			"these files are URL-encoded by CloudFront, so a user agent arrives with %20 " +
			"for every space.",
	},
	{
		name:     "AWSELB",
		spec:     `%x %v %h:%^ %^ %T %^ %^ %s %^ %^ %b "%r" "%u" %k %K`,
		datetime: "%Y-%m-%dT%H:%M:%S%.Z",
		forceUTC: true,
		about: "Amazon Elastic Load Balancing (classic) access logs, field order per AWS's " +
			"documentation. UNVERIFIED against a real log.",
	},
	{
		name:     "AWSALB",
		spec:     `%^ %x %^ %h:%^ %^ %^ %T %^ %s %^ %^ %b "%r" "%u" %k %K %^ "%^" "%v" "%^" %^ %^ "%^" "%^" "%^" "%^" "%^" "%^" "%^"`,
		datetime: "%Y-%m-%dT%H:%M:%S%.Z",
		forceUTC: true,
		about: "Amazon Application Load Balancer access logs, field order per AWS's " +
			"documentation; the virtual host is taken from domain_name rather than from the " +
			"load balancer's own name. UNVERIFIED against a real log.",
	},
	{
		name: "AWSS3",
		spec: `%^ %v [%d:%t %^] %h %e %^ %^ %^ "%r" %s %^ %b %^ %L %^ "%R" "%u" %^ %^ %^ %k %^ %^ %K %^ %^`,
		date: clfDate,
		tm:   clfTime,
		about: "Amazon S3 server access logs, field order per AWS's documentation. The " +
			"'bucket' field is read as the virtual host and 'requester' as the remote user — " +
			"on S3 that is a canonical user id or an IAM ARN, which is more useful than a " +
			"web login. UNVERIFIED against a real log.",
	},
	{
		name:     "CLOUDSTORAGE",
		spec:     `"%x","%h",%^,%^,"%m","%U","%s",%^,"%b","%D","%v","%R","%u",%^,%^,%^,%^`,
		datetime: "%f",
		forceUTC: true,
		about: "Google Cloud Storage usage logs (CSV, quoted). The header row beginning " +
			"\"time_micros\" is skipped. UNVERIFIED against a real log.",
	},
	{
		name: "TRAEFIKCLF",
		spec: `%h - %e [%d:%t %^] "%r" %s %b "%R" "%u" %^ "%v" "%^" %Lms`,
		date: clfDate,
		tm:   clfTime,
		about: "Traefik's CLF flavour: combined plus a request counter, the router name " +
			"(read as the virtual host), the backend URL and a duration suffixed 'ms'. " +
			"UNVERIFIED against a real log.",
	},
}

// PresetInfo describes a named format for the UI.
type PresetInfo struct {
	Name     string `json:"name"`
	Spec     string `json:"spec,omitempty"`
	Date     string `json:"date,omitempty"`
	Time     string `json:"time,omitempty"`
	DateTime string `json:"datetime,omitempty"`
	Verified bool   `json:"verified"`
	About    string `json:"about"`
}

// Presets lists the named formats, verified ones first.
func Presets() []PresetInfo {
	out := make([]PresetInfo, 0, len(presets))
	for _, p := range presets {
		out = append(out, PresetInfo{
			Name: p.name, Spec: p.spec, Date: p.date, Time: p.tm, DateTime: p.datetime,
			Verified: p.verified, About: p.about,
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Verified != out[j].Verified {
			return out[i].Verified
		}
		return false
	})
	return out
}

// ByName compiles a named preset.
func ByName(name string, loc *time.Location) (*Format, error) {
	want := strings.ToUpper(strings.TrimSpace(name))
	for _, p := range presets {
		if p.name != want {
			continue
		}
		if p.forceUTC {
			// Not negotiable: these formats are UTC by their own definition,
			// and honouring a caller's zone here would shift every timestamp
			// by the operator's offset.
			loc = time.UTC
		}
		switch {
		case p.json != "":
			f := &Format{Name: p.name, jsonShape: p.json, verified: p.verified, Loc: loc,
				fieldSet: caddyFields()}
			return f, nil
		case p.w3c:
			f := &Format{Name: p.name, w3c: true, verified: p.verified, Loc: loc,
				fieldSet: map[byte]bool{}}
			return f, nil
		}
		f, err := Compile(p.spec, p.date, p.tm, p.datetime, loc)
		if err != nil {
			// A broken preset is a bug in this file, not operator error, and
			// it has to say which one.
			return nil, fmt.Errorf("preset %s does not compile (this is a defect in "+
				"pkg/weblog, not in your input): %w", p.name, err)
		}
		f.Name = p.name
		f.verified = p.verified
		return f, nil
	}
	return nil, fmt.Errorf("no such log format %q; known names are %s", name, presetNames())
}

func presetNames() string {
	var n []string
	for _, p := range presets {
		n = append(n, p.name)
	}
	return strings.Join(n, ", ")
}

// Detection is the outcome of guessing a format.
type Detection struct {
	Format *Format `json:"-"`
	Name   string  `json:"name"`
	// Tried records every candidate and how it did, so a wrong guess can be
	// argued with instead of merely overridden.
	Tried []DetectionTry `json:"tried"`
	// Lines is how many lines were sampled.
	Lines int      `json:"lines"`
	Notes []string `json:"notes,omitempty"`
}

// DetectionTry is one candidate's score.
type DetectionTry struct {
	Name string `json:"name"`
	// OK and Failed are line counts.
	OK     int `json:"ok"`
	Failed int `json:"failed"`
	// Fields is how many distinct useful fields the successful parses filled.
	// It is the tiebreaker, and it is the whole reason detection is not just
	// "the first format that parses": COMMON parses every COMBINED line
	// perfectly well and throws the referrer and user agent away.
	Fields int `json:"fields"`
	// FirstError is why it failed, for the candidate an operator expected to
	// win.
	FirstError string `json:"firstError,omitempty"`
	// Penalty is why a candidate that PARSED was rejected anyway. Reported,
	// because "it parsed everything and was still not chosen" is exactly the
	// decision an operator will want to argue with.
	Penalty string `json:"penalty,omitempty"`

	penalty             string
	serveFrac, serveInt int
}

// leadingDashRate is the percentage of sampled lines whose first
// whitespace-delimited field is "-".
func leadingDashRate(sample []string) int {
	var dash, total int
	for _, l := range sample {
		if strings.HasPrefix(l, "#") {
			continue
		}
		total++
		if f := strings.Fields(l); len(f) > 0 && f[0] == "-" {
			dash++
		}
	}
	if total == 0 {
		return 0
	}
	return dash * 100 / total
}

// countServeShape tallies whether the line's numeric fields look fractional.
// Only trailing numeric fields are considered: those are where a time-served
// column sits in every format that has one, and a status code or a byte count
// would otherwise drown the signal.
func countServeShape(line string, frac, whole *int) {
	fs := strings.Fields(line)
	for i := len(fs) - 1; i >= 0 && i > len(fs)-4; i-- {
		v := strings.TrimSuffix(fs[i], "ms")
		if v == "" || v == "-" {
			continue
		}
		if strings.Count(v, ".") == 1 && isAllDigits(strings.ReplaceAll(v, ".", "")) {
			*frac++
			return
		}
		if isAllDigits(v) {
			*whole++
			return
		}
	}
}

// serveUnitSibling swaps between the two presets that differ only in the unit
// of their time-served column, when the values say the other one is right.
func serveUnitSibling(name string, tried []DetectionTry) (string, string) {
	var frac, whole int
	for _, t := range tried {
		if t.Name == name {
			frac, whole = t.serveFrac, t.serveInt
		}
	}
	switch name {
	case "NGINX_RICH":
		if whole > frac*2 && whole > 2 {
			return "APACHE_TIMED", "switched from NGINX_RICH to APACHE_TIMED: the time-served " +
				"values are whole numbers (" + itoa(whole) + " of them), which is Apache's %D " +
				"in MICROSECONDS. Read as nginx's $request_time they would be seconds, turning " +
				"733 µs into 12 minutes."
		}
	case "APACHE_TIMED":
		if frac > whole*2 && frac > 2 {
			return "NGINX_RICH", "switched from APACHE_TIMED to NGINX_RICH: the time-served " +
				"values are fractional (" + itoa(frac) + " of them), which is nginx's " +
				"$request_time in SECONDS rather than Apache's microseconds."
		}
	}
	return "", ""
}

// Detect picks a format from sample lines.
//
// SCORED ON COMPLETENESS, NOT JUST ON SUCCESS. The subtle failure here is that
// COMMON parses a COMBINED line without complaining — it simply stops before
// the referrer — so "the first format that parses" silently discards the two
// most useful columns in the file. Candidates are therefore ranked by how many
// fields they actually filled, with the parse rate as the gate.
func Detect(lines []string, loc *time.Location) (*Detection, error) {
	// SAMPLED ACROSS THE WHOLE INPUT, NOT FROM ITS HEAD. Taking the first N
	// lines is the obvious thing and it is wrong: a column that is only
	// sometimes populated — an X-Forwarded-For header, a remote user, a TLS
	// cipher — may not appear at all in the first forty lines, and then two
	// formats that differ only in that column are indistinguishable. Measured
	// on a real nginx log where exactly that happened: the two lines carrying
	// a forwarded-for chain were lines 55 and 56, and detection picked a
	// format that read the client column as empty on all 61.
	var usable []string
	for _, l := range lines {
		l = strings.TrimRight(l, "\r\n")
		if strings.TrimSpace(l) == "" {
			continue
		}
		usable = append(usable, l)
	}
	const sampleMax = 60
	var sample []string
	if len(usable) <= sampleMax {
		sample = usable
	} else {
		// The head matters (directives, headers), so take the first few
		// verbatim and spread the rest evenly over what is left.
		head := 10
		sample = append(sample, usable[:head]...)
		rest := usable[head:]
		step := float64(len(rest)) / float64(sampleMax-head)
		for i := 0; i < sampleMax-head; i++ {
			sample = append(sample, rest[int(float64(i)*step)])
		}
	}
	if len(sample) == 0 {
		return nil, fmt.Errorf("no non-empty lines to detect a format from")
	}
	d := &Detection{Lines: len(sample)}

	// Two shapes announce themselves and do not need scoring at all.
	for _, l := range sample {
		if strings.HasPrefix(l, "#") {
			if strings.HasPrefix(strings.ToLower(l), "#fields:") {
				f, err := ByName("W3C", loc)
				if err != nil {
					return nil, err
				}
				d.Format, d.Name = f, "W3C"
				d.Notes = append(d.Notes, "a '#Fields:' directive was found, so this is a W3C "+
					"Extended log and the columns come from the file itself rather than from a "+
					"guess")
				return d, nil
			}
			continue
		}
		if strings.HasPrefix(strings.TrimSpace(l), "{") {
			f, err := ByName("CADDY", loc)
			if err != nil {
				return nil, err
			}
			d.Format, d.Name = f, "CADDY"
			d.Notes = append(d.Notes, "the lines are JSON objects, read with the Caddy reader. "+
				"If this is some other server's JSON log the field names will differ and the "+
				"panels will be thin — the reader reports which keys it found.")
			return d, nil
		}
		break
	}

	best := -1
	for _, p := range presets {
		if p.json != "" || p.w3c {
			continue
		}
		f, err := ByName(p.name, loc)
		if err != nil {
			continue
		}
		try := DetectionTry{Name: p.name}
		fields := map[byte]bool{}
		var serveFrac, serveInt, noClient int
		for _, l := range sample {
			if strings.HasPrefix(l, "#") || strings.HasPrefix(l, `"time_micros"`) {
				continue
			}
			rec, perr := f.Parse(l)
			if perr != nil {
				try.Failed++
				if try.FirstError == "" {
					try.FirstError = perr.Error()
				}
				continue
			}
			try.OK++
			markFilled(rec, fields)
			countServeShape(l, &serveFrac, &serveInt)
			if rec.Client() == "" {
				noClient++
			}
		}
		try.Fields = len(fields)
		try.serveFrac, try.serveInt = serveFrac, serveInt
		// A VIRTUAL HOST IS NEVER "-", AND AN ABSENT X-FORWARDED-FOR ALWAYS
		// IS. Without this, a log whose first field is $http_x_forwarded_for
		// is read as a vhost log: on the 59 of 61 lines where the header was
		// absent both readings give the same client and nothing looks wrong,
		// and on the two lines that carried a real chain the vhost reading
		// takes the PROXY as the client. Measured on real nginx output, where
		// the wrong format won on field count.
		// A FORMAT WHOSE CLIENT COLUMN IS EMPTY IS READING THE WRONG COLUMN.
		// This is airtight in a way "it does not look like an IP" is not: a
		// log may legitimately carry an anonymised or reverse-resolved host,
		// but a column that is literally "-" on most lines is not the client.
		// Without it, COMMON beat the correct format on a log whose first
		// field was X-Forwarded-For — producing no client at all for every
		// line, which is precisely what Compile() refuses a format for.
		if try.OK > 0 && noClient*100 > try.OK*50 {
			try.penalty = "the client column is empty on " + itoa(noClient) + " of " +
				itoa(try.OK) + " parsed lines, so this format is reading some other column " +
				"as the client — every host, visitor and geo panel would be empty"
		}
		if f.Has('v') && leadingDashRate(sample) > 50 {
			try.penalty = "the first field is '-' on most lines, which a virtual host never is; " +
				"this looks like an X-Forwarded-For column being read as a vhost"
		}
		d.Tried = append(d.Tried, try)

		// The gate: at least 80% of the sample, and at least two lines, or a
		// format that happens to match one odd line wins on a fluke.
		if try.OK < 2 || try.OK*100 < len(sample)*80 || try.penalty != "" {
			continue
		}
		if best < 0 || better(d.Tried[len(d.Tried)-1], d.Tried[best]) {
			best = len(d.Tried) - 1
			d.Format, d.Name = f, p.name
		}
	}

	for i := range d.Tried {
		d.Tried[i].Penalty = d.Tried[i].penalty
	}
	sort.SliceStable(d.Tried, func(i, j int) bool { return better(d.Tried[i], d.Tried[j]) })
	if d.Format == nil {
		return d, fmt.Errorf("no predefined format matched at least 80%% of %d sampled lines; "+
			"the closest was %s (%d ok, %d failed: %s). Give a format string explicitly",
			len(sample), d.Tried[0].Name, d.Tried[0].OK, d.Tried[0].Failed, d.Tried[0].FirstError)
	}
	// THE TIME-SERVED UNIT CANNOT BE READ FROM THE FORMAT, ONLY FROM THE
	// VALUES. Apache's %D (microseconds) and nginx's $request_time (seconds)
	// occupy the same column and look the same; "733" and "0.000" are the only
	// evidence there is. A fractional value is seconds, an integral one is
	// microseconds — and because that is an inference rather than a fact, the
	// alternative is named instead of hidden.
	if sib, why := serveUnitSibling(d.Name, d.Tried); sib != "" {
		if f2, err := ByName(sib, loc); err == nil {
			d.Format, d.Name = f2, sib
			d.Notes = append(d.Notes, why)
		}
	}
	if d.Format.Has('D') || d.Format.Has('T') || d.Format.Has('L') {
		d.Notes = append(d.Notes, "the time-served column's UNIT was inferred from the shape of "+
			"its values, not from the log: Apache's %D is microseconds and nginx's "+
			"$request_time is seconds, and they are indistinguishable in the file. If the "+
			"durations look a thousand times wrong, switch between APACHE_TIMED and NGINX_RICH.")
	}
	// Candidates within two fields of the winner are reported — ALL of them,
	// not the first. Reporting one and stopping is how the consequential
	// alternative gets hidden behind a harmless one: on a real redirector log
	// the close seconds were COMBINED (harmless, one fewer column) and
	// NGINX_XFF_COMBINED (which reads a DIFFERENT COLUMN AS THE CLIENT), and
	// the loop named the first and broke.
	var named int
	for _, tr := range d.Tried {
		if tr.Name == d.Name || tr.OK != d.Tried[0].OK || tr.penalty != "" {
			continue
		}
		if tr.Fields+2 < d.Tried[0].Fields || named >= 3 {
			continue
		}
		named++
		d.Notes = append(d.Notes, "AMBIGUOUS: "+tr.Name+" fits this sample just as well ("+
			itoa(tr.OK)+" lines, "+itoa(tr.Fields)+" fields against "+itoa(d.Tried[0].Fields)+
			"). The sample does not contain enough to tell them apart, so if a column looks "+
			"shifted try it instead.")
	}

	// THE ONE AMBIGUITY WORTH SPELLING OUT, because its consequence is not a
	// shifted column but a wrong number. A format with %v and one with ~h have
	// the same shape — `<host> <addr> - - [t] "r" s b "ref" "ua"` reads both
	// ways, and a first field holding an address fits both (Apache writes an
	// address for %v when ServerName is unset, which this package's own
	// captured vhost log does). The difference is WHICH COLUMN IS THE CLIENT:
	// read as a vhost log, every visitor behind the proxy collapses into the
	// proxy's single address.
	if d.Format.Has('v') {
		for _, tr := range d.Tried {
			if tr.OK != d.Tried[0].OK || tr.penalty != "" {
				continue
			}
			alt, err := ByName(tr.Name, loc)
			if err != nil || !alt.Has('~') {
				continue
			}
			d.Notes = append(d.Notes, "THE CLIENT COLUMN IS AMBIGUOUS HERE. "+d.Name+
				" reads the first field as a virtual host and the second as the client; "+
				tr.Name+" reads the first as an X-Forwarded-For chain and the second as the "+
				"socket peer. Both fit this log exactly. If this is a log from behind a proxy "+
				"or a CDN, the chosen reading counts the PROXY as the client and collapses "+
				"every visitor behind it into one address — which does not look like an error "+
				"in any panel. Switch to "+tr.Name+" to check.")
			break
		}
	}
	for _, tr := range d.Tried {
		if tr.penalty != "" && tr.OK == d.Tried[0].OK {
			d.Notes = append(d.Notes, "rejected "+tr.Name+" although it parsed every line: "+
				tr.penalty)
		}
	}
	d.Notes = append(d.Notes,
		"detection ranks candidates by how many FIELDS they filled, not by whether they "+
			"parsed: COMMON reads every COMBINED line without complaining and throws the "+
			"referrer and user agent away, so 'the first format that works' would quietly "+
			"cost two panels.")
	if !d.Format.Verified() {
		d.Notes = append(d.Notes, "this format is derived from vendor documentation and has "+
			"NOT been run against a real log from that service — check a few rows against the "+
			"raw lines before trusting a panel built from it")
	}
	return d, nil
}

func better(a, b DetectionTry) bool {
	if a.OK != b.OK {
		return a.OK > b.OK
	}
	if a.Fields != b.Fields {
		return a.Fields > b.Fields
	}
	return a.Name < b.Name
}

// markFilled records which fields a record actually carried. Only the ones a
// panel depends on count — a format that fills a field nobody reads is not a
// better format.
func markFilled(r *Record, into map[byte]bool) {
	if r.Host != "" || len(r.XFFHosts) > 0 {
		into['h'] = true
	}
	if r.TimeKnown {
		into['d'] = true
	}
	if r.URI != "" {
		into['U'] = true
	}
	if r.Method != "" {
		into['m'] = true
	}
	if r.Proto != "" {
		into['H'] = true
	}
	if r.StatusRaw != "" {
		into['s'] = true
	}
	if r.BytesKnown {
		into['b'] = true
	}
	if r.Referer != "" {
		into['R'] = true
	}
	if r.UserAgent != "" {
		into['u'] = true
	}
	if r.RemoteUser != "" {
		into['e'] = true
	}
	if r.VHost != "" {
		into['v'] = true
	}
	if r.MIME != "" {
		into['M'] = true
	}
	if r.CacheStatus != "" {
		into['C'] = true
	}
	if r.TLSProto != "" {
		into['K'] = true
	}
	if r.TLSCipher != "" {
		into['k'] = true
	}
	if r.TLSGroup != "" {
		into['g'] = true
	}
	if r.ServeKnown {
		into['D'] = true
	}
	if r.Query != "" {
		into['q'] = true
	}
}
