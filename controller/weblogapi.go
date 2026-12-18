package main

// The traffic-analysis API behind the Log Explorer's Traffic and C2 Sentry
// views.
//
// PASTE-DRIVEN, LIKE THE KUBERNETES CARD. The log text arrives here either from
// a paste or from the rows the Log Explorer already streamed over logtap; the
// analysis runs on this console and nothing is sent to a target. That keeps the
// format table, the user-agent signatures and the sentry's logic off the
// implant — the same split as pkg/logmark.
//
// WHY THE DETECTION RESULT IS RETURNED EVEN WHEN IT SUCCEEDS. An operator
// looking at a panel needs to know which format produced it, whether that
// format is one that was ever tested against real output from that server, and
// what the runner-up was. A card that silently picks a format and shows
// confident numbers is the failure mode this whole module is built to avoid.

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"internal/sync-mesh/pkg/weblog"
)

// weblogAnalyzeRequest is what the card posts.
type weblogAnalyzeRequest struct {
	// Text is the raw log. Lines, not JSON.
	Text string `json:"text"`
	// Format is a preset name, or empty to detect. FormatSpec overrides both
	// with a literal format string.
	Format     string `json:"format,omitempty"`
	FormatSpec string `json:"formatSpec,omitempty"`
	DateSpec   string `json:"dateSpec,omitempty"`
	TimeSpec   string `json:"timeSpec,omitempty"`

	// The analysis options an operator can defensibly want different.
	Granularity    string `json:"granularity,omitempty"` // date | hr | min
	HourSpec       string `json:"hourSpec,omitempty"`
	MaxItems       int    `json:"maxItems,omitempty"`
	WithMethod     bool   `json:"withMethod,omitempty"`
	WithProto      bool   `json:"withProto,omitempty"`
	NoQueryString  bool   `json:"noQueryString,omitempty"`
	IgnoreCrawlers bool   `json:"ignoreCrawlers,omitempty"`
	CrawlersOnly   bool   `json:"crawlersOnly,omitempty"`
	RealOS         bool   `json:"realOs,omitempty"`
	AnonymizeIP    bool   `json:"anonymizeIp,omitempty"`
	AnonLevel      int    `json:"anonLevel,omitempty"`
	ExcludeIPs     string `json:"excludeIps,omitempty"`
	EnablePanels   string `json:"enablePanels,omitempty"`
	// Timezone names the zone to assume for timestamps that carry none.
	Timezone string `json:"timezone,omitempty"`
}

// weblogAnalyzeResponse carries the report plus how the format was chosen.
type weblogAnalyzeResponse struct {
	Report    *weblog.Report    `json:"report,omitempty"`
	Detection *weblog.Detection `json:"detection,omitempty"`
	// FormatUsed and FormatVerified are repeated at the top level because the
	// card shows them in its header and should not have to dig.
	FormatUsed     string   `json:"formatUsed,omitempty"`
	FormatVerified bool     `json:"formatVerified"`
	Honesty        []string `json:"honesty"`
	Error          string   `json:"error,omitempty"`
}

// weblogSentryRequest is the redirector check.
type weblogSentryRequest struct {
	Text       string `json:"text"`
	Format     string `json:"format,omitempty"`
	FormatSpec string `json:"formatSpec,omitempty"`
	DateSpec   string `json:"dateSpec,omitempty"`
	TimeSpec   string `json:"timeSpec,omitempty"`
	Timezone   string `json:"timezone,omitempty"`

	// The beacon this redirector serves. Endpoints is comma- or
	// newline-separated.
	Endpoints string `json:"endpoints,omitempty"`
	UserAgent string `json:"userAgent,omitempty"`
	PollMinMs int    `json:"pollMinMs,omitempty"`
	PollMaxMs int    `json:"pollMaxMs,omitempty"`
	JitterPct int    `json:"jitterPct,omitempty"`
	TLSHello  string `json:"tlsHello,omitempty"`
}

type weblogSentryResponse struct {
	Sentry     *weblog.SentryReport `json:"sentry,omitempty"`
	FormatUsed string               `json:"formatUsed,omitempty"`
	Honesty    []string             `json:"honesty"`
	Error      string               `json:"error,omitempty"`
}

// maxWeblogBody bounds a paste. A browser will not post more than this
// usefully, and an unbounded reader on a loopback API is still an unbounded
// reader.
const maxWeblogBody = 64 << 20

func registerWeblogHandlers(mux *http.ServeMux) {
	// GET /api/weblog/formats — the catalogue, WITH the verified flag.
	//
	// Exposed for the same reason the Kubernetes rule list is: an operator
	// cannot tell "this format was tested against real output from that
	// server" from "this format was written from a vendor's documentation and
	// never run" unless the console says so, and the difference decides how
	// much weight a panel deserves.
	mux.HandleFunc("/api/weblog/formats", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		ps := weblog.Presets()
		var verified int
		for _, p := range ps {
			if p.Verified {
				verified++
			}
		}
		json.NewEncoder(w).Encode(map[string]any{
			"formats":  ps,
			"count":    len(ps),
			"verified": verified,
			"note": "A format marked verified was run against real output captured from the " +
				"server that produces it, field by field. One not marked was derived from the " +
				"vendor's published field documentation and has never been run against a real " +
				"log from that service — its panels may be shifted by a column and look " +
				"entirely plausible.",
		})
	})

	// POST /api/weblog/analyze — the panels.
	mux.HandleFunc("/api/weblog/analyze", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		if r.Method != http.MethodPost {
			enc.Encode(weblogAnalyzeResponse{Error: "POST log text to this endpoint",
				Honesty: []string{"nothing was analysed"}})
			return
		}
		var req weblogAnalyzeRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxWeblogBody)).
			Decode(&req); err != nil {
			enc.Encode(weblogAnalyzeResponse{Error: "decode: " + err.Error(),
				Honesty: []string{"nothing was analysed"}})
			return
		}
		enc.Encode(analyzeWeblog(&req))
	})

	// POST /api/weblog/sentry — the redirector check.
	mux.HandleFunc("/api/weblog/sentry", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		if r.Method != http.MethodPost {
			enc.Encode(weblogSentryResponse{Error: "POST log text to this endpoint",
				Honesty: []string{"nothing was analysed"}})
			return
		}
		var req weblogSentryRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxWeblogBody)).
			Decode(&req); err != nil {
			enc.Encode(weblogSentryResponse{Error: "decode: " + err.Error(),
				Honesty: []string{"nothing was analysed"}})
			return
		}
		enc.Encode(sentryWeblog(&req))
	})

	// GET /api/weblog/demo?kind=traffic|redirector — the bundled captures.
	mux.HandleFunc("/api/weblog/demo", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		kind := r.URL.Query().Get("kind")
		if kind == "" {
			kind = "traffic"
		}
		var text string
		var err error
		out := map[string]any{"kind": kind, "notes": weblog.DemoNotes()}
		switch kind {
		case "redirector":
			text, err = weblog.DemoRedirector()
			out["formatSpec"] = weblog.DemoRedirectorFormat
			p := weblog.DemoRedirectorProfile()
			out["profile"] = map[string]any{
				"endpoints": strings.Join(p.Endpoints, ","),
				"userAgent": p.UserAgent,
				"pollMinMs": p.PollMinMs,
				"pollMaxMs": p.PollMaxMs,
			}
		default:
			text, err = weblog.DemoTraffic()
		}
		if err != nil {
			enc.Encode(map[string]any{"error": "the bundled capture is not embedded: " +
				err.Error()})
			return
		}
		out["text"] = text
		enc.Encode(out)
	})
}

// buildFormat resolves the request's format choice.
func buildFormat(name, spec, date, tm, tz string) (*weblog.Format, *weblog.Detection,
	string, error) {

	loc := time.UTC
	if tz != "" {
		if l, err := time.LoadLocation(tz); err == nil {
			loc = l
		}
	}
	switch {
	case strings.TrimSpace(spec) != "":
		if date == "" {
			date = "%d/%b/%Y"
		}
		if tm == "" {
			tm = "%H:%M:%S"
		}
		f, err := weblog.Compile(spec, date, tm, "", loc)
		if err != nil {
			return nil, nil, "", err
		}
		return f, nil, "custom", nil
	case strings.TrimSpace(name) != "" && !strings.EqualFold(name, "auto"):
		f, err := weblog.ByName(name, loc)
		if err != nil {
			return nil, nil, "", err
		}
		return f, nil, f.Name, nil
	}
	return nil, nil, "", nil // caller detects
}

func analyzeWeblog(req *weblogAnalyzeRequest) weblogAnalyzeResponse {
	lines := splitLogLines(req.Text)
	if len(lines) == 0 {
		return weblogAnalyzeResponse{Error: "no log lines were given",
			Honesty: []string{"nothing was analysed"}}
	}

	loc := time.UTC
	if req.Timezone != "" {
		if l, err := time.LoadLocation(req.Timezone); err == nil {
			loc = l
		}
	}

	f, _, used, err := buildFormat(req.Format, req.FormatSpec, req.DateSpec, req.TimeSpec,
		req.Timezone)
	resp := weblogAnalyzeResponse{}
	if err != nil {
		return weblogAnalyzeResponse{Error: err.Error(),
			Honesty: []string{"the format could not be compiled, so nothing was analysed"}}
	}
	if f == nil {
		det, derr := weblog.Detect(lines, loc)
		resp.Detection = det
		if derr != nil {
			return weblogAnalyzeResponse{
				Detection: det, Error: derr.Error(),
				Honesty: []string{
					"no format was detected, so NOTHING was analysed. The candidates that " +
						"came closest are in the detection table — pick one by hand, or give " +
						"a format string.",
				},
			}
		}
		f, used = det.Format, det.Name
	}

	opts := weblog.Options{
		DateSpec:       weblog.DateSpec(orDefault(req.Granularity, "date")),
		HourSpec:       req.HourSpec,
		MaxItems:       req.MaxItems,
		WithMethod:     req.WithMethod,
		WithProto:      req.WithProto,
		NoQueryString:  req.NoQueryString,
		IgnoreCrawlers: req.IgnoreCrawlers,
		CrawlersOnly:   req.CrawlersOnly,
		RealOS:         req.RealOS,
		AnonymizeIP:    req.AnonymizeIP,
		AnonymizeLevel: req.AnonLevel,
		Loc:            loc,
	}
	for _, ip := range splitList(req.ExcludeIPs) {
		opts.ExcludeIPs = append(opts.ExcludeIPs, ip)
	}
	for _, p := range splitList(req.EnablePanels) {
		opts.EnablePanels = append(opts.EnablePanels, p)
	}

	an, err := weblog.NewAnalyzer(f, opts)
	if err != nil {
		return weblogAnalyzeResponse{Error: err.Error(), Detection: resp.Detection,
			Honesty: []string{"the options were rejected, so nothing was analysed"}}
	}
	for _, l := range lines {
		an.AddLine(l)
	}
	rep := an.Report()

	resp.Report = rep
	resp.FormatUsed = used
	resp.FormatVerified = f.Verified()
	resp.Honesty = weblogHonesty(rep, f, req)
	return resp
}

// weblogHonesty is what this answer does NOT establish. Always populated: a
// card with an empty caveat list has taught the operator that the list is
// decoration.
func weblogHonesty(rep *weblog.Report, f *weblog.Format, req *weblogAnalyzeRequest) []string {
	h := []string{
		"this analysis read ONE log and nothing else. It says what the server RECORDED, " +
			"which is not what happened: a request the server never logged — rejected by a " +
			"proxy in front of it, served from a cache, or arriving while logging was off — " +
			"is simply absent, and absence here is not evidence.",
	}
	if !f.Verified() {
		h = append(h, "the "+f.Name+" format has NEVER been run against a real log from that "+
			"service; it was written from the vendor's published field list. If a column is "+
			"off by one the panels will still look entirely plausible — check a few rows "+
			"against the raw lines.")
	}
	if rep.General.InvalidRequests > 0 {
		h = append(h, "lines that did not parse were counted, not dropped, and the first few "+
			"are in the report. Read that number before anything else.")
	}
	h = append(h, rep.Notes...)
	if req.IgnoreCrawlers || req.CrawlersOnly {
		h = append(h, "a crawler filter is active. Classification is by user agent, which the "+
			"client chooses — so a crawler that does not say so was counted as a visitor, and "+
			"a browser with an unusual agent may have been dropped.")
	}
	return h
}

func sentryWeblog(req *weblogSentryRequest) weblogSentryResponse {
	lines := splitLogLines(req.Text)
	if len(lines) == 0 {
		return weblogSentryResponse{Error: "no log lines were given",
			Honesty: []string{"nothing was analysed"}}
	}
	loc := time.UTC
	if req.Timezone != "" {
		if l, err := time.LoadLocation(req.Timezone); err == nil {
			loc = l
		}
	}
	f, _, used, err := buildFormat(req.Format, req.FormatSpec, req.DateSpec, req.TimeSpec,
		req.Timezone)
	if err != nil {
		return weblogSentryResponse{Error: err.Error(),
			Honesty: []string{"the format could not be compiled"}}
	}
	if f == nil {
		det, derr := weblog.Detect(lines, loc)
		if derr != nil {
			return weblogSentryResponse{Error: derr.Error(),
				Honesty: []string{"no format was detected, so nothing was analysed"}}
		}
		f, used = det.Format, det.Name
	}

	var prof *weblog.BeaconProfile
	eps := splitList(req.Endpoints)
	if len(eps) > 0 || req.UserAgent != "" || req.PollMinMs > 0 {
		prof = &weblog.BeaconProfile{
			Endpoints: eps,
			UserAgent: strings.TrimSpace(req.UserAgent),
			PollMinMs: req.PollMinMs, PollMaxMs: req.PollMaxMs,
			JitterPct: req.JitterPct, TLSHello: req.TLSHello,
		}
	}

	s := weblog.NewSentry(f, prof)
	for _, l := range lines {
		s.AddLine(l)
	}
	rep := s.Report()

	h := []string{
		"this reads the REDIRECTOR's log. It can say that something which is not the beacon " +
			"fetched a callback URI; it cannot say that the beacon itself checked in, because " +
			"that evidence is in the mesh's records and this analysis deliberately does not " +
			"reach for them.",
	}
	if prof == nil {
		h = append(h, "NO BEACON PROFILE was given, so only the checks that need no "+
			"configuration ran — an enumeration sweep and a self-identifying scanner. That is "+
			"a small fraction of what this does.")
	}
	h = append(h, rep.Notes...)
	for _, sk := range rep.SkippedChecks {
		h = append(h, "SKIPPED — "+sk)
	}
	return weblogSentryResponse{Sentry: rep, FormatUsed: used, Honesty: h}
}

// splitLogLines splits a paste into lines, dropping the empties.
func splitLogLines(text string) []string {
	var out []string
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimRight(l, "\r")
		if strings.TrimSpace(l) == "" {
			continue
		}
		out = append(out, l)
	}
	return out
}

// splitList accepts commas, semicolons and newlines, because an operator
// pasting a list of endpoints or addresses will use whichever their source
// used.
func splitList(s string) []string {
	var out []string
	for _, p := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == '\r'
	}) {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func orDefault(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return s
}
