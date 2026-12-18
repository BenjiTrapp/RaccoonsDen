package osint

// Phone OSINT: the third-party provider layer.
//
// Six unexported functions, one per endpoint of the RapidAPI "whatsapp-osint"
// service. Each returns a PhoneClaim — an assertion by the vendor, never a fact
// this console established (Verified stays false).
//
// The service's published schema and the way it is observed to answer do not
// always agree (an object where an array is documented, an integer where a list
// is documented, JSON where bare text is documented). Every decoder therefore
// accepts every shape it is known to be able to return. Valid JSON that carries
// none of the fields we model becomes a Kind "raw" claim with the body kept —
// "the provider answered something we do not model" is a different fact from
// "the provider said nothing". A body that is not JSON on a JSON endpoint is an
// error, never a claim: json.RawMessage must stay valid JSON or the whole
// report would fail to marshal.
//
// The API key travels in a header only. It is not logged, not placed in a URL
// and not part of any error text; neither is any response body text.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

const (
	waSource  = "whatsapp-osint"
	waHost    = "whatsapp-osint.p.rapidapi.com"
	waBaseURL = "https://" + waHost

	waMaxFields  = 40  // flattened Fields entries per claim
	waMaxDevices = 20  // per-device detail lines
	waClipLen    = 200 // longest value copied into Fields / Summary
)

// Endpoint names as they appear in PhoneClaim.Endpoint.
const (
	waEPPresence = "doublecheck"
	waEPAbout    = "about"
	waEPPhoto    = "photo"
	waEPBusiness = "business"
	waEPDevices  = "devices"
	waEPPrivacy  = "privacy"
)

// phonePresence is the verdict the presence endpoint's answer supports.
type phonePresence int

const (
	// phoneIndeterminate: the answer does not clearly say either way. The
	// remaining endpoints still run and nothing implies a confirmed account.
	phoneIndeterminate phonePresence = iota
	phonePresent
	phoneAbsent
)

// waError is a provider failure with the HTTP status that caused it (0 when the
// request never produced one). Its text is safe to show: no key, no body.
type waError struct {
	status int
	msg    string
	unsent bool // failed before any request left the host
}

func (e *waError) Error() string { return e.msg }

// waStatus returns the HTTP status behind err, or 0.
func waStatus(err error) int {
	var we *waError
	if errors.As(err, &we) {
		return we.status
	}
	return 0
}

// waSent reports whether a request for this call actually left the host.
func waSent(err error) bool {
	var we *waError
	return !(errors.As(err, &we) && we.unsent)
}

func waFail(endpoint, format string, a ...interface{}) error {
	return &waError{msg: "whatsapp-osint " + endpoint + ": " + fmt.Sprintf(format, a...)}
}

// waWrapErr turns a transport or status failure into a waError whose text
// carries no key and no body content.
func waWrapErr(endpoint string, err error) error {
	var se *httpStatusError
	if errors.As(err, &se) {
		switch se.Code {
		case http.StatusTooManyRequests:
			return &waError{status: se.Code, msg: "whatsapp-osint: rate limited (429)"}
		case http.StatusUnauthorized:
			return &waError{status: se.Code, msg: "whatsapp-osint " + endpoint + ": the provider rejected the API key (401)"}
		case http.StatusNotFound:
			return &waError{status: se.Code, msg: "whatsapp-osint " + endpoint + ": no data (404)"}
		}
		return &waError{status: se.Code, msg: fmt.Sprintf("whatsapp-osint %s: HTTP %d", endpoint, se.Code)}
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		// The wrapped URL names the number being looked up; keep only the cause.
		if ue.Timeout() {
			return waFail(endpoint, "request timed out")
		}
		err = ue.Err
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return waFail(endpoint, "request timed out")
	case errors.Is(err, context.Canceled):
		return waFail(endpoint, "request cancelled")
	}
	return waFail(endpoint, "request failed: %v", err)
}

// waFetch sends one request to the service and returns the body and its
// Content-Type. post sends {"phone":"<digits>"}; otherwise the number goes in
// the query string.
func waFetch(ctx context.Context, opts PhoneOptions, endpoint, path string, post bool, digits, accept string) ([]byte, string, error) {
	if strings.TrimSpace(opts.WhatsAppKey) == "" {
		return nil, "", &waError{unsent: true, msg: "whatsapp-osint " + endpoint + ": no API key configured"}
	}
	base := strings.TrimRight(opts.BaseURL, "/")
	if base == "" {
		base = waBaseURL
	}
	if opts.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, opts.Timeout)
		defer cancel()
	}

	var (
		req *http.Request
		err error
	)
	if post {
		payload, _ := json.Marshal(map[string]string{"phone": digits})
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(payload))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
		}
	} else {
		q := url.Values{"phone": {digits}}
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, base+path+"?"+q.Encode(), nil)
	}
	if err != nil {
		return nil, "", &waError{unsent: true, msg: "whatsapp-osint " + endpoint + ": could not build the request"}
	}
	req.Header.Set("User-Agent", httpUA)
	req.Header.Set("Accept", accept)
	req.Header.Set("X-RapidAPI-Key", opts.WhatsAppKey) // never logged
	req.Header.Set("X-RapidAPI-Host", waHost)

	c := opts.HTTPClient
	if c == nil {
		c = http.DefaultClient
	}
	body, ctype, err := doRawReq(ctx, c, req)
	if err != nil {
		return nil, "", waWrapErr(endpoint, err)
	}
	return body, ctype, nil
}

// waFetchJSON is waFetch for the endpoints that answer JSON. A body that does
// not parse is an error with no body text in it.
func waFetchJSON(ctx context.Context, opts PhoneOptions, endpoint, path string, post bool, digits string) ([]byte, interface{}, error) {
	body, _, err := waFetch(ctx, opts, endpoint, path, post, digits, "application/json")
	if err != nil {
		return nil, nil, err
	}
	v, err := waParseJSON(body)
	if err != nil {
		return nil, nil, waFail(endpoint, "the response was not valid JSON")
	}
	return body, v, nil
}

// waParseJSON decodes body into generic values, keeping numbers verbatim.
func waParseJSON(body []byte) (interface{}, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var v interface{}
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, errors.New("trailing data")
	}
	return v, nil
}

func waClaim(endpoint, kind, summary string) PhoneClaim {
	return PhoneClaim{Source: waSource, Endpoint: endpoint, Kind: kind, Summary: summary}
}

// waRawClaim is the "answered something we do not model" claim. body must be
// valid JSON.
func waRawClaim(endpoint string, body []byte) PhoneClaim {
	c := waClaim(endpoint, "raw", "the provider answered in a shape this console does not model; the raw body is kept")
	c.Raw = json.RawMessage(append([]byte(nil), body...))
	return c
}

func waClip(s string) string {
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > waClipLen {
		return string(r[:waClipLen]) + "…"
	}
	return s
}

// waScalar renders a JSON string, number or boolean as text.
func waScalar(v interface{}) (string, bool) {
	switch t := v.(type) {
	case string:
		return t, true
	case json.Number:
		return t.String(), true
	case bool:
		return strconv.FormatBool(t), true
	}
	return "", false
}

// waBool reads a JSON boolean, or the strings "true"/"false".
func waBool(v interface{}) (bool, bool) {
	switch t := v.(type) {
	case bool:
		return t, true
	case string:
		switch strings.ToLower(strings.TrimSpace(t)) {
		case "true":
			return true, true
		case "false":
			return false, true
		}
	}
	return false, false
}

func waInt(v interface{}) (int, bool) {
	switch t := v.(type) {
	case json.Number:
		n, err := strconv.Atoi(t.String())
		return n, err == nil
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(t))
		return n, err == nil
	}
	return 0, false
}

// waText returns m[key] as non-empty text.
func waText(m map[string]interface{}, key string) (string, bool) {
	s, ok := waScalar(m[key])
	s = strings.TrimSpace(s)
	return s, ok && s != ""
}

// waFlatten copies the scalar members of m into dst (key prefixed), in key
// order and up to the field cap.
func waFlatten(dst map[string]string, prefix string, m map[string]interface{}) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if len(dst) >= waMaxFields {
			return
		}
		if s, ok := waScalar(m[k]); ok {
			dst[prefix+k] = waClip(s)
		}
	}
}

// ── /wspic/dck — presence ────────────────────────────────────────────────

// waAbsentStatuses are the verification_status values that clearly say the
// number has no account. "verified" is deliberately not on either list: what it
// means is unmeasured.
var waAbsentStatuses = map[string]bool{
	"not registered": true, "not_registered": true, "unregistered": true,
	"not on whatsapp": true, "not_on_whatsapp": true,
	"not found": true, "not_found": true,
}

var waRegisteredKeys = []string{"registered", "exists", "is_registered", "on_whatsapp"}

// waPresenceVerdict applies the presence rule to a decoded /wspic/dck object:
// an explicit boolean (top level or inside profile_info) or a verification_status
// that clearly says "not registered". Evidence that disagrees with itself, and
// everything else, is indeterminate.
func waPresenceVerdict(obj map[string]interface{}) phonePresence {
	scopes := []map[string]interface{}{obj}
	if pi, ok := obj["profile_info"].(map[string]interface{}); ok {
		scopes = append(scopes, pi)
	}
	sawTrue, sawFalse := false, false
	for _, sc := range scopes {
		for _, k := range waRegisteredKeys {
			if b, ok := sc[k].(bool); ok {
				if b {
					sawTrue = true
				} else {
					sawFalse = true
				}
			}
		}
		if s, ok := sc["verification_status"].(string); ok && waAbsentStatuses[strings.ToLower(strings.TrimSpace(s))] {
			sawFalse = true
		}
	}
	switch {
	case sawTrue && sawFalse:
		return phoneIndeterminate
	case sawTrue:
		return phonePresent
	case sawFalse:
		return phoneAbsent
	}
	return phoneIndeterminate
}

// waRawPresence is the presence claim for an answer in a shape we do not model:
// it settles nothing, and says so.
func waRawPresence(body []byte) PhoneClaim {
	c := waRawClaim(waEPPresence, body)
	c.Summary = "presence check indeterminate: the provider answered in a shape this console does not model; the raw body is kept"
	return c
}

// waPresence asks /wspic/dck whether the number has an account, and keeps the
// whole body (it also carries profile and OSINT detail). The verdict lets the
// caller stop before disclosing the number to further endpoints. On any error
// the verdict is indeterminate; waStatus(err) tells 401/429 apart.
func waPresence(ctx context.Context, opts PhoneOptions, digits string) (PhoneClaim, phonePresence, error) {
	body, v, err := waFetchJSON(ctx, opts, waEPPresence, "/wspic/dck", false, digits)
	if err != nil {
		return PhoneClaim{}, phoneIndeterminate, err
	}
	obj, ok := v.(map[string]interface{})
	if !ok {
		return waRawPresence(body), phoneIndeterminate, nil
	}
	modelled := false
	for _, k := range append([]string{"profile_info", "verification_status", "last_seen", "osint_data"}, waRegisteredKeys...) {
		if _, has := obj[k]; has {
			modelled = true
		}
	}
	if !modelled {
		return waRawPresence(body), phoneIndeterminate, nil
	}

	verdict := waPresenceVerdict(obj)
	var summary string
	switch verdict {
	case phonePresent:
		summary = "provider reports a WhatsApp account for this number"
	case phoneAbsent:
		summary = "provider reports no WhatsApp account for this number"
	default:
		summary = "presence check indeterminate: the answer does not clearly say whether an account exists"
		if s, ok := waText(obj, "verification_status"); ok {
			summary += " (verification_status " + strconv.Quote(waClip(s)) + ")"
		}
	}
	c := waClaim(waEPPresence, "presence", summary)
	c.Fields = map[string]string{}
	waFlatten(c.Fields, "", obj)
	if pi, ok := obj["profile_info"].(map[string]interface{}); ok {
		waFlatten(c.Fields, "profile_info.", pi)
	}
	if len(c.Fields) == 0 {
		c.Fields = nil
	}
	c.Raw = json.RawMessage(append([]byte(nil), body...))
	return c, verdict, nil
}

// ── /about — status text ─────────────────────────────────────────────────

func waAbout(ctx context.Context, opts PhoneOptions, digits string) (PhoneClaim, error) {
	body, v, err := waFetchJSON(ctx, opts, waEPAbout, "/about", false, digits)
	if err != nil {
		return PhoneClaim{}, err
	}
	obj, ok := v.(map[string]interface{})
	if !ok {
		return waRawClaim(waEPAbout, body), nil
	}
	f := map[string]string{}
	text, hasText := waText(obj, "about")
	if !hasText {
		text, hasText = waText(obj, "status")
	}
	if hasText {
		f["status"] = waClip(text)
	}
	if s, ok := waText(obj, "last_seen"); ok {
		f["last_seen"] = waClip(s)
	}
	if s, ok := waScalar(obj["is_online"]); ok {
		f["is_online"] = s
	}
	if len(f) == 0 {
		if _, listed := obj["about"]; !listed {
			if _, listed = obj["status"]; !listed {
				return waRawClaim(waEPAbout, body), nil
			}
		}
	}
	summary := "no status text published"
	if hasText {
		summary = "status text: " + strconv.Quote(waClip(text))
	}
	c := waClaim(waEPAbout, "status", summary)
	if len(f) > 0 {
		c.Fields = f
	}
	return c, nil
}

// ── /bizos — business account ────────────────────────────────────────────

// waBizEntry is a business answer reduced to what both of its known shapes
// share.
type waBizEntry struct {
	isBusiness, hasFlag bool
	name, status, cat   string
	query               string
}

// waBusiness decodes either {is_business,business_name,verification_status,
// business_category} or [{isBusiness,verifiedName,query}] — the service has
// been documented with one and observed with the other.
func waBusiness(ctx context.Context, opts PhoneOptions, digits string) (PhoneClaim, error) {
	body, v, err := waFetchJSON(ctx, opts, waEPBusiness, "/bizos", true, digits)
	if err != nil {
		return PhoneClaim{}, err
	}
	var (
		e     waBizEntry
		found bool
		count = 1
	)
	switch t := v.(type) {
	case map[string]interface{}:
		e.isBusiness, e.hasFlag = waBool(t["is_business"])
		e.name, _ = waText(t, "business_name")
		e.status, _ = waText(t, "verification_status")
		e.cat, _ = waText(t, "business_category")
		found = e.hasFlag || e.name != "" || e.status != "" || e.cat != ""
	case []interface{}:
		count = len(t)
		for _, item := range t {
			m, ok := item.(map[string]interface{})
			if !ok {
				continue
			}
			e.isBusiness, e.hasFlag = waBool(m["isBusiness"])
			e.name, _ = waText(m, "verifiedName")
			e.query, _ = waText(m, "query")
			found = e.hasFlag || e.name != "" || e.query != ""
			if found {
				break
			}
		}
	}
	if !found {
		return waRawClaim(waEPBusiness, body), nil
	}

	f := map[string]string{}
	if e.hasFlag {
		f["is_business"] = strconv.FormatBool(e.isBusiness)
	}
	for k, s := range map[string]string{"business_name": e.name, "verification_status": e.status, "business_category": e.cat, "query": e.query} {
		if s != "" {
			f[k] = waClip(s)
		}
	}
	if count > 1 {
		f["entries"] = strconv.Itoa(count)
	}
	var summary string
	switch {
	case e.hasFlag && !e.isBusiness:
		summary = "not a business account"
	case e.name != "":
		summary = "business account: " + strconv.Quote(waClip(e.name))
	case e.hasFlag:
		summary = "business account"
	default:
		summary = "business details returned without a business flag"
	}
	c := waClaim(waEPBusiness, "business", summary)
	c.Fields = f
	return c, nil
}

// ── /devices — linked devices ────────────────────────────────────────────

// waDevices decodes `devices` as a list (count plus per-device detail) or as a
// bare integer (count only), plus total_devices and message.
func waDevices(ctx context.Context, opts PhoneOptions, digits string) (PhoneClaim, error) {
	body, v, err := waFetchJSON(ctx, opts, waEPDevices, "/devices", false, digits)
	if err != nil {
		return PhoneClaim{}, err
	}
	obj, ok := v.(map[string]interface{})
	if !ok {
		return waRawClaim(waEPDevices, body), nil
	}
	f := map[string]string{}
	count, haveCount := 0, false
	switch d := obj["devices"].(type) {
	case []interface{}:
		count, haveCount = len(d), true
		for i, item := range d {
			if i >= waMaxDevices {
				break
			}
			var s string
			if sc, ok := waScalar(item); ok {
				s = sc
			} else if b, err := json.Marshal(item); err == nil {
				s = string(b)
			}
			f["device_"+strconv.Itoa(i+1)] = waClip(s)
		}
	default:
		if n, ok := waInt(d); ok {
			count, haveCount = n, true
		}
	}
	if n, ok := waInt(obj["total_devices"]); ok {
		f["total_devices"] = strconv.Itoa(n)
		if !haveCount {
			count, haveCount = n, true
		}
	}
	if s, ok := waText(obj, "message"); ok {
		f["message"] = waClip(s)
	}
	if !haveCount && len(f) == 0 {
		return waRawClaim(waEPDevices, body), nil
	}
	summary := "the provider returned a message but no device count"
	if haveCount {
		f["count"] = strconv.Itoa(count)
		summary = fmt.Sprintf("%d linked device(s) reported", count)
	}
	c := waClaim(waEPDevices, "devices", summary)
	c.Fields = f
	return c, nil
}

// ── /privacy — visibility settings ───────────────────────────────────────

var waPrivacyKeys = []string{"profile_visibility", "last_seen", "read_receipts", "status_visibility", "profile_picture"}

// waPrivacy decodes five flat keys, or a `privacy` member that is an object of
// settings or a single string.
func waPrivacy(ctx context.Context, opts PhoneOptions, digits string) (PhoneClaim, error) {
	body, v, err := waFetchJSON(ctx, opts, waEPPrivacy, "/privacy", false, digits)
	if err != nil {
		return PhoneClaim{}, err
	}
	obj, ok := v.(map[string]interface{})
	if !ok {
		return waRawClaim(waEPPrivacy, body), nil
	}
	f := map[string]string{}
	for _, k := range waPrivacyKeys {
		if s, ok := waScalar(obj[k]); ok {
			f[k] = waClip(s)
		}
	}
	switch p := obj["privacy"].(type) {
	case map[string]interface{}:
		waFlatten(f, "", p)
	default:
		if s, ok := waScalar(p); ok && strings.TrimSpace(s) != "" {
			f["privacy"] = waClip(s)
		}
	}
	if len(f) == 0 {
		return waRawClaim(waEPPrivacy, body), nil
	}
	c := waClaim(waEPPrivacy, "privacy", fmt.Sprintf("%d privacy setting(s) reported", len(f)))
	c.Fields = f
	return c, nil
}

// ── /wspic/b64 — profile photo ───────────────────────────────────────────

// waPhoto fetches the profile picture. The answer is JSON with the image under
// data|image|base64, or bare base64 (optionally a data: URL), or prose saying
// there is no picture. The Content-Type is consulted first, then the body. The
// decoded bytes are typed by sniffing them; only image/* counts as a picture.
// The picture itself is returned in the PhonePhoto only, never in the claim.
func waPhoto(ctx context.Context, opts PhoneOptions, digits string) (PhoneClaim, *PhonePhoto, error) {
	body, ctype, err := waFetch(ctx, opts, waEPPhoto, "/wspic/b64", false, digits, "application/json, text/plain;q=0.9, */*;q=0.5")
	if err != nil {
		return PhoneClaim{}, nil, err
	}

	text := strings.TrimSpace(string(body))
	mt, _, _ := mime.ParseMediaType(ctype)
	asJSON := strings.HasSuffix(mt, "json") || strings.HasPrefix(text, "{") || strings.HasPrefix(text, "[") || strings.HasPrefix(text, `"`)

	if asJSON && !json.Valid(body) {
		return PhoneClaim{}, nil, waFail(waEPPhoto, "the response was not valid JSON")
	}
	var raw *PhoneClaim
	if asJSON {
		v, _ := waParseJSON(body)
		switch t := v.(type) {
		case string:
			text = t
		case map[string]interface{}:
			text = ""
			for _, k := range []string{"data", "image", "base64"} {
				if s, ok := t[k].(string); ok && strings.TrimSpace(s) != "" {
					text = s
					break
				}
			}
			if text == "" {
				c := waRawClaim(waEPPhoto, body)
				raw = &c
			}
		default:
			c := waRawClaim(waEPPhoto, body)
			raw = &c
		}
	}
	if raw != nil {
		return *raw, &PhonePhoto{Note: "the provider answered with JSON that carries no image field"}, nil
	}

	photo := waDecodePhoto(text)
	summary := "no profile picture"
	if photo.Present {
		summary = fmt.Sprintf("profile picture present (%s, %d bytes)", photo.MIME, photo.Bytes)
	}
	c := waClaim(waEPPhoto, "photo", summary)
	if photo.Present {
		c.Fields = map[string]string{"mime": photo.MIME, "bytes": strconv.Itoa(photo.Bytes)}
	}
	return c, photo, nil
}

// waDecodePhoto turns the provider's text into a PhonePhoto. Anything that is
// not base64 of an image — prose included — is Present:false with a note.
func waDecodePhoto(text string) *PhonePhoto {
	text = strings.TrimSpace(text)
	if text == "" {
		return &PhonePhoto{Note: "the provider returned an empty answer"}
	}
	if strings.HasPrefix(strings.ToLower(text), "data:") {
		if i := strings.Index(text, ","); i >= 0 {
			text = text[i+1:]
		}
	}
	// base64 may be wrapped over several lines; spaces are not allowed, so a
	// sentence stays a sentence.
	text = strings.NewReplacer("\r", "", "\n", "", "\t", "").Replace(text)

	var data []byte
	var err error
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if data, err = enc.DecodeString(text); err == nil {
			break
		}
	}
	if err != nil || len(data) == 0 {
		return &PhonePhoto{Note: "the provider answered with text instead of an image (most likely: no profile picture)"}
	}
	sniffed := http.DetectContentType(data)
	if mt, _, perr := mime.ParseMediaType(sniffed); perr == nil {
		sniffed = mt
	}
	if !strings.HasPrefix(sniffed, "image/") {
		return &PhonePhoto{Note: "the decoded payload is not an image (" + sniffed + ")"}
	}
	return &PhonePhoto{
		Present: true,
		MIME:    sniffed,
		Bytes:   len(data),
		DataURL: "data:" + sniffed + ";base64," + base64.StdEncoding.EncodeToString(data),
	}
}
