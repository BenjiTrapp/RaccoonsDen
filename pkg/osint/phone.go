package osint

// Phone-number OSINT: the local layer.
//
// A phone profile has two kinds of content and this file keeps them apart by
// TYPE, not by styling:
//
//   - PhoneLocal holds only facts this console derived itself — E.164 parse,
//     country from the calling code, a wa.me link, a client-contact match. It is
//     keyless, makes no request and is always present.
//   - PhoneClaim holds only what a third-party provider asserted. Verified is
//     always false, and no code path promotes a claim into Local.
//
// HONESTY: ParsePhone is not libphonenumber. It resolves a calling code to a
// COUNTRY (or a shared zone such as NANP) and never to a carrier — number
// portability makes any offline carrier claim wrong. The national-format path
// guesses nothing: it needs a region the operator (or the client's own phone
// number) declared, applies one trunk rule per calling code, and reports
// `Assumed` so a country that came from the region is never mistaken for one the
// number itself proved. The E.164 that would be sent is what the UI shows for
// confirmation before any request leaves the host.

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// PhoneOptions configures a provider lookup.
type PhoneOptions struct {
	HTTPClient   *http.Client
	Timeout      time.Duration // per request, when non-zero
	WhatsAppKey  string
	Endpoints    []string // provider endpoints selected by the operator
	BaseURL      string   // empty ⇒ the real service; set by tests
	Region       string
	RegionSource string
}

// PhoneReport is one number's profile: facts this console derived itself, and
// the unverified claims a third-party provider made about it.
type PhoneReport struct {
	Input    string       `json:"input"`
	Local    PhoneLocal   `json:"local"`
	Claims   []PhoneClaim `json:"claims,omitempty"`
	Photo    *PhonePhoto  `json:"photo,omitempty"`
	Sources  []string     `json:"sources,omitempty"`  // providers that answered
	Requests int          `json:"requests"`           // HTTP requests actually made
	Errors   []string     `json:"errors,omitempty"`   // non-fatal, per endpoint
	Via      string       `json:"via,omitempty"`      // filled by the controller
	Note     string       `json:"note,omitempty"`     // standing caveat
	Override bool         `json:"override,omitempty"` // client-contact stop was overridden
	Stopped  bool         `json:"stopped,omitempty"`  // client-contact stop held selected endpoints back
}

// PhoneLocal is everything this console determined about a number without
// asking anyone.
type PhoneLocal struct {
	Valid        bool   `json:"valid"`
	Digits       string `json:"digits"`                 // E.164 digits, no '+'
	E164         string `json:"e164"`                   // "+4915123456789"
	CountryCode  string `json:"countryCode"`            // "49"
	Country      string `json:"country,omitempty"`      // "Germany"
	ISO2         string `json:"iso2,omitempty"`         // "DE"; empty for a shared zone
	Region       string `json:"region,omitempty"`       // region applied to a national-format input
	RegionSource string `json:"regionSource,omitempty"` // "picker" | "client" | "none"
	Assumed      bool   `json:"assumed"`                // country came from Region, not from the number
	WaMeURL      string `json:"waMeUrl,omitempty"`
	Reason       string `json:"reason,omitempty"` // why Valid is false

	ContactHit       *ContactHit `json:"contactHit,omitempty"`
	ContactsChecked  int         `json:"contactsChecked"`  // stored numbers compared against this one
	ContactsUnparsed int         `json:"contactsUnparsed"` // stored numbers that did not parse, skipped
}

// ContactHit fires when the number matches a row in the engagement's `contacts`
// table. That table holds the CLIENT's people — the sponsor who signed the ROE,
// the white-cell contact for deconfliction — so a hit is a STOP, not a scope
// confirmation.
type ContactHit struct {
	Name  string `json:"name"`
	Title string `json:"title,omitempty"`
	Role  string `json:"role,omitempty"`
}

// PhoneClaim is ONE assertion by ONE provider. Verified is always false — the
// field exists so the UI and the report cannot forget what this is.
type PhoneClaim struct {
	Source   string            `json:"source"`
	Endpoint string            `json:"endpoint"`         // "about" | "business" | …
	Kind     string            `json:"kind"`             // "presence"|"status"|"business"|"devices"|"privacy"|"raw"
	Summary  string            `json:"summary"`          // one line for the row
	Fields   map[string]string `json:"fields,omitempty"` // flattened detail
	Verified bool              `json:"verified"`         // always false
	Raw      json.RawMessage   `json:"raw,omitempty"`    // kept for doublecheck
}

// PhonePhoto is a provider-supplied profile picture. It is a real person's
// photograph: it is handed to the browser as a data URL and never saved or
// stored by a lookup.
type PhonePhoto struct {
	Present bool   `json:"present"`
	MIME    string `json:"mime,omitempty"`
	Bytes   int    `json:"bytes,omitempty"`
	DataURL string `json:"dataUrl,omitempty"`
	Note    string `json:"note,omitempty"`
}

// Region sources reported in PhoneLocal.RegionSource.
const (
	phoneRegionPicker = "picker"
	phoneRegionNone   = "none"
)

// E.164 allows at most 15 digits; below 8 no real subscriber number exists
// once a calling code is included.
const (
	phoneMinDigits = 8
	phoneMaxDigits = 15
)

// phoneSeparators are the characters operators put between digit groups.
var phoneSeparators = strings.NewReplacer(" ", "", "-", "", ".", "", "/", "", "(", "", ")", "")

// ParsePhone parses raw phone input. Pure: no I/O, no lookup. region is the
// operator's declared region for a national-format number; see ParsePhoneFrom.
func ParsePhone(raw, region string) PhoneLocal {
	return ParsePhoneFrom(raw, region, phoneRegionPicker)
}

// ParsePhoneFrom is ParsePhone with the provenance of region spelled out, so a
// region the controller derived from the client's own phone number can be
// reported as "client" instead of "picker". source is ignored when region is
// empty or when the number carries its own country code.
//
// Rules, in order:
//   - separators (space - . / ( )) are stripped; any other non-digit is refused;
//   - a leading "+" or "00" means international and WINS over region, which is
//     then dropped from the result (Region "", RegionSource "none", not Assumed);
//   - anything else is national: it needs a known region, has that region's
//     trunk prefix stripped, and gets the region's calling code prepended; a
//     region whose trunk prefix the table cannot express refuses national input;
//   - a written "(0)" straight after an international prefix and a trunk-0
//     calling code ("+49 (0)40 …") is dropped; a bare 0 there is refused;
//   - the E.164 digit count must be 8–15 and begin with a known calling code;
//   - under calling code 1 the national part must be a 10-digit NANP number
//     whose area code does not start with 0 or 1.
func ParsePhoneFrom(raw, region, source string) PhoneLocal {
	loc := PhoneLocal{RegionSource: phoneRegionNone}
	s := phoneSeparators.Replace(dropBracketedTrunk(strings.TrimSpace(raw)))

	international := false
	switch {
	case strings.HasPrefix(s, "+"):
		international, s = true, s[1:]
	case strings.HasPrefix(s, "00"):
		international, s = true, s[2:]
	}

	if s == "" {
		loc.Reason = "no digits in the input"
		return loc
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			loc.Reason = "the number may contain only digits, a leading +, and the separators space - . / ( )"
			return loc
		}
	}

	var digits string
	assumed := false
	if international {
		digits = s
	} else {
		if strings.TrimSpace(region) == "" {
			loc.Reason = "national-format number with no region: start it with + and the country code, or choose a region"
			return loc
		}
		norm, cc, ok := resolveRegion(region)
		loc.Region = norm
		if source == "" {
			source = phoneRegionPicker
		}
		loc.RegionSource = source
		if !ok {
			loc.Reason = "unknown region " + `"` + strings.TrimSpace(region) + `"` + ": use a two-letter country code or +<calling code>"
			return loc
		}
		if callingCodes[cc].trunk == trunkRefuse {
			loc.Reason = "national-format input for " + norm + " is not parsed here: its trunk prefix (8, or 06 in Hungary) is not modelled, so type the number with + or 00 and the country code"
			return loc
		}
		national := s
		switch {
		case cc == "1" && len(national) == 11 && national[0] == '1':
			// NANP numbers are often typed with the trunk digit 1 in front.
			national = national[1:]
		case callingCodes[cc].trunk == trunk0 && national[0] == '0':
			national = national[1:]
		}
		digits = cc + national
		assumed = true
	}

	if len(digits) < phoneMinDigits {
		loc.Reason = "too short for an international number (E.164 needs at least 8 digits including the country code)"
		return loc
	}
	if len(digits) > phoneMaxDigits {
		loc.Reason = "too long for an international number (E.164 allows at most 15 digits)"
		return loc
	}
	cc, entry, ok := resolveCallingCode(digits)
	if !ok {
		loc.Reason = "the number does not start with a known country calling code"
		return loc
	}
	// A 0 right after the country code of a trunk-0 country is never part of a
	// number; silently sending it would disclose the wrong one. The written
	// "(0)" form was already handled above, so what is left is the bare 0.
	if international && entry.trunk == trunk0 && strings.HasPrefix(digits[len(cc):], "0") {
		loc.Reason = "a 0 directly after +" + cc + " is the national trunk prefix: remove it"
		return loc
	}
	if cc == "1" {
		if nat := digits[1:]; len(nat) != 10 {
			loc.Reason = "a North American (+1) number has 10 digits after the country code, not " + strconv.Itoa(len(nat))
			return loc
		} else if nat[0] == '0' || nat[0] == '1' {
			loc.Reason = "a North American (+1) area code cannot start with 0 or 1"
			return loc
		}
	}

	if international {
		loc.Region, loc.RegionSource = "", phoneRegionNone
	}
	loc.Valid = true
	loc.Assumed = assumed
	loc.Digits = digits
	loc.E164 = "+" + digits
	loc.CountryCode = cc
	loc.Country = entry.country
	loc.ISO2 = entry.iso2
	loc.WaMeURL = "https://wa.me/" + digits
	return loc
}

// bracketedTrunk finds the written "(0)" that follows a country code in print:
// "+49 (0)40 555 0100", "+49(0)151 …".
var bracketedTrunk = regexp.MustCompile(`^(\+|00)([\s.\-/]*\d[\d\s.\-/]*?)\(\s*0\s*\)`)

// dropBracketedTrunk removes a literal "(0)" that sits directly after the
// country code of an international number whose country uses a trunk 0. Only
// that exact written form is accepted; anything else is left for the normal
// rules, which refuse a bare 0 in that position.
func dropBracketedTrunk(s string) string {
	m := bracketedTrunk.FindStringSubmatchIndex(s)
	if m == nil {
		return s
	}
	before := phoneSeparators.Replace(s[m[4]:m[5]])
	cc, entry, ok := resolveCallingCode(before)
	if !ok || cc != before || entry.trunk != trunk0 {
		return s
	}
	return s[:m[5]] + s[m[1]:]
}

// PhoneSourceInfo is the phone tab's source chip. It is the hunt chip type, so
// the same renderer draws it.
type PhoneSourceInfo = HuntSourceInfo

// PhoneSources lists the phone sources for the UI chips. waKeyed says whether a
// WhatsApp key is resolvable (env or store); the key itself never appears here.
func PhoneSources(waKeyed bool) []PhoneSourceInfo {
	return []PhoneSourceInfo{
		{ID: "local", Name: "Local parse (E.164, country, wa.me link)", Category: "local", Enabled: true,
			Note: "derived on this host from the digits alone — no key, no request leaves"},
		{ID: waSource, Name: "WhatsApp OSINT (RapidAPI)", Category: "provider", Keyed: true, Enabled: waKeyed,
			Hint: hintIf(!waKeyed, "add a WhatsApp OSINT (RapidAPI) key in Settings ▸ Engagement ▸ Recon API keys, or set $RD_WHATSAPP_KEY"),
			Note: "third-party claims, never verified here; every request discloses the number to the vendor"},
	}
}

const (
	phoneDefaultTimeout = 15 * time.Second
	phoneCaveat         = "Provider answers are unverified claims; this console did not check them."
)

// phoneFollowUps is the order the selected endpoints run in, after presence.
var phoneFollowUps = []string{waEPAbout, waEPPhoto, waEPBusiness, waEPDevices, waEPPrivacy}

// PhoneEndpointKnown reports whether name (case and surrounding space ignored)
// is a provider endpoint LookupPhone would actually request. Any other name is
// dropped with an Errors entry and nothing is sent for it.
func PhoneEndpointKnown(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case waEPPresence, waEPAbout, waEPPhoto, waEPBusiness, waEPDevices, waEPPrivacy:
		return true
	}
	return false
}

// LookupPhone profiles one number. The local layer always runs. Provider
// endpoints run only for a valid number, with a key, and with at least one
// endpoint selected. Presence (doublecheck) goes first and alone: when it says
// the number has no account, or when the provider refuses the key or the rate,
// nothing else is sent, because each further request would disclose the number
// again for no gain. Every other failure is appended to Errors and the lookup
// carries on. "doublecheck" is accepted as a selection so a caller can ask for
// the presence check on its own.
func LookupPhone(ctx context.Context, raw string, opts PhoneOptions) PhoneReport {
	rep := PhoneReport{Input: raw}
	rep.Local = ParsePhoneFrom(raw, opts.Region, opts.RegionSource)
	if !rep.Local.Valid {
		return rep
	}

	selected := map[string]bool{}
	for _, name := range opts.Endpoints {
		n := strings.ToLower(strings.TrimSpace(name))
		switch {
		case PhoneEndpointKnown(n):
			selected[n] = true
		default:
			rep.Errors = append(rep.Errors, "unknown endpoint "+strconv.Quote(waClip(name))+": ignored, nothing was sent for it")
		}
	}
	if len(selected) == 0 {
		return rep
	}
	if strings.TrimSpace(opts.WhatsAppKey) == "" {
		rep.Errors = append(rep.Errors, "no WhatsApp OSINT key is configured: only the local parse was done, nothing was sent")
		return rep
	}

	if opts.HTTPClient == nil {
		opts.HTTPClient = &http.Client{}
	}
	if opts.Timeout <= 0 {
		opts.Timeout = phoneDefaultTimeout
	}
	digits := rep.Local.Digits
	rep.Note = phoneCaveat

	add := func(c PhoneClaim) {
		rep.Claims = append(rep.Claims, c)
		if len(rep.Sources) == 0 {
			rep.Sources = []string{waSource}
		}
	}
	// call records one provider call: the request count, and the error if any.
	call := func(err error) bool {
		if waSent(err) {
			rep.Requests++
		}
		if err != nil {
			rep.Errors = append(rep.Errors, err.Error())
			return false
		}
		return true
	}

	if cerr := ctx.Err(); cerr != nil {
		rep.Errors = append(rep.Errors, "lookup cancelled before the first request: nothing was sent")
		return rep
	}

	pc, verdict, err := waPresence(ctx, opts, digits)
	if call(err) {
		add(pc)
	}
	pending := 0
	for _, ep := range phoneFollowUps {
		if selected[ep] {
			pending++
		}
	}
	switch status := waStatus(err); {
	case verdict == phoneAbsent:
		rep.Note = "This number is not on WhatsApp, per the provider; the remaining endpoints were skipped. " + phoneCaveat
		return rep
	case status == http.StatusUnauthorized || status == http.StatusTooManyRequests:
		if pending > 0 {
			rep.Errors = append(rep.Errors, "the remaining "+strconv.Itoa(pending)+" endpoint(s) were skipped: they would fail the same way and each one discloses the number again")
		}
		return rep
	}

	for _, ep := range phoneFollowUps {
		if !selected[ep] {
			continue
		}
		if cerr := ctx.Err(); cerr != nil {
			rep.Errors = append(rep.Errors, "lookup cancelled: "+ep+" and later endpoints were not requested")
			break
		}
		var (
			c     PhoneClaim
			photo *PhonePhoto
			err   error
		)
		switch ep {
		case waEPAbout:
			c, err = waAbout(ctx, opts, digits)
		case waEPPhoto:
			c, photo, err = waPhoto(ctx, opts, digits)
		case waEPBusiness:
			c, err = waBusiness(ctx, opts, digits)
		case waEPDevices:
			c, err = waDevices(ctx, opts, digits)
		case waEPPrivacy:
			c, err = waPrivacy(ctx, opts, digits)
		}
		if call(err) {
			add(c)
			if photo != nil {
				rep.Photo = photo
			}
		}
	}
	return rep
}
