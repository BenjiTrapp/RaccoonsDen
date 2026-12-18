package osint

// Country calling codes (ITU-T E.164) for the Phone tab's offline layer.
//
// Handwritten, no generator, no external data at runtime: the assignments are
// public ITU knowledge and change a few times a decade. A calling code names a
// COUNTRY (or a numbering zone); it says nothing about a carrier, because number
// portability moved the blocks. This table therefore answers "which country",
// never "which network".
//
// Shared zones are NOT resolved to a guess. "+1" is North America (NANP) with an
// empty ISO2, "+7" is Russia / Kazakhstan, "+262" is Réunion / Mayotte: naming
// one member would be an invention, and an invented country printed next to a
// number is exactly what the honesty contract forbids. The members still exist in
// the region picker (see phoneExtraRegions) so an operator can declare "I mean
// Canada" for a national-format input; the declared region is then reported as
// `Assumed`, and the parsed country stays the zone's.
//
// The trunk rule is what ParsePhone strips from a national-format number once a
// region is declared:
//
//	"0"      one leading 0 is the national trunk prefix (most of Europe, Asia, Africa)
//	""       no trunk prefix is stripped
//	"keep"   a leading 0 is part of the subscriber number (Italy, San Marino, Vatican)
//	"refuse" national-format input is refused: the trunk prefix is one this
//	         table cannot express (see below)
//
// HONEST LIMIT: this is one rule per calling code, not libphonenumber. Several
// countries use a different trunk prefix (Russia/Kazakhstan via +7, Belarus,
// Lithuania, Uzbekistan and Turkmenistan use 8; Hungary 06), and some number
// plans have exceptions per range. Those are marked "refuse": a national-format
// number from them is not turned into a plausible wrong E.164 — the parse is
// refused and the operator is asked to type it with + or 00, which stays valid.

import (
	"sort"
	"strings"
)

const (
	trunk0    = "0"
	trunkNone = ""
	trunkKeep = "keep"
	// trunkRefuse marks a calling code whose national trunk prefix is not 0 (or
	// not a single digit): national-format input is refused instead of guessed.
	trunkRefuse = "refuse"
)

// ccEntry is one calling code's country, ISO 3166-1 alpha-2 code (empty for a
// shared zone) and national trunk rule.
type ccEntry struct {
	iso2    string
	country string
	trunk   string
}

// PhoneRegion is one choice in the Phone tab's region picker. ISO2 is empty for
// a zone with no single country; the picker then sends "+<CC>".
type PhoneRegion struct {
	ISO2    string `json:"iso2"`
	Country string `json:"country"`
	CC      string `json:"cc"`
}

// callingCodes is keyed by the calling code's digits. It must stay prefix-free
// (no code is the start of another), which ITU numbering guarantees and
// TestPhoneCallingCodesPrefixFree enforces.
var callingCodes = map[string]ccEntry{
	// Zone 1 and 7: shared zones.
	"1": {"", "North America (NANP)", trunkNone},
	"7": {"", "Russia / Kazakhstan", trunkRefuse},

	// Zone 2: Africa and a few territories.
	"20":  {"EG", "Egypt", trunk0},
	"211": {"SS", "South Sudan", trunk0},
	"212": {"MA", "Morocco", trunk0},
	"213": {"DZ", "Algeria", trunk0},
	"216": {"TN", "Tunisia", trunkNone},
	"218": {"LY", "Libya", trunk0},
	"220": {"GM", "Gambia", trunkNone},
	"221": {"SN", "Senegal", trunkNone},
	"222": {"MR", "Mauritania", trunkNone},
	"223": {"ML", "Mali", trunkNone},
	"224": {"GN", "Guinea", trunkNone},
	"225": {"CI", "Côte d'Ivoire", trunkNone},
	"226": {"BF", "Burkina Faso", trunkNone},
	"227": {"NE", "Niger", trunkNone},
	"228": {"TG", "Togo", trunkNone},
	"229": {"BJ", "Benin", trunkNone},
	"230": {"MU", "Mauritius", trunkNone},
	"231": {"LR", "Liberia", trunk0},
	"232": {"SL", "Sierra Leone", trunk0},
	"233": {"GH", "Ghana", trunk0},
	"234": {"NG", "Nigeria", trunk0},
	"235": {"TD", "Chad", trunkNone},
	"236": {"CF", "Central African Republic", trunkNone},
	"237": {"CM", "Cameroon", trunkNone},
	"238": {"CV", "Cabo Verde", trunkNone},
	"239": {"ST", "São Tomé and Príncipe", trunkNone},
	"240": {"GQ", "Equatorial Guinea", trunkNone},
	"241": {"GA", "Gabon", trunkNone},
	"242": {"CG", "Congo", trunkNone},
	"243": {"CD", "DR Congo", trunk0},
	"244": {"AO", "Angola", trunkNone},
	"245": {"GW", "Guinea-Bissau", trunkNone},
	"246": {"IO", "British Indian Ocean Territory", trunkNone},
	"247": {"", "Ascension Island", trunkNone},
	"248": {"SC", "Seychelles", trunkNone},
	"249": {"SD", "Sudan", trunk0},
	"250": {"RW", "Rwanda", trunk0},
	"251": {"ET", "Ethiopia", trunk0},
	"252": {"SO", "Somalia", trunkNone},
	"253": {"DJ", "Djibouti", trunkNone},
	"254": {"KE", "Kenya", trunk0},
	"255": {"TZ", "Tanzania", trunk0},
	"256": {"UG", "Uganda", trunk0},
	"257": {"BI", "Burundi", trunkNone},
	"258": {"MZ", "Mozambique", trunkNone},
	"260": {"ZM", "Zambia", trunk0},
	"261": {"MG", "Madagascar", trunk0},
	"262": {"", "Réunion / Mayotte", trunk0},
	"263": {"ZW", "Zimbabwe", trunk0},
	"264": {"NA", "Namibia", trunk0},
	"265": {"MW", "Malawi", trunkNone},
	"266": {"LS", "Lesotho", trunkNone},
	"267": {"BW", "Botswana", trunkNone},
	"268": {"SZ", "Eswatini", trunkNone},
	"269": {"KM", "Comoros", trunkNone},
	"27":  {"ZA", "South Africa", trunk0},
	"290": {"SH", "Saint Helena", trunkNone},
	"291": {"ER", "Eritrea", trunk0},
	"297": {"AW", "Aruba", trunkNone},
	"298": {"FO", "Faroe Islands", trunkNone},
	"299": {"GL", "Greenland", trunkNone},

	// Zones 3 and 4: Europe.
	"30":  {"GR", "Greece", trunkNone},
	"31":  {"NL", "Netherlands", trunk0},
	"32":  {"BE", "Belgium", trunk0},
	"33":  {"FR", "France", trunk0},
	"34":  {"ES", "Spain", trunkNone},
	"350": {"GI", "Gibraltar", trunkNone},
	"351": {"PT", "Portugal", trunkNone},
	"352": {"LU", "Luxembourg", trunkNone},
	"353": {"IE", "Ireland", trunk0},
	"354": {"IS", "Iceland", trunkNone},
	"355": {"AL", "Albania", trunk0},
	"356": {"MT", "Malta", trunkNone},
	"357": {"CY", "Cyprus", trunkNone},
	"358": {"FI", "Finland", trunk0},
	"359": {"BG", "Bulgaria", trunk0},
	"36":  {"HU", "Hungary", trunkRefuse},
	"370": {"LT", "Lithuania", trunkRefuse},
	"371": {"LV", "Latvia", trunkNone},
	"372": {"EE", "Estonia", trunkNone},
	"373": {"MD", "Moldova", trunk0},
	"374": {"AM", "Armenia", trunk0},
	"375": {"BY", "Belarus", trunkRefuse},
	"376": {"AD", "Andorra", trunkNone},
	"377": {"MC", "Monaco", trunk0},
	"378": {"SM", "San Marino", trunkKeep},
	"379": {"VA", "Vatican City", trunkKeep},
	"380": {"UA", "Ukraine", trunk0},
	"381": {"RS", "Serbia", trunk0},
	"382": {"ME", "Montenegro", trunk0},
	"383": {"XK", "Kosovo", trunk0},
	"385": {"HR", "Croatia", trunk0},
	"386": {"SI", "Slovenia", trunk0},
	"387": {"BA", "Bosnia and Herzegovina", trunk0},
	"389": {"MK", "North Macedonia", trunk0},
	"39":  {"IT", "Italy", trunkKeep},
	"40":  {"RO", "Romania", trunk0},
	"41":  {"CH", "Switzerland", trunk0},
	"420": {"CZ", "Czechia", trunkNone},
	"421": {"SK", "Slovakia", trunk0},
	"423": {"LI", "Liechtenstein", trunkNone},
	"43":  {"AT", "Austria", trunk0},
	"44":  {"GB", "United Kingdom", trunk0},
	"45":  {"DK", "Denmark", trunkNone},
	"46":  {"SE", "Sweden", trunk0},
	"47":  {"NO", "Norway", trunkNone},
	"48":  {"PL", "Poland", trunkNone},
	"49":  {"DE", "Germany", trunk0},

	// Zone 5: Latin America and the Caribbean outside NANP.
	"500": {"FK", "Falkland Islands", trunkNone},
	"501": {"BZ", "Belize", trunkNone},
	"502": {"GT", "Guatemala", trunkNone},
	"503": {"SV", "El Salvador", trunkNone},
	"504": {"HN", "Honduras", trunkNone},
	"505": {"NI", "Nicaragua", trunkNone},
	"506": {"CR", "Costa Rica", trunkNone},
	"507": {"PA", "Panama", trunkNone},
	"508": {"PM", "Saint Pierre and Miquelon", trunk0},
	"509": {"HT", "Haiti", trunkNone},
	"51":  {"PE", "Peru", trunk0},
	"52":  {"MX", "Mexico", trunkNone},
	"53":  {"CU", "Cuba", trunk0},
	"54":  {"AR", "Argentina", trunk0},
	"55":  {"BR", "Brazil", trunk0},
	"56":  {"CL", "Chile", trunkNone},
	"57":  {"CO", "Colombia", trunkNone},
	"58":  {"VE", "Venezuela", trunk0},
	"590": {"GP", "Guadeloupe", trunk0},
	"591": {"BO", "Bolivia", trunkNone},
	"592": {"GY", "Guyana", trunkNone},
	"593": {"EC", "Ecuador", trunk0},
	"594": {"GF", "French Guiana", trunk0},
	"595": {"PY", "Paraguay", trunk0},
	"596": {"MQ", "Martinique", trunk0},
	"597": {"SR", "Suriname", trunkNone},
	"598": {"UY", "Uruguay", trunk0},
	"599": {"CW", "Curaçao", trunk0},

	// Zone 6: South-East Asia and Oceania.
	"60":  {"MY", "Malaysia", trunk0},
	"61":  {"AU", "Australia", trunk0},
	"62":  {"ID", "Indonesia", trunk0},
	"63":  {"PH", "Philippines", trunk0},
	"64":  {"NZ", "New Zealand", trunk0},
	"65":  {"SG", "Singapore", trunkNone},
	"66":  {"TH", "Thailand", trunk0},
	"670": {"TL", "Timor-Leste", trunkNone},
	"672": {"NF", "Norfolk Island", trunkNone},
	"673": {"BN", "Brunei", trunkNone},
	"674": {"NR", "Nauru", trunkNone},
	"675": {"PG", "Papua New Guinea", trunkNone},
	"676": {"TO", "Tonga", trunkNone},
	"677": {"SB", "Solomon Islands", trunkNone},
	"678": {"VU", "Vanuatu", trunkNone},
	"679": {"FJ", "Fiji", trunkNone},
	"680": {"PW", "Palau", trunkNone},
	"681": {"WF", "Wallis and Futuna", trunkNone},
	"682": {"CK", "Cook Islands", trunkNone},
	"683": {"NU", "Niue", trunkNone},
	"685": {"WS", "Samoa", trunkNone},
	"686": {"KI", "Kiribati", trunkNone},
	"687": {"NC", "New Caledonia", trunkNone},
	"688": {"TV", "Tuvalu", trunkNone},
	"689": {"PF", "French Polynesia", trunkNone},
	"690": {"TK", "Tokelau", trunkNone},
	"691": {"FM", "Micronesia", trunkNone},
	"692": {"MH", "Marshall Islands", trunk0},

	// Zone 8: East Asia.
	"81":  {"JP", "Japan", trunk0},
	"82":  {"KR", "South Korea", trunk0},
	"84":  {"VN", "Vietnam", trunk0},
	"850": {"KP", "North Korea", trunk0},
	"852": {"HK", "Hong Kong", trunkNone},
	"853": {"MO", "Macao", trunkNone},
	"855": {"KH", "Cambodia", trunk0},
	"856": {"LA", "Laos", trunk0},
	"86":  {"CN", "China", trunk0},
	"880": {"BD", "Bangladesh", trunk0},
	"886": {"TW", "Taiwan", trunk0},

	// Zone 9: Middle East, South and Central Asia.
	"90":  {"TR", "Türkiye", trunk0},
	"91":  {"IN", "India", trunk0},
	"92":  {"PK", "Pakistan", trunk0},
	"93":  {"AF", "Afghanistan", trunk0},
	"94":  {"LK", "Sri Lanka", trunk0},
	"95":  {"MM", "Myanmar", trunk0},
	"960": {"MV", "Maldives", trunkNone},
	"961": {"LB", "Lebanon", trunk0},
	"962": {"JO", "Jordan", trunk0},
	"963": {"SY", "Syria", trunk0},
	"964": {"IQ", "Iraq", trunk0},
	"965": {"KW", "Kuwait", trunkNone},
	"966": {"SA", "Saudi Arabia", trunk0},
	"967": {"YE", "Yemen", trunk0},
	"968": {"OM", "Oman", trunkNone},
	"970": {"PS", "Palestine", trunk0},
	"971": {"AE", "United Arab Emirates", trunk0},
	"972": {"IL", "Israel", trunk0},
	"973": {"BH", "Bahrain", trunkNone},
	"974": {"QA", "Qatar", trunkNone},
	"975": {"BT", "Bhutan", trunkNone},
	"976": {"MN", "Mongolia", trunk0},
	"977": {"NP", "Nepal", trunk0},
	"98":  {"IR", "Iran", trunk0},
	"992": {"TJ", "Tajikistan", trunkNone},
	"993": {"TM", "Turkmenistan", trunkRefuse},
	"994": {"AZ", "Azerbaijan", trunk0},
	"995": {"GE", "Georgia", trunk0},
	"996": {"KG", "Kyrgyzstan", trunk0},
	"998": {"UZ", "Uzbekistan", trunkRefuse},
}

// phoneExtraRegions are countries that share a calling code with a zone entry
// above. They exist so the picker can offer "Canada" or "Kazakhstan" and so
// the reverse index resolves them, but they never become the parsed Country:
// the number only proves the zone.
var phoneExtraRegions = []PhoneRegion{
	// NANP members.
	{"US", "United States", "1"}, {"CA", "Canada", "1"},
	{"AG", "Antigua and Barbuda", "1"}, {"AI", "Anguilla", "1"},
	{"AS", "American Samoa", "1"}, {"BB", "Barbados", "1"},
	{"BM", "Bermuda", "1"}, {"BS", "Bahamas", "1"},
	{"DM", "Dominica", "1"}, {"DO", "Dominican Republic", "1"},
	{"GD", "Grenada", "1"}, {"GU", "Guam", "1"},
	{"JM", "Jamaica", "1"}, {"KN", "Saint Kitts and Nevis", "1"},
	{"KY", "Cayman Islands", "1"}, {"LC", "Saint Lucia", "1"},
	{"MP", "Northern Mariana Islands", "1"}, {"MS", "Montserrat", "1"},
	{"PR", "Puerto Rico", "1"}, {"SX", "Sint Maarten", "1"},
	{"TC", "Turks and Caicos Islands", "1"}, {"TT", "Trinidad and Tobago", "1"},
	{"VC", "Saint Vincent and the Grenadines", "1"}, {"VG", "British Virgin Islands", "1"},
	{"VI", "US Virgin Islands", "1"},
	// Zone 7.
	{"RU", "Russia", "7"}, {"KZ", "Kazakhstan", "7"},
	// Other shared codes people actually type.
	{"JE", "Jersey", "44"}, {"GG", "Guernsey", "44"}, {"IM", "Isle of Man", "44"},
	{"RE", "Réunion", "262"}, {"YT", "Mayotte", "262"},
	{"AX", "Åland Islands", "358"}, {"SJ", "Svalbard and Jan Mayen", "47"},
	{"BL", "Saint Barthélemy", "590"}, {"MF", "Saint Martin", "590"},
	{"BQ", "Caribbean Netherlands", "599"},
}

// regionCC is the reverse index: ISO2 → calling code. Built once at init from
// the table plus phoneExtraRegions.
var regionCC map[string]string

func init() {
	regionCC = make(map[string]string, len(callingCodes)+len(phoneExtraRegions))
	for cc, e := range callingCodes {
		if e.iso2 != "" {
			regionCC[e.iso2] = cc
		}
	}
	for _, r := range phoneExtraRegions {
		regionCC[r.ISO2] = r.CC
	}
}

// phoneSortKey folds the few accented letters in country names so the picker
// sorts "Türkiye" and "Réunion" where a reader expects them.
var phoneSortKey = strings.NewReplacer("ç", "c", "é", "e", "ô", "o", "ü", "u", "å", "a", "ã", "a", "í", "i")

// PhoneRegions lists every region the picker can offer, sorted by country name.
// Shared zones (NANP, Russia / Kazakhstan, …) appear with an empty ISO2 so the
// UI can send "+<CC>" for them.
func PhoneRegions() []PhoneRegion {
	out := make([]PhoneRegion, 0, len(callingCodes)+len(phoneExtraRegions))
	for cc, e := range callingCodes {
		out = append(out, PhoneRegion{ISO2: e.iso2, Country: e.country, CC: cc})
	}
	out = append(out, phoneExtraRegions...)
	sort.Slice(out, func(i, j int) bool {
		a, b := phoneSortKey.Replace(strings.ToLower(out[i].Country)), phoneSortKey.Replace(strings.ToLower(out[j].Country))
		if a != b {
			return a < b
		}
		return out[i].CC < out[j].CC
	})
	return out
}

// resolveCallingCode returns the longest calling code that starts digits.
// Codes are 1–3 digits; the table is prefix-free so at most one matches.
func resolveCallingCode(digits string) (string, ccEntry, bool) {
	for n := 3; n >= 1; n-- {
		if len(digits) < n {
			continue
		}
		if e, ok := callingCodes[digits[:n]]; ok {
			return digits[:n], e, true
		}
	}
	return "", ccEntry{}, false
}

// resolveRegion turns the operator's region into a calling code. It accepts a
// case-insensitive ISO2 ("de") or "+<cc>" ("+1"), the latter for zones without
// a single country. The returned string is the normalised region ("DE", "+1").
func resolveRegion(region string) (norm, cc string, ok bool) {
	r := strings.TrimSpace(region)
	if strings.HasPrefix(r, "+") {
		code := strings.TrimPrefix(r, "+")
		if _, hit := callingCodes[code]; hit {
			return "+" + code, code, true
		}
		return r, "", false
	}
	up := strings.ToUpper(r)
	if code, hit := regionCC[up]; hit {
		return up, code, true
	}
	return r, "", false
}
