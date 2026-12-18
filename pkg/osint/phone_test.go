package osint

import (
	"sort"
	"strings"
	"testing"
)

func TestParsePhone(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		region  string
		valid   bool
		e164    string
		cc      string
		iso2    string
		country string // checked only when non-empty
		assumed bool
		source  string
		reason  string // substring, checked only when non-empty
	}{
		{name: "international plus, no region", raw: "+49 151 2345 6789", region: "",
			valid: true, e164: "+4915123456789", cc: "49", iso2: "DE", country: "Germany", source: "none"},
		{name: "national with picker region", raw: "0151 2345678", region: "DE",
			valid: true, e164: "+491512345678", cc: "49", iso2: "DE", assumed: true, source: "picker"},
		{name: "national, no region is refused", raw: "0151 2345678", region: "",
			valid: false, source: "none", reason: "no region"},
		{name: "00 prefix beats region", raw: "0049 151 2345678", region: "US",
			valid: true, e164: "+491512345678", cc: "49", iso2: "DE", source: "none"},
		{name: "plus beats a conflicting region", raw: "+44 20 7946 0958", region: "DE",
			valid: true, e164: "+442079460958", cc: "44", iso2: "GB", source: "none"},
		{name: "Italy keeps its zero", raw: "06 1234 5678", region: "IT",
			valid: true, e164: "+390612345678", cc: "39", iso2: "IT", assumed: true, source: "picker"},
		{name: "Italy with plus keeps its zero", raw: "+39 06 1234 5678", region: "",
			valid: true, e164: "+390612345678", cc: "39", iso2: "IT", source: "none"},
		{name: "NANP national", raw: "415 555 0100", region: "US",
			valid: true, e164: "+14155550100", cc: "1", iso2: "", country: "North America (NANP)", assumed: true, source: "picker"},
		{name: "NANP national with leading 1", raw: "1 415 555 0100", region: "US",
			valid: true, e164: "+14155550100", cc: "1", iso2: "", country: "North America (NANP)", assumed: true, source: "picker"},
		{name: "NANP punctuation", raw: "(415) 555-0100", region: "ca",
			valid: true, e164: "+14155550100", cc: "1", iso2: "", assumed: true, source: "picker"},
		{name: "NANP international", raw: "+1 415 555 0100", region: "",
			valid: true, e164: "+14155550100", cc: "1", iso2: "", country: "North America (NANP)", source: "none"},
		{name: "NANP region given as +1", raw: "415 555 0100", region: "+1",
			valid: true, e164: "+14155550100", cc: "1", iso2: "", assumed: true, source: "picker"},
		{name: "region is case-insensitive", raw: "0151 2345678", region: " de ",
			valid: true, e164: "+491512345678", cc: "49", iso2: "DE", assumed: true, source: "picker"},
		{name: "unknown region", raw: "0151 2345678", region: "XX",
			valid: false, source: "picker", reason: "unknown region"},
		{name: "unknown +code region", raw: "0151 2345678", region: "+999",
			valid: false, source: "picker", reason: "unknown region"},
		{name: "unknown region does not affect an international number", raw: "+49 151 2345 6789", region: "XX",
			valid: true, e164: "+4915123456789", cc: "49", iso2: "DE", source: "none"},
		{name: "too short", raw: "+49 123", valid: false, source: "none", reason: "too short"},
		{name: "too long", raw: "+49 1512 3456 7890 123", valid: false, source: "none", reason: "too long"},
		{name: "letters", raw: "+49 151 ABC", valid: false, source: "none", reason: "only digits"},
		{name: "empty", raw: "", valid: false, source: "none", reason: "no digits"},
		{name: "only separators", raw: " - ", region: "DE", valid: false, source: "none", reason: "no digits"},
		{name: "plus alone", raw: "+", valid: false, source: "none", reason: "no digits"},
		{name: "unassigned calling code", raw: "+999 1234 5678", valid: false, source: "none", reason: "calling code"},
		{name: "bare trunk zero after +49 is refused, not silently dropped", raw: "+490151 2345678", valid: false, source: "none", reason: "trunk prefix"},
		{name: "bare trunk zero after 0049 is refused", raw: "0049 0151 2345678", valid: false, source: "none", reason: "trunk prefix"},
		{name: "spaced bare trunk zero is refused", raw: "+49 0 151 2345678", valid: false, source: "none", reason: "trunk prefix"},
		{name: "bracketed (0) is dropped", raw: "+49 (0) 151 2345678", valid: true, e164: "+491512345678", cc: "49", iso2: "DE", source: "none"},
		{name: "bracketed (0) glued to the area code", raw: "+49 (0)40 555 0100", valid: true, e164: "+49405550100", cc: "49", iso2: "DE", source: "none"},
		{name: "bracketed (0) without spaces", raw: "+49(0)151 2345678", valid: true, e164: "+491512345678", cc: "49", iso2: "DE", source: "none"},
		{name: "bracketed (0) after 00", raw: "0049 (0)151 2345678", valid: true, e164: "+491512345678", cc: "49", iso2: "DE", source: "none"},
		{name: "bracketed (0) beats a region", raw: "+49 (0)151 2345678", region: "US", valid: true, e164: "+491512345678", cc: "49", iso2: "DE", source: "none"},
		{name: "bracketed (0) after a 2-digit code", raw: "+44 (0) 20 7946 0958", valid: true, e164: "+442079460958", cc: "44", iso2: "GB", source: "none"},
		{name: "(0) is not dropped for Italy, which keeps its zero", raw: "+39 (0) 6 1234 5678", valid: true, e164: "+390612345678", cc: "39", iso2: "IT", source: "none"},
		{name: "(0) somewhere else is not a trunk marker", raw: "+49 151 (0) 2345678", valid: true, e164: "+4915102345678", cc: "49", iso2: "DE", source: "none"},
		{name: "national input with (0) is untouched", raw: "(0)151 2345678", region: "DE", valid: true, e164: "+491512345678", cc: "49", iso2: "DE", assumed: true, source: "picker"},
		{name: "NANP 7 digits international", raw: "+1 555 0100", valid: false, source: "none", reason: "10 digits"},
		{name: "NANP 7 digits with region", raw: "555 0100", region: "US", valid: false, source: "picker", reason: "10 digits"},
		{name: "NANP 11 digits after the code", raw: "+1 415 555 01000", valid: false, source: "none", reason: "10 digits"},
		{name: "NANP area code starting 0", raw: "+1 015 555 0100", valid: false, source: "none", reason: "area code"},
		{name: "NANP area code starting 1", raw: "+1 115 555 0100", valid: false, source: "none", reason: "area code"},
		{name: "NANP region, leading-1 national with bad area code", raw: "1 115 555 0100", region: "US", valid: false, source: "picker", reason: "area code"},
		{name: "second plus", raw: "+49+151 2345678", valid: false, source: "none", reason: "only digits"},
		{name: "longest prefix: Bahamas is still NANP", raw: "+1 242 555 0123", region: "",
			valid: true, e164: "+12425550123", cc: "1", iso2: "", country: "North America (NANP)", source: "none"},
		{name: "longest prefix: 3 digits beat 2 (Ireland)", raw: "+353 87 123 4567", region: "",
			valid: true, e164: "+353871234567", cc: "353", iso2: "IE", country: "Ireland", source: "none"},
		{name: "longest prefix: Iceland vs Finland", raw: "+354 612 3456", region: "",
			valid: true, e164: "+3546123456", cc: "354", iso2: "IS", source: "none"},
		{name: "zone 7 is shared", raw: "+7 912 345 67 89", region: "",
			valid: true, e164: "+79123456789", cc: "7", iso2: "", country: "Russia / Kazakhstan", source: "none"},
		{name: "zone 7 national via RU region is refused", raw: "912 345 67 89", region: "RU",
			valid: false, source: "picker", reason: "with + or 00"},
		{name: "trunk 8 national via +7 is refused, not mangled", raw: "8 912 345 67 89", region: "+7",
			valid: false, source: "picker", reason: "trunk prefix"},
		{name: "trunk 8 national via RU is refused", raw: "8 912 345 67 89", region: "RU",
			valid: false, source: "picker", reason: "with + or 00"},
		{name: "trunk 8 national via KZ is refused", raw: "8 701 234 56 78", region: "KZ",
			valid: false, source: "picker", reason: "with + or 00"},
		{name: "trunk 8 national via BY is refused", raw: "8 029 123 45 67", region: "BY",
			valid: false, source: "picker", reason: "with + or 00"},
		{name: "trunk 8 national via LT is refused", raw: "8 612 34567", region: "LT",
			valid: false, source: "picker", reason: "with + or 00"},
		{name: "trunk 8 national via UZ is refused", raw: "8 90 123 45 67", region: "UZ",
			valid: false, source: "picker", reason: "with + or 00"},
		{name: "trunk 8 national via TM is refused", raw: "8 6 512 3456", region: "TM",
			valid: false, source: "picker", reason: "with + or 00"},
		{name: "trunk 06 national via HU is refused", raw: "06 30 123 4567", region: "HU",
			valid: false, source: "picker", reason: "06"},
		{name: "international HU stays valid", raw: "+36 30 123 4567", region: "HU",
			valid: true, e164: "+36301234567", cc: "36", iso2: "HU", source: "none"},
		{name: "international RU stays valid with a region", raw: "+7 912 345 67 89", region: "RU",
			valid: true, e164: "+79123456789", cc: "7", iso2: "", source: "none"},
		{name: "00 international BY stays valid", raw: "00375 29 123 45 67", region: "BY",
			valid: true, e164: "+375291234567", cc: "375", iso2: "BY", source: "none"},
		{name: "trunk-none region keeps leading zero", raw: "0123 456 789", region: "ES",
			valid: true, e164: "+340123456789", cc: "34", iso2: "ES", assumed: true, source: "picker"},
		{name: "slash separator", raw: "+49/151/2345678", region: "",
			valid: true, e164: "+491512345678", cc: "49", iso2: "DE", source: "none"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := ParsePhone(c.raw, c.region)
			if got.Valid != c.valid {
				t.Fatalf("Valid = %v, want %v (reason %q)", got.Valid, c.valid, got.Reason)
			}
			if got.RegionSource != c.source {
				t.Errorf("RegionSource = %q, want %q", got.RegionSource, c.source)
			}
			if got.Assumed != c.assumed {
				t.Errorf("Assumed = %v, want %v", got.Assumed, c.assumed)
			}
			if !c.valid {
				if got.Reason == "" {
					t.Error("invalid result carries no Reason")
				}
				if c.reason != "" && !strings.Contains(got.Reason, c.reason) {
					t.Errorf("Reason = %q, want it to contain %q", got.Reason, c.reason)
				}
				if got.E164 != "" || got.Digits != "" || got.WaMeURL != "" || got.CountryCode != "" || got.Country != "" {
					t.Errorf("invalid result leaks derived fields: %+v", got)
				}
				return
			}
			if got.Reason != "" {
				t.Errorf("valid result has Reason %q", got.Reason)
			}
			if got.E164 != c.e164 {
				t.Errorf("E164 = %q, want %q", got.E164, c.e164)
			}
			if got.Digits != strings.TrimPrefix(c.e164, "+") {
				t.Errorf("Digits = %q, want %q", got.Digits, strings.TrimPrefix(c.e164, "+"))
			}
			if got.WaMeURL != "https://wa.me/"+got.Digits {
				t.Errorf("WaMeURL = %q", got.WaMeURL)
			}
			if got.CountryCode != c.cc {
				t.Errorf("CountryCode = %q, want %q", got.CountryCode, c.cc)
			}
			if got.ISO2 != c.iso2 {
				t.Errorf("ISO2 = %q, want %q", got.ISO2, c.iso2)
			}
			if c.country != "" && got.Country != c.country {
				t.Errorf("Country = %q, want %q", got.Country, c.country)
			}
			if c.source == "none" && got.Region != "" {
				t.Errorf("Region = %q, want empty when the number carries its own code", got.Region)
			}
		})
	}
}

func TestParsePhoneRegionEcho(t *testing.T) {
	got := ParsePhone("0151 2345678", " de ")
	if got.Region != "DE" {
		t.Errorf("Region = %q, want normalised DE", got.Region)
	}
	if got := ParsePhone("415 555 0100", "+1"); got.Region != "+1" {
		t.Errorf("Region = %q, want +1", got.Region)
	}
}

func TestParsePhoneFromSource(t *testing.T) {
	got := ParsePhoneFrom("0151 2345678", "DE", "client")
	if !got.Valid || got.RegionSource != "client" || !got.Assumed {
		t.Errorf("client-derived region: %+v", got)
	}
	// The source describes the region; an international number does not use one.
	got = ParsePhoneFrom("+49 151 2345678", "DE", "client")
	if got.RegionSource != "none" || got.Assumed || got.Region != "" {
		t.Errorf("international number must drop region and source: %+v", got)
	}
	// An empty source falls back to picker, never to an empty provenance.
	if got := ParsePhoneFrom("0151 2345678", "DE", ""); got.RegionSource != "picker" {
		t.Errorf("empty source -> %q, want picker", got.RegionSource)
	}
	// No region means no provenance, whatever the caller said.
	if got := ParsePhoneFrom("0151 2345678", "", "client"); got.RegionSource != "none" {
		t.Errorf("no region -> %q, want none", got.RegionSource)
	}
}

func TestParsePhoneDigitBounds(t *testing.T) {
	for n := 2; n <= 16; n++ {
		raw := "+49" + strings.Repeat("1", n-2) // total digits = n
		got := ParsePhone(raw, "")
		want := n >= 8 && n <= 15
		if got.Valid != want {
			t.Errorf("%d digits: Valid = %v, want %v (%s)", n, got.Valid, want, got.Reason)
		}
	}
}

func TestPhoneRegionsCoverTrunkTable(t *testing.T) {
	if len(callingCodes) < 200 {
		t.Fatalf("only %d calling codes, want at least 200", len(callingCodes))
	}
	for cc, e := range callingCodes {
		switch e.trunk {
		case "0", "", "keep", "refuse":
		default:
			t.Errorf("+%s: trunk %q not in {0, \"\", keep, refuse}", cc, e.trunk)
		}
		if e.country == "" {
			t.Errorf("+%s has no country name", cc)
		}
		if n := len(cc); n < 1 || n > 3 || strings.Trim(cc, "0123456789") != "" || cc[0] == '0' {
			t.Errorf("+%s is not a 1-3 digit calling code", cc)
		}
		if e.iso2 != "" && (len(e.iso2) != 2 || e.iso2 != strings.ToUpper(e.iso2)) {
			t.Errorf("+%s: iso2 %q is not two upper-case letters", cc, e.iso2)
		}
	}
}

func TestPhoneCallingCodesPrefixFree(t *testing.T) {
	for a := range callingCodes {
		for b := range callingCodes {
			if a != b && strings.HasPrefix(b, a) {
				t.Errorf("+%s is a prefix of +%s: longest-prefix resolution would be ambiguous", a, b)
			}
		}
	}
}

func TestPhoneTrunkRules(t *testing.T) {
	for _, cc := range []string{"39", "378", "379"} {
		if callingCodes[cc].trunk != "keep" {
			t.Errorf("+%s must keep its leading zero", cc)
		}
	}
	if callingCodes["1"].trunk != "" {
		t.Error("NANP has no trunk 0")
	}
	for _, cc := range []string{"7", "36", "370", "375", "993", "998"} {
		if callingCodes[cc].trunk != "refuse" {
			t.Errorf("+%s has a trunk prefix the table cannot express: national input must be refused", cc)
		}
	}
	for _, cc := range []string{"49", "44", "33", "31", "43", "41", "46", "81", "91"} {
		if callingCodes[cc].trunk != "0" {
			t.Errorf("+%s should use trunk 0", cc)
		}
	}
	if callingCodes["1"].iso2 != "" || callingCodes["1"].country != "North America (NANP)" {
		t.Errorf("+1 must resolve to the zone, not a country: %+v", callingCodes["1"])
	}
}

func TestPhoneRegionsPicker(t *testing.T) {
	regions := PhoneRegions()
	if len(regions) < 200 {
		t.Fatalf("only %d picker regions", len(regions))
	}
	if !sort.SliceIsSorted(regions, func(i, j int) bool {
		return phoneSortKey.Replace(strings.ToLower(regions[i].Country)) < phoneSortKey.Replace(strings.ToLower(regions[j].Country))
	}) {
		t.Error("PhoneRegions is not sorted by country")
	}

	byISO := map[string]PhoneRegion{}
	zones := map[string]bool{}
	for _, r := range regions {
		if r.Country == "" || r.CC == "" {
			t.Errorf("incomplete region %+v", r)
		}
		if _, ok := callingCodes[r.CC]; !ok {
			t.Errorf("region %+v points at an unknown calling code", r)
		}
		if r.ISO2 == "" {
			zones[r.CC] = true
			continue
		}
		if _, dup := byISO[r.ISO2]; dup {
			t.Errorf("duplicate ISO2 %s in picker", r.ISO2)
		}
		byISO[r.ISO2] = r
	}
	for iso, cc := range map[string]string{"DE": "49", "US": "1", "CA": "1", "JM": "1", "RU": "7", "KZ": "7", "IE": "353", "IT": "39", "GB": "44", "JE": "44"} {
		if got := byISO[iso]; got.CC != cc {
			t.Errorf("%s -> +%s, want +%s", iso, got.CC, cc)
		}
		if regionCC[iso] != cc {
			t.Errorf("reverse index %s -> %q, want %q", iso, regionCC[iso], cc)
		}
	}
	for _, cc := range []string{"1", "7"} {
		if !zones[cc] {
			t.Errorf("shared zone +%s is missing from the picker", cc)
		}
	}
	// Every ISO2 the picker offers must be accepted back as a region.
	for iso := range byISO {
		if got := ParsePhone("123456789", iso); got.Reason != "" && strings.Contains(got.Reason, "unknown region") {
			t.Errorf("picker offers %s but ParsePhone rejects it", iso)
		}
	}
}
