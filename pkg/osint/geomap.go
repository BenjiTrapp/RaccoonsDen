package osint

// BuildMap turns a set of discovered hosts into plottable world-map points,
// enriched with cloud-provider attribution. It composes the two-tier geo
// (geo.go) and cloud (cloud.go) machinery:
//
//   DEFAULT (zero egress): country-centroid placement from each host's Country
//   field + org/ASN cloud heuristic. Every host resolves offline; hosts in the
//   same country share a marker position.
//
//   OPT-IN Precise (egress): per-IP lat/lon/city via ip-api.com batch — real
//   marker spread instead of country stacks.
//
//   OPT-IN Cloud CIDR (egress): fetch the providers' published range lists and
//   match each IP precisely, overriding the heuristic label.
//
// The caller (controller) gates the two opt-in tiers behind explicit UI toggles
// and surfaces the direct-egress warning, exactly like the rest of pkg/osint.

import (
	"context"
	"net/http"
	"strings"
)

// MapHostInput is one host to place, taken from a prior scan (Host fields).
type MapHostInput struct {
	IP      string `json:"ip"`
	Country string `json:"country,omitempty"`
	Org     string `json:"org,omitempty"`
	ASN     string `json:"asn,omitempty"`
}

// MapPoint is one plotted marker.
type MapPoint struct {
	IP        string  `json:"ip"`
	Lat       float64 `json:"lat"`
	Lon       float64 `json:"lon"`
	Located   bool    `json:"located"`             // false ⇒ no coordinate could be derived (no country, precise failed)
	Precise   bool    `json:"precise"`             // true ⇒ per-IP coordinate (else country centroid)
	Country   string  `json:"country,omitempty"`   // resolved / passed-through country
	City      string  `json:"city,omitempty"`      // precise tier only
	Cloud     string  `json:"cloud,omitempty"`     // provider id ("aws", …) or ""
	CloudFrom string  `json:"cloudFrom,omitempty"` // "cidr" | "org" — how Cloud was decided
	CloudReg  string  `json:"cloudReg,omitempty"`  // provider region (CIDR tier)
	Org       string  `json:"org,omitempty"`
	ASN       string  `json:"asn,omitempty"`
}

// MapOptions toggles the two opt-in enrichment tiers.
type MapOptions struct {
	Precise    bool         // per-IP geolocation via ip-api.com (egress)
	Cloud      bool         // fetch provider CIDR lists + precise match (egress)
	HTTPClient *http.Client // shared proxy-aware client from the controller
}

// MapResult is the full plottable set.
type MapResult struct {
	Points  []MapPoint `json:"points"`
	Located int        `json:"located"` // how many points got a coordinate
	Precise bool       `json:"precise"` // precise tier was requested
	Cloud   bool       `json:"cloud"`   // CIDR tier was requested
	Note    string     `json:"note,omitempty"`
	Errors  []string   `json:"errors,omitempty"`
}

// BuildMap places and enriches the given hosts.
func BuildMap(ctx context.Context, inputs []MapHostInput, opts MapOptions) *MapResult {
	res := &MapResult{Precise: opts.Precise, Cloud: opts.Cloud}

	// 1) Baseline: country centroid + org/ASN cloud heuristic (zero egress).
	points := make([]MapPoint, 0, len(inputs))
	for _, in := range inputs {
		ip := strings.TrimSpace(in.IP)
		if ip == "" {
			continue
		}
		p := MapPoint{IP: ip, Country: in.Country, Org: in.Org, ASN: in.ASN}
		if c, ok := CountryCentroid(in.Country); ok {
			p.Lat, p.Lon, p.Located = c.Lat, c.Lon, true
		}
		if cloud := ClassifyCloudByOrg(in.Org, in.ASN); cloud != "" {
			p.Cloud, p.CloudFrom = cloud, "org"
		}
		points = append(points, p)
	}

	// 2) Precise per-IP geolocation (opt-in, egress).
	if opts.Precise && len(points) > 0 {
		ips := make([]string, len(points))
		for i, p := range points {
			ips[i] = p.IP
		}
		geo, err := GeoLocateBatch(ctx, opts.HTTPClient, ips)
		if err != nil {
			res.Errors = append(res.Errors, "geolocate: "+err.Error())
		} else {
			byIP := make(map[string]GeoPoint, len(geo))
			for _, g := range geo {
				byIP[g.IP] = g
			}
			for i := range points {
				g, ok := byIP[points[i].IP]
				if !ok || !g.OK {
					continue
				}
				points[i].Lat, points[i].Lon = g.Lat, g.Lon
				points[i].Located, points[i].Precise = true, true
				if g.City != "" {
					points[i].City = g.City
				}
				if g.Country != "" {
					points[i].Country = g.Country
				}
				// ip-api org/as can rescue a cloud label the scan lacked.
				if points[i].Cloud == "" {
					if cloud := ClassifyCloudByOrg(g.Org, g.AS); cloud != "" {
						points[i].Cloud, points[i].CloudFrom = cloud, "org"
					}
				}
				if points[i].Org == "" {
					points[i].Org = g.Org
				}
				if points[i].ASN == "" {
					points[i].ASN = g.AS
				}
			}
		}
	}

	// 3) Precise cloud CIDR match (opt-in, egress) — overrides the heuristic.
	if opts.Cloud && len(points) > 0 {
		cr := LoadCloudRanges(ctx, opts.HTTPClient, nil)
		res.Errors = append(res.Errors, cr.Errors...)
		if len(cr.Providers) > 0 {
			res.Note = "cloud CIDR ranges loaded: " + strings.Join(cr.Providers, ", ")
		}
		for i := range points {
			if prov, region, ok := cr.Lookup(points[i].IP); ok {
				points[i].Cloud, points[i].CloudFrom, points[i].CloudReg = prov, "cidr", region
			}
		}
	}

	for _, p := range points {
		if p.Located {
			res.Located++
		}
	}
	res.Points = points
	if res.Located == 0 && len(points) > 0 && !opts.Precise {
		res.Note = "no host carried a country — enable Precise geo to place them by IP"
	}
	return res
}
