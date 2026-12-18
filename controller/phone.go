package main

// Phone-number OSINT for the Recon card: POST /api/recon/phone.
//
// The local layer (pkg/osint ParsePhone) always runs. This file adds the two
// things only the controller can do because it holds the engagement store:
//
//   - the REGION: a national-format number needs a declared region. The
//     operator's pick wins; otherwise it is read off the client's own phone
//     number (the only country-shaped field a client row has); otherwise none.
//   - the CONTACT STOP: the `contacts` table (and the client's switchboard) hold
//     the engagement's CLIENT people — the sponsor who signed the ROE, the
//     white-cell contact. A match is a stop, not a scope confirmation: the
//     provider endpoints are not called unless the request overrides, and an
//     override is written to the engagement journal. No claim is ever made that
//     a number is "in scope"; the store does not know the targets.
//
// OPSEC: a provider lookup discloses the number and the key to RapidAPI and the
// API's operator. It egresses like the rest of Recon (mesh SOCKS5 when active,
// else direct). The key is resolved env-first, rides only a request header
// inside pkg/osint, and is never echoed, logged or put into the journal note.

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"internal/sync-mesh/pkg/engagement"
	"internal/sync-mesh/pkg/osint"
	"internal/sync-mesh/pkg/store"
)

// phoneHTTPClient builds the provider client; a package var so tests can swap in
// a transport that fails the test when it is used.
var phoneHTTPClient = reconHTTPClient

const phoneDisclosure = "Running a provider endpoint discloses this number and your key to RapidAPI and the API's operator; WhatsApp itself is never contacted."

const phoneStandingNote = "Every provider field is an unverified claim this console did not check. " + phoneDisclosure

const phoneStopNote = "This number matches a client contact, so no provider endpoint was called. Submit again with the override to look it up anyway; the override is recorded in the engagement journal."

// phoneRequest is the POST /api/recon/phone body.
type phoneRequest struct {
	Phone     string   `json:"phone"`
	Region    string   `json:"region"`
	Endpoints []string `json:"endpoints"` // missing or null ⇒ local layer only
	Override  bool     `json:"override"`
}

// phoneClientRegion derives a region from the first client phone that parses
// internationally: the ISO2 code, or "+<cc>" for a shared calling code. It
// returns ("", "none") when no client number carries a country code.
func phoneClientRegion(s *store.Store) (region, source string) {
	if s == nil {
		return "", "none"
	}
	clients, err := s.Clients()
	if err != nil {
		return "", "none"
	}
	for _, c := range clients {
		if strings.TrimSpace(c.Phone) == "" {
			continue
		}
		loc := osint.ParsePhone(c.Phone, "")
		if !loc.Valid {
			continue
		}
		if loc.ISO2 != "" {
			return loc.ISO2, "client"
		}
		return "+" + loc.CountryCode, "client"
	}
	return "", "none"
}

// phoneContactMatch compares the number against every stored contact phone and
// the clients' phones. Stored numbers are free text, so both sides go through
// the same parser. A national-format stored number is read under each region in
// regions (the client's own one and the one this lookup resolved, which differ
// when the operator picked a region for the target); a match under any of them
// is a hit, because a missed stop sends a client contact's number to the vendor.
// A stored number that parses under none is counted in unparsed rather than
// skipped silently. A contact hit wins over a client hit.
func phoneContactMatch(s *store.Store, digits string, regions []phoneRegionTry) (hit *osint.ContactHit, checked, unparsed int, err error) {
	contacts, err := s.Contacts("")
	if err != nil {
		return nil, 0, 0, err
	}
	clients, err := s.Clients()
	if err != nil {
		return nil, 0, 0, err
	}
	compare := func(stored string) bool {
		if strings.TrimSpace(stored) == "" {
			return false
		}
		parsed, match := false, false
		for _, r := range regions {
			loc := osint.ParsePhoneFrom(stored, r.region, r.source)
			if !loc.Valid {
				continue
			}
			parsed = true
			if loc.Digits == digits {
				match = true
				break
			}
		}
		if !parsed {
			unparsed++
			return false
		}
		checked++
		return match
	}
	for _, c := range contacts {
		if compare(c.Phone) && hit == nil {
			hit = &osint.ContactHit{Name: c.Name, Title: c.Title, Role: c.Role}
		}
	}
	for _, c := range clients {
		if compare(c.Phone) && hit == nil {
			hit = &osint.ContactHit{Name: c.Company, Role: "client switchboard"}
		}
	}
	return hit, checked, unparsed, nil
}

// phoneRegionTry is one region a stored contact number is read under.
type phoneRegionTry struct{ region, source string }

// phoneMatchRegions lists the regions stored numbers are compared under: the
// client-derived one first, then the lookup's own when it differs. An empty
// region still parses international stored numbers.
func phoneMatchRegions(clientRegion, clientSource, region, source string) []phoneRegionTry {
	out := []phoneRegionTry{{clientRegion, clientSource}}
	if !strings.EqualFold(strings.TrimSpace(region), strings.TrimSpace(clientRegion)) {
		out = append(out, phoneRegionTry{region, source})
	}
	return out
}

// phoneKnownEndpoints keeps the names LookupPhone would actually request, so an
// override is decided, and journalled, only over endpoints that are sent.
func phoneKnownEndpoints(names []string) []string {
	var out []string
	for _, n := range names {
		if osint.PhoneEndpointKnown(n) {
			out = append(out, strings.ToLower(strings.TrimSpace(n)))
		}
	}
	return out
}

// runPhone profiles one number. key is the caller-resolved WhatsApp key
// (env-first, else the store); empty ⇒ no provider request is made. The
// provider endpoints run only when the number is valid, a key exists, endpoints
// were selected, and either the number matches no client contact or the request
// overrides that stop.
func runPhone(ctx context.Context, s *store.Store, req phoneRequest, key string) osint.PhoneReport {
	phone := strings.TrimSpace(req.Phone)
	clientRegion, clientSource := phoneClientRegion(s)
	region, source := strings.TrimSpace(req.Region), "picker"
	if region == "" {
		region, source = clientRegion, clientSource
	}

	local := osint.ParsePhoneFrom(phone, region, source)
	var (
		hit              *osint.ContactHit
		checked, nonpars int
		matchErr         error
	)
	if local.Valid && s != nil {
		hit, checked, nonpars, matchErr = phoneContactMatch(s, local.Digits,
			phoneMatchRegions(clientRegion, clientSource, region, source))
	}

	endpoints := req.Endpoints
	known := phoneKnownEndpoints(endpoints)
	stopped := false
	overridden := false
	switch {
	case matchErr != nil:
		// The stop could not be evaluated, so nothing may be sent.
		endpoints = nil
	case hit != nil && len(known) > 0 && strings.TrimSpace(key) != "":
		if req.Override {
			overridden = true
		} else {
			endpoints, stopped = nil, true
		}
	}

	var noteErr error
	if overridden {
		noteErr = addPhoneOverrideNote(local.E164, hit, known)
	}

	client, via := phoneHTTPClient(15 * time.Second)
	rep := osint.LookupPhone(ctx, phone, osint.PhoneOptions{
		HTTPClient:   client,
		Timeout:      15 * time.Second,
		WhatsAppKey:  key,
		Endpoints:    endpoints,
		Region:       region,
		RegionSource: source,
	})
	rep.Via = via
	rep.Local.ContactHit = hit
	rep.Local.ContactsChecked = checked
	rep.Local.ContactsUnparsed = nonpars
	rep.Override = overridden
	rep.Stopped = stopped
	if matchErr != nil {
		rep.Errors = append(rep.Errors, "the client-contact check could not be done ("+matchErr.Error()+"): no provider request was sent")
	}
	if noteErr != nil {
		rep.Errors = append(rep.Errors, "the override could not be recorded in the engagement journal: "+noteErr.Error())
	}
	if rep.Local.Valid {
		switch {
		case stopped:
			rep.Note = phoneStopNote
		case rep.Note == "":
			rep.Note = phoneStandingNote
		default:
			rep.Note += " " + phoneDisclosure
		}
	}
	return rep
}

// addPhoneOverrideNote records, best-effort, that the operator looked up a
// client contact on purpose. The text never contains the key.
func addPhoneOverrideNote(e164 string, hit *osint.ContactHit, endpoints []string) error {
	name := getActiveEngagement()
	if name == "" {
		return errors.New("no active engagement")
	}
	who := hit.Name
	if hit.Title != "" {
		who += ", " + hit.Title
	}
	if hit.Role != "" {
		who += " (" + hit.Role + ")"
	}
	_, err := engagement.AddNote(name, engagement.Note{
		Text: "Phone OSINT override: " + e164 + " matches the client contact " + who +
			"; the provider lookup was run anyway (endpoints: " + strings.Join(endpoints, ", ") + ").",
		Tags:     []string{"recon", "phone", "override"},
		Operator: operatorName,
	})
	return err
}

// POST /api/recon/phone {phone, region?, endpoints?, override?} → osint.PhoneReport
// (not persisted).
func handleReconPhone(w http.ResponseWriter, r *http.Request) {
	s, ok := storeOr409(w)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST")
		return
	}
	var body phoneRequest
	if err := decodeBody(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if strings.TrimSpace(body.Phone) == "" {
		writeErr(w, http.StatusBadRequest, "phone required")
		return
	}
	key, _ := resolveReconKey(s, reconKeyByName("whatsapp_key"))
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	writeJSON(w, runPhone(ctx, s, body, key))
}
