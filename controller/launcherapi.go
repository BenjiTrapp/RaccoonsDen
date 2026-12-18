package main

// Launcher and carrier API — the console side of pkg/htaweapon and pkg/stego.
//
// BOTH WERE BUILT, TESTED AND UNREACHABLE. pkg/stego has been complete and
// proven since it was written and had no endpoint at all; pkg/htaweapon was
// written with the container work and likewise. A capability nobody can invoke
// is indistinguishable from one that does not exist.
//
// THE TWO ARE GROUPED BECAUSE NEITHER CARRIES SHELLCODE. An HTA runs script, so
// it is a launcher like a LNK — it carries a COMMAND. A stego carrier holds
// arbitrary bytes but nothing executes them; something else has to extract and
// run them. Putting either beside the XLL/DLL builders would repeat the exact
// category error pkg/scfit's InputKind exists to prevent.

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"

	"internal/sync-mesh/pkg/htaweapon"
	"internal/sync-mesh/pkg/stego"
)

// POST /api/initaccess/hta
func handleInitAccessHTA(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	var req struct {
		Command    string `json:"command"`
		Engine     string `json:"engine"`
		Title      string `json:"title"`
		Hidden     bool   `json:"hidden"`
		ShowWindow bool   `json:"showWindow"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, map[string]string{"error": "bad request"})
		return
	}
	res, err := htaweapon.HTA(htaweapon.HTASpec{
		Command: req.Command, Engine: htaweapon.Engine(req.Engine),
		Title: req.Title, Hidden: req.Hidden, ShowWindow: req.ShowWindow,
	})
	if err != nil {
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	sum := sha256.Sum256([]byte(res.HTML))
	writeJSON(w, map[string]any{
		"ok":       true,
		"html":     res.HTML,
		"bytes":    len(res.HTML),
		"sha256":   hex.EncodeToString(sum[:]),
		"delivery": res.Delivery,
		"attack":   res.ATTACK,
		"restGaps": res.RestGaps,
	})
}

// POST /api/initaccess/wix — WiX SOURCE, and the response says so twice.
func handleInitAccessWiX(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	var req struct {
		ProductName  string `json:"productName"`
		Manufacturer string `json:"manufacturer"`
		Version      string `json:"version"`
		PayloadName  string `json:"payloadName"`
		RunCommand   string `json:"runCommand"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, map[string]string{"error": "bad request"})
		return
	}
	res, err := htaweapon.WiXSource(htaweapon.WiXSpec{
		ProductName: req.ProductName, Manufacturer: req.Manufacturer,
		Version: req.Version, PayloadName: req.PayloadName, RunCommand: req.RunCommand,
	})
	if err != nil {
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, map[string]any{
		"ok":     true,
		"source": res.Source,
		"bytes":  len(res.Source),
		// Named so the UI cannot label this "MSI" by accident: there is no
		// installer package in this response and none can be built here.
		"isMSI":     false,
		"buildWith": res.BuildWith,
		"attack":    res.ATTACK,
		"restGaps":  res.RestGaps,
	})
}

// GET /api/stego/info
func handleStegoInfo(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	type row struct {
		Key   string `json:"key"`
		Label string `json:"label"`
		Note  string `json:"note"`
	}
	var carriers []row
	for _, c := range stego.Carriers() {
		carriers = append(carriers, row{c.Key, c.Label, c.Note})
	}
	writeJSON(w, map[string]any{
		"carriers": carriers,
		"notes":    stego.Notes(),
	})
}

// POST /api/stego/embed — hide bytes in a PNG or WAV cover.
//
// THE COVER IS UPLOADED, NEVER FETCHED. A carrier built from a file the
// controller downloaded would make this endpoint an egress path, and a
// no-egress payload builder that quietly reaches out is worse than one that
// refuses.
func handleStegoEmbed(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	var req struct {
		Carrier    string `json:"carrier"` // "png" | "wav"
		CoverB64   string `json:"coverB64"`
		PayloadB64 string `json:"payloadB64"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, map[string]string{"error": "bad request"})
		return
	}
	cover, err := base64.StdEncoding.DecodeString(req.CoverB64)
	if err != nil || len(cover) == 0 {
		writeJSON(w, map[string]string{"error": "cover is missing or not valid base64"})
		return
	}
	payload, err := base64.StdEncoding.DecodeString(req.PayloadB64)
	if err != nil || len(payload) == 0 {
		writeJSON(w, map[string]string{"error": "payload is missing or not valid base64"})
		return
	}

	var res *stego.Result
	switch strings.ToLower(strings.TrimSpace(req.Carrier)) {
	case "", "png":
		res, err = stego.EmbedPNG(cover, payload)
	case "wav":
		res, err = stego.EmbedWAV(cover, payload)
	default:
		writeJSON(w, map[string]string{"error": "unknown carrier " + req.Carrier + " (want png or wav)"})
		return
	}
	if err != nil {
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	sum := sha256.Sum256(res.Bytes)

	// THE DETECTOR IS RUN ON OUR OWN OUTPUT. pkg/stego ships a statistical
	// analyser and its measured weakness is published (0.13 bits on PNG, 0.003
	// on WAV). Reporting what it says about the artefact just produced is the
	// honest thing: an operator should see how loud their own carrier is before
	// it travels, not read about it in a paper afterwards.
	var analysis any
	switch strings.ToLower(strings.TrimSpace(req.Carrier)) {
	case "", "png":
		if a, aerr := stego.AnalysePNG(res.Bytes); aerr == nil {
			analysis = a
		}
	case "wav":
		if a, aerr := stego.AnalyseWAV(res.Bytes); aerr == nil {
			analysis = a
		}
	}

	writeJSON(w, map[string]any{
		"ok":         true,
		"carrier":    res.Carrier,
		"bytes":      len(res.Bytes),
		"payloadLen": len(payload),
		"capacity":   res.Capacity,
		"used":       res.Used,
		// THE FILL RATIO IS THE NUMBER THAT MATTERS, not the byte count: a
		// carrier filled to 95 % has a low-bit plane that is almost pure
		// payload, and that is exactly what a chi-square test measures.
		"fillPct":  res.FillPct,
		"sha256":   hex.EncodeToString(sum[:]),
		"dataB64":  base64.StdEncoding.EncodeToString(res.Bytes),
		"selfScan": analysis,
		"notes":    append(res.Notes, stego.Notes()...),
	})
}

// POST /api/stego/extract — the other half, so a carrier can be verified before
// it is relied on.
func handleStegoExtract(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	var req struct {
		Carrier    string `json:"carrier"`
		CarrierB64 string `json:"carrierB64"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, map[string]string{"error": "bad request"})
		return
	}
	blob, err := base64.StdEncoding.DecodeString(req.CarrierB64)
	if err != nil || len(blob) == 0 {
		writeJSON(w, map[string]string{"error": "carrier is missing or not valid base64"})
		return
	}
	var payload []byte
	switch strings.ToLower(strings.TrimSpace(req.Carrier)) {
	case "", "png":
		payload, err = stego.ExtractPNG(blob)
	case "wav":
		payload, err = stego.ExtractWAV(blob)
	default:
		writeJSON(w, map[string]string{"error": "unknown carrier " + req.Carrier})
		return
	}
	if err != nil {
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	sum := sha256.Sum256(payload)
	writeJSON(w, map[string]any{
		"ok":      true,
		"bytes":   len(payload),
		"sha256":  hex.EncodeToString(sum[:]),
		"dataB64": base64.StdEncoding.EncodeToString(payload),
	})
}

// POST /api/stego/analyse — run the detector against someone else's carrier.
//
// Pointed at a file the operator did not make, this is the blue-team half of the
// same package: it answers "does this image look like it has an LSB payload in
// it", with the honest caveat that its sensitivity was measured and is poor.
func handleStegoAnalyse(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	var req struct {
		Carrier    string `json:"carrier"`
		CarrierB64 string `json:"carrierB64"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, map[string]string{"error": "bad request"})
		return
	}
	blob, err := base64.StdEncoding.DecodeString(req.CarrierB64)
	if err != nil || len(blob) == 0 {
		writeJSON(w, map[string]string{"error": "carrier is missing or not valid base64"})
		return
	}
	var a *stego.Analysis
	switch strings.ToLower(strings.TrimSpace(req.Carrier)) {
	case "", "png":
		a, err = stego.AnalysePNG(blob)
	case "wav":
		a, err = stego.AnalyseWAV(blob)
	default:
		writeJSON(w, map[string]string{"error": "unknown carrier " + req.Carrier})
		return
	}
	if err != nil {
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, map[string]any{"ok": true, "analysis": a, "notes": stego.Notes()})
}
