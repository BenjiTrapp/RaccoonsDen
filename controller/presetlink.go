package main

// THE PRESET LINK: a URL an operator hands to a colleague that opens the
// Evasion Builder with a chosen relay posture already in the form.
//
// WHAT MAKES IT SAFE TO HAND OVER, and each of these is a property a test
// holds rather than a promise this comment makes:
//
//   - IT CARRIES NO AUTHORITY. The link is not a pointer to a posture stored on
//     this controller; it IS the posture, compressed into the URL fragment. The
//     controller never resolves one — there is no handler that takes a link and
//     answers with a posture, and /api/presetlink serves only the schema the
//     page needs to READ a link. So a link works from a colleague's own
//     console, outlives this process, grants nothing, and cannot be used to ask
//     this controller for anything.
//
//   - THE PAYLOAD IS A FRAGMENT, NOT A QUERY STRING. A fragment is not part of
//     the request line a server logs and not part of a Referer header; a query
//     string is both. That is the whole reason for the `#`, and
//     presetLinkQueryLeaks asserts it on what the encoder emits rather than
//     leaving it to this paragraph. The decoder refuses a payload handed over
//     as `?t=…` for the same reason.
//
//   - IT IS REFUSED, NOT TRIMMED. A link carrying a field outside
//     presetLinkFields is refused and the field is NAMED. Stripping it silently
//     would leave the operator believing they shared something they did not —
//     or that they did not share something they did — and neither reading is
//     checkable from the link. The same applies in both directions of the
//     schema: an unknown field and a missing one both fail the WHOLE link,
//     because a posture assembled from the fields this build happens to
//     recognise is a posture nobody chose.
//
//   - NO FIELD IS FREE TEXT. Every value except the schema number belongs to a
//     closed vocabulary pkg/evasion owns, so there is no field a PSK, a LOTS
//     token, a signing key, a meeting id, a relay hostname or a peer id could
//     ride in — and TestEveryFieldInTheLinkIsAClosedVocabulary fails if a
//     later field breaks that. The /rly sequence's FIRST answer is a peer id
//     and it is deliberately absent: a posture is a decision about a kit, and a
//     peer id is a target.
//
// WHAT VALIDATES IT. Nothing here. The transport is classified by
// rlyRelayCapOf, the two enums by rlyEnumRefusal and the preset by
// rlyPresetRefusal — the same three functions `rly step` and POST /api/rly/plan
// answer with, so the link cannot accept a posture the terminal would refuse,
// and the refusal an operator reads is pkg/evasion's own sentence with its own
// reason in it. Two validators for one vocabulary is how one surface comes to
// accept what another rejects.

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"internal/sync-mesh/pkg/evasion"
)

// presetLinkVersion is the schema number every link carries.
//
// IT IS CHECKED FOR EQUALITY AND NOT FOR "AT MOST". A v2 link's fields may MEAN
// something else — a renamed enum, a changed default — so reading them with v1
// semantics is the half-applied posture wearing a valid-looking disguise. A
// newer link therefore fails whole, which is a sentence the operator can act on
// ("update your console") rather than a kit they did not intend.
const presetLinkVersion = 1

// presetLinkPrefix is the one key the fragment carries. Short because it ends up
// in a URL an operator pastes into a chat window; `t` for the posture it
// transports.
const presetLinkPrefix = "t="

// presetLinkPage is the page a link opens. ONE ENTRY, and the allowlist exists
// rather than the string being interpolated because EncodePresetLink takes the
// page from its caller: an off-origin or made-up target would produce a link
// that looks like this feature's and lands somewhere that cannot apply a
// posture — or somewhere else entirely.
const presetLinkPage = "/evasion"

var presetLinkPages = []string{presetLinkPage}

// presetLinkFields is THE ALLOWLIST, pinned literally.
//
// Adding a field here is meant to be a deliberate act with a diff and a failing
// test (TestTheAllowlistIsPinnedLiterally pins this list, the struct's json
// names, and that no entry is secret-shaped). The check at encode and decode
// time is an EXACT SET comparison in both directions, so this list is also the
// required-field list: there is no optional field in a preset link, because an
// absent field would be a decision the link does not carry and the reader would
// have to invent.
var presetLinkFields = []string{"v", "transport", "rly_signal", "rly_lifetime", "preset"}

// PresetLink is the posture a link carries, and nothing else.
//
// The json names match pkg/evasion's NetworkConfig for the three network
// settings (transport, rly_signal, rly_lifetime) so an operator reading a
// decoded payload sees the profile fields they already know, and `preset` is
// pkg/evasion's own profile name.
type PresetLink struct {
	V           int    `json:"v"`
	Transport   string `json:"transport"`
	RlySignal   string `json:"rly_signal"`
	RlyLifetime string `json:"rly_lifetime"`
	Preset      string `json:"preset"`
}

// Size ceilings. A preset link is five short enum values compressed, which is
// well under a hundred bytes; these are three orders of magnitude above that
// and exist so a hand-edited or hostile fragment cannot make the decoder
// allocate. The decompressed ceiling is the one that matters: deflate expands.
const (
	presetLinkMaxPayload = 4 << 10
	presetLinkMaxJSON    = 8 << 10
)

// PresetLinkNote is the account of what a link does and does not carry, OWNED
// HERE and rendered by three surfaces: `rly step`'s posture summary, the /rly
// page's posture pane and the Evasion Builder's prefill banner.
//
// WHY IT IS DATA AND NOT PROSE IN EITHER PAGE. This plan has had an honesty
// surface drift optimistic four times, and a claim about what a link carries is
// exactly that kind of claim: it is unfalsifiable by the reader, who cannot see
// the payload. So the sentences live beside the code that enforces them, travel
// in /api/rly/plan and /api/presetlink, and are rendered by whoever shows the
// link. A page that wrote its own would be a second copy of the one claim this
// feature makes.
func PresetLinkNote() string {
	return "This link IS the posture rather than a pointer to one: the five values travel in the URL " +
		"fragment, which a browser keeps on its own side of the request — so the posture is not in " +
		"the request line a server writes to its access log and not in a Referer header, and this " +
		"controller never resolves a link or stores one. It carries the transport, the signaling " +
		"channel, the lifetime posture and the preset, and those four only: no peer id, and no field " +
		"a PSK, a token, a key or a relay hostname could ride in, because every value in it belongs " +
		"to a closed vocabulary pkg/evasion owns. A link that carries anything else, or that a newer " +
		"build wrote, is refused whole and the offending field is named — applying the part this " +
		"build recognises would leave a posture nobody chose. Opening it fills the Evasion Builder's " +
		"form: it builds no kit, writes no profile and changes no running agent, so what to do with " +
		"the posture stays your decision."
}

// rlyPostureLink renders the preset link for one posture: the effective
// network settings after any override, plus the preset that carries them.
//
// IT TAKES THE EFFECTIVE CONFIG AND NOT THE RAW ANSWERS, which is the whole
// reason it exists as a function. rlyStepPlan.network() is where a step-2 or
// step-3 answer OVERRIDES the preset's own value, and a link built from the raw
// answers would hand over a posture that disagrees with the one the console
// just printed — the operator's answers would be in the link and the preset's
// would be in the summary, or the other way round.
func rlyPostureLink(n evasion.NetworkConfig, preset string) (string, error) {
	return EncodePresetLink(presetLinkPage, PresetLink{
		V:           presetLinkVersion,
		Transport:   n.Transport,
		RlySignal:   n.RlySignal,
		RlyLifetime: n.RlyLifetime,
		Preset:      preset,
	})
}

// presetLinkSecretShaped reports why a FIELD NAME looks like it would carry a
// credential, or "" when it does not.
//
// ITS SCOPE IS NARROWER THAN THE NAME SUGGESTS, and that matters: this is used
// by TestTheAllowlistIsPinnedLiterally against the allowlist itself, i.e.
// against a future diff that deliberately ADDS a secret-shaped field and
// updates the pinned list in the same commit. It is NOT the runtime guard —
// nothing calls it at encode or decode time, because the runtime guard is the
// allowlist, which refuses every name that is not one of five. A substring
// deny-list could never be the primary defence here: `tok`, `cred` and a
// hundred other spellings would walk through it.
func presetLinkSecretShaped(field string) string {
	f := strings.ToLower(field)
	for _, shape := range []string{
		"psk", "token", "key", "secret", "password", "passwd", "credential",
		"cookie", "auth", "session", "bearer", "signature", "meeting", "peer",
	} {
		if strings.Contains(f, shape) {
			return "a field whose name contains " + shape + " has no place in a link an operator " +
				"pastes into a chat window: a preset link is a posture, and a posture is five enum " +
				"values. If a build genuinely needs this value, it belongs in the build request, " +
				"which stays on this host"
		}
	}
	return ""
}

// EncodePresetLink renders cfg as `/<page>#t=<base64url(deflate(json))>`.
func EncodePresetLink(page string, cfg PresetLink) (string, error) {
	obj, err := presetLinkObjectOf(cfg)
	if err != nil {
		return "", err
	}
	return encodePresetLinkObject(page, obj)
}

// presetLinkObjectOf marshals a posture into the key map the checks work on.
func presetLinkObjectOf(cfg PresetLink) (map[string]json.RawMessage, error) {
	b, err := json.Marshal(cfg)
	if err != nil {
		return nil, fmt.Errorf("preset link: encoding the posture: %w", err)
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(b, &obj); err != nil {
		return nil, fmt.Errorf("preset link: reading back the posture: %w", err)
	}
	return obj, nil
}

// encodePresetLinkObject is the encoder proper, and it takes an OBJECT rather
// than a PresetLink for one reason: a struct with five fields cannot express
// the thing that must be refused. A test can hand this a map carrying a psk, a
// LOTS token or a peer id, which is the only way to show that such an object is
// refused instead of quietly losing the extra key.
//
// THE PAYLOAD IS BUILT FROM THE OBJECT AND NOT FROM A TYPED RE-MARSHAL, and the
// choice is deliberate. Re-marshalling through PresetLink would drop an
// unexpected field, so if the key check below were ever removed the encoder
// would STRIP silently — the one behaviour this whole design refuses. Encoding
// the object means a field that somehow reached this point travels, and the
// decoder on the other side refuses the link out loud.
func encodePresetLinkObject(page string, obj map[string]json.RawMessage) (string, error) {
	page = strings.TrimSpace(page)
	if !slices.Contains(presetLinkPages, page) {
		return "", fmt.Errorf("preset link: %q is not a page a preset link may open (the one that "+
			"reads a posture is %s); a link to anywhere else would carry a posture to a surface that "+
			"cannot apply it", page, strings.Join(presetLinkPages, ", "))
	}
	if err := presetLinkCheckFields(obj); err != nil {
		return "", err
	}
	cfg, err := presetLinkTyped(obj)
	if err != nil {
		return "", err
	}
	if err := presetLinkCheckValues(cfg); err != nil {
		return "", err
	}
	data, err := json.Marshal(obj)
	if err != nil {
		return "", fmt.Errorf("preset link: encoding the payload: %w", err)
	}
	payload, err := presetLinkPack(data)
	if err != nil {
		return "", err
	}
	link := page + "#" + presetLinkPrefix + payload
	// THE LAST CHECK IS ON THE OUTPUT, not on the inputs: the property an
	// operator relies on is a property of the link text, and asserting it here
	// means a change to the format cannot quietly reintroduce a query string.
	if leaks := presetLinkQueryLeaks(link); len(leaks) > 0 {
		return "", fmt.Errorf("preset link: refusing to emit %s — %s", link, strings.Join(leaks, "; "))
	}
	return link, nil
}

// DecodePresetLink reads a posture out of a fragment, or refuses the whole
// link. It accepts a bare fragment (`#t=…` or `t=…`) and a full link
// (`/evasion#t=…`), because both are things an operator pastes.
//
// EVERY FAILURE RETURNS THE ZERO POSTURE, so a caller that ignores the error
// applies nothing rather than three fields out of five.
func DecodePresetLink(fragment string) (PresetLink, error) {
	frag := strings.TrimSpace(fragment)
	if at := strings.Index(frag, "#"); at >= 0 {
		// The part before the '#' is a page, and a query string in it is the
		// shape this format exists to avoid — refuse rather than ignore, so a
		// link that was rewritten into one is not silently accepted.
		if q := strings.Index(frag[:at], "?"); q >= 0 {
			return PresetLink{}, fmt.Errorf("preset link: the link carries a query string (%q), which "+
				"reaches a server's access log and a Referer header; a preset link's payload belongs "+
				"after the '#'", presetLinkTail(frag[q:at]))
		}
		frag = frag[at+1:]
	}
	frag = strings.TrimPrefix(frag, "#")
	if strings.ContainsAny(frag, "?&#") {
		return PresetLink{}, fmt.Errorf("preset link: the payload contains a URL separator (?, & or #), "+
			"so it is not the single fragment value this format carries: %q", presetLinkTail(frag))
	}
	rest, ok := strings.CutPrefix(frag, presetLinkPrefix)
	if !ok {
		return PresetLink{}, fmt.Errorf("preset link: the fragment does not begin with %q, so there is "+
			"no posture in it to read", presetLinkPrefix)
	}
	raw, err := presetLinkUnpack(rest)
	if err != nil {
		return PresetLink{}, err
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return PresetLink{}, fmt.Errorf("preset link: the payload is not a posture object: %w", err)
	}
	if err := presetLinkCheckFields(obj); err != nil {
		return PresetLink{}, err
	}
	cfg, err := presetLinkTyped(obj)
	if err != nil {
		return PresetLink{}, err
	}
	if err := presetLinkCheckValues(cfg); err != nil {
		return PresetLink{}, err
	}
	return cfg, nil
}

// presetLinkCheckFields holds the object's key set EQUAL to the allowlist, in
// both directions, and names what is wrong.
//
// Unknown keys are reported before missing ones because they are the question
// an operator needs answered first: something was in that link that this build
// does not carry.
func presetLinkCheckFields(obj map[string]json.RawMessage) error {
	var unknown []string
	for _, k := range slices.Sorted(presetLinkKeys(obj)) {
		if !slices.Contains(presetLinkFields, k) {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) > 0 {
		return fmt.Errorf("preset link: refused whole — it carries %s, which is outside the %d fields "+
			"a preset link may carry (%s). The field is NOT stripped and the rest is NOT applied: a "+
			"posture that silently lost a field would leave you believing you had shared something "+
			"you had not, or the other way round",
			strings.Join(unknown, ", "), len(presetLinkFields), strings.Join(presetLinkFields, ", "))
	}
	var missing []string
	for _, f := range presetLinkFields {
		if _, ok := obj[f]; !ok {
			missing = append(missing, f)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("preset link: refused whole — it has no %s, and every field in a preset link "+
			"is required (%s). Applying the ones that are present would render a posture nobody chose",
			strings.Join(missing, ", "), strings.Join(presetLinkFields, ", "))
	}
	return nil
}

// presetLinkTyped decodes the object into a posture, refusing an unknown field
// a second time — json's own check, which also catches a key that differs from
// an allowlisted one only in case.
func presetLinkTyped(obj map[string]json.RawMessage) (PresetLink, error) {
	b, err := json.Marshal(obj)
	if err != nil {
		return PresetLink{}, fmt.Errorf("preset link: re-encoding the payload: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var cfg PresetLink
	if err := dec.Decode(&cfg); err != nil {
		return PresetLink{}, fmt.Errorf("preset link: refused whole — %w", err)
	}
	return cfg, nil
}

// presetLinkCheckValues asks the EXISTING validators whether this posture is
// one the rascal could start on. Nothing about the vocabularies is decided here.
func presetLinkCheckValues(cfg PresetLink) error {
	if cfg.V != presetLinkVersion {
		return fmt.Errorf("preset link: refused whole — it is schema v%d and this console reads v%d. "+
			"A newer link's fields can mean something different, so reading the ones whose names "+
			"match would apply a posture nobody chose; update the console that reads it, or ask for "+
			"the flags instead", cfg.V, presetLinkVersion)
	}
	for _, f := range []struct{ field, value string }{
		{"transport", cfg.Transport},
		{"rly_signal", cfg.RlySignal},
		{"rly_lifetime", cfg.RlyLifetime},
		{"preset", cfg.Preset},
	} {
		if strings.TrimSpace(f.value) == "" {
			return fmt.Errorf("preset link: refused whole — %s is empty, and a posture rendered from "+
				"three of the four decisions would be a posture nobody made", f.field)
		}
	}
	if rlyRelayCapOf(cfg.Transport) != rlyRelayPresent {
		return fmt.Errorf("preset link: refused whole — transport %q does not carry the relay "+
			"transport, and a preset link exists to hand over a relay posture. The transport set is "+
			"fixed at process start, so a link naming any other transport could not be the posture "+
			"this sequence produced", cfg.Transport)
	}
	if msg := rlyEnumRefusal("signal", cfg.RlySignal); msg != "" {
		return fmt.Errorf("preset link: refused whole — rly_signal: %s", msg)
	}
	if msg := rlyEnumRefusal("lifetime", cfg.RlyLifetime); msg != "" {
		return fmt.Errorf("preset link: refused whole — rly_lifetime: %s", msg)
	}
	if msg := rlyPresetRefusal(cfg.Preset); msg != "" {
		return fmt.Errorf("preset link: refused whole — preset: %s", msg)
	}
	return nil
}

// presetLinkPack is deflate + base64url, and presetLinkUnpack its inverse.
//
// RAW DEFLATE (compress/flate, no zlib wrapper) because the browser half reads
// it with DecompressionStream('deflate-raw'), which is the WHATWG name for
// exactly this stream. base64url WITHOUT PADDING because the alphabet is
// [A-Za-z0-9_-]: it cannot introduce a '#', a '?' or a '&', which is what keeps
// a payload from splitting into a second fragment or a query string — and
// presetLinkQueryLeaks asserts that on the output rather than trusting it.
func presetLinkPack(data []byte) (string, error) {
	var buf bytes.Buffer
	zw, err := flate.NewWriter(&buf, flate.BestCompression)
	if err != nil {
		return "", fmt.Errorf("preset link: compressing: %w", err)
	}
	if _, err := zw.Write(data); err != nil {
		return "", fmt.Errorf("preset link: compressing: %w", err)
	}
	if err := zw.Close(); err != nil {
		return "", fmt.Errorf("preset link: compressing: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf.Bytes()), nil
}

func presetLinkUnpack(payload string) ([]byte, error) {
	if payload == "" {
		return nil, fmt.Errorf("preset link: the payload is empty")
	}
	if len(payload) > presetLinkMaxPayload {
		return nil, fmt.Errorf("preset link: the payload is %d characters, over the %d a posture can "+
			"need — refused unread", len(payload), presetLinkMaxPayload)
	}
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return nil, fmt.Errorf("preset link: the payload is not base64url: %w", err)
	}
	zr := flate.NewReader(bytes.NewReader(raw))
	defer zr.Close()
	data, err := io.ReadAll(io.LimitReader(zr, presetLinkMaxJSON+1))
	if err != nil {
		return nil, fmt.Errorf("preset link: the payload does not decompress: %w", err)
	}
	if len(data) > presetLinkMaxJSON {
		return nil, fmt.Errorf("preset link: the payload decompresses to more than %d bytes, which no "+
			"posture does — refused unread", presetLinkMaxJSON)
	}
	return data, nil
}

// presetLinkQueryLeaks returns one complaint per way the payload in link could
// reach a place that records URLs.
//
// IT IS A FUNCTION OVER THE LINK TEXT so a test can run it on a link that is
// WRONG and watch it complain; a checker that can only be run against the one
// artefact it protects has never been shown to discriminate.
//
// SCOPE: it reads a link. It cannot say anything about what a browser does with
// one, and it does not try to — what it pins is that the format this code emits
// puts the posture in the fragment, which is the half that is ours.
func presetLinkQueryLeaks(link string) []string {
	var out []string
	if n := strings.Count(link, "#"); n != 1 {
		out = append(out, fmt.Sprintf("the link has %d '#' characters, want exactly 1: a payload "+
			"outside the first fragment is a payload in the part of the URL a server receives", n))
		if n == 0 {
			return out
		}
	}
	if strings.Contains(link, "?") {
		out = append(out, "the link contains a '?': a query string is part of the request line a "+
			"server writes to its access log and part of the Referer header a browser sends to the "+
			"next site, which is exactly what a fragment is not")
	}
	at := strings.Index(link, "#")
	page, frag := link[:at], link[at+1:]
	if !slices.Contains(presetLinkPages, page) {
		out = append(out, fmt.Sprintf("the link points at %q, which is not a page that reads a "+
			"posture (%s)", page, strings.Join(presetLinkPages, ", ")))
	}
	if !presetLinkPayloadRE.MatchString(frag) {
		out = append(out, fmt.Sprintf("the fragment %q is not a single %s<base64url> value, so it "+
			"can carry a separator that splits it", presetLinkTail(frag), presetLinkPrefix))
	}
	// And the same question asked of a URL parser, because that is what a
	// browser and a proxy use: the query must be empty and the payload must be
	// in the fragment.
	if u, err := url.Parse(link); err != nil {
		out = append(out, "the link does not parse as a URL: "+err.Error())
	} else {
		if u.RawQuery != "" {
			out = append(out, fmt.Sprintf("a URL parser reads a query string from the link (%q)", u.RawQuery))
		}
		if !strings.HasPrefix(u.Fragment, presetLinkPrefix) {
			out = append(out, fmt.Sprintf("a URL parser finds no %s payload in the fragment (%q)",
				presetLinkPrefix, presetLinkTail(u.Fragment)))
		}
	}
	return out
}

// presetLinkPayloadRE is the ONE shape a fragment may have: the key, then
// base64url's own alphabet and nothing else. Anchored at both ends, so a
// separator appended to a valid payload fails it.
var presetLinkPayloadRE = regexp.MustCompile(`^` + regexp.QuoteMeta(presetLinkPrefix) + `[A-Za-z0-9_-]+$`)

// presetLinkTail shortens a value for a message, so a refusal cannot paste a
// whole payload into a terminal or a log line.
func presetLinkTail(s string) string {
	if len(s) <= 24 {
		return s
	}
	return s[:24] + "…"
}

// presetLinkKeys is maps.Keys without the import, kept local because this file
// needs it once.
func presetLinkKeys(obj map[string]json.RawMessage) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range obj {
			if !yield(k) {
				return
			}
		}
	}
}

// ---------------------------------------------------------------------------
// The one endpoint this feature serves, and it serves no posture.

// presetLinkSpec is what the Evasion Builder needs in order to READ a link:
// the schema version, the allowlist, the vocabularies its two new controls
// offer, and the note it shows beside a prefilled form.
//
// WHY THE PAGE IS GIVEN THIS RATHER THAN HOLDING IT. A copy of the allowlist in
// a 7 000-line HTML document is a copy that drifts, and the direction it drifts
// is towards accepting a field it should refuse. The two relay enums are the
// rascal's, mirrored in pkg/evasion and offered by rlyStepChoices to the /rly
// page already — a third copy in a <select> is one that stops offering a
// channel the rascal gained.
//
// IT RESOLVES NOTHING. There is no endpoint that takes a link and returns a
// posture, on purpose: the decode happens in the browser, from the fragment,
// which is what keeps the payload out of this controller's logs.
type presetLinkSpecResponse struct {
	Version int      `json:"version"`
	Fields  []string `json:"fields"`
	Page    string   `json:"page"`
	// Prefix is the fragment's one key. It is served rather than written into
	// the page for the same reason the rest of this is: the page then has no
	// piece of the wire format of its own to drift from.
	Prefix     string              `json:"prefix"`
	Note       string              `json:"note"`
	Choices    map[string][]string `json:"choices"`
	Transports []string            `json:"transports"`
}

func presetLinkSpec() presetLinkSpecResponse {
	var transports []string
	for _, tr := range evasion.KnownTransports() {
		if rlyRelayCapOf(tr) == rlyRelayPresent {
			transports = append(transports, tr)
		}
	}
	return presetLinkSpecResponse{
		Version: presetLinkVersion,
		Fields:  slices.Clone(presetLinkFields),
		Page:    presetLinkPage,
		Prefix:  presetLinkPrefix,
		Note:    PresetLinkNote(),
		Choices: map[string][]string{
			"signal":   rlyStepChoices("signal"),
			"lifetime": rlyStepChoices("lifetime"),
			"preset":   rlyStepChoices("preset"),
		},
		Transports: transports,
	}
}

// registerPresetLinkHandlers wires the one route. ONE REGISTRATION FUNCTION,
// ONE CALL SITE, for the reason registerRlyHandlers gives: a route registered
// inline in graphOn cannot be served into a recorder by any test in this
// package, because graphOn binds a listener.
func registerPresetLinkHandlers(mux *http.ServeMux) {
	mux.HandleFunc("/api/presetlink", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// No-store for the same reason the /rly page is no-store: it is rebaked
		// on every controller build and served over loopback only, so a cached
		// allowlist is a stale allowlist for nothing.
		w.Header().Set("Cache-Control", "no-store, must-revalidate")
		json.NewEncoder(w).Encode(presetLinkSpec())
	})
}
