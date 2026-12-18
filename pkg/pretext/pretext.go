// Package pretext is the offline pretext library behind the console's Pretext
// Designer card: the *story* an operator tells a human, modelled as data.
//
// WHY THIS EXISTS. Everything else in this repo weaponizes the delivery — the
// ClickFix page, the BITB window, the forced-auth .xlsx, the Teams message, the
// .ics invite. None of it decides what the target is told, and that is the part
// that actually fails. A campaign is reported because the story did not fit the
// recipient, not because the HTML smuggling was detected.
//
// AUTHORING ONLY. Nothing in this package sends, builds, dials or renders
// anything. It returns text. Delivery is a different tool, named per entry in
// Tooling, and the Designer card says so in its banner.
//
// CLEAN-ROOM. The TAXONOMY shape — a pretext described by its methods, goals,
// payloads and influence levers — is inspired by the Pretext Project
// (pretext-project.github.io). No text, description or data from it is reused:
// that collection carries NO license, so copying it would be a licensing
// decision made silently. Every entry here is written from scratch.
//
// THE ARC IS THE POINT. One entry (it-callback-remote-access) is modelled on a
// recovered real-world vishing playbook, and its structure is the reason the
// Phase type carries an Arc value at all: the playbook's whole method is a
// deliberate alternation between making the target anxious ("our network is
// compromised") and reassuring them ("we blocked it, you did nothing wrong").
// That alternation is both the manipulation AND the detection opportunity, so it
// is modelled as a number per phase rather than buried in prose.
package pretext

import "strings"

// Phase is one step of a pretext's delivery: an email section, or a beat of a
// phone call. Say is the actual wording; Why is why the beat sits here.
//
// Arc is the emotional direction of the phase, -3..+3: NEGATIVE calms the target
// (reassurance, "you did nothing wrong"), POSITIVE pressures them (urgency,
// fear, consequence), 0 is neutral/transactional. A flow whose arc never changes
// sign is a flow that either never creates a reason to act or never gives the
// target a way to feel safe complying — both fail, and the card draws the arc so
// that is visible before the call rather than after it.
type Phase struct {
	Key   string `json:"key"`
	Label string `json:"label"`
	Say   string `json:"say"`
	Lever string `json:"lever"`
	Arc   int    `json:"arc"`
	Why   string `json:"why"`
}

// Objection is what the target says back, and the answer prepared for it.
//
// Risk is mandatory and is the honest half: every counter can backfire, and an
// operator reading a prepared answer under pressure needs to know how. "Look me
// up in the directory" works right up until the target actually does it.
type Objection struct {
	Says    string `json:"says"`
	Counter string `json:"counter"`
	Risk    string `json:"risk"`
}

// Role is one position in a multi-operator pretext. The recovered vishing
// playbook is run by two people — the voice on the phone and a second operator
// on the keyboard, coordinating through a side channel — and a flow that assumes
// one person silently gets the timing wrong.
type Role struct {
	Name    string `json:"name"`
	Does    string `json:"does"`
	Channel string `json:"channel"`
}

// Pretext is one library entry: the story, who it fits, what it needs, what
// gives it away, and the beats that deliver it.
type Pretext struct {
	Key   string `json:"key"`
	Name  string `json:"name"`
	Story string `json:"story"` // one sentence: what the target is told

	Methods  []string `json:"methods"`  // see Methods()
	Goals    []string `json:"goals"`    // see Goals()
	Payloads []string `json:"payloads"` // see Payloads()
	Levers   []string `json:"levers"`   // see Levers()

	// Techniques are ATT&CK ids. Validated against pkg/attack's catalogue by a
	// test — a fabricated id here would travel into an engagement's documents.
	Techniques []string `json:"techniques"`

	Narrative string `json:"narrative"` // how it runs, end to end
	Target    string `json:"target"`    // who it fits — and who it does NOT

	// Tells is what gives the pretext away. Written from the DEFENDER's side on
	// purpose: it doubles as the awareness-training output of the engagement,
	// which is the deliverable the customer actually keeps.
	Tells []string `json:"tells"`

	// Caution is set on entries whose rehearsal alone touches a real human or a
	// third party. Empty means "no extra consideration beyond the engagement's
	// normal scope" — it is not a safety rating.
	Caution string `json:"caution,omitempty"`

	Flow       []Phase     `json:"flow"`
	Objections []Objection `json:"objections,omitempty"`
	Roles      []Role      `json:"roles,omitempty"`

	// Tooling names the commands/builders in THIS toolkit that deliver the
	// pretext. Validated against the real command set by a test: a prefilled tool
	// that does not exist is worse than none, because it is believed.
	Tooling []string `json:"tooling,omitempty"`

	// Source credits where the shape came from when it is not original — a
	// recovered playbook, a public incident. Empty for entries written here.
	Source string `json:"source,omitempty"`
}

// ── Vocabularies ────────────────────────────────────────────────────────────
//
// These live in Go rather than in the card so the library and the operator's own
// drafts are described in the SAME words. A filter that cannot match a hand-typed
// method is a filter that quietly hides half the library.

// Methods are the delivery channels.
func Methods() []string {
	return []string{"email", "phone", "sms", "chat", "voicemail", "in-person", "post", "qr", "removable-media"}
}

// Goals are what the pretext is for.
func Goals() []string {
	return []string{"cred-harvest", "mfa-bypass", "remote-access", "malware", "info-gather", "payment-fraud", "physical-access"}
}

// Payloads are what rides the pretext. "none" is a real answer: an info-gather
// call carries nothing.
func Payloads() []string {
	return []string{
		"none", "link", "phishing-page", "cloned-login", "bitb-window", "docx", "xlsx",
		"pdf", "lnk", "iso", "vhd", "clickonce", "ics", "html-smuggling",
		"clipboard-paste", "qr-image", "usb", "remote-access-tool",
	}
}

// Levers are the influence principles a phase pulls on. Deliberately short:
// a vocabulary nobody can hold in their head gets used at random.
func Levers() []string {
	return []string{
		"authority", "urgency", "fear", "reassurance", "familiarity", "curiosity",
		"greed", "helpfulness", "social-proof", "scarcity", "reciprocity", "commitment",
	}
}

// ── Library access ──────────────────────────────────────────────────────────

// Library returns the whole corpus. It is baked in: no network call, no cache,
// no "sync" button, because a library that phones home turns opening a card into
// an attributable request.
func Library() []Pretext { return library() }

// Get returns one entry by key.
func Get(key string) (Pretext, bool) {
	k := strings.ToLower(strings.TrimSpace(key))
	for _, p := range library() {
		if p.Key == k {
			return p, true
		}
	}
	return Pretext{}, false
}

// TechniqueIDs returns every ATT&CK id referenced anywhere in the library,
// de-duplicated. Used by the API to resolve names, and by the test that refuses
// a fabricated id.
func TechniqueIDs() []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range library() {
		for _, id := range p.Techniques {
			if !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	return out
}

// ToolTokens returns every tool token referenced by the library, de-duplicated.
func ToolTokens() []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range library() {
		for _, t := range p.Tooling {
			if !seen[t] {
				seen[t] = true
				out = append(out, t)
			}
		}
	}
	return out
}
