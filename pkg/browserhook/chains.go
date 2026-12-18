package browserhook

// Pre-built chains — the ORDER, not the automation.
//
// WHAT A CHAIN IS HERE. Every module in this package already works on its own. What an
// operator lacks at 02:00 is not another button: it is the knowledge of which module to
// fire first, which one destroys the answer the next one needed, and which one is worth
// the extra beacon. A chain encodes that order, with a sentence per step saying why it
// comes where it comes.
//
// WHAT A CHAIN IS NOT. It does not run itself, it keeps no state, and there is no engine.
// Each step is queued by the operator when the previous answer is on screen, which is the
// only sequencing that survives contact with a real page: step 2 of the credential chain
// needs the ORIGIN and LANGUAGE that step 1 reported, and a runner that guessed those
// would be deploying a German overlay onto an English portal.
//
// That also means a chain cannot be "half executed" in some hidden place. Closing the card
// loses nothing but a checklist position, which is a property worth having over a
// background job queue that keeps firing at a browser nobody is watching.

// ChainStep is one queued module, plus the reasoning that puts it in this position.
type ChainStep struct {
	Module string `json:"module"`
	// Arg is a ready-to-use default where one exists. Empty means the step needs the
	// operator to supply it, and NeedsArg says so explicitly rather than leaving an empty
	// box to interpret.
	Arg      string `json:"arg,omitempty"`
	NeedsArg bool   `json:"needs_arg,omitempty"`
	// ArgHint describes what the argument has to be, in the terms of the page the hook is
	// sitting on — not in the terms of the module's signature.
	ArgHint string `json:"arg_hint,omitempty"`
	// Why is the ordering argument: what this step gives the NEXT one, or what it would
	// cost to skip it. Without this a chain is just a macro.
	Why string `json:"why"`
}

// Chain is a named sequence with its purpose, its ATT&CK mapping and its honest limits.
type Chain struct {
	Key     string      `json:"key"`
	Label   string      `json:"label"`
	Purpose string      `json:"purpose"`
	Attack  []string    `json:"attack"`
	Steps   []ChainStep `json:"steps"`
	// Limits is what the chain does NOT achieve. It is part of the chain rather than a
	// footnote, because a prepared sequence invites the belief that it is complete.
	Limits []string `json:"limits"`
}

// Chains returns the catalogue. Three, deliberately: each answers a different question an
// operator actually has in front of a hooked browser, and a longer list of near-duplicates
// would make the choice harder rather than easier.
func Chains() []Chain {
	return []Chain{
		{
			Key:     "recon",
			Label:   "Blind-XSS recon",
			Purpose: "Answer the question a blind XSS exists to answer: WHERE did my payload fire, and what can that page reach? Run this before anything noisier.",
			Attack:  []string{"T1185", "T1592", "T1217"},
			Steps: []ChainStep{
				{
					Module: "capture",
					Why: "First, because it is the cheapest and it is the step every later one depends on: " +
						"origin, URL, title, language and the JS-readable cookies. The language decides " +
						"which locale an overlay would need; the origin decides what `mirror` is even " +
						"allowed to read. Auto-capture may already have done this on the first beacon — " +
						"running it again costs one beacon and gives you the CURRENT page, which is the " +
						"point if the victim has navigated since.",
				},
				{
					Module: "storage", Arg: "",
					Why: "Second, because a single-page application usually parks its bearer token here, and " +
						"a token is worth more than the page. It is also the step most likely to THROW " +
						"rather than return: in a sandboxed iframe localStorage is blocked, and that error " +
						"is itself the finding (\"this is a sandboxed frame\", not \"the storage is empty\").",
				},
				{
					Module: "dom", Arg: "form", NeedsArg: false,
					ArgHint: "a CSS selector — `form` finds the login and search forms, `a[href^=/admin]` the links worth mirroring",
					Why: "Last of the quiet three: the forms on the page tell you whether a credential overlay " +
						"has anything to imitate, and which paths are worth a `mirror`. A selector rather " +
						"than the whole document, because a full DOM dump is up to 400 KB through a " +
						"jittered beacon and you rarely need it.",
				},
			},
			Limits: []string{
				"Nothing here persists. The hook dies with the tab, and so does everything this chain learned.",
				"A `dom` selector that matches nothing returns empty, which is indistinguishable from a page that has no such element. Widen the selector before concluding.",
				"All three steps are READS. The page's own telemetry will not notice them, but a proxy sees the beacon that carries them — see the paired Sigma rules.",
			},
		},
		{
			Key:     "watering",
			Label:   "Watering-hole triage",
			Purpose: "A watering hole hooks EVERYONE who visits. This is the sequence for the first thirty seconds of a new session: decide whether this browser is the target, a colleague, or a sandbox — before spending anything louder on it.",
			Attack:  []string{"T1189", "T1592", "T1046"},
			Steps: []ChainStep{
				{
					Module: "capture",
					Why: "Who is this? Origin, URL, language, platform and the JS-readable cookies. In a " +
						"watering hole the URL is the most informative field in the whole chain: it says " +
						"WHICH page of the compromised site they were on, which is usually what tells a " +
						"target apart from a passer-by.",
				},
				{
					Module: "netprobe", NeedsArg: true,
					ArgHint: "host:port pairs that only the target's network can reach — an intranet portal, a build server, a printer. 2-5 of them, not a sweep",
					Why: "Where is this browser? A reachability probe against something only the target's " +
						"network can see is the cheapest in-scope test there is — and it is the one a " +
						"sandbox fails. Keep it SHORT: each probe is a real connection from the victim's " +
						"browser, logged by whatever it touches, and a sweep is what gets a watering hole " +
						"noticed.",
				},
				{
					Module: "storage",
					Why: "Is this a session worth anything? A bearer token or an app's user object in " +
						"localStorage says this browser is signed in to something; an empty store says " +
						"this is a first visit, a logged-out user, or a sandboxed frame — and the error " +
						"tells you which.",
				},
				{
					Module: "swgen",
					Why: "Only if the first three said yes. It reports whether a service worker COULD hold " +
						"this origin past the tab and hands back the file to place — which, in a watering " +
						"hole, you can actually do, because you control the site. Generating it costs " +
						"nothing and installs nothing.",
				},
			},
			Limits: []string{
				"Everything here is a client-side signal, and everything a client sends can be faked. A good sandbox answers all four steps convincingly.",
				"`netprobe` is INFERENCE over opaque responses, and the browser refuses a long list of ports outright (SSH, SMTP, LDAP, NetBIOS on Chrome). A negative is not evidence of absence.",
				"The decision this chain informs — arm or withhold — is better made BEFORE the payload is served: see `hook target`, which filters by address, user agent, language and referer at the listener, so a non-target never receives the payload at all.",
				"`swgen` GENERATES; it cannot install. A service worker must be served from the victim's origin over HTTPS, which only the operator of the compromised site can arrange.",
			},
		},
		{
			Key:     "creds",
			Label:   "Credential harvest (overlay)",
			Purpose: "Put a re-authentication prompt on the page the victim is already on and read back what they type. Use it when the goal is a credential for a SEPARATE system, not access to this one.",
			Attack:  []string{"T1056.003", "T1185"},
			Steps: []ChainStep{
				{
					Module: "capture",
					Why: "Not optional, and not a formality: the overlay's skin, preset and LANGUAGE are " +
						"chosen from what this step reports. A German victim on an English prompt is the " +
						"same tell the English ClickFix steps were, and the only way to avoid guessing is " +
						"to look first.",
				},
				{
					Module: "overlay", NeedsArg: true,
					ArgHint: "<skin>:<preset>:<locale> — e.g. fortinet:vpn-portal:de. `hook skins` lists all 29 skins; only the four presets WITH input fields work",
					Why: "The prompt itself, rendered in a closed shadow root so the host page's CSS cannot " +
						"bleed in and its scripts cannot read the overlay back out. Pick the skin from what " +
						"step 1 showed about the host, not from what looks best.",
				},
				{
					Module: "keys",
					Why: "OPTIONAL, and only while you are watching: keystrokes inside the overlay are " +
						"captured separately (events in a shadow root do not bubble), so this gives you a " +
						"live view of a password being typed BEFORE the victim submits. Skip it if you do " +
						"not need the live view — it adds a result to every beacon.",
				},
				{
					Module: "overlay-close",
					Why: "Last, and cosmetic by design: it restores the page so the victim's session carries " +
						"on normally. Anything typed already left on the previous beacon, so this does not " +
						"undo a capture — there is no way to un-see a credential.",
				},
			},
			Limits: []string{
				"This harvests what the user TYPES. It is a static secret: it does not capture a session and it does NOT beat MFA — origin-bound credentials (FIDO2/WebAuthn/passkeys) make this chain close to worthless, which is the strongest thing to tell a defender.",
				"The address bar still shows the REAL host, because the overlay is injected into the real page. That is the tell, and it is the opposite trade from BITB.",
				"A strict `style-src` without 'unsafe-inline' blocks the overlay's inline styles: the form still works and still harvests, but it renders unstyled.",
				"The victim may simply not type anything. A chain that completes is not a chain that succeeded — the Captured Credentials panel is the only evidence that counts.",
			},
		},
		{
			Key:     "session",
			Label:   "Ride the session",
			Purpose: "Reach what the victim's session reaches, without ever holding their cookie. This is the chain that beats MFA, because the authentication already happened.",
			Attack:  []string{"T1185", "T1539", "T1213"},
			Steps: []ChainStep{
				{
					Module: "capture",
					Why: "The origin is the boundary of everything that follows: `mirror` is bounded by the " +
						"Same-Origin Policy, so this step tells you what is in reach before you spend " +
						"beacons finding out. The cookie COUNT is the other half — if the session cookie is " +
						"HttpOnly it will not appear here, which is exactly why this chain exists.",
				},
				{
					Module: "mirror", NeedsArg: true,
					ArgHint: "a same-origin path — start with the page itself (e.g. /) to confirm the fetch rides the session, then move to the interesting one",
					Why: "Confirm the ride before you chase the prize: fetch something you already know the " +
						"victim can see. A 200 proves `credentials: \"include\"` attached the cookie you " +
						"cannot read; a 403 proves it did not, and that distinction is worth one beacon.",
				},
				{
					Module: "mirror", NeedsArg: true,
					ArgHint: "the gated path — /admin, /api/v1/me, the export endpoint; the Page Mirror's link list suggests them from the previous response",
					Why: "Now the target. Open the Page Mirror card for this session and walk the links it " +
						"extracted: each click is a new fetch THROUGH the victim, which is the only route " +
						"that never puts the operator's own address in the target's logs.",
				},
				{
					Module: "storage",
					Why: "Last, because it is the one that outlives the tab: a bearer token in localStorage " +
						"can be used from the operator's own host, where none of the hook's limits apply " +
						"and none of its detections are looking. A cookie cannot.",
				},
			},
			Limits: []string{
				"The Same-Origin Policy is a hard wall. A cross-origin `mirror` is refused NAMING the SOP rather than returning empty — that refusal is a finding, not a malfunction.",
				"Every fetch runs in the victim's browser and is logged by the application as the VICTIM's activity. The audit trail will show their account doing it.",
				"It lasts exactly as long as the tab. There is no persistence, and a background tab is timer-throttled, so a long walk through an application gets slow rather than failing.",
				"A token from `storage` is the only part that survives the tab — and using it from elsewhere is a different technique with different detections (an impossible-travel or new-ASN signal the hook itself never triggers).",
			},
		},
	}
}

// ChainFor resolves a chain by key.
func ChainFor(key string) (Chain, bool) {
	for _, c := range Chains() {
		if c.Key == key {
			return c, true
		}
	}
	return Chain{}, false
}
