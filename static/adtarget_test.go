package static

// THE AD BREAKER TARGET FORM.
//
// Seven fields, one of which is a 52-character base58 peer ID. Filling them by
// hand once is fine; filling them again after every page reload is how an
// operator ends up pasting the wrong peer and then debugging a domain
// controller that was never unreachable.
//
// These tests pin the three things that make the simplification safe rather
// than merely convenient:
//
//  1. A saved target NEVER contains the secret. This console is a web page and
//     localStorage survives a restart, on disk, in the browser profile. A
//     domain credential sitting there to save seven seconds of typing is a bad
//     trade, and the operator is told so instead of being left to assume.
//
//  2. Loading a target CLEARS the secret field. A stale password silently
//     carried into a different target is an authentication failure against the
//     wrong host — and on a real domain that is a lockout counter moving on an
//     account nobody meant to touch.
//
//  3. The transport is ONE choice. LDAPS and StartTLS used to be independent
//     checkboxes, so both could be ticked at once, which means nothing: 636 is
//     TLS from the first byte and StartTLS upgrades a plaintext 389. That was
//     not an ergonomic flaw, it was a form that could express an impossible
//     request.

import (
	"strings"
	"testing"
)

func adTargetPage() string { return string(GraphHTML) }

func TestASavedADTargetNeverContainsTheSecret(t *testing.T) {
	page := adTargetPage()

	i := strings.Index(page, "function adProfileSave")
	if i < 0 {
		t.Fatal("there is no save function for AD Breaker targets")
	}
	body := page[i:]
	if j := strings.Index(body, "\nfunction "); j > 0 {
		body = body[:j]
	}

	// The field that holds the credential must not appear in what is written.
	if strings.Contains(body, "ad-secret") {
		t.Error("adProfileSave touches ad-secret; a domain credential must not " +
			"reach localStorage")
	}
	if strings.Contains(body, "secret: AD.secret") || strings.Contains(body, "AD.secret") {
		t.Error("adProfileSave writes AD.secret into the saved target")
	}
	// And it says so, rather than dropping the field quietly — an operator who
	// assumes the password was saved will be confused by the next reload.
	if !strings.Contains(body, "NOT stored") && !strings.Contains(body, "not stored") {
		t.Error("saving a target does not state that the secret was skipped")
	}

	// The storage key is namespaced, so a saved target cannot collide with
	// anything else this page keeps.
	if !strings.Contains(page, "AD_PROFILE_KEY = 'rd.adbreaker") {
		t.Error("the storage key is not namespaced")
	}
}

func TestLoadingATargetClearsTheSecretRatherThanCarryingItOver(t *testing.T) {
	page := adTargetPage()
	i := strings.Index(page, "function adProfileLoad")
	if i < 0 {
		t.Fatal("there is no load function for AD Breaker targets")
	}
	body := page[i:]
	if j := strings.Index(body, "\nasync function "); j > 0 {
		body = body[:j]
	}
	if !strings.Contains(body, "set('ad-secret', '')") {
		t.Error("adProfileLoad does not clear the secret field. A password typed " +
			"for one target and carried into another authenticates against the " +
			"wrong host, and on a real domain that moves a lockout counter on an " +
			"account nobody meant to touch")
	}
	// The reason is written where the code is, not only here.
	if !strings.Contains(body, "lockout") {
		t.Error("the clearing is not explained at the code; a future reader would " +
			"take it for tidiness and remove it")
	}
}

func TestTheTransportIsOneChoiceAndNotTwoCheckboxes(t *testing.T) {
	page := adTargetPage()

	// The old form could express an impossible request.
	if strings.Contains(page, `id="ad-ldaps"`) || strings.Contains(page, `id="ad-starttls"`) {
		t.Error("LDAPS and StartTLS are still independent checkboxes; both ticked " +
			"at once is not a request a directory can answer")
	}
	if !strings.Contains(page, `id="ad-transport"`) {
		t.Fatal("there is no transport selector")
	}
	// All three real options, including the unencrypted one — hiding it would
	// not make it go away, it would just make the refusal inexplicable.
	for _, v := range []string{`value="ldaps"`, `value="starttls"`, `value="plain"`} {
		if !strings.Contains(page, v) {
			t.Errorf("the transport selector has no %s option", v)
		}
	}
	// And the flags are DERIVED from it, so they cannot disagree.
	i := strings.Index(page, "function adTarget()")
	if i < 0 {
		t.Fatal("adTarget is gone")
	}
	body := page[i : i+2000]
	if !strings.Contains(body, "AD.ldaps = (t === 'ldaps')") ||
		!strings.Contains(body, "AD.starttls = (t === 'starttls')") {
		t.Error("adTarget does not derive the TLS flags from the transport choice")
	}
}

func TestChoosingATransportSetsThePortAndSaysWhatIsRefused(t *testing.T) {
	page := adTargetPage()
	i := strings.Index(page, "function adTransportChanged")
	if i < 0 {
		t.Fatal("there is no transport handler")
	}
	body := page[i:]
	if j := strings.Index(body, "\n// ── saved targets"); j > 0 {
		body = body[:j]
	}
	if !strings.Contains(body, "'636'") || !strings.Contains(body, "'389'") {
		t.Error("choosing a transport does not set the port that goes with it")
	}
	// It OVERWRITES rather than only filling an empty field: 636 left behind
	// after switching to plain LDAP dials a TLS port without TLS, and
	// "connection reset" says nothing about why.
	if strings.Contains(body, "if (!port.value)") {
		t.Error("the port is only filled when empty, so a stale 636 survives a " +
			"switch to plain LDAP")
	}
	// A simple bind without encryption is refused by the command itself. Saying
	// so in the form beats a round trip that fails.
	if !strings.Contains(body, "refused") {
		t.Error("the form does not warn that a simple bind on an unencrypted " +
			"session is refused before any connection is made")
	}
}

func TestThePeerIsPickedFromTheMeshAndStillTypeable(t *testing.T) {
	page := adTargetPage()
	if !strings.Contains(page, `list="ad-peer-list"`) ||
		!strings.Contains(page, `<datalist id="ad-peer-list">`) {
		t.Fatal("the peer field offers no list from the mesh; a 52-character " +
			"base58 ID typed by hand is the single worst field on this form")
	}
	// A datalist, not a select: a peer that has not reported into the topology
	// yet is still a valid target, and a dropdown would make it untypeable.
	if strings.Contains(page, `<select id="ad-peer"`) {
		t.Error("the peer field is a select, so a peer missing from the topology " +
			"cannot be entered at all")
	}
	i := strings.Index(page, "async function adLoadPeers")
	if i < 0 {
		t.Fatal("nothing fills the peer list")
	}
	body := page[i : i+1600]
	if !strings.Contains(body, "/api/topology") {
		t.Error("the peer list does not come from the mesh's own topology")
	}
	// The IP is what makes the choice: "the rascal that can reach the DC" is a
	// question about where a peer sits, and a base58 identity says nothing.
	if !strings.Contains(body, "n.ip") {
		t.Error("the peer list shows no address, so the choice cannot be made")
	}
	// Refetched on open, not cached: a rascal that restarted has a NEW
	// identity, and a stale list offers an ID that no longer exists while
	// looking authoritative.
	j := strings.Index(page, "function openADCard")
	if j < 0 {
		t.Fatal("openADCard is gone")
	}
	open := page[j : j+1400]
	if !strings.Contains(open, "adLoadPeers()") {
		t.Error("the peer list is not refreshed when the card opens")
	}
	if !strings.Contains(open, "adProfilesRender") {
		t.Error("the saved targets are not listed when the card opens")
	}
}

// AN EMPTY PICKER THAT LOOKS AUTHORITATIVE IS A LIE.
//
// /api/topology is answered by the local rascal over the mesh control channel.
// Measured three times in a row on the running demo: 7.4s, 12.0s, 15.0s. So for
// the entire time an operator is first looking at this form, the peer list is
// genuinely empty — and a dropdown that is simply empty reads as "there are no
// peers", which is the same class of failure as an attribute that was never
// requested coming back as silence.
func TestThePeerListShowsWhetherItIsLoadedEmptyOrBroken(t *testing.T) {
	page := adTargetPage()
	i := strings.Index(page, "async function adLoadPeers")
	if i < 0 {
		t.Fatal("nothing fills the peer list")
	}
	body := page[i:]
	if j := strings.Index(body, "\nfunction "); j > 0 {
		body = body[:j]
	}

	// Three distinct states, each said out loud in the field itself.
	for what, want := range map[string]string{
		"loading": "fetching the peer list",
		"empty":   "reported no peers",
		"broken":  "could not be read",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the %s state is not shown to the operator (no %q); an empty "+
				"list and a failed fetch would look identical to a mesh with no peers",
				what, want)
		}
	}
	// The loading state has to be set BEFORE the await, or it never shows.
	fetchAt := strings.Index(body, "await fetch")
	loadAt := strings.Index(body, "fetching the peer list")
	if fetchAt < 0 || loadAt < 0 || loadAt > fetchAt {
		t.Error("the loading placeholder is set after the fetch, so it is never seen")
	}
	// And the measured duration is named, because "it is slow" invites a reload
	// while "can take 15s" invites waiting.
	if !strings.Contains(body, "15s") {
		t.Error("the loading state does not say how long it can take; the measured " +
			"worst case was 15s and an operator who does not know that will " +
			"assume it is broken")
	}

	// A refetch must be reachable without closing the card: a rascal that
	// restarted has a new identity and a list fetched minutes ago offers an ID
	// that no longer exists.
	if !strings.Contains(page, `onclick="adLoadPeers()"`) {
		t.Error("there is no way to refresh the peer list short of reopening the card")
	}
}

// AN INCOMPLETE TARGET HAS TO SAY WHICH FIELD IS MISSING.
//
// The first version said "peer, DC host, bind user and secret are all required"
// — four fields in one sentence, none of them identified. On a form of seven
// fields where every empty one still shows grey placeholder TEXT, that means
// re-reading the whole form to find the gap. Measured in the running console:
// the peer field looked filled because its placeholder was visible.
func TestAnIncompleteTargetNamesTheFieldAndMarksIt(t *testing.T) {
	page := adTargetPage()
	i := strings.Index(page, "function adRequire")
	if i < 0 {
		t.Fatal("there is no field-by-field check")
	}
	body := page[i:]
	if j := strings.Index(body, "\nfunction adBlocked"); j > 0 {
		body = body[:j]
	}

	// Each required field gets its own reason, naming itself.
	for _, want := range []string{"no peer chosen", "no DC host", "no bind user", "no secret"} {
		if !strings.Contains(body, want) {
			t.Errorf("there is no distinct message for %q", want)
		}
	}
	// The lumped message must no longer be SHOWN. The phrase itself still
	// appears in the comment that explains why it was replaced — a test that
	// forbade the words would forbid writing down the reason, which is worse.
	if strings.Contains(page, "adMsg('peer, DC host") {
		t.Error("the four-fields-in-one-sentence message is still shown to the operator")
	}
	// Marked AND focused: a message about a field the operator cannot see is a
	// message about nothing.
	if !strings.Contains(body, "borderColor = 'var(--red)'") {
		t.Error("the missing field is not marked")
	}
	if !strings.Contains(body, ".focus()") {
		t.Error("the cursor is not put in the missing field")
	}
	// And the marks are CLEARED each time, or a field fixed on the second
	// attempt stays red and reads as still wrong.
	if !strings.Contains(body, "e.style.borderColor = ''") {
		t.Error("previous marks are not cleared, so a corrected field stays red")
	}
	// The peer message has to explain WHY a peer is needed at all — "the
	// connection is made from a rascal" is the premise of the whole card.
	if !strings.Contains(body, "this console has no route") &&
		!strings.Contains(body, "console has no route") {
		t.Error("the peer message does not say why a peer is required")
	}
}

// A BUTTON THAT VISIBLY DOES NOTHING IS WORSE THAN AN ERROR.
//
// Measured: pressing "Read permissions" with no peer left the Permissions pane
// completely unchanged — still showing "Pick a scope and press Read
// permissions" — while the explanation went to the Target tab, which the
// operator was not looking at.
func TestABlockedActionExplainsItselfOnTheTabThatWasPressed(t *testing.T) {
	page := adTargetPage()
	i := strings.Index(page, "function adBlocked")
	if i < 0 {
		t.Fatal("there is no blocked-action reporter")
	}
	body := page[i : i+1200]
	// Into the pane, and a way back to the form.
	if !strings.Contains(body, "pane.innerHTML") {
		t.Error("the reason is not written into the pane that was acted on")
	}
	if !strings.Contains(body, "adTab(\\'target\\')") &&
		!strings.Contains(body, `adTab(\'target\')`) {
		t.Error("there is no link back to the Target tab from the blocked pane")
	}

	// Every tab action routes through it, each naming its own pane.
	for action, pane := range map[string]string{
		"adACL":      "ad-acllist",
		"adSegments": "ad-seggraph",
		"adHunt":     "ad-hunt-out",
	} {
		j := strings.Index(page, "function "+action)
		if j < 0 {
			t.Errorf("%s is gone", action)
			continue
		}
		head := page[j : j+700]
		if !strings.Contains(head, "adBlocked(blocked, '"+pane+"')") {
			t.Errorf("%s does not report an incomplete target into %s", action, pane)
		}
	}

	// A probe needs ONLY a peer — it is a scan from that host, not a directory
	// query, so demanding a bind would be a requirement that does not exist.
	k := strings.Index(page, "async function adProbe")
	if k < 0 {
		t.Fatal("adProbe is gone")
	}
	if !strings.Contains(page[k:k+900], "adRequire(['peer'])") {
		t.Error("a probe demands a bind it does not use")
	}
}

// THE FORM EXPLAINS WHERE ITS VALUES COME FROM.
//
// Every line of that help is something that was actually got wrong while
// building this card: names resolved over DoH so an internal AD name does not
// resolve, a port that outlived a transport switch, a certificate that cannot
// name an IP.
func TestTheFormExplainsWhereTheValuesComeFrom(t *testing.T) {
	page := adTargetPage()
	i := strings.Index(page, `<details class="ad-help">`)
	if i < 0 {
		t.Fatal("there is no help for filling the form in")
	}
	help := page[i:]
	if j := strings.Index(help, "</details>"); j > 0 {
		help = help[:j]
	}

	// Collapsed by default: open on first visit would bury the form it
	// explains, and an operator who has filled this once does not need it.
	if strings.Contains(page[i:i+40], "open") {
		t.Error("the help is expanded by default and buries the form")
	}

	for what, want := range map[string]string{
		"why a peer at all":                    "route to the domain controller",
		"DoH resolution":                       "DNS-over-HTTPS",
		"the tunnel address":                   "address of the machine running",
		"AD refuses a plain bind":              "refuses a simple bind",
		"the three user shapes":                "DOMAIN\\user",
		"the hash and -env forms":              "-env",
		"the base DN is derivable":             "RootDSE",
		"what skipping the cert actually does": "stops verifying who is on the other end",
	} {
		if !strings.Contains(help, want) {
			t.Errorf("the help does not cover %s (no %q)", what, want)
		}
	}

	// And it points at the two scripts that print these values ready to paste,
	// rather than leaving the operator to derive them.
	for _, want := range []string{"ad-demo.sh breaker", "goad-tunnel.sh status"} {
		if !strings.Contains(help, want) {
			t.Errorf("the help does not mention %s", want)
		}
	}
}

// "SHOULDN'T A USERNAME AND A PASSWORD BE ENOUGH?" — almost.
//
// They are enough for the CREDENTIAL. The form also has to know which peer
// makes the connection and where the DC is, and those are routing rather than
// identity: this console has no route to a domain controller, which is the
// premise of the whole card.
//
// Everything else the server will say for free. Active Directory serves its
// RootDSE to an unauthenticated bind, and that one read names the domain, its
// DN and the DC's own hostname. So: a peer, an address, Discover, then the
// username and password.
func TestDiscoverAsksTheServerWithoutACredential(t *testing.T) {
	page := adTargetPage()
	if !strings.Contains(page, `onclick="adDiscover()"`) {
		t.Fatal("there is no way to ask the server what it is")
	}
	i := strings.Index(page, "async function adDiscover")
	if i < 0 {
		t.Fatal("adDiscover is missing")
	}
	body := page[i:]
	if j := strings.Index(body, "\nfunction adHostChanged"); j > 0 {
		body = body[:j]
	}

	// It asks for the peer and the host and NOTHING else. Demanding a bind for
	// a query that uses none would be a requirement invented by the form.
	if !strings.Contains(body, "adRequire(['peer', 'host'])") {
		t.Error("Discover demands more than a peer and a host")
	}
	// The request body must not carry a credential at all — not an empty one,
	// not the field's current value.
	for _, forbidden := range []string{"AD.secret", "AD.user", "secret:", "user:"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("the discovery request carries %q; this query uses no "+
				"credential and sending one anyway would put it in the audit log "+
				"for nothing", forbidden)
		}
	}
	// And the operator is told, because "no credential" is the interesting part.
	if !strings.Contains(body, "no credential") {
		t.Error("Discover does not say that it sends no credential")
	}

	// FILLED, NOT OVERWRITTEN. A base DN the operator typed on purpose — to
	// search one OU rather than the whole domain — must survive a discovery.
	if !strings.Contains(body, "if (e && !e.value && v)") {
		t.Error("discovery overwrites fields the operator filled deliberately; a " +
			"base DN narrowed to one OU would silently widen to the whole domain")
	}

	// A server that answers but names no naming context is almost certainly not
	// Active Directory, and saying so beats a later failure that blames the
	// credential.
	if !strings.Contains(body, "may not be Active Directory") {
		t.Error("a server with no defaultNamingContext is not called out, so the " +
			"next failure will look like a bad password")
	}
}

// AN IP CAN NEVER MATCH A CERTIFICATE. Verification is guaranteed to fail, and
// the failure arrives as a TLS error eight seconds later that says nothing
// about why.
func TestAnAddressTicksSkipCertCheckAndSaysWhy(t *testing.T) {
	page := adTargetPage()
	i := strings.Index(page, "function adHostChanged")
	if i < 0 {
		t.Fatal("nothing reacts to the host being an address")
	}
	body := page[i : i+1200]
	if !strings.Contains(body, "box.checked = true") {
		t.Error("an address does not tick skip cert check")
	}
	if !strings.Contains(body, "cannot match an address") {
		t.Error("ticking it is not explained, so it looks like the tool weakening " +
			"security on its own")
	}
	// IT MUST ONLY EVER TICK, NEVER UNTICK: a hostname does not mean the
	// operator wants verification back on — they may be going through a tunnel
	// whose certificate names something else entirely.
	//
	// The first version of this assertion looked for the literal
	// "box.checked = false", and a falsification that wrote "box.checked = isIP"
	// sailed past it — the test was checking for one spelling of the mistake
	// instead of for the guard that prevents all of them.
	if !strings.Contains(body, "isIP && box && !box.checked") {
		t.Error("the tick is not guarded by the box being unticked, so a hostname " +
			"can undo a deliberate choice")
	}
	if !strings.Contains(page, `onchange="adHostChanged()"`) {
		t.Error("the host field is not wired to it")
	}
}

// A UPN ALREADY CONTAINS THE DOMAIN. Asking for it again in the next field is
// asking the operator to repeat themselves.
func TestTheDomainIsDerivedFromTheBindUser(t *testing.T) {
	page := adTargetPage()
	i := strings.Index(page, "function adUserChanged")
	if i < 0 {
		t.Fatal("the domain is never derived from the user")
	}
	body := page[i : i+900]
	if !strings.Contains(body, "user.indexOf('@')") {
		t.Error("a UPN does not fill the domain")
	}
	// DOMAIN\user carries it too, in the other order — taking the wrong half
	// would produce a plausible domain that is actually the account name.
	if !strings.Contains(body, "user.substring(0, bs)") {
		t.Error("DOMAIN\\user does not fill the domain, or fills it with the wrong half")
	}
	// Derived only when EMPTY: a domain typed on purpose, for a child domain
	// whose users have a different UPN suffix, must survive.
	if !strings.Contains(body, "!dom.value") {
		t.Error("the derived domain overwrites one the operator typed; in a child " +
			"domain the UPN suffix and the domain are legitimately different")
	}
	if !strings.Contains(page, `onchange="adUserChanged()"`) {
		t.Error("the bind-user field is not wired to it")
	}
}

// "MAY ENROLL: NOBODY UNPRIVILEGED" ON A FINDING THAT IS NOT ABOUT ENROLLING
// reads as a reassurance about something it does not describe.
//
// Measured against GOAD's SEVENKINGDOMS-CA: the line appeared on "CA object
// writable" and on the published-template list, where it means nothing.
func TestTheEnrolmentLineOnlyAppearsWhereEnrolmentIsThePoint(t *testing.T) {
	page := adTargetPage()
	i := strings.Index(page, "var escHTML = (d.esc || [])")
	if i < 0 {
		t.Fatal("the ESC findings are not rendered")
	}
	body := page[i : i+2600]

	// Only the enrolment-shaped classifications get the line.
	if !strings.Contains(body, "/^ESC[1239]/.test(e.name)") {
		t.Error("the enrolment line is not restricted to the classifications that " +
			"are about enrolling")
	}
	// And it is omitted entirely rather than printed empty.
	if !strings.Contains(body, "(who ? '<div style=\"margin-top:3px\">may enroll: '") {
		t.Error("the enrolment line is printed even when there is nothing to say")
	}
	// An unreadable DACL still says so — that is the one case where silence
	// would be a wrong answer rather than no answer.
	if !strings.Contains(body, "could not read the DACL") {
		t.Error("an unreadable DACL no longer says so; 'the conditions are met and " +
			"who can use them is unknown' is the whole point of the distinction")
	}
	// The unknown case is coloured differently from the known one, because the
	// two mean opposite things.
	if !strings.Contains(body, "known ? 'var(--text)' : 'var(--yellow)'") {
		t.Error("a known and an unknown enrollee list look identical")
	}
}

// A HOSTNAME IS WARNED ABOUT BEFORE THE QUERY, NOT AFTER IT.
//
// Measured: entering `kingslanding` produced, twenty seconds later, five lines
// of Go about cloudflare-dns.com — all of it true, and the actionable part
// ("use the address") nowhere in it. The help already said so in prose; prose
// in a collapsed panel is not a check.
//
// IT WARNS AND DOES NOT REFUSE, because a peer on a domain-joined host with a
// working local resolver CAN resolve the name, and blocking would be wrong for
// the case the tool is built for.
func TestAHostnameIsWarnedAboutBeforeTheQuery(t *testing.T) {
	page := adTargetPage()
	i := strings.Index(page, "function adHostChanged")
	if i < 0 {
		t.Fatal("nothing reacts to the host field")
	}
	body := page[i:]
	if j := strings.Index(body, "\nfunction adExplainError"); j > 0 {
		body = body[:j]
	}
	// THE GUARD, NOT JUST THE TEXT. The first version of this assertion looked
	// for the words "is a name"; a falsification that replaced the condition
	// with `if (false)` left the words sitting in unreachable code and the test
	// passed. A string test cannot see dead code — the condition can.
	if !strings.Contains(body, "if (host && !isIP)") {
		t.Error("the hostname warning is not guarded by the host being a name, so " +
			"either it never fires or it fires on addresses too")
	}
	if !strings.Contains(body, "is a name") {
		t.Error("a hostname produces no warning, so the failure arrives twenty " +
			"seconds later as a DNS error")
	}
	if !strings.Contains(body, "DNS-over-HTTPS") {
		t.Error("the warning does not say WHY a name will not resolve from the implant")
	}
	if !strings.Contains(body, "use the") {
		t.Error("the warning does not say what to do instead")
	}
	// IT MUST NOT BLOCK. A warning that disables the button would be wrong for
	// a peer whose host can resolve the name.
	if strings.Contains(body, "disabled") || strings.Contains(body, "return false") {
		t.Error("the handler blocks rather than warns; a peer on a domain-joined host " +
			"with a working resolver can use a name")
	}
}

// THE RAW ERROR IS CORRECT AND UNHELPFUL.
//
//	ldap dial ldaps://kingslanding:636: LDAP Result Code 200 "Network Error":
//	dial tcp: lookup kingslanding on 127.0.0.11:53: Get
//	"https://cloudflare-dns.com/dns-query?dns=…": dial tcp: lookup
//	cloudflare-dns.com: i/o timeout
//
// Every clause is true. What to do about it is in none of them.
func TestTheLDAPErrorIsTranslatedWithoutHidingItself(t *testing.T) {
	page := adTargetPage()
	i := strings.Index(page, "function adExplainError")
	if i < 0 {
		t.Fatal("the errors are passed through raw")
	}
	body := page[i:]
	if j := strings.Index(body, "\nfunction adRequire"); j > 0 {
		body = body[:j]
	}

	// The shapes an operator actually hits, each with the action rather than
	// the diagnosis.
	for what, want := range map[string]string{
		"a failed name lookup":    "could not RESOLVE",
		"a refused port":          "whatever port the forward chose",
		"a silent address":        "a route or a firewall, not a credential",
		"a certificate mismatch":  "cannot name it",
		"a plaintext simple bind": "will not accept a simple bind without TLS",
		"a refused bind":          "SHAPE of the user",
	} {
		w := strings.ReplaceAll(want, "\n", " ")
		flat := strings.Join(strings.Fields(body), " ")
		if !strings.Contains(flat, w) {
			t.Errorf("no translation for %s (no %q)", what, w)
		}
	}

	// THE ORIGINAL STAYS. A translation that hides the evidence is worse than
	// none: the hint is a guess about the shape, and the operator has to be
	// able to see what it was guessing from.
	if !strings.Contains(body, "hint + '\\n\\n' + e") {
		t.Error("the translation replaces the original error instead of prefixing it")
	}
	// An unrecognised error passes through unchanged rather than being
	// decorated with a guess.
	if !strings.Contains(body, "return hint ? ") {
		t.Error("an unrecognised error does not pass through unchanged")
	}

	// And every pane that shows an error uses it — a translation only the
	// Target tab gets is a translation the operator meets by accident.
	for _, fn := range []string{"adACL", "adPosture", "adSegments"} {
		j := strings.Index(page, "function "+fn)
		if j < 0 {
			t.Errorf("%s is gone", fn)
			continue
		}
		seg := page[j : j+3000]
		if strings.Contains(seg, "escHtml(d.error)") {
			t.Errorf("%s shows the raw error rather than the translated one", fn)
		}
	}
}

// A PREFILL FROM A PASSIVE SIGHTING IS A TARGET LOAD, AND OBEYS THE SAME RULE.
//
// adFromSighting fills the form from what a peer overheard. It must never read
// a secret from anywhere or write one, and it must CLEAR whatever was typed for
// a previous target: a password carried from one domain onto another is a
// lockout counter moving on an account nobody meant to touch.
func TestThePrefillNeverTouchesTheSecretField(t *testing.T) {
	page := adTargetPage()
	i := strings.Index(page, "function adFromSighting")
	if i < 0 {
		t.Fatal("there is no prefill from a sighting")
	}
	body := page[i:]
	if j := strings.Index(body, "\n}\n"); j > 0 {
		body = body[:j]
	}

	if strings.Contains(body, "AD.secret") {
		t.Error("adFromSighting reads or writes AD.secret")
	}
	if n := strings.Count(body, "ad-secret"); n != 1 {
		t.Errorf("adFromSighting mentions ad-secret %d times; the one mention must be the clearing", n)
	}
	if !strings.Contains(body, "set('ad-secret', '')") {
		t.Error("adFromSighting does not clear the secret field; a password typed for " +
			"another target would be carried onto this domain")
	}
	if !strings.Contains(body, "lockout") {
		t.Error("the clearing is not explained at the code; a future reader would " +
			"take it for tidiness and remove it")
	}
	// And the operator is told, in the words the brief fixes, that nothing left.
	if !strings.Contains(body, "prefilled from a passive sighting — nothing has been dialled") {
		t.Error("the Target message does not say that nothing has been dialled")
	}
	// It must also not persist: this is a form fill, not a saved target.
	if strings.Contains(body, "localStorage") || strings.Contains(body, "adProfilesWrite") {
		t.Error("the prefill writes a saved target; it must only fill the form")
	}
}

// WHAT BELONGS TO THE OLD TARGET IS CLEARED, NOT CARRIED ONTO THE NEW ONE.
//
// Three fields, one rule: the secret, the base DN (it belongs to one domain) and
// — when the sighting has no present observer — the peer (a stale pivot dials
// the bind from a host nobody chose). The bind user stays: it is visible and one
// account is usually reused.
func TestThePrefillClearsTheSecretTheBaseAndAStalePeer(t *testing.T) {
	page := adTargetPage()
	i := strings.Index(page, "function adFromSighting")
	if i < 0 {
		t.Fatal("there is no prefill from a sighting")
	}
	body := page[i:]
	if j := strings.Index(body, "\n}\n"); j > 0 {
		body = body[:j]
	}
	if !strings.Contains(body, "set('ad-secret', '')") {
		t.Error("the secret is not cleared")
	}
	if !strings.Contains(body, "set('ad-base', '')") {
		t.Error("the base DN is not cleared; it belongs to one domain and a carried-over " +
			"one queries a container that does not exist in the new domain")
	}
	if !strings.Contains(body, "set('ad-peer', node.observer || '')") {
		t.Error("the peer is not cleared when the sighting has no present observer; a stale " +
			"pivot dials the bind from a host the operator did not choose")
	}
	if strings.Contains(body, "if (node.observer) set('ad-peer'") {
		t.Error("the peer is only set when an observer exists, so a stale one survives")
	}
	if strings.Contains(body, "ad-user") {
		t.Error("the bind user is touched; it is deliberately left as the operator had it")
	}
}
