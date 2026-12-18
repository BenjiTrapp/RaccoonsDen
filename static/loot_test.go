package static

// THE LOOT CARD.
//
// Its whole premise is that the LIST holds no secret. A console that shows
// credentials in a list cannot be screenshotted, shared in a standup, or left
// open on a second monitor — and operators do all three. So the card must not
// hold values client-side, must fetch one at a time, and must say that the
// fetch was recorded.
//
// The second thing these tests pin is the cookie export's purpose: the format
// is somebody else's, read from evilginx2's source, and the card has to say so
// rather than implying it is a format of ours. An operator who thinks it is our
// format will not know to check against the extension when an import silently
// does nothing.

import (
	"strings"
	"testing"
)

func lootPage() string { return string(GraphHTML) }

func TestTheLootCardHoldsNoSecretsClientSide(t *testing.T) {
	page := lootPage()
	i := strings.Index(page, "var LOOT = ")
	if i < 0 {
		t.Fatal("there is no loot state object")
	}
	// The state is items (redacted) and the built cookie JSON. Nothing else.
	decl := page[i : i+200]
	if strings.Contains(decl, "secret") {
		t.Errorf("the client state has a secret field: %q", decl)
	}

	// The list renderer must use the HINT, not a value.
	j := strings.Index(page, "async function lootLoad")
	if j < 0 {
		t.Fatal("lootLoad is missing")
	}
	body := page[j:]
	if k := strings.Index(body, "\nfunction adStatsInto"); k > 0 {
		body = body[:k]
	}
	if !strings.Contains(body, "it.hint") {
		t.Error("the list does not render the redacted hint")
	}
	if strings.Contains(body, "it.secret") {
		t.Error("the list renders a secret; the list response does not even carry one, " +
			"so this would render undefined and hide the bug")
	}
	// Grouped by kind, because each kind is USED differently and a flat list
	// invites typing a Kerberos ticket into a login form.
	if !strings.Contains(body, "byKind") {
		t.Error("the list is not grouped by kind")
	}
}

// A REVEAL IS ONE ITEM, AND IT SAYS IT WAS RECORDED.
//
// The audit entry is the point: a console that could show any credential
// without leaving a trace could not answer "who had that password" afterwards,
// which is the first question after an incident on the engagement's own side.
func TestARevealIsOneItemAndSaysItWasAudited(t *testing.T) {
	page := lootPage()
	i := strings.Index(page, "async function lootReveal")
	if i < 0 {
		t.Fatal("there is no reveal")
	}
	body := page[i:]
	if j := strings.Index(body, "\nasync function lootCookies"); j > 0 {
		body = body[:j]
	}
	if !strings.Contains(body, "'/api/loot/reveal'") {
		t.Error("the reveal does not go to its own endpoint")
	}
	if !strings.Contains(body, "index: index") {
		t.Error("the reveal does not name a single item")
	}
	if !strings.Contains(body, "audit log") {
		t.Error("the reveal does not tell the operator it was recorded. A reveal that " +
			"looks free is a reveal nobody thinks twice about")
	}
	// And it can be hidden again, so a revealed value does not sit on screen
	// for the rest of the session.
	if !strings.Contains(body, "hide") {
		t.Error("a revealed secret cannot be hidden again")
	}
}

// THE COOKIE FORMAT IS SOMEBODY ELSE'S, AND THE CARD SAYS SO.
//
// An operator who believes it is our format will not know to check against the
// extension when an import silently does nothing — which is exactly how that
// format fails.
func TestTheCookieExportNamesWhoseFormatItIs(t *testing.T) {
	page := lootPage()
	i := strings.Index(page, `id="loot-pane-cookies"`)
	if i < 0 {
		t.Fatal("there is no sessions pane")
	}
	pane := page[i:]
	if j := strings.Index(pane, "</div>\n</div>"); j > 0 {
		pane = pane[:j+40]
	}
	flat := strings.Join(strings.Fields(pane), " ")

	if !strings.Contains(flat, "evilginx2 emits") {
		t.Error("the pane does not say whose format this is")
	}
	if !strings.Contains(flat, "read from its source") {
		t.Error("the pane does not say the format was read rather than chosen")
	}
	// EditThisCookie is gone and the replacement is named, because an operator
	// reaching for the extension they remember will find it missing.
	if !strings.Contains(flat, "EditThisCookie is gone") {
		t.Error("the pane does not say that EditThisCookie never moved to manifest v3")
	}
	if !strings.Contains(flat, "StorageAce") || !strings.Contains(flat, "Evilginx") {
		t.Error("the pane does not name an importer that still works")
	}
	// The domain filter exists AND explains itself: one export of everything
	// gets pasted into one profile and mixes sessions that should not meet.
	if !strings.Contains(flat, `id="loot-domain"`) {
		t.Error("there is no domain filter on the export")
	}
	if !strings.Contains(flat, "mixes sessions") {
		t.Error("the domain filter does not say why it matters")
	}
}

// THE CARD IS REACHABLE AND BEHAVES LIKE THE OTHERS: a way in, the card list,
// and draggable. A tool nobody can find is a tool nobody uses.
//
// IT IS IN THE MAIN HEADER, NOT UNDER TOOLS, and this assertion changed when it
// moved. The earlier version required `onclick="closeHdrMenus(); openLootCard()"`
// — the Tools-menu shape — which is a test of WHERE the entry is rather than
// THAT the card is reachable. Loot is the one card an operator returns to after
// every command, and reaching it through a menu cost two clicks each time.
//
// So this asserts reachability and then asserts the stronger property: it is one
// click from the header.
func TestTheLootCardIsReachableAndDraggable(t *testing.T) {
	page := lootPage()
	if !strings.Contains(page, "openLootCard()") {
		t.Error("nothing opens the loot card")
	}
	if !strings.Contains(page, `id="loot-btn" onclick="openLootCard()"`) {
		t.Error("there is no header button for loot. It may still be reachable " +
			"through a menu, but the card an operator opens after every command " +
			"belongs one click away")
	}
	// And it must NOT also sit in the Tools menu: two entries for one card is
	// two places to keep in step, and the duplicate is the one that rots.
	if strings.Contains(page, `closeHdrMenus(); openLootCard()`) {
		t.Error("loot is in the header AND in the Tools menu; the duplicate entry " +
			"is the one that will be forgotten when something changes")
	}
	// IT HAS TO SAY "LOOT". The button carried a money-bag emoji and nothing
	// else, so the one card an operator opens after every command was the only
	// top-bar button you had to already know. Queue, Log, BlueCheck, Morph,
	// Tools and Settings all carry their word in a .btn-txt span; this one was
	// the exception for no reason.
	i := strings.Index(page, `id="loot-btn"`)
	start := strings.LastIndex(page[:i], "<button")
	btn := page[start:]
	btn = btn[:strings.Index(btn, "</button>")]
	if !strings.Contains(btn, "Loot</span>") {
		t.Error("the loot button is an emoji with no label. Every other top-bar " +
			"button names itself in a .btn-txt span")
	}
	if !strings.Contains(btn, `class="btn-txt"`) {
		t.Error("the loot label is not in a .btn-txt span, so it will not follow the " +
			"other labels when the header collapses into its vertical drawer")
	}
	if !strings.Contains(page, "{ id: 'loot-card',") {
		t.Error("the loot card is not in the card list, so the window manager does not " +
			"know about it")
	}
	if !strings.Contains(page, "wireLogxCardDrag('loot-card', 'loot-card-head'") {
		t.Error("the loot card cannot be moved, so it covers whatever is under it")
	}
	// It states that it is a view over the finding store rather than a second
	// store — two credential stores means two places to look and a guaranteed
	// divergence.
	if !strings.Contains(strings.Join(strings.Fields(page), " "),
		"view over the engagement's finding store") {
		t.Error("the card does not say it is a view rather than a second store")
	}
}
