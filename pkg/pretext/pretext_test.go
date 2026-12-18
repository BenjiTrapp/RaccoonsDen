package pretext

// The library puts text into an engagement's documents and prepared words into
// an operator's mouth. Both make a wrong entry worse than a missing one, so the
// things that could be fabricated — ATT&CK ids — are checked against the real
// catalogue, and the fields that keep an entry honest are checked for presence.
//
// These are not style tests. Every assertion here corresponds to a way the card
// could mislead: a technique nobody can look up, a pretext with no misfit note
// (which reads as "works on everyone"), a flow that never changes emotional
// direction (which is the one structural property the recovered playbook
// demonstrates matters), or an objection with no stated downside.

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/attack"
)

func TestLibraryNeverInventsATechnique(t *testing.T) {
	ids := TechniqueIDs()
	if len(ids) == 0 {
		t.Fatal("no entry references a technique, so this check passes vacuously")
	}
	for _, id := range ids {
		if _, ok := attack.Lookup(id); !ok {
			t.Errorf("pretext technique %q is not in pkg/attack's catalogue — an id nobody can "+
				"look up would travel into a customer's report. Add it to pkg/attack's catalog "+
				"with its real ATT&CK name and tactic, or drop it", id)
		}
	}
}

func TestEveryEntryIsCompleteEnoughToUse(t *testing.T) {
	lib := Library()
	if len(lib) < 10 {
		t.Fatalf("library has %d entries; a handful is a list, not a library", len(lib))
	}
	keys := map[string]bool{}
	for _, p := range lib {
		if p.Key == "" || p.Name == "" {
			t.Errorf("entry %+v has no key or no name", p.Key)
			continue
		}
		if keys[p.Key] {
			t.Errorf("duplicate key %q — the card adopts by key, so a collision silently "+
				"adopts the wrong story", p.Key)
		}
		keys[p.Key] = true
		if strings.ToLower(p.Key) != p.Key {
			t.Errorf("key %q is not lowercase; Get() lowercases its argument", p.Key)
		}
		if strings.TrimSpace(p.Story) == "" {
			t.Errorf("%s: no story line — the one sentence the target is told is the entry", p.Key)
		}
		if strings.TrimSpace(p.Narrative) == "" {
			t.Errorf("%s: no narrative", p.Key)
		}
		if len(p.Methods) == 0 || len(p.Goals) == 0 || len(p.Payloads) == 0 || len(p.Levers) == 0 {
			t.Errorf("%s: incomplete taxonomy (methods=%d goals=%d payloads=%d levers=%d) — "+
				"the card filters on all four, and an empty one hides the entry",
				p.Key, len(p.Methods), len(p.Goals), len(p.Payloads), len(p.Levers))
		}
		if len(p.Techniques) == 0 {
			t.Errorf("%s: no ATT&CK technique", p.Key)
		}
	}
}

// Target must name who the pretext does NOT fit. A library of pretexts with no
// misfit notes reads as a menu of things that work, and aiming a story at the
// wrong person is the commonest real failure.
func TestEveryEntrySaysWhoItDoesNotWorkOn(t *testing.T) {
	// Any of these phrasings counts; the point is that a negative case is stated,
	// not that it is worded one particular way.
	negatives := []string{"fails", "weak", "misfire", "pointless", "useless", "dead against",
		"does not", "wrong in", "no reason", "weakest", "transparent to"}
	for _, p := range Library() {
		if strings.TrimSpace(p.Target) == "" {
			t.Errorf("%s: no target-fit note", p.Key)
			continue
		}
		low := strings.ToLower(p.Target)
		found := false
		for _, n := range negatives {
			if strings.Contains(low, n) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("%s: Target names who it fits but never who it does NOT fit. Without that "+
				"line the library reads as a menu of things that work", p.Key)
		}
	}
}

// Tells is the awareness-training output of the engagement — the part the
// customer keeps. An entry with none would be claiming the pretext is
// undetectable, which is never true.
func TestEveryEntryShipsItsOwnTells(t *testing.T) {
	for _, p := range Library() {
		if len(p.Tells) < 3 {
			t.Errorf("%s: %d tells. Every offensive thing in this repo ships what catches it, "+
				"and for a pretext that is the defender-side writeup", p.Key, len(p.Tells))
		}
		for i, tl := range p.Tells {
			if len(strings.TrimSpace(tl)) < 20 {
				t.Errorf("%s: tell %d is too short to be actionable: %q", p.Key, i+1, tl)
			}
		}
	}
}

// The arc is the one structural claim this package makes. A flow that only ever
// reassures never creates a reason to act — and, far more often missed, a flow
// that only ever pressures leaves the target alarmed at the end, and an alarmed
// target tells somebody. The recovered playbook alternates deliberately, and
// eight entries in this library were missing their relief beat until this test
// asked for it.
func TestEveryFlowHasPhasesThatExplainThemselvesAndAnArcThatMoves(t *testing.T) {
	levers := map[string]bool{}
	for _, l := range Levers() {
		levers[l] = true
	}
	for _, p := range Library() {
		if len(p.Flow) < 2 {
			t.Errorf("%s: %d phases — a single beat is a sentence, not a flow", p.Key, len(p.Flow))
			continue
		}
		pos, neg := false, false
		seen := map[string]bool{}
		for i, ph := range p.Flow {
			if ph.Key == "" || ph.Label == "" {
				t.Errorf("%s: phase %d has no key or label", p.Key, i+1)
			}
			if seen[ph.Key] {
				t.Errorf("%s: duplicate phase key %q", p.Key, ph.Key)
			}
			seen[ph.Key] = true
			if strings.TrimSpace(ph.Say) == "" {
				t.Errorf("%s/%s: no wording — a phase with no words is a label", p.Key, ph.Key)
			}
			if strings.TrimSpace(ph.Why) == "" {
				t.Errorf("%s/%s: does not say why the beat sits there", p.Key, ph.Key)
			}
			if ph.Arc < -3 || ph.Arc > 3 {
				t.Errorf("%s/%s: arc %d is outside -3..+3, which is the range the card draws",
					p.Key, ph.Key, ph.Arc)
			}
			if ph.Arc > 0 {
				pos = true
			}
			if ph.Arc < 0 {
				neg = true
			}
			if ph.Lever != "" && !levers[ph.Lever] {
				t.Errorf("%s/%s: lever %q is not in Levers(), so the card cannot filter or "+
					"colour it", p.Key, ph.Key, ph.Lever)
			}
		}
		if !pos || !neg {
			t.Errorf("%s: the arc never changes sign (pressure=%v relief=%v). A flow with no "+
				"relief beat leaves the target alarmed at the end, and an alarmed target tells "+
				"somebody — which is how campaigns are discovered. A flow with no pressure "+
				"never gives them a reason to act at all", p.Key, pos, neg)
		}
	}
}

// A prepared answer read out under pressure has to come with how it backfires.
// "Look me up in the directory" works right up until the target does.
func TestEveryObjectionStatesHowTheCounterBackfires(t *testing.T) {
	n := 0
	for _, p := range Library() {
		for i, o := range p.Objections {
			n++
			if strings.TrimSpace(o.Says) == "" || strings.TrimSpace(o.Counter) == "" {
				t.Errorf("%s: objection %d is incomplete", p.Key, i+1)
			}
			if len(strings.TrimSpace(o.Risk)) < 30 {
				t.Errorf("%s: objection %d has no real Risk line. Every counter can backfire and "+
					"the operator reading it needs to know how", p.Key, i+1)
			}
		}
	}
	if n == 0 {
		t.Error("no entry prepares an objection, so this check passes vacuously")
	}
}

// An interactive pretext is a conversation, and a conversation needs prepared
// answers. A phone/chat/in-person entry with no objections is a script that
// assumes the target says yes.
func TestInteractiveEntriesPrepareObjections(t *testing.T) {
	interactive := map[string]bool{"phone": true, "chat": true, "in-person": true}
	for _, p := range Library() {
		live := false
		for _, m := range p.Methods {
			if interactive[m] {
				live = true
			}
		}
		if !live {
			continue
		}
		// A one-way interactive delivery (a QR poster, a captive portal the
		// operator never speaks over) has nobody to object to, so it is exempt
		// when it also carries no spoken role.
		if len(p.Objections) == 0 && len(p.Roles) == 0 && !p.spoken() {
			continue
		}
		if p.spoken() && len(p.Objections) == 0 {
			t.Errorf("%s is delivered by a person talking to a person but prepares no "+
				"objections — that is a script that assumes the target says yes", p.Key)
		}
	}
}

// spoken reports whether the entry has an operator actually talking: a flow whose
// wording is dialogue rather than page copy. Decided by the method set plus the
// presence of a prepared objection or a role, both of which only exist for
// conversations.
func (p Pretext) spoken() bool {
	for _, m := range p.Methods {
		if m == "phone" || m == "in-person" || m == "chat" {
			return len(p.Objections) > 0 || len(p.Roles) > 0
		}
	}
	return false
}

func TestVocabulariesCoverEverythingTheLibraryUses(t *testing.T) {
	in := func(set []string, v string) bool {
		for _, s := range set {
			if s == v {
				return true
			}
		}
		return false
	}
	for _, p := range Library() {
		for _, m := range p.Methods {
			if !in(Methods(), m) {
				t.Errorf("%s: method %q is not in Methods()", p.Key, m)
			}
		}
		for _, g := range p.Goals {
			if !in(Goals(), g) {
				t.Errorf("%s: goal %q is not in Goals()", p.Key, g)
			}
		}
		for _, pl := range p.Payloads {
			if !in(Payloads(), pl) {
				t.Errorf("%s: payload %q is not in Payloads()", p.Key, pl)
			}
		}
		for _, l := range p.Levers {
			if !in(Levers(), l) {
				t.Errorf("%s: lever %q is not in Levers()", p.Key, l)
			}
		}
	}
}

// The multi-operator entries are the ones where timing is the technique. A role
// with no channel is a role that cannot be coordinated.
func TestRolesNameWhatTheyDoAndHowTheyTalk(t *testing.T) {
	n := 0
	for _, p := range Library() {
		for i, r := range p.Roles {
			n++
			if strings.TrimSpace(r.Name) == "" || strings.TrimSpace(r.Does) == "" ||
				strings.TrimSpace(r.Channel) == "" {
				t.Errorf("%s: role %d is incomplete (%+v)", p.Key, i+1, r)
			}
		}
	}
	if n == 0 {
		t.Error("no entry models a multi-operator run, which is the structure the recovered " +
			"playbook actually uses")
	}
}

// The recovered playbook is the reason the Arc field exists. If it ever loses
// its shape — the absolve beat, the remote-access ask, the dwell instruction —
// the package has lost the thing it was built to model.
func TestTheRecoveredPlaybookKeepsItsShape(t *testing.T) {
	p, ok := Get("it-callback-remote-access")
	if !ok {
		t.Fatal("the recovered vishing playbook is gone from the library")
	}
	if p.Source == "" {
		t.Error("the entry does not credit where it came from; a recovered playbook is not " +
			"original work and the library says so everywhere else")
	}
	if p.Caution == "" {
		t.Error("a live scripted phone call to a named human has no Caution line")
	}
	want := map[string]bool{"intro": false, "alarm": false, "absolve": false, "access": false, "dwell": false}
	arcs := map[string]int{}
	for _, ph := range p.Flow {
		if _, ok := want[ph.Key]; ok {
			want[ph.Key] = true
		}
		arcs[ph.Key] = ph.Arc
	}
	for k, got := range want {
		if !got {
			t.Errorf("phase %q is missing — it is one of the beats that makes this playbook "+
				"what it is", k)
		}
	}
	if arcs["alarm"] <= 0 {
		t.Errorf("the alarm beat has arc %d; it is the phase that makes the target anxious", arcs["alarm"])
	}
	if arcs["absolve"] >= 0 {
		t.Errorf("the absolve beat has arc %d; \"we blocked it, you did nothing wrong\" is the "+
			"sign change the whole method turns on", arcs["absolve"])
	}
	if len(p.Roles) < 2 {
		t.Error("the playbook is run by a caller AND somebody on the keyboard; one role loses " +
			"the reason the caller has to keep talking")
	}
	// The two outcomes the playbook's closing line buys, stated as tells.
	joined := strings.ToLower(strings.Join(p.Tells, " "))
	for _, must := range []string{"leave the computer on", "save my number"} {
		if !strings.Contains(joined, must) {
			t.Errorf("the tells no longer mention %q — it is one of the two things the friendly "+
				"closing line actually buys", must)
		}
	}
}

func TestGetIsCaseAndWhitespaceTolerant(t *testing.T) {
	if _, ok := Get("  IT-Callback-Remote-Access  "); !ok {
		t.Error("Get does not tolerate the casing/padding a UI will hand it")
	}
	if _, ok := Get("no-such-pretext"); ok {
		t.Error("Get invented an entry")
	}
}

// A tell that cites a detection rule is a promise that the rule exists. A dead
// path is worse than no path, because the reader concludes the coverage is there
// and stops looking — the same reason flowplaybooks_test.go checks its commands.
func TestEveryCitedDetectionRuleExists(t *testing.T) {
	re := regexp.MustCompile(`detection/sigma/[A-Za-z0-9_.-]+\.yml`)
	seen := map[string]bool{}
	for _, p := range Library() {
		blob := strings.Join(append(append([]string{}, p.Tells...), p.Narrative, p.Target), " ")
		for _, path := range re.FindAllString(blob, -1) {
			if seen[path] {
				continue
			}
			seen[path] = true
			// Tests run in the package directory; the repo root is two up.
			if _, err := os.Stat(filepath.Join("..", "..", path)); err != nil {
				t.Errorf("%s cites %s, which does not exist. A dead rule reference reads as "+
					"coverage that is not there", p.Key, path)
			}
		}
	}
	if len(seen) == 0 {
		t.Error("no entry cites a paired detection rule, so this check passes vacuously — and " +
			"every offensive thing in this repo is supposed to ship what catches it")
	}
}

// The recovered playbook is the strongest entry in the library, so it is the one
// that must not be the one without paired detection.
func TestTheRecoveredPlaybookShipsItsOwnDetection(t *testing.T) {
	p, _ := Get("it-callback-remote-access")
	if !strings.Contains(strings.Join(p.Tells, " "), "detection/sigma/") {
		t.Error("the recovered vishing playbook cites no Sigma rule. The phone call is not " +
			"host-observable, which is exactly why the one moment that IS — the " +
			"victim-installed remote-access tool — has to be covered and pointed at")
	}
}
