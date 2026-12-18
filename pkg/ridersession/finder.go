package ridersession

import (
	"sort"

	"internal/sync-mesh/pkg/loot"
)

// Scores exist only to order the list: recognising a name is stronger
// evidence than guessing from form, so it sorts first. The absolute values
// mean nothing and are not a probability; do not compare them across jars or
// threshold on them. A cookie that is both known and has the shape is
// reported at the sum, which only keeps it ahead of either alone.
//
// A prefix match scores below a shape match, which was a choice that could
// have gone the other way: a __Host-/__Secure- prefix is evidence about how a
// cookie is scoped, not about what it holds, while the shape is at least a
// property of session cookies. The cost is that a real session cookie that
// only carries such a prefix (Google's __Host-GAPS, say) is listed below
// unrecognised guesses; it is still listed, with its reason. A prefix on a
// cookie that also has the shape is worth the two together.
//
// The exception is a prefix cookie that is HttpOnly and Secure but persistent.
// The shape requires Session, and a "remember me" login cookie is persistent
// by definition, so under the shape rule alone the prefix would be the only
// route such a cookie has onto the list, and at the bottom of it. It is
// scored at the shape tier instead. The shape rule itself is not loosened:
// dropping Session from it would propose most of a real jar. The cost is that
// a persistent HttpOnly+Secure __Secure- analytics cookie now ranks beside
// shape guesses, which its Why says rests on the flags and not the name.
const (
	scoreKnownName = 100
	scoreShape     = 50
	scorePrefix    = 25
)

// prefixWhy is shared by both prefix reasons so neither can drop the caveat:
// the prefix is the whole ground for the match, and it says nothing about
// whether the cookie carries a session.
const prefixWhy = "prefix (__Host-/__Secure-), which constrains how the cookie is scoped and says nothing about what it holds"

// Candidate is a cookie proposed as carrying a login session. Why is never
// empty: a proposal the operator cannot see the grounds for is one they can
// only accept or ignore, not argue with.
type Candidate struct {
	Cookie Cookie
	Score  int
	Why    string
}

// FindSession proposes which cookies in a jar carry a session. It proposes;
// it does not decide. The jar is dozens of cookies, mostly analytics and
// consent, and two rules pick from it:
//
//   - the name is one pkg/loot already files as a session cookie, either an
//     exact name or a __Host-/__Secure- prefix, and Why says which. That list
//     is reused rather than copied so a name added to the collector cannot
//     silently stop being proposed here.
//   - the cookie has the shape HttpOnly, Secure and session-only. An unknown
//     name with all three is very probably a session cookie, but that is a
//     guess about form and Why says so.
//
// A session held together by a cookie that is neither will not be proposed.
// That is why skipped is returned: it is the count of cookies not proposed,
// and "2 candidates" alone hides "and 61 ignored". An operator who cannot see
// the second number cannot tell a good jar from a bad guess.
//
// Candidates are sorted by Score descending, then by name, domain and path, so
// the same jar gives the same list whatever order it was captured in; the UI
// renders this directly and an unstable order would reshuffle under the
// operator between two reads. The cost is a sort per call, trivial at jar
// size. The caller's slice is not reordered.
func FindSession(jar []Cookie) (candidates []Candidate, skipped int, honesty []string) {
	for _, c := range jar {
		kind := loot.CookieWorthTakingKind(c.Name)
		shape := c.HTTPOnly && c.Secure && c.Session

		var cand Candidate
		switch {
		case kind == "name" && shape:
			cand = Candidate{c, scoreKnownName + scoreShape,
				"the name is a known session cookie; it is also HttpOnly, Secure and session-only"}
		case kind == "name":
			cand = Candidate{c, scoreKnownName,
				"the name is a known session cookie"}
		case kind == "prefix" && shape:
			cand = Candidate{c, scorePrefix + scoreShape,
				"matched on its " + prefixWhy + "; it also has the shape of a session cookie (HttpOnly, Secure and session-only), which is a guess about form"}
		case kind == "prefix" && c.HTTPOnly && c.Secure:
			cand = Candidate{c, scoreShape,
				"matched on its " + prefixWhy + "; the name itself is not recognised. It is ranked above a bare prefix only because it is also HttpOnly and Secure, though not session-only"}
		case kind == "prefix":
			cand = Candidate{c, scorePrefix,
				"matched on its " + prefixWhy + "; the name itself is not recognised"}
		case shape:
			cand = Candidate{c, scoreShape,
				"the name is not recognised; proposed on its shape alone (HttpOnly, Secure and session-only), which is a guess about form"}
		default:
			skipped++
			continue
		}
		candidates = append(candidates, cand)
	}

	sort.SliceStable(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		if a.Cookie.Name != b.Cookie.Name {
			return a.Cookie.Name < b.Cookie.Name
		}
		if a.Cookie.Domain != b.Cookie.Domain {
			return a.Cookie.Domain < b.Cookie.Domain
		}
		return a.Cookie.EffectivePath() < b.Cookie.EffectivePath()
	})

	honesty = []string{
		"This is a proposal, not a verdict: the cookies were picked by name and by form, and neither proves a cookie carries a session.",
		"skipped is the number of cookies in the jar that were not proposed. A session held by a cookie with an unfamiliar name and no HttpOnly+Secure+session form is among them.",
	}
	return candidates, skipped, honesty
}
