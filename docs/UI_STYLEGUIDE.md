# UI style guide

This console has no CSS framework, no component library and no build step: five
`.gohtml` files carry their own `<style>` block and their own markup. That is a
deliberate trade — one file, no toolchain, grep-able — and it has one specific
cost, which this guide exists to contain:

> **Unstyled markup and undefined CSS are both perfectly legal.** A class name
> that matches no rule produces no warning, no console message and no failing
> test. It renders as a bare element and looks, to everything except an eye, like
> a styled one.

Four defects in four consecutive rounds had exactly that shape. Every one was
found by a person looking at a screenshot, and every one would have passed a test
that asserted the class name was present.

| what shipped | what it looked like | measured |
| --- | --- | --- |
| `btn-sm` with no rule (twice) | a white Arial system button | `background rgb(239,239,239)`, `font Arial` |
| `<a class="btn">` with vertical padding | its top border drawn through the text above | text `1311→1326`, button `1322→1351` |
| `.intel-stat` scoped to `#intel-card`, used on two other cards | the × 753 px from the header's edge | `closeRight 802`, `headRight 1475` |

So the rules below are not preferences. **Each one is a defect that reached an
operator, and each names the test that now prevents it.** A rule without an
enforcing test is marked as such, because a guide nobody can check is a guide
nobody follows.

---

## 1 · Every class on screen must be matched by a rule

Not "should have a rule somewhere" — **must be matched, on that element**. The
two ways this fails need different fixes and are reported separately:

- **No rule at all.** The class is styled nowhere. `btn-sm`, twice.
- **Scoped somewhere else.** A rule targets exactly this kind of element and is
  confined to an ancestor it is not inside. `#intel-card .intel-stat` used on
  the Loot and AD Breaker cards.

**Enforced by** `TestEveryClassOnScreenIsMatchedByARule`
(`static/styleguide_browser_test.go`). It opens every registered window, reads
every selector out of `document.styleSheets`, and asks each element whether any
selector mentioning one of *its* classes actually matches it.

**Three exemption routes, in order of preference:**

1. **Style the class.** That is the fix.
2. `styleHookClasses` — for a class that is genuinely a behaviour hook with no
   styling intent (editor-widget internals). **Every entry needs a reason**, and
   `TestEveryStyleHookExemptionHasAReason` checks that it has one.
3. `knownUnstyled` — the debt list, a **ratchet**. Twenty entries today, each
   tagged with the area it belongs to. Anything *not* on it fails. And an entry
   that stops occurring **also** fails, so the list cannot rot into a permanent
   exemption: either it was fixed and the line should go, or the element stopped
   rendering and the lint has quietly stopped checking it.

> **Deferring is allowed. Pretending is not.** Adding a `knownUnstyled` line is
> an honest "not now"; leaving a class unstyled and untracked is how the first
> four shipped.

### What the lint cannot see

- **An element that is never created.** It walks the live DOM. The test asserts
  it inspected at least 500 classed elements and read at least 500 rule classes,
  because a clean result over a small DOM is worthless.
- **Whether a matching rule does anything useful.** A class whose rule sets one
  irrelevant property passes.
- **Modifier classes** are reported but never failed on. A class whose only
  rules require another class or state on the same element (`.settings-btn.ghost.on`)
  correctly does not match while that state is absent. Nine such classes exist;
  the test logs them so the list can be argued with.

---

## 2 · A padded control must not be laid out inline

An `<a>` is `display: inline`, and **vertical padding on an inline box does not
grow its line box**. The border box bleeds above and below the line without
affecting layout, so it is painted across whatever is on the line above.

```
display: inline   padding: 6px/6px
text line "✓ built rascal-linux-amd64 …"   1311 → 1326
the button's border box                    1322 → 1351
```

Four px of overlap, which reads as a strikethrough.

**Rule:** any class that gives a control vertical padding sets `display:
inline-block`. For `<button>` this is already the default, so the declaration
costs nothing and removes the trap for the next `<a>` that borrows the class.

**Enforced by** `TestAButtonShapedLinkDoesNotOverlapTheTextAboveIt` (the
geometry) and `TestNoPaddedButtonIsLaidOutInline` plus
`TestNoPaddedButtonIsLaidOutInlineInTheConsole` (the sweep over every
button-classed `<a>` in each page).

> **Asserting the CSS would be worthless here.** `display: inline-block` in a
> stylesheet proves nothing about what the browser laid out, and the class was
> present all along. Both tests read **computed** values.

---

## 3 · A window is registered, or it is not a window

`dockInit()` injects the minimise button for every entry in `DOCK_WINDOWS`. A
card absent from that list has no window chrome: it is a panel with an ×.

And because `.win-min-btn` carries `margin-left: auto` itself, that one omission
causes **two** symptoms — no minimise button, and nothing absorbing the header's
free space, so the × sits wherever the tabs happen to end.

**Rule:** every card whose header contains a close control is in
`DOCK_WINDOWS`.

**Enforced by** `TestEveryClosableCardIsRegisteredForTheDock`. It found
`rdp-card` — the only embedded window nobody could minimise — which looking at
the reported card alone would not have.

---

## 4 · A header's close control is right-aligned by CSS, not by luck

```css
.vc-head    > [class*="close"],
.flow-head  > [class*="close"],
.recon-head > [class*="close"]  { margin-left: auto; }
```

A rule, not 14 inline copies of `style="margin-left:auto"`. The three cards that
had no copy — AD Breaker, Loot, K8s Attack Paths — each shipped with their ×
adrift (753 px and 460 px short of the edge), and each *looked* correct only
while `dockInit()`'s minimise button was there to absorb the gap.

Scoped to a **direct child** on purpose: the embed cards put their close inside
an `.em-actions` container that is already right-aligned, and a blanket
`[class*="close"]` rule would fight it.

The three families are **listed, not matched** by `[class$="-head"]`:
`.settings-head` is `justify-content: space-between` and `.qp-head` is
content-sized, so an auto margin would change both.

> **The list got its second and third entries from the test, in this session.**
> Removing the 17 inline copies broke `flow-card` (819 px adrift) and
> `recon-card` (424 px) — two cards whose headers are not `.vc-head` — and the
> layout test caught it before the commit. That is the whole return on writing
> the lint: it found the author's own regression, minutes old, in an area he was
> not looking at.

**Enforced by** `TestEveryCardsCloseControlIsAtTheRightEdgeWithEmptyStats` and
`TestTheMinimiseButtonSitsNextToTheCloseControl`.

### Two things that made the first version of that test blind

Both were measured, not reasoned about, and both are worth knowing before
writing the next layout test:

- **The injected minimise button masks the defect.** With `.win-min-btn`
  present, every close control looks correctly placed whatever the CSS says.
  Removing the stats span's `flex` *and* removing the close's own margin changed
  the gap not at all — 12 px either way. **The test deletes the button before
  measuring**, because layout must not depend on a script having run.
- **Headless Chrome laid the cards out at 714 px**, where the AD Breaker's six
  tabs fill the header completely and the × lands at the right edge regardless.
  The defect was reported on a card 1320 px wide, where 630 px of slack decides.
  **The test forces 1400 px.** A test that cannot produce the condition cannot
  see it.

---

## 5 · A property every member of a family needs belongs to the family

The corollary of rule 4, and the reason it is stated separately: `margin-left:
auto` was correct on 14 close spans and absent on 3. Fourteen copies of a
declaration is fourteen chances to forget the fifteenth — and that is exactly
what happened, three times.

Before adding an inline style that another element of the same kind already has,
make it a rule.

**Not enforced.** There is no test for "this inline style should have been a
rule", and writing one would mean guessing at intent. It is a review habit.

---

## 6 · Green is the base; the colour chosen in Settings dominates

`#00ff88` is the default accent and the first swatch in Settings, so "reset to
default" and "pick the first preset" agree. Everything branded derives from the
variables `applyPrefs()` writes to `:root`:

| variable | derived from the accent |
| --- | --- |
| `--accent` | the chosen colour |
| `--accent-dim` / `--accent-mid` | the same colour at 15% / 35% |
| `--signin-glow-rgb` | its `r, g, b` triple, for `rgba(var(--signin-glow-rgb), x)` |
| `--secondary` | a **+16° hue rotation** of it |

**`--secondary` is derived, not declared.** It was the literal `#00ffcc`, so it
ignored the setting entirely — measured: with a magenta accent applied, every
`.px-chip` and `.rx-sec` stayed teal. +16° is exactly the relationship the two
literals had (`#00ff88` is `hsl(152,100%,50%)`, `#00ffcc` is
`hsl(168,100%,50%)`), so the default palette is unchanged to the pixel and any
other accent keeps its own two-tone pair:

```
default:  accent=#00ff88  secondary=#00ffcc
magenta:  accent=#ff00aa  secondary=#ff0066
```

**Rule:** never write a brand green as a literal. Use `var(--accent)` or
`rgba(var(--signin-glow-rgb), x)`. A literal `#00ff88` is valid CSS, renders
perfectly, and looks exactly like a themed colour until somebody changes it.
**108 literals** were converted; the console went from **79** green surfaces
under a magenta accent to **16**.

**Enforced by** `TestNoGreenLiteralsOutsideTheAccentVariables`,
`TestTheSecondaryColourIsDerivedFromTheAccent` and `TestGreenIsTheDefaultAccent`.

### Three exemptions, two of them legitimate

1. **A custom-property definition keeps its literal.** `--accent: #00ff88` is the
   value the page renders with *before* `applyPrefs()` runs, and a page that
   flashes unstyled is worse than one whose fallback is spelled out. Same for
   `var(--accent, #00ff88)`: the fallback only applies when the variable is
   missing.
2. **A scoped palette** — `scopedPalettes`. The Traffic Bender is a port of
   `pkg/tlsview`'s own `app.css` and keeps that tool's colours on purpose.
3. **`knownGreenLiterals`** — the debt list, a ratchet on the same terms as
   `knownUnstyled`. Empty today.

Every entry in routes 2 and 3 needs a reason, and
`TestEveryAccentExemptionHasAReason` checks that it has one — an exemption
without a reason is indistinguishable from a defect somebody silenced.

### Semantic green follows the accent in the embeds — a deliberate trade, with a hazard

This guide used to say that green meaning *"good / passing / online"* must not
follow the accent, because a red tick is a lie. **The product does not do that,
and the project owner has decided it will not.** In the embedded pages `--success`
is a brand colour like `--primary`: each adopter (rule 10) writes the chosen
accent onto it, and the pages read it as the colour of "done", "ok" and "signed
in". The console is itself mixed — `.fl-dot.done` is a fixed `#3ecf6b`, while
`.toast.toast-success` is `var(--accent)`.

The hazard is real, so it is stated rather than dropped. With a **red** accent
selected, these render red:

| site | what it now means in red |
| --- | --- |
| `filebrowser.gohtml` `.hp-verdict.low` | a **low** risk verdict |
| `evasion.gohtml` `.flow-node.fs-done` | a **completed** step |
| `evasion.gohtml` `.flow-arrow.fa-done` | a completed step |
| `filebrowser.gohtml` `#fb-auth-btn.signed` | "signed in" |
| `filebrowser.gohtml` `.console-line.success` | a success log line |
| `evasion.gohtml` `.copied` | copy feedback — harmless |

The first four are the ones that matter: an operator who picks red reads a *good*
result in the colour they have trained themselves to read as bad. The list is
what was measured, not a census — `evasion.gohtml` reads `var(--success)` 15
times and `filebrowser.gohtml` 6, and every one of those follows the accent.

**Not checked by any test, and never was.** No test checks what `--success` is
used for: the three tests this section names cover branding greens, and none of
them reads it. The one test that requires the *write*,
`TestEveryEmbedThatDeclaresPrimaryAdoptsTheAccent` (rule 10), pins the mechanism
and not the meaning: it would fail if an adopter stopped writing `--success`, and
stay green if a template began using it for a verdict that must not turn red. So
this subsection is prose that no test checks, sitting inside a rule section that
is otherwise tested. It records a decision and its cost; it does not stop anyone
widening that cost. A new use of `var(--success)` in an embed is a review
question: is the thing it colours safe to see in the operator's accent?

### Why this lint is static, and what that costs

The obvious test is a browser probe — set a magenta accent, scan, fail on
anything still green. It was written and it does not work here. Two measurements
killed it:

- **In one evaluation, Chrome does not re-resolve `var()`** after a custom
  property changes on an inline style. The same element reported
  `--accent: #ff00aa` and `color: rgb(0, 255, 136)` from the *same*
  `CSSStyleDeclaration`, and `.tab.active`'s only matching rule is
  `color: var(--accent)`. Reading `offsetHeight` did not settle it. **26
  findings, every one false.**
- **In two evaluations, the second `Runtime.evaluate` blocks** until its
  deadline — reproducibly, 21 s against 20–40 ms for the same work in one call.
  A timeout is neither a pass nor a fail.

So the browser version was **deleted rather than tuned until it went green**. The
static lint is deterministic and blind to exactly one thing: inline styles
written by JavaScript. That gap is checked by hand against the live console.

### The embedded pages follow the accent by a pull; some things still do not follow

An iframe does not inherit custom properties from its parent document, so the
console cannot push its accent into a frame. Each of the five embedded templates
— `evasion`, `filebrowser`, `rly`, `smbbrowser` and `topology` — therefore
**pulls** it: an `applyAccent()` reads `localStorage['raccden-prefs']`, the key
the console writes, validates the value as `#rrggbb`, writes `--primary`,
`--success` and `--primary-rgb` onto its own `document.documentElement`, runs on
load and runs again on the `storage` event. Rule 10 states it and the tests that
hold it; this section says where it stops.

**Three of the five properties the console writes have no counterpart in the embeds.**
`applyPrefs()` writes five (`--accent`, `--accent-dim`, `--accent-mid`,
`--signin-glow-rgb`, `--secondary`); an adopter writes three. `--secondary`,
`--accent-dim` and `--accent-mid` are themed in the console and **static in the
embeds**: they keep their declared values (`--secondary` is `#00ffcc` in
`evasion`) whatever accent is chosen, so a magenta accent gives a frame a magenta
primary and a teal secondary where the console gives a magenta pair.

**Two pages are vendored copies of other repositories, and that is where they
were fixed.** `static/raccshells.html` and `static/raccdrop.html` are **not
project sources**. `static/data.go` calls them the build-time fallback, and
`scripts/build/fetch-initial-access-assets.sh` pulls each as `index.html` from
its own repository — `BenjiTrapp/RaccShells` and `BenjiTrapp/RaccDrop` — and
`mv`s it over the local file. Any edit made here is discarded by the next
refresh, so on 2026-11-25 the owner chose to change them **upstream** instead.

Before that change, measured in this tree: **0** uses of `var(--` in either, and
**127** and **21** distinct hex colours. (An earlier revision of this section
said **131** for `raccshells.html`. Four of those were HTML entities such as
`&#9658;` — ► — which the pattern that produced the figure counted as colours.)
Their green was `#00ff00`, **11** uses in `raccshells.html` and **20** in
`raccdrop.html`, where the brand green is `#00ff88`; `raccshells.html` had the
brand value once, on `.sh-cmd`, so the two were not strictly disjoint.

Upstream now declares this guide's vocabulary in `:root` and carries the same
accent adopter the five embeds use. What stayed literal there is deliberate and
measured: **80** distinct colours in `raccshells.html`'s stylesheet and **35** in
its script are a **category** palette — shell families, risk levels, syntax
highlighting — each saturated hue paired with its own tinted dark. Forcing those
onto an accent token would destroy the only thing they carry. This project treats
its own categorical colours the same way: `--smb` and `--falcon-red-rgb` are
page-owned, not shared vocabulary.

**Neither substitution touched what those tools generate.** `raccdrop`'s page
builds a self-contained decoy HTML in a template literal, with its own light
Segoe-UI look on purpose, and **eight** of the literals replaced in its operator
UI appear in that payload too (`#1a3a1a`, `#666`, `#00ff00`, `#111`, `#0a0a0a`,
`#c0ffc0`, `#333`, `#555`) — a global search-and-replace would have changed what
the tool delivers to a target. Both substitutions were line-bounded, and the
protected regions have identical SHA-256 digests before and after.

Until a refresh runs, the copies in this tree still carry the old literals. Rule
9 and rule 10 have nothing to hold in them either way, because the lints iterate
`*.gohtml`.

**`/rdpview` is a sixth frame, but not a sixth template.** The console frames six
pages in iframes — the five templates above and `/rdpview`. It is served by
another package (`rdpclient.Page()`) and is not a template in `static/`, so the
template lints **cannot** cover it: they iterate `static/*.gohtml` and this page
is Go source.

It was the worst offender for exactly that reason. Measured before 2026-11-25:
**15** distinct colours, **27** uses, **0** custom properties, on a blue-grey
scale where this console is near-black and green. It is now brought in by hand
rather than by a lint — `pkg/rdpclient/page.go` declares this guide's vocabulary
in `:root` in both documents the handler serves, carries the same accent adopter
the five embeds use, and honours `?embedded=1`, which the console now passes.

Two details worth keeping. The 27th colour, `canvas { background:#000 }`, stays:
that is the backing of the remote screen, not a surface of the page. And only the
connect **form**'s `h1` and subtitle hide when embedded — the viewer's `<header>`
carries live data (target, size, certificate fingerprint, frame rate), so it is a
status bar, and hiding it would cost the operator information.

Because no lint can reach it, the proof is a measurement in the guide instead:
with `?embedded=1` the page reports `documentElement.className == "embedded"`
with `h1` and `p.sub` at `display: none`; without it, both are `block` — a flag
that is only ever on proves nothing.

**With a non-default theme, topology's theme wins over the accent.** Its three
theme classes redeclare `--primary`, and they sit on `<body>`, a descendant of the
`<html>` the adopter writes on, so the theme's value is the one that reaches the
page. Measured, and intended: the theme the operator picked in that page is the
more specific choice. `TestTopologyThemeClassesStillWinOverTheAccent`
pins the two facts it rests on.

**Not checked:** that a frame's colours actually change. Every test here reads
source and none observes a browser. The checked fact is that each adopter exists
and is shaped alike; the list of what does not follow is a statement of fact
about the files today, not a lint.

---

## 7 · Conventions that are only conventions

Stated so a reader can follow them deliberately, and marked honestly as
unenforced:

- **Class names** are lower-case, hyphenated, and prefixed by their card:
  `ad-*`, `loot-*`, `pf-*`, `vc-*`, `k8s-*`. The lint's name filter assumes this
  shape when it reads class literals out of markup.
- **Colours other than the brand greens** come from the custom properties
  (`--text-muted`, `--border`, `--red`, `--amber`), never as literals. The greens
  are enforced by rule 6; the rest is still only a convention, and a literal
  `--red`-ish colour survives a theme change and looks wrong afterwards with
  nothing reporting it.
- **Fonts** are inherited (`font-family: inherit`) or `var(--mono)`. A control
  that falls back to the system font is the visible symptom of rule 1 — it is
  what `btn-sm` looked like twice.
- **Honesty blocks** (`.k8s-honesty`, `.pf-honesty`) sit *outside* the tabs,
  because a caveat behind a tab is a caveat nobody reads.

---

## 8 · A test over source text is only as good as its edge

**Not enforced.** This one cannot be, and saying so is the point: it is a rule
about how to *write* the assertions that enforce the other rules, and no test
can tell a window that happens to hold the right word from one that holds it for
the right reason. The only mechanisable part is point 5 — a lint could find a
character-count window in a test file — and it is not worth the false positives
until it recurs a fourth time.

Not a UI rule, then, but a rule about the tests in this directory, earned the
hard way.
Eight assertions on the Session Rider branch passed while the thing they claimed
to check was broken, and every one failed the same way: **a substring search over
a window of source text was satisfied by something else in the window.**

| what was asserted | what satisfied it instead |
| --- | --- |
| `Contains("verified")` | the word **un**verified |
| `Contains("127.0.0.1")` | the proxy field's *placeholder* |
| `Contains("skipped")` in a renderer | the parameter's own name in the signature |
| `Contains("riderEgressRender")` | the call site, while the definition was renamed away |
| the same, narrowed | the *other* call site, in the error branch |
| `Contains("why")` | `class="why"` in the same function's empty state |
| `Contains("RIDER.session")` | the guard clause one line above the call |
| the same, narrowed to 200 chars | the window spilled into the **next function** |

Two more of the same family, with a different shape:

- A pane sweep carried its **own hard-coded list** of five tab names instead of
  reading them from the page, so a sixth pane that nothing switched to was
  invisible.
- The field guard's shared loader called `t.FailNow()` once it had failed, so
  while it was red it checked **nothing else at all**. A guard that stops at its
  first failure stops being a guard.

### What to do instead

1. **Assert the condition, not a word near it.** For a rendered value, check the
   value; for a flag the code must read, check the read (`r.why`, not `why`).
2. **Bound the window at something meaningful** — the end of the line, the end of
   the statement — not at a character count. A count is a guess about layout.
3. **Read the set from the page**, never from the test. A sweep that knows its own
   answer cannot notice a new one.
4. **Prefer the browser where the browser is the truth.** Every defect that
   survived every static assertion on that branch — five panes visible at once, a
   verdict rendered into a hidden element, frames arriving binary while the card
   waited for JSON — was found in one `newDockBrowser` eval.
5. **Never assert a distance.** The plan's own egress test requires three words
   within 1600 characters of an anchor. It broke three times, each time because
   something legitimate was added to that block, and each time the fix was to move
   markup rather than to change the test. It will break again for someone who has
   no idea why.

### Six more edges, earned the day after this rule was written

Writing the tests for one storage renderer hit five of these in a row, and a
sixth turned up the same afternoon. Each is the same mistake wearing a new coat.

1. **Your own explaining comment satisfies the search.** A comment above the code
   saying *"sent_failed and unconfirmed DID send the value"* made
   `Contains("unconfirmed")` pass with that whole branch deleted. The words you
   write to justify the code are in the file the test reads.
2. **The eval helper does not await a promise.** `dockBrowser.eval` uses
   `Runtime.evaluate` without `awaitPromise`, so a test that calls a function
   with a `fetch` chain reads the DOM before anything resolved — and every
   outcome "says nothing at all". Drive such a chain with a **synchronous
   thenable**; there is a worked example in `TestEachWriteOutcomeSaysSomethingDifferent`.
3. **The state name contains the word you searched for.** `Contains("sent")`
   passed against a generic fallback that prints `write state sent_failed`.
   Assert a phrase the fallback cannot produce.
4. **Case.** The same assertion was case-sensitive against a message that says
   `SENT`, so the *correct* code failed its own test.
5. **A mutation anchor must be unique.** `if (!d) return;` occurs twelve times in
   `graph.gohtml`; the first attempt mutated a pretext renderer and proved
   nothing about the wheel. Check the count before you trust the result.
6. **A fixture that omits a field the real response carries narrows what the
   test can ever find.** Five write outcomes were driven, all distinct, none of
   them carrying the `error` string the server attaches to two of them — which
   was the only field that could have exposed the card reading the error before
   the state. A fixture is a claim about the shape of reality.

And one that is not about tests but bites in the same place: **a backtick inside
a comment inside a Go raw string terminates the string.** Twice on that branch.

### The measurement discipline that goes with it

A falsification must **compile** and must **apply**. On the same branch a whole
mutation run reported fourteen escapes, every one of them false: `GraphHTML` is
`go:embed`'d, so a pre-built test binary carried the old page and the on-disk
mutation never reached an assertion. Rebuild per mutation, and verify with
`git diff` that the edit landed. If every mutation suddenly "escapes", suspect
the harness before the tests.

---

## 9 · The embedded pages share the console's token vocabulary and surfaces

The console frames six tool pages in iframes — five templates in `static/`
(`evasion`, `filebrowser`, `rly`, `smbbrowser`, `topology`) and `/rdpview`, which
another package serves and these lints do not read. An iframe inherits no custom
properties, so each of the five templates carries its own `:root`. They came
from different generations of tokens, and the drift was invisible in source: `--accent` was
magenta in three pages and green in a fourth, the raised surface was
blue-tinted where the console is neutral, and the border was opaque where the
console draws a 6% white hairline. A tool opened in a frame read as a different
product, and no name was misspelt.

**Rule:** the pages use one declared set of names, a name that two pages
declare carries one value, and a surface token a page declares equals the
console's. The set is a list written in the test (`sharedVocabulary`), not the
union of what the pages declare. A page may declare a name outside it only if
the test names that page as its owner: `--smb` (smbbrowser), `--bg-wash`
(topology), `--falcon-red-rgb` (filebrowser). A new token is added to the list
deliberately, in the same change; and a name no page declares any more fails
too, so the list cannot go stale.

**Enforced by** `TestEveryEmbedUsesTheSameTokenVocabulary` (names),
`TestEmbedsDeclaringTheSamePropertyAgreeOnItsValue` (a shared name is a shared
meaning) and `TestEverySurfaceTokenMatchesTheConsole` (`--bg-medium`,
`--bg-panel`, `--bg-input` and `--border` against the console's `--bg-raised`,
`--bg-panel`, `--bg-input` and `--border`). Three more close the gaps those
leave:

- `TestEveryReferencedMonoTokenIsDeclared` — `var(--mono, monospace)` with no
  `--mono` renders the browser's generic monospace and looks fine.
- `TestNoEmbedDeclaresALiteralMonospaceStack` — a monospace stack is written
  once, as `--mono`, and referenced. Measured before the pass: **30**
  spelled-out mono `font-family` values across the five embeds in **8** distinct
  stacks — `filebrowser`'s was the console's stack minus `'Monaco'`, one site
  was the bare keyword `monospace`, and `topology` fetched JetBrains Mono from a
  CDN for eight of them. The symptom is a different glyph width in a column of
  hex next to the console's, and nothing in the source looks wrong, because
  every one of those stacks is a valid `font-family`.
  `TestTheLiteralMonoStackDetectorSeesAStackAndIgnoresAToken` is its control: the
  detector strips `var()` expressions before reading a value, and that is the
  step that could silently swallow all of them.
  The **`body` typeface is part of this rule since 2026-11-25.** `rly` and
  `smbbrowser` named a system sans pair there and `topology` named `'Inter'`, so
  a tool opened inside a monospace console set its prose in another face — the
  loudest seam a reader notices. The owner chose one typeface against a mockup of
  both. Measured after: **zero** sans-serif stacks in the embeds and **zero** in
  `graph.gohtml`.
  **Enforced by** `TestNoEmbedDeclaresASansSerifStack`, with
  `TestTheSansStackDetectorSeesAStackAndIgnoresMono` proving the detector says
  yes and no — including that `'Interstate Mono'` and `'Arialish Mono'` do **not**
  count, because `inter` and `arial` are short enough to appear inside unrelated
  names and a detector that over-matches is as useless as one that under-matches.
- `TestEveryVarReferenceResolvesToAPropertyTheSamePageDeclares` — every
  `var(--x)` resolves in the page that writes it. `knownUnresolvedVarRefs` is
  the debt list, a ratchet, and `TestKnownUnresolvedVarRefsAreStillUnresolved`
  fails when an entry stops being true. **It is empty.** Its last entry was
  `evasion.gohtml`'s `--panel-alt`, which had a `var()` fallback and so rendered
  `rgba(255,255,255,0.03)` while no page declared the token; on 2026-11-25 the
  owner chose to declare it at that same value, so nothing on screen moved and
  the exemption stopped being true. Empty makes the lint above **stricter**, not
  blind — the map is its allowlist.
- `TestTheJSBodyExtractorSkipsCommentsAndStrings` — the helper that cuts a JS
  function's body out of a template decides which text every `setTheme` check
  then reads, so a wrong answer there does not fail: it makes those checks read
  the wrong text. It counts braces and skips strings **and comments**, which the
  CSS-shaped extractor does not, because in CSS `//` is the middle of a URL
  (`graph.gohtml` alone holds 68 of them) and all three of its callers strip
  `/* */` first anyway. Measured against the CSS-shaped one on 2026-11-25: a
  single apostrophe in a `//` comment made it return the whole remaining file
  (so a check could match text from another function and pass), and a `}` in a
  comment truncated the body to three characters. `setTheme`'s comment holds two
  apostrophes, which cancel, so extraction had been correct by arithmetic
  accident.
- `TestEveryTopologyThemeRedeclaresTheTokensTheBodyReads` — topology's three
  theme classes each redeclare every token `<body>`'s background reads. A class
  that missed a rename would keep the neon value and nothing would say so.

### These lints can fail, and one test proves it

A comparison that looked at nothing passes. So the surface comparison is a
function, and `TestTheTokenParityLintFailsOnADivergentValue` calls it with a
palette whose `--bg-panel` differs and asserts it reports exactly that file and
token, then with no templates and asserts it **refuses** (reports itself blind)
rather than returning clean. The comparison also fails for any page other than
topology that declares none of the four surface tokens: a floor on the total
would stay green while one page lost all of its tokens.

### The set of pages is held against the pages that exist

Every lint here, and the four in `contrast_test.go`, iterates
`templateSources()`. That map is written by hand, so a seventh template added to
`static/data.go` and forgotten here would be read by none of them while all of
them kept reporting clean — the same failure mode as a comparison that looked at
nothing, one level up. `TestEveryTemplateOnDiskIsInTheLintsIterationSet` holds
the map against `*.gohtml` on disk in both directions, and the per-lint sets are
derived from it (`embedTemplates()` is the map minus the console, `contrastPages()`
is the map) instead of being restated.

**Enforced by** `TestEveryTemplateOnDiskIsInTheLintsIterationSet`.

### What these lints cannot see

- **Static text analysis only.** None of them renders a page. Most read only the
  first `:root` block of each template, so a class that overrides a token
  further down the page is invisible to them. Two read more, and only what they
  read is checked: `TestEveryTopologyThemeRedeclaresTheTokensTheBodyReads` reads
  topology's `body` rule and its three `.theme-*` blocks, and
  `TestEveryVarReferenceResolvesToAPropertyTheSamePageDeclares` also reads
  inline `style="--x: …"` attributes and `setProperty('--x', …)` call sites,
  because those are per-element inputs the page sets for itself.
- **Rendered difference.** Equal tokens do not mean equal pixels. A page that
  paints with a literal colour instead of a token passes.
- **Topology's surfaces.** It declares none of the four tokens, so there is no
  surface value to compare. Its `--bg-wash` is deliberately not a console
  surface.

---

## 10 · The embedded pages follow the operator's accent

The accent chosen in Settings is written to `localStorage['raccden-prefs']`.
Because an iframe inherits nothing from its parent, every embed that declares
`--primary` carries a small `applyAccent()` that reads that key and writes
`--primary`, `--success` and `--primary-rgb` onto its own document element,
again when the key changes in another window. Writing `--success` is deliberate,
and so is what it costs; §6 names the sites and the hazard. §6 also says what the
adopter does not reach.

**Rule:** a page that declares `--primary` adopts the accent, in the same shape
as the other adopters. The set is computed from the pages, not listed, so a
sixth page that declares `--primary` is held to this without anyone remembering
to add it — and the set of pages that computation reads is itself held against
the templates on disk (§9, `TestEveryTemplateOnDiskIsInTheLintsIterationSet`),
because "computed from the pages" is only true while every page is in the map.

**Enforced by** `TestEveryEmbedThatDeclaresPrimaryAdoptsTheAccent`, with three
tests that pin what makes the adopter safe rather than merely present:

- `TestACorruptPrefsValueLeavesThePageOnItsDefaults` — a half-written value must
  leave the page on its declared colours; uncaught, `JSON.parse` abandons the
  rest of the inline script.
- `TestAStorageEventForAnotherKeyIsIgnored` — the page reacts to its own key
  only.
- `TestTopologyThemeClassesStillWinOverTheAccent` — topology's theme switcher
  puts its classes on `<body>` and the adopter writes on `<html>`; the cascade
  decides which colour shows, and this pins the two facts it rests on.

**Not seen:** these read source, so none of them observes a colour change in a
browser.

---

## Adding a card: the checklist

1. Give every class a rule, in that page's `<style>` block.
2. Put the card in `DOCK_WINDOWS` with a label and an `open` function.
3. Put the close control where its card's head shape expects it, with no inline
   style. An in-page card puts it as a direct child of the `.vc-head`, and rule 4
   places it. An embed card has an `embed-head` and puts it inside `.em-actions`,
   which is already right-aligned; rule 4 does not touch it.
4. Any `<a>` that looks like a button gets `display: inline-block`.
5. Run `go test ./static/` and read what the lints say rather than what the card
   looks like on your machine.
6. A new embedded page needs the console's token names and surface values
   (rule 9) and, if it declares `--primary`, the accent adopter (rule 10).
7. A card that frames a page needs an `EMBED_DEFS` entry **and** the card, head,
   frame and veil ids it names, a `DOCK_WINDOWS` row whose `open` calls
   `openEmbed` with that key, a menu item that does the same, and a
   `wireEmbedCard('<key>')` call. An entry whose ids are missing makes
   `openEmbed` return without a word; an entry with no `wireEmbedCard` call
   gives a card that opens, loads and closes perfectly and **cannot be moved**,
   while its siblings can. Measured in a browser on 2026-11-25, before the call
   for `rly` existed: dragging `smb-card` by +120 px moved it `dx120`,
   `topology-card` `dx120`, `rly-card` `dx0`.
   **Enforced by** `TestEveryEmbedDefHasACardAndADockRow`, which reads the
   expectation from `EMBED_DEFS` itself. It is static text analysis and runs
   under `-short`.
8. A close control whose tooltip says `Close (Esc)` needs a branch in the
   console's single `if (e.key === 'Escape')` chain. The tooltip is a promise to
   the operator, and the chain is ordered `if … return`, so a card added without
   a branch keeps the tooltip and loses the key. Which kind of branch follows
   what the card is: a **modal sheet** sitting on a card closes unqualified and
   **before** the card beneath it (see `flow-inspector-overlay` and
   `fpb-overlay`); a card **full of inputs** is gated on
   `contains(document.activeElement)`, so Esc while editing closes the card being
   typed in rather than something behind it; a card with **no inputs of its own**
   closes unqualified, as the embed cards do.
   **Enforced by** `TestEveryEscPromiseIsHonoured`. It matches call text, so it
   cannot judge reachability, ordering or whether the focus gate is the right
   choice — it refuses only the promise with no counterpart at all. On
   2026-11-25 it found **9 of 33** promises unhonoured.

## Running the lints

```sh
go test -run 'EveryClassOnScreen|EveryStyleHook|NoPaddedButton|ButtonShapedLink|EveryClosableCard|CloseControlIsAtThe|MinimiseButtonSits' ./static/
```

They need a real Chrome and **skip with a reason** under `-short` (CI runs
`-race -short`) or when no browser is installed. A test that silently passes
when it could not run is worse than no test — so a skip says so, and
`TestEveryClassOnScreenIsMatchedByARule` additionally refuses to pass on a DOM
too small to be the console.

The token and accent lints (rules 9 and 10) are static text analysis, so they
run under `-short` and need no browser:

```sh
go test -short -run 'MonoToken|SameTokenVocabulary|SamePropertyAgree|VarReference|KnownUnresolved|SurfaceToken|TokenParityLint|TopologyTheme|DeclaresPrimary|CorruptPrefs|StorageEventForAnother' ./static/
```
