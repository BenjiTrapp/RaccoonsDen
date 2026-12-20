# Feature Overview

**Raccoon's Den** is a **Purple Team C2 Framework** for authorized security
exercises. Rascal agents form a peer network without a central team server.
The console brings the plan, operator activity, ATT&CK coverage and report
into the same exercise. Defenders can compare those records with their own
telemetry and flag questions that still need evidence.

**[Watch the English trailer](img/purple-team-c2.mp4)** · 1:36 ·
[Chapter guide](C2_DEMO.md#purple-team-c2-framework) · [Armory](#armory) ·
[Detection review](C2_DEMO.md#detection-review)

The gallery includes archived captures of the multi-operator lab with two
operators, three Rascals and a fictional engagement. Some images show older
menus. The descriptions below follow the [current console](../static/graph.gohtml).

![Feature tour — a loop through the Operator Console: topology, command palette, engagement planning & threat intel, offensive tooling, and multi-operator chat](img/tour.gif)

*A ~27-second loop through the console: the mesh topology, the command palette, the
engagement workflow (Planner · Threat Profile · Attack Flow · ATT&CK Matrix · Recon), the
offensive tooling (Initial Access · BOF Designer · Evasion Builder · Traffic Bender), and
multi-operator chat. Each surface is captured in detail below.*

> Read the [offline wiki](wiki/raccoons-den-wiki.html) for the full project
> documentation. The [verification record](wiki/Verification-Status.md)
> distinguishes platform checks, observed behavior and open questions.

## Contents

- [The Operator Console](#the-operator-console) — reading the topology map
- [Navigating the console](#navigating-the-console) — [Header](#console-header) · Tools · Engagement · Command palette
- [Engagement planning, threat intel & reporting](#engagement-planning-threat-intel--reporting)
  — Planner · Threat Profile · Attack Flow · Pretext Designer · ATT&CK Matrix · Audit log · Report Writer · Recon · Notepad
- [Armory](#armory) — component sources, catalog categories and evidence
- [Offensive tooling & tradecraft](#offensive-tooling--tradecraft)
  — Initial Access · BOF Designer · Evasion Builder · Traffic Bender · VersionChecker · Log Explorer · File browser
  · Remote desktop (RDP & VNC)
- [Collaboration](#collaboration) — Multi-operator chat & presence
- [Beyond the console](#beyond-the-console)

---

## The Operator Console

![Operator Console — mesh topology and interactive terminal](img/operator-console.png)

![Live radar sweep — running radar in the Global console lights the topology and reports per-peer RTT](img/radar-demo.gif)

*Running `radar` from the Global console — a mesh-wide GossipSub ping sweep that reports
per-peer round-trip time (here `0ms · EXCELLENT`) and drives the live topology map.*

The Operator Console is the web C2 interface, launched with `graph on`. Everything lives
in a single pane of glass: an interactive terminal on the left, a live **force-directed
topology map** on the right, and a header toolbar for everything else.

In the capture above the mesh has five nodes inside the `172.20.0.0/24` cluster — two
**crowned operator nodes** (`alice ✓`, `bob ✓`) and three rascals. Node/edge/peer counts
and mesh latency update live in the header as peers join, leave, or the topology heals.
Click any node to fetch its system profile in real time; the graph auto-refreshes on a
short interval (shown as `10s · next 6s`).

### Reading the topology map

![Topology — four world trees in an `overlay` hull, seven raccoons in a `172.23.0.0/24` hull, and the red operator link between alice and carol](img/topology-overlay.png)

*Mesh A of the full-live demo: the four overlay-only victims as world trees in
their own hull, the TCP peers as raccoon heads in theirs, and the one red edge —
alice ↔ carol, the only link in this graph with an operator at both ends.*

The marks are checkable rather than decorative, and
[`docs/wiki/Transport-and-Networking.md`](wiki/Transport-and-Networking.md)
carries the film that checks them: select a tree, run `info`, read
`Transport: ovl`; select a raccoon, read `tcp`. Reproduce it with
`scripts/film-overlay.sh` against a running demo.

The map is not decorative — four of its marks carry information an operator
otherwise has to ask for.

| Mark | Means |
|------|-------|
| **Raccoon head** | An ordinary mesh peer, reached over IP. A **crown** marks a signed-in operator. |
| **World tree** (amber, larger, with a raccoon riding in it) | A peer reached **only over the overlay transport** (Ratatoskr). Its address is a key, not an address, which is why the console cannot place it in a `/24`. |
| **Red, thicker edge** | Both ends are operators. The link is an ordinary libp2p connection — but it also carries the operator plane, whose chat and presence are sealed to the operator keys, so the rascals relaying it cannot decrypt it. It is **not** a different protocol. |
| **Hull with a label** | A cluster: the peers' `/24`, or `overlay` for the ones with no IP address at all. Each cluster gets its own patch of canvas so the hulls do not cross. |

Two honest limits. *Overlay* means **reached only over the overlay**, so a
bridge running `-transport ovl+tcp` is drawn as a plain raccoon: an IP route to
it exists, and that is how this console reaches it. And the marking is
**per-console** — it comes from the addresses of *this* node's own connections,
so the trees appear on a console whose node holds the overlay links and not on
a second operator's who reaches those peers through gossip alone.

The tree is **larger on purpose** (48px against the raccoon's 32): it is a dense
drawing that collapses into an amber smudge at the smaller size, and the
difference in size also carries the difference in transport.

---

**Why a mesh, not a server:** the operator interfaces with the network through *any*
active node. There is no static command center to seize or block — commands are signed
with Ed25519 and broadcast over GossipSub, and the mesh self-heals around failed peers,
NAT changes, and partitions.

---

## Navigating the console

The console has **20 Tools entries** and **8 Engagement entries**. Other
controls sit directly in the header. Some appear only when their integration
is available.

### Console header

| Controls | What they show |
| --- | --- |
| **Engagement** and **Tools** | The exercise workspace and the three groups of specialist tools below. |
| **Commands**, **Queue** and **Log** | The searchable command reference, pending work and the Operator Log. An audit entry records activity. Confirmation of an outcome requires separate evidence. |
| **Chat** and **Settings** | Operator presence, team conversation, preferences and the current engagement. Only a summary travels during [engagement sync](../README.md#multi-operator-collaboration). |
| **Loot** | A sensitive inventory of records associated with the exercise. Treat screenshots and exports as confidential. |
| **Morph** and **BlueCheck** | Agent variants, their hashes and the verdict associated with each artifact. The [illustrated comparison](C2_DEMO.md#morph-profiles-and-peers) uses sample data. |
| **Crackcoon** | An optional integration with a separate Transportable Detonation Chamber test lab. Its observations describe that lab environment. |

The Controller also has a **Model Context Protocol (MCP)** interface. It is
separate from the web menus.

### Tools ▾ — the capability menu, grouped by the Unified Kill Chain

![Tools menu, open — three sections with their phase headings and the entries under each](img/tools-menu.png)

The **Unified Kill Chain** groups the menu into **In** (9 entries),
**Through** (7) and **Out** (4). Each group lists its tools alphabetically.

#### In — getting a foothold

*UKC phases 1–8: reconnaissance, weaponization, delivery, social engineering,
exploitation, persistence, defence evasion, command & control.*

| Entry | What it opens |
|-------|---------------|
| **BOF Designer** | Author, compile (zig cc, or Entropia `entc` if present) and OPSEC-lint a Beacon Object File in the browser, then deploy it into the Private Armory. Compilation runs on the operator host. |
| **Evasion** | The Evasion Builder — malleable profiles, environmental keying, transports, live payload builds. |
| **Guided relay posture** | The four decisions a relay-transport posture is made of — peer, signaling channel, lifetime, preset — each explained *where it is made*, with `pkg/evasion`'s own OPSEC lint beside the two controls that buy it. Renders the launch flags and `kitgen` recipe your answers amount to; it **applies nothing and builds nothing**. The relay path is a **published, signatured** technique, which is why it is never enabled by default. `rly step` in the console walks the same four decisions from the same table in Go, and additionally asks the peer — with one read-only `info` — what transport it came up on. |
| **Initial Access** | Thirteen local-only, no-egress delivery builders (`static/graph.gohtml:9410-9423`): ExcelCoon forced-auth `.xlsx` (T1187), LNK, ISO, VHD, ClickOnce/AppDomainManager, VS Code extension, ClickFix designer, BITB designer, Calendar, HTA, Stego, plus the offline RaccShells / RaccDrop one-liner generators. Nothing egresses. |
| **Intel Feeds** | Threat-intel feed reader with its own encrypted corpus: public advisory/research sources in, *your* keyword matches out. Matching is local; every refresh egresses. |
| **Login Clone** | Scrape and clone enterprise login pages (Entra / Azure AD) from a company name, domain, URL or tenant GUID. Active probing, egress. |
| **Persistence** | Catalogue-driven host-persistence lifecycle — install, verify, verify-callback, reconfigure, remove, discover, adopt — run against the selected peer, backed by a real teardown ledger and a per-technique evidence tier (self-reported, paired-with-a-rule, or measured by detonation). Not local: every technique mutates a third-party host. The catalogue holds eleven techniques today — five Linux, three Windows and three macOS (the proxy-library pair on each: a phantom/weak position and a replace-the-genuine-library slot, plus a `vscode-extension-*` row per platform), so all three OS tabs read a populated catalogue. |
| **Teams Phishing** | Deliver a link or attachment to external targets over Microsoft Teams (T1566.001/.002) through a burner M365 account and Graph. Egresses from this host. |
| **VersionChecker** | EOL status for a found version plus multi-source exploit and CVE triage (Exploit-DB, sploitus, NVD, GitHub, CISA KEV, EPSS, inthewild.io). Lookups egress. |

#### Through — network propagation

*UKC phases 9–14: pivoting, discovery, privilege escalation, execution,
credential access, lateral movement.*

| Entry | What it opens |
|-------|---------------|
| **AD Breaker** | The directory as a tree, the curated hunts, the permissions inside `nTSecurityDescriptor`, and which network segments have a foothold. Seventeen captures against a live GOAD lab, with every number explained, in [`img/ad-breaker/README.md`](img/ad-breaker/README.md). |
| **K8s Attack Paths** | Analyse a `cloud k8s --deep` report from a compromised pod into a weighted attack graph: least-effort route to cluster-admin, node root, every secret and the cloud account. Nothing touches a cluster. |
| **RaccoonRoute** | The pivot planner — turns a target into the chain and the exact commands, from what the mesh already observed, and enforces the difference between running a command *on* a rascal and forwarding a connection *through* it. |
| **RDP Viewer** | A real RDP session in the console (X.224, CredSSP/NLA, MCS, interleaved-RLE bitmaps, all in `pkg/rdp`). The connection is made *from this console*, so reach a peer-only host through a mesh forward first. |
| **Session Rider** | Ride a session from Loot in a throwaway browser, with the egress **measured** rather than assumed. This is what the cookies in Loot are for. |
| **SMB Browser** | Stateful SMB client, dual-pane (share ↔ operator/peer filesystem, with copy). NTLMv2 and pass-the-hash only; writes are scope-gated. |
| **Topology** | The mesh as a full-size force-directed graph — nodes, edges, per-node details, three themes, zoom and fit — in a card of its own; the same page opens in a tab at `/topology`. |

#### Out — acting on the objective

*UKC phases 15–18: collection, exfiltration, target manipulation, objectives.*

| Entry | What it opens |
|-------|---------------|
| **Browser Hooks** | The man-in-the-browser roster: serves a JS hook from a victim-facing listener, lists the browsers that ran it, and tasks them (blind-XSS loot, keystrokes, storage, and `mirror` — fetching a URL *through* the victim's session). |
| **Files** | The two-pane file browser. |
| **Log Explorer** | Stream a compromised host's telemetry (Windows ETW · macOS Unified Logging · Linux journald) up to the console, with credentials, hashes and IOCs auto-marked into a separate Findings panel. |
| **Traffic Bender** | The Burp/Hetty-style MITM workbench — History, interactive Intercept, Inject/Tamper rules and Repeater, fed from the REPL. |

### Engagement ▾ — planning, reporting & threat intel

![Engagement menu — Planner, Threat Profile, Attack Flow, ATT&CK Matrix, Recon, Notepad](img/engagement-menu.png)

The screenshot predates **Pretext Designer** and **Report Writer**. The
current menu has eight entries. Each exercise keeps its scope, rules of
engagement, journal and audit history together.

| Entry | Question it helps answer |
| --- | --- |
| **Planner** | Which phases, assets and constraints did the team agree on? |
| **Threat Profile** | Which intelligence informed the scenario? |
| **Attack Flow** | Which actions did the team plan and how do they relate? |
| **Pretext Designer** | Which narrative and assumptions underpin the authorized simulation? |
| **ATT&CK Matrix** | Which techniques came from the plan, intelligence or recorded activity? |
| **Recon** | Which observations describe the environment, and which claims came from a provider? |
| **Notepad** | What did reviewers observe, and which screenshots support their notes? |
| **Report Writer** | Which findings belong in the report, and does the PDF match the latest draft? |

### Command reference & palette

![Command palette — searchable command reference with BUILTIN / MODULE / HELPER badges](img/command-palette.png)

The palette is reached from the **header**, not from Tools ▾. It used to be the
single entry of a one-item "Reference" section in that menu, which is a heading
that looks like a mistake — and it is the most-reached thing there, so it is a
button of its own beside **Loot**. The shortcut is unchanged; the button is the
discoverable half of it.

`Ctrl+K`, or the **⌘ Commands** button in the header, opens a searchable palette of
every command, each
tagged **BUILTIN**, **MODULE**, or **HELPER**. Built-ins cover the mesh itself
(`peers`, `radar`, `connect`, `addrs`, `id`, `operator`, `sign`), operator state
(`cache`, `queue`, `graph`, `stealth-status`), and live crypto operations such as
`rotate-psk` (hot-rotate the mesh wire-encryption key). Modules like `bluecheck` and
`lots`, and offline helpers like `gpp-decrypt`, live alongside them. Type to filter;
each row carries its own argument help.

---

## Engagement planning, threat intel & reporting

Everything under **Engagement ▾** is engagement-scoped and, apart from Recon's opt-in
lookups, runs offline in the controller. The captures below show the seeded
`demo-nordbruecke` engagement (a simulated TIBER-EU red team against a fictional
"Nordbrücke Finanz AG").

### Planner

![Engagement Planner — phases, targets, findings, and ROE for the demo engagement](img/planner.png)

The **Planner** is the engagement's home page: client + scope, a phase timeline
(Preparation → Threat Intel → Red Teaming → Closure with dates), contacts, in-scope
targets, a running findings tally (by severity + credential findings), an engagement code,
and the focus/objectives. It exports to Markdown / HTML. Engagement controls (open / close /
switch) live at the bottom.

### Threat Profile

![Threat Profile — group-CTI dossier with TTPs, tooling, CVEs and an actor cluster](img/threat-profile.png)

The **Threat Profile** is a group-CTI dossier for the adversary you are emulating — here
"Advanced Persistent Racoons" (modeled after FIN7 / Carbanak): aliases, targeted sectors
and regions, known tooling, associated CVEs, a modus-operandi narrative, mapped **TTPs**
(e.g. `T1558.003` Kerberoasting, `T1534` Internal Spearphishing, `T1078` Valid Accounts),
and references. A capability-vs-intent scatter plots the individual **actors** (here a
hands-on-keyboard operator and an initial-access broker). This feeds the ATT&CK coverage
view's "intel" layer.

### Attack Flow

![Attack Flow designer — a kill-chain graph from spear-phishing to Tier-0 domain dominance](img/attack-flow.png)

The **Attack Flow** designer is a node/edge graph of the planned (and executed) kill chain.
Each node carries its ATT&CK technique and the responsible actor, and is colored by state
(**planned · done · failed · under test**). The demo flow runs Internal Spear-Phishing →
Valid Account → Kerberoasting → Lateral Movement → SWIFT-Freigabeprozess access →
Domain Dominance (Tier-0). This is the "planned" layer of the ATT&CK coverage view.

### ATT&CK Matrix — coverage

![ATT&CK Coverage — techniques performed, planned and intel-sourced, per tactic](img/attack-matrix.png)

The **ATT&CK Matrix** overlays three sources onto the framework's tactics: **performed**
(from the audit log, red), **planned** (from the Attack Flow, yellow), and **intel** (from
the Threat Profile group + actors, blue). Filters switch between focused/active-only, full
engagement coverage, and all framework TTPs. A one-click **Navigator layer** export drops
straight into MITRE ATT&CK Navigator. It runs entirely offline — nothing phones home.

### Audit log & report export

![Operator Log — audit events with MITRE ATT&CK technique badges and report export](img/audit-log.png)

Every peer command is **auto-tagged with its MITRE ATT&CK technique** (`pkg/attack`) and
recorded in the per-engagement operator log — here events carry `T1082` / `T1033` badges
with per-event operator attribution. The log exports to a self-contained **HTML / JSON /
Markdown report** (IOCs + technique breakdown + embedded screenshots) straight from the
toolbar. A build-time coverage tripwire enforces that every command is a conscious TTP
decision, so the mapping never silently drifts.

### Report Writer — the LaTeX deliverable, with its own PDF engine

![Report Writer — the LaTeX editor with the compiled PDF beside it and the build log on the right](img/report-writer.png)

An **Overleaf-shaped editor** for the engagement's report: a file tree, a
LaTeX-aware source pane, live settings, and the compiled PDF beside it. The
template is clean-room — it hardcodes no client, no colours and no identity;
everything the document says about *who* comes from generated macros, so
re-branding a report rewrites one file and touches no prose.

**The generated half of the report comes out of the engagement, not out of a
keyboard.** One **Sync** turns the findings register, the Attack Flow graph, the
Threat Box, the notepad *and its screenshots*, the ATT&CK tally from the audit
log, the IOC list and the phase plan into `generated/*.tex`. Those files open
**read-only, with the source to change instead named on screen** — accepting an
edit the next sync would discard would be a lie, so the API refuses it too.
Authored prose is never touched.

![Every page of the report template as it ships — cover, contents, and the eight authored chapters with their generated placeholders](img/report-template.png)

**Every new report gets all of this; an existing project does not.** The
skeleton is embedded in the binary and `preamble.tex` is **authored** — written
once when a project is created, and never rewritten by Sync or a re-brand,
because an operator is invited to edit it. So a project created before a template
change keeps its own cover, fonts and page furniture. What it *does* pick up is
everything that comes through `config.tex`, which a re-sync always rewrites, and
everything the console's renderer draws natively.

That split had a sharp edge, measured rather than assumed: a project scaffolded
before `\ding` and `\rdImage` existed, re-synced and compiled with tectonic,
stopped at *"Undefined control sequence"* and produced **no PDF at all** — the
escaper emits `\ding` for pictographs and Sync emits `\rdImage` for notepad
screenshots. `config.tex` now carries `\providecommand` fallbacks for them, so
such a project compiles and shows a visible `[?]` where the glyph would be. An
up-to-date preamble defines them first and the fallbacks do nothing. An operator
who wants the new template in an old project re-creates it with `force`, which
discards authored edits — that is the trade, and it is theirs to make.

**The template ships with the binary and is written in English.** All of it —
`main.tex`, `preamble.tex`, the nine chapters and the bibliography — is embedded
in the package, so a scaffolded project needs no download, no network and no TeX
installation to exist. The sheet above is a freshly created project: the
*"Not yet synchronised"* lines mark the generated sections, everything else is
authored prose meant to be edited or deleted.

There is deliberately **no language switch**. One used to exist, documented as
`"en" | "de"`, and it changed nothing whatsoever — a report could be set to
German and came out in English without a word of complaint. It is gone, and a
test now fails if `config.tex` grows another macro that nothing reads.
Translating the template is a real piece of work — nine chapters, the generated
sections, and the auto-generated strings in *both* renderers — not a field.

**The report-engine demo's prose is English too.** It is the demo's *content*
rather than part of the product — the shipped template stays identity-free — but
it is what an operator reads in the Report Writer the first time they see the
feature, and it was German inside an English template. All nine authored
chapters are translated and the demo's branding with them; a test covers the
demo prose alongside the skeleton.

**Operator text keeps its punctuation, and that took measuring.** The template
selects T1/EC fonts, and a raw non-ASCII byte reaches such a font as that byte —
where the slot usually holds a *different* glyph. Compiling U+00A0–U+00FF with
tectonic and reading the result back out of the PDF: **35 of 96 came out as
something else, every one of them silently.** `·` was `ů`, `°` was `ř`, `§` was
`ğ`, `×` was `Œ` — and `ß` was `SS`, so a client called *Weiß Straße* received a
report addressed to *WeiSS StraSSe*.

Every piece of operator text funnels through one function, so there is one place
to fix it: `EscapeTeX` now turns each of those characters into the TeX command
for it, and `pkg/texpdf` carries the mirror table so the console draws what the
TeX engine draws. After the fix, **54 of 54 round-trip exactly** — the five that
look different under text extraction (`…`, a no-break space, the three
superscripts) were checked by eye and render correctly. The renderer also learned
the accent control symbols, so `\"{y}` is `ÿ` rather than the literal `"y`.

Two tables in two packages are the kind of pair that drifts, so the guard does
not compare them: a test escapes every character, compiles it, and reads the page
back. **Authored prose is different** — `content/*.tex` reaches the engine as
written, so it uses TeX input forms, and a separate test enforces that.

**The pictographs are drawn, not approximated.** ✓ ✗ ■ □ ▲ ▼ ▸ ★ ☆ ◆ ● ○ come out
of **ZapfDingbats** and ≥ ≤ ≈ ≠ out of **Symbol** — both PDF base-14 faces, so
nothing is embedded and nothing is licensed — and the TeX side selects the *same*
ZapfDingbats through `pifont`. The codes were read off a compiled `\ding` chart
and their advances out of the system fonts' metrics tables, because a wrong
advance is never an error: it shows only as a gap on the page. Box drawing
(│ ─ ═) stays ASCII on purpose, since it appears in aligned tool output where the
symbol faces have no monospaced advance.

**Client names survive, which took measuring.** Every character in Latin
Extended-A — U+0100 to U+017F — is **dropped** by the engine: Kraków comes
through because ó is Latin-1, and Plzeň does not. 124 of the 128 now escape to
TeX accent commands, generated from the Unicode decompositions and verified by
compiling all of them; whatever neither engine can set becomes a visible `?`
rather than nothing, because a reader cannot tell a dropped glyph from a word
that was never written.

**And the symbols are extractable, not only visible.** A glyph code is not a
character: ZapfDingbats 51 looks like a tick and is the byte for the digit "3",
so "jitter ✓" copied out of the PDF as "jitter 3". The console's PDF now carries
a `/ToUnicode` map for both symbol faces and extracts exactly the original text.
A real TeX engine still writes the codes — XeTeX has no equivalent — so the
pages match and the clipboard does not.

**The chapters are dressed like the cover, without costing legibility.** An
interior page has to be read, so it stays white and picks up the motif at
interior scale: a 1.5 mm full-bleed **accent bar at the top edge**, a **15 mm navy
footer band** with the running foot reversed out of it — the cover's own footer
band, scaled — carrying the same accent hairline on top, and a short accent mark
**hanging in the margin** beside each section number. No tint behind the text and
no measuring grid. The cover is excluded from the bars: it draws its own rules
2 mm in, and a second bar at the very edge read as a printing error.

**One type family for both engines.** The console draws with the PDF base-14
faces, Helvetica and Courier; the template used Computer Modern, so the same
project compiled two ways gave a serif document and a sans one — the last
difference a client would have seen. It now loads `helvet` and `courier`, URW's
metric-compatible clones, which ship with every TeX distribution and cost no font
file. **What this does not fix is pagination:** measured, the same project is 8
pages in the console and 7 in TeX before and after the change, because the
difference is line breaking rather than type. Quote page numbers from the PDF you
ship, which is what every artifact's engine label is for.

**And a flag keeps both its hyphens.** `--` is the T1 input ligature for an en
dash — in `\texttt` as much as in prose — so `foo --recursive` reached the page
as `foo –recursive` and a reader retyping it out of the deliverable typed the
wrong thing. `EscapeTeX` now guards runs of hyphens in operator text, where `--`
is a flag; the authored chapters still use `--` and `---` for dashes, because
they are written by a LaTeX author and never pass through the escaper.

**The TLP level is its own field, with the standard's colour.** FIRST's TLP 2.0
defines five levels and asks for the label to carry its own colour, so `tlp` is a
setting rather than part of the classification string — the renderers have to
*know* the level, not parse a sentence an operator typed. It defaults to the most
restrictive one, because an under-marked report is a disclosure and an
over-marked one is an inconvenience; an unrecognised level is dropped rather than
printed, since a reader trusts a marking. The palette cannot change the colour:
re-branding a report must not turn `TLP:RED` amber. And the label sits on **every
page** — the cover's head line and every running foot — because one shown red on
page 1 and grey on page 4 reads as decoration.

**A missing image no longer costs the whole document.** `\includegraphics` on an
absent path is a hard error in TeX — the engine stops and there is no PDF at all,
while the console warned and carried on. Every image in the template goes through
`\rdImage`, which tests the file first and otherwise prints a placeholder naming
it, so one lost screenshot costs a line rather than the deliverable.

![The compiled cover — full-bleed navy, the raccoon badge in a white disc, two level accent rules, the meta block and the C2 platform](img/report-cover.png)

**The cover is its own template file**, `cover.tex`, beside the chapters. It was
inside `preamble.tex` — where packages and page geometry live, and not where
anyone looks for a design. It is authored, so Sync and a re-brand never touch it,
and everything it prints comes from `config.tex`, so re-branding needs no edit to
it at all. One caveat is written into the file: an edit there changes the **TeX**
output only, because the console draws the page natively from `\rdFigure{cover}`
— delete that wrapper and leave your own TikZ as the body if you want both
engines to follow it.

The **cover** is a full-bleed house design: the raccoon mark in a white disc so
it reads on a dark ground, two level accent rules — one at the head, one under
the badge — a faint measuring grid, and a meta block naming client, engagement
id and date. The vertical rhythm is **stretched rather than centred**: the block
runs from 32 mm to 216 mm so the band under the classification is 16 mm rather
than 48, and the air sits between the elements instead of above them.
In it sits the **C2 platform the engagement was run from**, because a defender
reconciling the report with their own telemetry needs to know which framework
produced the traffic before they read a finding. All of it is branding: every
line disappears when its field is empty, the grid is one switch away from a flat
ground, and the cover's red is a **separate** colour from the document accent so
re-branding the headings does not repaint the cover.

**The logo ships with the package.** `LogoPath` points at a bundled PNG by
default, so a freshly scaffolded report has a finished cover with nothing to
install; a client-branded engagement overrides it like any other asset. When the
asset is missing the compile **says which one** instead of drawing an empty
badge.

**Two renderers draw this page and they are held to the same geometry** — the
TikZ in `preamble.tex` for a real TeX engine, `pkg/texpdf` for the console —
because a cover that changes shape depending on which engine compiled it is the
first difference a client would notice. A test pins the millimetre landmarks and
the identity fields in both implementations, so moving one without the other
fails the build rather than the deliverable.

**It compiles to PDF with no TeX distribution installed.** The console carries
its own LaTeX renderer (`pkg/texpdf`: Go, no cgo, no font files, no network,
~130 kB for a 15-page report), because an operator laptop frequently has no 2–5
GB TeX installation and an air-gapped one cannot acquire it. If a real engine
*is* present — tectonic, latexmk, pdflatex — it appears in the toolbar and can
be chosen. **Every artifact names the engine that produced it**, because the two
do not paginate identically, and a preview that predates an edit says it is
**stale** rather than looking current.

**The TeX path is measured, not assumed.** A freshly scaffolded project is
compiled with tectonic — the engine the exported archive's own README recommends
— and that compile found four faults the built-in renderer could not see,
because it does not implement the constructs involved: a missing
`\usetikzlibrary{calc}` that stopped the engine on the title page, an unescaped
`&` in a generated stub that stopped it in the TTP chapter, and a `▸` outside the
selected fonts that TeX dropped **silently** while the console substituted ASCII
— the same template shipping two different sentences.

The fourth was the worst and the least visible: **every report carried
`secnumdepth 0` and `tocdepth 0`**, because nothing in the console sets those
fields and Go's zero value for an int cannot be told apart from "unset". A real
engine obeys them exactly — so the delivered PDF had unnumbered headings and a
**`Contents` heading on an otherwise blank page** — while the console showed a
full, numbered contents because it dropped `\setcounter` in the preamble
altogether. Two documents from one project. Both engines now produce the same
26 entries, measured against TeX's own `.toc`.

All four are regression tests. Note that every build line, `tectonic` included,
needs **biber** on the PATH, and a biber newer than your TeX distribution refuses
the job.

![A page of the compiled report — severity pie, attack flow and findings, rendered by poppler](img/report-pdf.png)

What the built-in renderer cannot honour it **names**, in the Build pane and in
the compile log, rather than dropping it quietly: it implements the subset of
LaTeX this template uses and is not a TeX implementation. **Export** writes the
project as plain LaTeX in a `.zip` with a README naming the build command for
each engine — it builds anywhere, including Overleaf.

Two security notes that are part of the feature rather than footnotes. The
project lives **only inside the engagement's encrypted store**; there is no
plaintext working tree beside the database, and the `.zip` is the one path on
which the deliverable leaves it — which the archive says and the audit log
records. And every external engine is invoked with **shell escape disabled by
flag** plus a confined environment, because a report contains text that came
from the target and TeX's `\write18` would turn a hostname into command
execution. The paired rule is
[`detection/sigma/latex_engine_shell_escape.yml`](../detection/sigma/latex_engine_shell_escape.yml),
and a test asserts the console's own command lines cannot trip it.

Design, the alternatives that lost, and the renderer's rest-gaps:
A runnable demo
that films the whole workflow and compiles a **complete 20-page example report**
for a fictional engagement — authored chapters and all —
[`demos/report-engine/`](../demos/report-engine/).

### Recon — attack surface & OSINT

![Recon — tabbed attack-surface scanner with an honest direct-egress banner](img/recon.png)

The **Recon** panel is a tabbed OSINT surface: **Attack Surface** (crt.sh, Cert Spotter,
Shodan InternetDB, Censys, SecurityTrails, VirusTotal, HIBP, GitHub dorks), **Username
Hunt**, an **OSINT Graph**, **Assets**, **Map**, and **BGP**. It is honest about egress —
a prominent banner warns that scans leave the host and hit third-party services
attributable to your IP, keys resolve from `$RD_*` env / the engagement store (never on
argv or in logs), and the Assets tab's job-dork generator is called out as the zero-egress
exception (it only builds click-to-open searches).

---

## Offensive tooling & tradecraft

The **Tools ▾** builders run **locally in the operator console** — they compose, compile,
or configure artifacts; they do not themselves touch a target. Each surfaces its trust
model and rest-gaps up front.

### Initial Access

![Initial Access — the ExcelCoon forced-auth workbook builder with local-only banner](img/initial-access.png)

The **Initial Access** builder assembles delivery artifacts across thirteen tabs
(`static/graph.gohtml:9410-9423`) — **ExcelCoon** (a forced-auth `.xlsx` that plants
an external linked image so the victim's Excel authenticates to your host, `T1187`),
**LNK**, **ISO**, **VHD**, **ClickOnce/AppDomainManager**, **VS Code extension**,
**ClickFix** designer, **BITB** designer, **Calendar**, **HTA**, **Stego**, and the
offline **RaccShells** / **RaccDrop** pages. A banner states plainly that these run
**local only — nothing egresses**, no peer is contacted; capturing the leaked NTLM is a
separate step with your own listener.

### BOF Designer

![BOF Designer — template library, C editor, and compile / deploy-to-armory controls](img/bof-designer.png)

The **BOF Designer** authors Beacon Object Files from a template library (skeleton, whoami,
hostname, process-enum, registry-read, inject-shellcode, …), with a code editor, Lang / OS /
Arch selectors, and **Compile → Deploy to Armory → optional Sign** buttons plus a
**Test on peer** path. It is honest that it **compiles on this host** (zig cc / gcc-mingw),
is **not sandboxed**, and that the automatic lint checks attribution-string hygiene and
lists externals but **does not prove runtime behaviour**.

### Armory

**BOF Designer** is the authoring workspace. **Armory** is the component
inventory. It records where an entry came from, its format, operating system
and CPU architecture. Entries can also carry an author, tags, dependencies
and a SHA-256 digest. The [trailer at 0:58](C2_DEMO.md#purple-team-c2-framework)
illustrates the distinction between an artifact and a reference.

| Source | What the inventory represents |
| --- | --- |
| Embedded | BusyBOF tools included in a build. Availability varies by platform. |
| Local and private | Files present locally and components in the team's controller-managed Private Armory. A recorded digest identifies a particular file. |
| Remote, Sliver and TrustedSec | Provider-backed listings. A listing alone cannot establish that an artifact is present locally. |
| Catalog | Reference metadata about third-party projects. This provider ships no compiled objects. |

The catalog has **14 references across eight categories**. The tooling
entry is a development template. The counts below exclude embedded tools,
private files and other providers.

| Category | References | Category | References |
| --- | ---: | --- | ---: |
| Browser attacks | 2 | Kerberos | 1 |
| Process injection | 2 | Database | 1 |
| Surveillance | 2 | BOF tooling | 1 |
| Situational awareness | 2 | Privilege escalation | 3 |

**What can a reviewer conclude?** A catalog record identifies a project.
A file digest identifies an artifact. Runtime observations establish what
happened on a particular platform. A defensive alert needs its own record
from the monitoring system. The [platform notes](../README.md#platform-and-build-coverage)
and [detection review](C2_DEMO.md#detection-review) explain those limits.

### Evasion Builder

![Evasion Profile Builder — disguise + environmental keying with rest-gaps and generated launch flags](img/evasion-builder.png)

The **Evasion Builder** composes an EDR-evasion profile: an **identity/disguise** section
(argv scrub, timestomp, process-name masquerade), **environmental keying** (run only where
hostname / user / domain-suffix / domain-join match — logical AND, honest sample-detonation
semantics), and a malleable network profile. The right rail is the honesty payoff: a live
**valid-profile** check, **per-target-OS rest-gaps** (e.g. "sleep-obfuscation is N/A on
Linux"), **malleable lint**, and the exact **rascal launch flags** (and `PROFILE.JSON`) the
profile generates — copy or download to feed `kitgen` / `rascal --profile`.

### Traffic Bender — MITM workbench

![Traffic Bender — Burp/Hetty-style tabbed MITM workbench](img/traffic-bender.png)

**Traffic Bender** is a Burp/Hetty-style tabbed workbench over the on-target TLS intercept
and forward-proxy capture planes: **History**, **Intercept** (interactive hold/forward),
**Inject / Rules** (tamper), and **Repeater** (resend). A capture is driven from the REPL
(`intercept start <lib> -- <cmd>`, or a `proxy` session); the target's decoded
HTTP / HTTP-2 / WebSocket / LDAP plaintext rides up the mesh and lands in one viewer. As
shown, the workbench honestly reports its empty state ("Waiting for a capture agent") until
a session is live. Interactive hold is strictly **fail-open** — a link drop or timeout
auto-forwards so the target never hangs.

### VersionChecker

![VersionChecker — EOL triage and multi-source exploit search](img/versionchecker.png)

**VersionChecker** turns a product + version into an actionable verdict: an **EOL Check**
(endoflife.date — end-of-life / maintained / scheduled, and whether a newer patch exists)
and an **Exploit Search** across Exploit-DB, sploitus, NVD, GitHub PoCs, GHSA, CISA KEV,
EPSS and inthewild.io. Like Recon it is explicit that lookups **egress** to third-party
services (routing through the mesh SOCKS proxy when active), and keys come from `$RD_*` env.

### Log Explorer

![Log Explorer — host-telemetry marking for credentials, hashes, IOCs and threat-intel](img/log-explorer.png)

The **Log Explorer** consumes the `logtap` host-telemetry stream (ETW / Unified-Logging /
journald → neutral NDJSON) and marks it with `pkg/logmark`: **credentials, hashes, IOCs**
and **known threat-group** names, collected into a Findings panel. Secrets are
**masked-by-default**. The banner is candid about the trust model — marking runs on the
console, not the target; the collector exec and the ETW session *are* observable on the
host; most ETW providers + the kernel logger need admin; macOS `<private>` fields stay
redacted; and Windows ETW is compile-verified only.

### File browser

![File Browser — dual-pane file explorer across mesh peers](img/file-browser.png)

The **File Browser** is a dual-pane explorer for any node in the mesh: browse directories,
upload / create files and folders, inspect metadata and ACLs, and copy files between peers.
File transfer runs over a dedicated libp2p stream (`/app/file/1.0.0`), isolated from C2
command traffic.

---

### Remote desktop — real RDP, and the in-memory VNC server

Two different things with two honest names. **RDP Viewer** speaks the protocol: X.224, CredSSP/NLA,
MCS, the capability exchange and interleaved-RLE bitmaps, all implemented in `pkg/rdp` with no
third-party RDP library. **VNC** streams a target's X display from an in-memory BOF that leaves no
file on disk.

![RDP Viewer — a live Windows 11 session inside the console: NLA, bitmap updates, keyboard and mouse](img/rdp-viewer.gif)

<sub>A real session against Windows 11 with NLA enforced. The clip connects, then the Windows key
opens the Start menu, `regedit` is typed and Enter launches it — all through the browser's keyboard
path, turned into RDP input PDUs. Characters travel as Unicode events rather than scancodes, because
a scancode is a key POSITION and the server applies its own layout.</sub>

**What the clip also shows, deliberately:** the Registry Editor renders pixel-exact — title bar,
menus, tree, column headers, even its drop shadow — while Notepad's tab strip and status bar come
through as empty boxes. That is the boundary of the legacy bitmap path: it does not carry the
compositor's acrylic chrome. Measured rather than assumed (Test 119) — the server sends **zero**
drawing orders, **zero** tiles decode short, and a second full-desktop refresh changes 0.0% of the
pixels. For a pixel-perfect session, `forward` plus `mstsc`/`xfreerdp` remains the answer.

![RDP through the mesh — the viewer opens a forward on the operator's own rascal and dials the local port](img/rdp-mesh.gif)

<sub>The same viewer with a <code>peer</code> given: it opens <code>forward start &lt;target&gt;
&lt;peer&gt; --port any</code> on the operator's own rascal, dials the local port, and stops the
forward again when the session ends. The exit peer makes the final TCP connection, so the target
sees it from there. During this recording <code>forward status</code> reported
<code>127.0.0.1:45953 → 192.168.64.4:3389 · 1 conns (1 active) · 7499063 bytes</code> — the
session's bytes, counted on the circuit.</sub>

![VNC — the in-memory VNC server BOF streaming a target's X display, next to the live mesh topology](img/vnc-viewer.gif)

<sub>The VNC server is a <strong>BOF loaded into the implant's memory</strong> — no service, no
file. The card starts it in reverse mode (the implant dials back to the controller's listener), and
the viewer pane shows the target's live X display beside the mesh topology. Only 64×64 tiles that
changed are sent, with zero-rectangle updates when nothing did — and each rectangle goes out
<strong>Hextile</strong>-encoded when the viewer offers it, or as a <strong>CopyRect</strong> when the
pixels are already on the viewer's screen one position away. Measured against a synthetic desktop at
1280×800: <strong>180,708 bytes where Raw costs 4,128,849</strong>, 22.8× less; dragging a window
with a photograph in it costs a further <strong>24%</strong> less again, because moving a region
takes sixteen bytes however large it is. Tight and ZRLE would compress further and both need zlib;
this object links no libc at all. The bytes are decoded back into pixels independently, in Go, and
compared with the frames the server captured, so the smaller number cannot come from dropped
data.</sub>

**From a macOS operator machine**, both work with native clients once the operator's rascal runs on
the Mac rather than in a container: `forward` then opens its listener on the Mac's loopback.
Measured — an RDP session through `127.0.0.1:33389` and `RFB 003.008` to a 1280×800 desktop through
a second forward, both at the same time. Details and the one unverified link (whether macOS Screen
Sharing accepts security type `None`) are in the wiki under
*Transport and Networking ▸ RDP and VNC from a macOS operator machine*.

---

## Collaboration

### Multi-operator chat & presence

![Operator Chat — two operators online with live presence roster](img/operator-chat.png)

Multiple operators share one mesh with **no central team server**. Each operator has an
Ed25519 identity; the **💬 Chat** card provides operator-to-operator messaging with a
**live presence roster** — here `alice (you) ✓` and `bob ✓` are both online ("2 operators
online"). Message bodies are group-sealed (`pkg/opchat`), riding the GossipSub plane.
Operator nodes appear crowned in the topology map, and **engagement sync** keeps every
controller pointed at the same active engagement (only the engagement head travels — never
keys).

---

## Beyond the console

The console is one surface. The framework also ships an extensive agent capability set —
reflective ELF/PE loaders, a BOF armory (COFF / ELF / Mach-O / reflective PE), AD
attack-path mapping (Go-native BOFHound), credential harvesting, offline virtual-disk
looting, cloud post-exploitation, NTLM/Kerberos relay, Living-off-Trusted-Sites
transports, and more. Each is documented — with its honest rest-gaps and a paired
detection rule — in the [wiki](wiki/raccoons-den-wiki.html) and
[Command Reference](wiki/Command-Reference.md).

> **Note on screenshots:** the images above are genuine captures of the running Web UI
> against the multi-operator demo mesh (seeded engagement `demo-nordbruecke`).
> Agent/target-side capabilities that only manifest on a real Windows/Linux/macOS target
> (e.g. Windows-only BOFs) are documented in the wiki rather than screenshotted here, to
> keep every image an honest representation.
