# report-engine-demo — the engagement writes its own report

Drives the console's **LaTeX report engine** (RaccoonWriter) end to end against
a seeded, fictional dossier, and captures what happened: eight stills, a short
film of the workflow, **the compiled PDF and its pages as images**, and the
project as a buildable `.zip`.

The demo makes two claims checkable.

**One: the generated half of a red-team report comes out of the engagement, not
out of a keyboard.** The findings register, the Attack Flow graph, the Threat
Box, the notepad *and its screenshots*, the ATT&CK tally and the phase plan all
become `generated/*.tex` when you press one button — while every word of prose
you wrote stays exactly where you left it.

**Two: the PDF is produced with no TeX distribution installed.** The console
carries its own LaTeX renderer (`pkg/texpdf`, Go, no cgo, no font files, no
network) because an operator laptop frequently has no 2–5 GB TeX installation
and an air-gapped one cannot acquire it. The page images in `shots/pdf-*.png`
are rendered by **poppler**, not by this project, so they are also an
independent check that the PDF this console writes is one other software
accepts. If a real engine *is* installed it appears in the toolbar and can be
chosen — and every artifact says which engine produced it, because the two do
not paginate identically.

**Nothing is targeted.** No implant, no peer, no egress. The rascal in this demo
exists only because the controller needs its local IPC socket. Every value in
the dossier is invented (client *Nordbrücke Finanz AG*), including the
credentials that appear masked in the screenshots.

```bash
./demos/report-engine/report-engine-demo.sh start    # seed, build, run, capture
./demos/report-engine/report-engine-demo.sh shots    # re-capture against a running console
./demos/report-engine/report-engine-demo.sh prose    # write the demo prose + branding into the project
./demos/report-engine/report-engine-demo.sh pages    # compile, render the PDF's pages, export the .zip
./demos/report-engine/report-engine-demo.sh facts    # read the result back out of the API
./demos/report-engine/report-engine-demo.sh status   # the perimeter: URL, PSK, artifacts
./demos/report-engine/report-engine-demo.sh stop     # stop everything, leave no trace
```

```powershell
.\demos\report-engine\report-engine-demo.ps1 start   # thin wrapper → WSL / Git-Bash
```

---

## What `start` does, in order

| Step | What it proves |
|---|---|
| **seed** | `cmd/seeddemo` writes a dossier into the engagement's adiantum-encrypted `store.db` — client, phase plan, 5 findings, threat group + 2 actors, a 6-step attack flow, an audit trail, and a 4-entry notepad with 2 screenshots. No controller involved. |
| **keys** | A fresh Ed25519 operator keypair. Without a baked public key the console is **fail-closed** and cannot be signed into — so this is not ceremony. |
| **build** | `rascal` + `controller` with the public half baked in, plus `uishot` and `uifilm`. |
| **run** | Starts the rascal, then the console, then **signs the operator session** — every store-backed card stays empty until it is signed. |
| **shots** | Drives the Report Writer card and captures it. |
| **prose** | Writes the demo report's *authored* half — the chapters a generator cannot write — and the German branding, through the same API an operator types into. |
| **pages** | Compiles the project, pulls the PDF, renders its pages to PNG with *somebody else's* renderer, and exports the `.zip`. |
| **facts** | Reads the result back out of `/api/report/project` and `/api/report/pdf?meta=1` and prints measured numbers. |

## The artifacts

Everything lands in the gitignored `bin/report-engine/`:

| | |
|---|---|
| `shots/01-no-project.png` | The card on an engagement with no project yet — offering to scaffold one, with the client name **already derived from the engagement's client record**. |
| `shots/02-scaffolded.png` | 22 files from the clean-room template. File tree split into *document* / *chapters* / *generated · rebuilt by Sync*, the generated ones padlocked. |
| `shots/03-sync.png` | The Sync pane: generated files, assets, and the measured contents of this engagement — plus any **warnings**, because a sync that silently drops content is worse than one that complains. |
| `shots/04-findings.png` | `generated/findings.tex`: stable identifiers (`DEMO-NORDBRUECKE-001`), severity grouping, `\cite{T1558.003}` resolved from the finding's own prose, and the **secret mask** firing on a pasted credential. |
| `shots/05-notepad.png` | `generated/notes.tex`: journal entries with operator attribution and tags, and the two notepad screenshots as `\includegraphics{assets/note-*.png}` — stored as report assets and thumbnailed in the side pane. |
| `shots/06-settings.png` | `config.tex` (read-only) beside the settings that generate it. The document body references `\rdCompany`, never a literal. |
| `shots/07-compiled.png` | The Overleaf half: editor on the left, the **compiled PDF** on the right, with the toolbar naming the engine, the page count and the size. |
| `shots/08-build-log.png` | The Build pane — which engine made the artifact, what the built-in renderer could **not** honour, the compile log, and which engines exist on this machine. |
| `shots/pdf-NN.png` | Every page of the compiled report, rendered by **poppler** rather than by this project. This is where the typesetting can actually be judged. |
| `report.pdf` | The compiled deliverable — **the demo report**. Produced by the built-in renderer on a machine with no TeX installed. |
| `report-project.zip` | The project as plain LaTeX, with a README naming the build command for each engine. Builds anywhere, including Overleaf. |
| `report-engine.gif` | The workflow as a film, one frame per step (pure-Go `image/gif`, no codec needed). |
| `report-engine.mp4` | The same, if `ffmpeg` happens to be installed. The GIF is the artifact that is always produced. |
| `frames/frame-NN.png` | The raw frames, for pulling a single moment out of the film. |

## The demo report, and what is demo rather than product

`prose` is the step that makes the artifact a *report* instead of a *template*.
Sync generates every chapter that comes from data. The chapters that come from
judgement — the executive summary, the narrative, the objectives, the per-tactic
commentary — are deliberately left as "replace this" by the shipped template,
because a generator cannot write them and pretending otherwise is the failure
mode this whole engine exists to avoid. A demo whose executive summary reads
"Replace this section" would be demonstrating the template.

So the demo carries its own prose, in English like the shipped template, for
the fictional Nordbrücke engagement:

```
demos/report-engine/prose/content/*.tex
```

Nine authored chapters, under version control, POSTed through the same
`/api/report/file` endpoint the editor writes to. **They are the demo's content,
not part of the product** — the shipped template in `pkg/reportdoc/skel/` stays
neutral and identity-free, and nothing in it mentions Nordbrücke.

They are also written to be *read*, because the point of a report engine is the
report. Worth looking at in the compiled PDF:

- the executive summary answers the four questions in order — objective, route,
  was it seen, what would have stopped it — and names the earliest existing
  control that would have ended the path;
- the narrative includes **what did not work**: the first phishing wave that
  produced no click, the EDR block that forced a change of route, and the action
  the white cell refused;
- the scope boundary is stated as a boundary. The SWIFT access was demonstrated
  and not used, and the report says so in three places, because a boundary a
  report omits reads to a defender like a control that held;
- **the cover names the C2 platform.** A defender reconciling this report with
  their own telemetry needs to know which framework produced the traffic before
  they read a finding — beacon intervals, named pipes and JA3 fingerprints are
  properties of the C2, not of the operator. It is a free-text branding field
  (`c2`), it also lands in the engagement record, and leaving it empty removes
  the line: an engagement that must not disclose its toolchain is a legitimate
  case;
- one finding is **hand-written** rather than generated (a process observation
  about service-account ownership), which is what the `\finding{}` macro with an
  empty identifier is for — it auto-numbers after the generated ones;
- one finding is an *Info*-severity **positive**: the control that worked. A
  report that lists only faults does not tell the defending side what to keep.

## Reading the screenshots

Four things in them are the engineering, and are easy to miss:

1. **The padlocks.** Generated files open read-only, with a banner naming *the
   source to change instead* — the notepad, the findings register, the Attack
   Flow designer, the planner, or Report settings. Accepting an edit the next
   sync would discard would be a lie, so the API refuses it too (409).

2. **`Password *** was`** in `04-findings.png`. That is the report's secret
   mask firing on store text. It is a word-based heuristic and it has false
   positives on prose — which is why it is **a switch**, defaulting to on, with
   the consequence of turning it off stated in the settings pane. The fields it
   guards (evidence blocks, pasted tool output) are exactly where a real
   credential ends up.

3. **`\cite{T1558.003}`.** The findings register has no ATT&CK field; the ids
   are *extracted from the finding's own prose* and turned into citations, and
   the bibliography is then narrowed to what the document actually cites. A
   finding naming none produces a warning rather than an empty block the reader
   would misread as "no techniques apply".

4. **The unsupported list in `08-build-log.png`.** The built-in renderer
   implements the subset of LaTeX this template uses — it is *not* a TeX
   implementation, and it says so by name for every construct it met and did not
   handle, rather than dropping it quietly. That list is the honest part of
   shipping a renderer that is not TeX: it is what turns "install a TeX engine
   for this project" into a conclusion drawn from evidence instead of one a
   client reaches first.

## Caveats (read these)

- **Same PSK to read it back.** The store is encrypted with a key derived from
  `$MESH_PSK` (default `demo-engagement-psk-2026`, printed by `status`). A
  different PSK makes `store.db` an opaque blob — by design.
- **The PDF is not a TeX PDF, and the console never pretends otherwise.** The
  built-in renderer produces a correct, readable document; it has no
  hyphenation dictionary, no microtypography, no float-placement algorithm of
  record and no package support. What it cannot honour it *names* (see the Build
  pane). Every artifact records its engine, so a built-in render and a
  `tectonic` render can never be mistaken for one another.
- **The template is still not verified against a real TeX engine** on this
  machine — none is installed. Its correctness under real TeX rests on review
  plus structural guards (brace balance, every `\input` resolves, every `\rd`
  macro defined, the `\finding` arity pinned across three files). What *is*
  verified is that the built-in renderer compiles it, and that two foreign PDF
  renderers accept the result.
- **Shell escape is off on every external invocation.** A report contains text
  that came from the target — a hostname, a finding title, pasted tool output —
  and TeX's `\write18` would turn any of it into command execution. The paired
  detection rule is
  [`detection/sigma/latex_engine_shell_escape.yml`](../../detection/sigma/latex_engine_shell_escape.yml),
  and a test asserts the console's own command lines cannot trip it.
- **The `.zip` is the one path on which the deliverable leaves the encrypted
  store in plaintext** — the client's name, the unredacted findings, the
  screenshots. The archive's own README says so, and the export is written to
  the audit log for the same reason.
- **No live collaboration yet.** The CRDT is layer 4. Two consoles editing one
  project today is last-write-wins per file, like the Pretext workbook.
- **Chrome, and only for the capture.** `uishot`/`uifilm` attach to a Chrome
  that is already listening; they deliberately do not launch one of their own
  (a tool that starts a second browser profile captures the wrong window).
  Chrome ≥111 needs `--remote-allow-origins=*` or the DevTools websocket is
  rejected with a "bad status" that explains nothing — the script passes it.
- **The UI is driven with `-js`, not clicks.** This console's panes scroll
  *internally*, so a driver's page-scroll never reaches them and a click-based
  script is the slowest and least reproducible way to reach a given state.
- **Stills are captured at device-scale 3.** At 1× every table in this console
  is unreadable, which is exactly what a screenshot of it is for.
- **Leave-no-trace.** `stop` kills what it started and removes the throwaway
  Chrome profile. The seeded engagement is *kept* on purpose (it is the point of
  the demo); `status` prints the one command that removes it.

## Related

- [`reporting-seed/`](../reporting-seed/) — the seeder this demo reuses, if you
  only want the dossier and the existing Engagement / Report tabs.
