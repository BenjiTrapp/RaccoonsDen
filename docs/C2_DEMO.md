# Demo

**Raccoon’s Den** · 15 screenshots · 1 GIF · 3 MP4s

[Trailer](#purple-team-c2-framework) · [Morph, profiles and peers](#morph-profiles-and-peers) · [Lab tour](#lab-tour) · [Console modules](#console-modules) · [Detection review](#detection-review) · [Project overview](../README.md)

## Purple Team C2 Framework

**[▶ Watch the English trailer](img/purple-team-c2.mp4)** · 1:36 · MP4 · 1080p · 30 fps

What did Red test? What did Blue see? Follow one exercise from a map of the
peer network to the question both teams need to answer in their report.

[![Raccoon’s Den — Purple Team C2 Framework. Open the 96-second trailer.](img/purple-team-c2-poster.jpg)](img/purple-team-c2.mp4)

The film combines motion graphics with archived details from the [peer map](img/topology-overlay.png),
[Operator Log](img/audit-log.png) and [ATT&CK Matrix](img/attack-matrix.png).
The joint finding is fictional. The soundtrack is instrumental, with English
text on screen and optional English captions. The MP4 includes 13 chapters.

| Start | Chapter | What to look for |
| --- | --- | --- |
| `0:00` | Two questions | The difference between activity and a defender’s observations. |
| `0:04` | Purple Team C2 Framework | Red and Blue work within one authorized exercise. |
| `0:10` | [Peer mesh](../README.md#mesh-and-discovery) | Rascal peers, the Controller and the Ratatoskr overlay on the map. |
| `0:18` | [One scope, two teams](../README.md#multi-operator-collaboration) | Planner, Threat Profile, Attack Flow, notes, chat and presence. |
| `0:26` | Discovery and intelligence | Network, directory and cloud views, including AD Breaker and K8s Attack Paths. |
| `0:34` | Exercise scenarios | The console groups for identity, social engineering, browsers and hosts. |
| `0:42` | [Operator Console](FEATURES.md#console-header) | Remote sessions, files, RaccoonRoute, traffic analysis and logs. |
| `0:50` | Agent builds and profiles | Kitgen, Evasion Profile Builder, Morph, BOF Designer, Crackcoon and BlueCheck. |
| `0:58` | [Armory](FEATURES.md#armory) | Embedded tools, team collections and the external reference catalog. |
| `1:06` | [Operator Log and ATT&CK Matrix](#evidence) | How the console distinguishes planned and recorded techniques. |
| `1:14` | [Detection review](#detection-review) | The example has a host event. An alert still needs confirmation. |
| `1:22` | [Report Writer](#reporting) | A joint finding, the PDF preview and separate audit exports. |
| `1:30` | One exercise, both sides of the story | The closing takeaway and an invitation to explore the demo. |

For the names and roles of all 28 entries in **Engagement** and **Tools**,
see the [console guide](FEATURES.md#navigating-the-console). The trailer
shows the feature groups. Availability depends on the selected build,
platform and optional integrations.

## Morph, profiles and peers

**[Download the English film](img/morph-profiles-and-peers.mp4)** · 1:30 · MP4 · 1080p · 14.4 MB

The film uses original illustrations and an [archived console image](img/topology-overlay.png).
The file comparison uses sample data. No live session or detection test took place.
The MP4 includes chapter markers, optional English captions and an instrumental score.

| Start | Chapter | What the image shows |
| --- | --- | --- |
| `0:00` | Overview | Agent variants, build profiles and a network map. |
| `0:07.5` | Morph and file identity | Two sample file hashes and separate BlueCheck verdicts. |
| `0:22.5` | Evasion Profile Builder | Four option groups and the distinction between profile validation and runtime evidence. |
| `0:50` | Ratatoskr and the Yggdrasil overlay | Four world trees, eight raccoons and the red link between two operators. |
| `1:25` | Recap | A comparison of the file, the profile and the network view. |

## Lab tour

Two operators and three peers share a lab. The exercise data is fictional.
Start with the network map, compare the plan with the audit trail, then see
how the team documents its findings.

| [Network map](#network-map) | [Planning](#planning) |
| :---: | :---: |
| [![Console and peers](img/operator-console.png)](#network-map) | [![Exercise planner](img/planner.png)](#planning) |
| **[Evidence](#evidence)** | **[Reporting](#reporting)** |
| [![ATT&CK coverage](img/attack-matrix.png)](#evidence) | [![Report editor](img/report-writer.png)](#reporting) |


**[Download the lab tour](img/lab-tour.mp4)** · 1:06 · MP4 · 1080p · 2 MB

Eleven captioned screenshots follow a fictional exercise from the first look at
the network to the final PDF. Use the timestamps to follow along in the video
or browse the chapters below to compare the screens at your own pace.

| Start | Chapter | On screen |
| --- | --- | --- |
| `0:00` | Console | Network map and peer connections |
| `0:06` | Planning | Exercise planner, team chat and threat profile |
| `0:24` | Evidence | ATT&CK matrix, audit log, Attack Flow and Log Explorer |
| `0:48` | Reporting | Report template, editor and final PDF |

**Beyond the lab tour** · [Architecture](../README.md#architecture) · [Offensive capabilities](../README.md#offensive-capabilities) · [Full screenshot collection](FEATURES.md)

The [module gallery](#console-modules) adds four screenshots outside the lab tour.
Jump to [AD Breaker](#ad-breaker), [BOF Designer](#bof-designer),
[Evasion Profile Builder](#evasion-profile-builder) or [Initial Access](#initial-access).

<details>
<summary>Animated console preview · 27 seconds</summary>

![Console preview with the network map, planner and team chat](img/tour.gif)

</details>

## Network map

<p align="center">
  <a href="img/operator-console.png"><img src="img/operator-console.png" alt="Console with a terminal on the left and the peer network on the right" width="820"></a>
</p>
<p align="center"><em>0:00 · The network map shows how the lab peers connect.</em></p>

## Planning

**0:06 · What did the team agree to test?**

| In the video | Screenshot |
| :--- | :---: |
| `0:06` **Exercise planner**<br>Review the scope, phases and rules of engagement. | <a href="img/planner.png"><img src="img/planner.png" alt="Exercise planner in the demo exercise" width="420"></a> |
| `0:12` **Team chat**<br>See who was online and what the team discussed. | <a href="img/operator-chat.png"><img src="img/operator-chat.png" alt="Team chat in the demo exercise" width="420"></a> |
| `0:18` **Threat profile**<br>Read the background on the group that inspired the scenario. | <a href="img/threat-profile.png"><img src="img/threat-profile.png" alt="Threat profile in the demo exercise" width="420"></a> |

## Evidence

**0:24 · What happened during the exercise?**

| In the video | Screenshot |
| :--- | :---: |
| `0:24` **ATT&CK matrix**<br>Separate performed techniques from planned ones and those drawn from threat intelligence. | <a href="img/attack-matrix.png"><img src="img/attack-matrix.png" alt="ATT&CK matrix in the demo exercise" width="420"></a> |
| `0:30` **Audit log**<br>Compare individual events with their ATT&CK identifiers. | <a href="img/audit-log.png"><img src="img/audit-log.png" alt="Audit log in the demo exercise" width="420"></a> |
| `0:36` **Attack Flow**<br>Trace the sequence of events in the diagram. | <a href="img/attack-flow.png"><img src="img/attack-flow.png" alt="Attack Flow in the demo exercise" width="420"></a> |
| `0:42` **Log Explorer**<br>Look for supporting evidence in the host logs. | <a href="img/log-explorer.png"><img src="img/log-explorer.png" alt="Log Explorer in the demo exercise" width="420"></a> |

## Reporting

**0:48 · How did the evidence reach the report?**

| In the video | Screenshot |
| :--- | :---: |
| `0:48` **Report template**<br>Preview the cover, contents and chapter layout. | <a href="img/report-template.png"><img src="img/report-template.png" alt="Report template in the demo exercise" width="420"></a> |
| `0:54` **Report editor**<br>Compare the source with the compiled PDF and review the build log. | <a href="img/report-writer.png"><img src="img/report-writer.png" alt="Report editor in the demo exercise" width="420"></a> |
| `1:00` **Final report**<br>See the severity breakdown, event sequence and findings on one page. | <a href="img/report-pdf.png"><img src="img/report-pdf.png" alt="Final report in the demo exercise" width="420"></a> |

## Detection review

A technique recorded in the console tells you what the exercise team observed.
Whether a defender would receive an alert is a separate question.

- **[Sigma](../detection/sigma/)** describes patterns in event logs. Check which events a rule expects and whether the lab collects them.
- **[YARA](../detection/yara/)** matches patterns in files and other artifacts. A match on a sample says nothing about event collection.

Use the [detection guide](../detection/README.md) to review coverage and the
[verification record](wiki/Verification-Status.md) to distinguish runtime
tests from compile checks and known gaps.

## Console modules

These screenshots supplement the lab tour. The [capability overview](../README.md#offensive-capabilities)
also covers remote execution, credential access, lateral movement, browser
sessions, persistence and cloud assessments.

### AD Breaker

**AD Breaker** brings together the directory tree, permissions, domain trusts,
certificate services and network segments. The **Posture** tab shown here pairs
each policy setting with its observed value and separates unchecked items from
findings and hardened settings.

[![AD Breaker showing domain policy checks and their observed values](img/ad-breaker-posture.png)](img/ad-breaker-posture.png)

### BOF Designer

The **Beacon Object File (BOF)** workspace combines a template library, a C
source editor, compilation and code checks. [Armory](FEATURES.md#armory)
tracks where components come from. The [platform overview](../README.md#platform-and-build-coverage)
explains differences between builds.

[![BOF Designer side panel with template selection and editor](img/bof-designer.png)](img/bof-designer.png)

### Evasion Profile Builder

The builder covers payload customization, network profiles and build options.
The analysis panel identifies limitations of the selected profile. The preview
alone cannot establish how a security product would respond.

[![Evasion Profile Builder with profile settings and analysis side by side](img/evasion-builder.png)](img/evasion-builder.png)

### Initial Access

**Initial Access** covers document-based scenarios and delivery artifacts.
The screenshot shows **ExcelCoon**, the workbook generator. **Login Clone**
and **Teams Phishing** are separate social engineering modules.

[![Initial Access panel with the ExcelCoon workbook form and local scope notice](img/initial-access.png)](img/initial-access.png)

### RaccoonRoute

The pivot planner reads what the mesh has observed and emits the commands for a
route; it does not establish one. The card says so itself, and separates the two
kinds of pivot it can emit — a command that runs **on** a rascal, against
`--via`/`socks` forwarding, where the forward peer's host and EDR see traffic it
never initiated. The exits offered here are the four peers of the lab mesh.

[![RaccoonRoute planner listing the lab mesh peers as candidate exits](img/route-card.png)](img/route-card.png)

### Kubernetes Attack Paths

The module reasons over a report produced inside a pod rather than enumerating
the cluster itself. Its own note records what the bundled lab measured: the
foothold alone yields no paths, a read-only reviewer identity yields one trivial
path, and the two merged yield five — which is why the second identity is
described as the normal case rather than an extra.

[![Kubernetes Attack Paths with the report input and the measured path counts](img/k8s-card.png)](img/k8s-card.png)

[Back to the demo](#demo) · [All screenshots](FEATURES.md)
