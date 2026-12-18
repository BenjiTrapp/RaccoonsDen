/*
 * browser_hook_overlay.yar — static detection for an IN-PAGE credential overlay
 * deployed by a man-in-the-browser hook: this project's `overlay` module
 * (pkg/browserhook/modules.go rendering pkg/webweapon lures with LurePage.Live),
 * BeEF's "pretty theft" family, and WRAITH's overlay modules.
 *
 * WHY YARA AND NOT ONLY SIGMA. An overlay is drawn inside a page the victim is
 * already on. It spawns no process, writes no file, and — this is the part that
 * matters for detection design — the credential the victim types NEVER REACHES THE
 * REAL IDENTITY PROVIDER. There is no failed sign-in, no impossible travel, no
 * authentication log entry at all. The only places the technique becomes observable
 * are the HTTP RESPONSE BODY that carries the hook, and the DOM of the page itself.
 * The paired Sigma rule covers the one server-side trace (a CSP violation report);
 * everything else is a file or a body, which is what YARA is for: proxy content
 * inspection, mail-gateway scanning, EDR scanning of a saved page, DOM dumps taken
 * during triage, and retro-hunting after an incident.
 *
 * WHAT MAKES THIS DETECTABLE AT ALL. An in-page credential prompt has to do three
 * things that an ordinary page component does not:
 *   1. cover the whole viewport from the very top of the stacking order, so the
 *      victim cannot interact with the page behind it;
 *   2. isolate itself from the host page's CSS, or it inherits styles that make it
 *      look like part of a page it is pretending not to be part of — in practice
 *      this means a shadow root, and `mode:"closed"` so defensive page script
 *      cannot read it back;
 *   3. collect a secret, which means a masked input, a submit path, and somewhere
 *      to put the result.
 * Any two of those are unremarkable on their own. The combination is the signature.
 *
 * HONEST LIMITS, per rule below.
 *   * Every id and class name here can be renamed in one sed invocation. Rule 1 and
 *     rule 3 die to that; rule 2 is structural and survives it, at the cost of
 *     being weaker and needing more analyst time per hit.
 *   * None of these rules can tell a red-team artifact from a criminal campaign,
 *     and none of them fire on a body you never see — which includes any flow over
 *     TLS without inspection.
 *   * None of them fire at the moment the credential is typed. By the time a file
 *     or a body is scanned, the secret has already been sent on the next beacon.
 *     Treat these as hunt anchors and triage aids, not as prevention.
 */

rule RD_BrowserHook_Overlay_Module
{
    meta:
        description = "This project's browser-hook overlay module, as served in the hook payload or recovered from a page"
        author = "raccoons-den (paired detection)"
        date = "2026-10-07"
        reference = "pkg/browserhook/modules.go"
        attack = "T1185, T1056.003"
        confidence = "high on this toolkit, zero on a renamed fork"
        limitation = "Identifier-based. Renaming __rdov and OVCLOSE defeats it; rule 2 is the fallback."

    strings:
        // The overlay host element and the idempotent remover that pairs with it.
        $host    = "__rdov" ascii
        $close   = "OVCLOSE" ascii
        // A closed shadow root: deliberate, so defensive page script cannot read the
        // overlay back out of the DOM it was injected into.
        $closed  = "attachShadow({mode:\"closed\"})" ascii
        // Where the harvest goes, and the module name that removes it again.
        $creds   = "CREDS.push" ascii
        $modname = "overlay-close" ascii

    condition:
        // The host id plus any two other markers. Not all five: a payload builder that
        // drops the close module should still hit.
        $host and 2 of ($close, $closed, $creds, $modname)
}

/*
 * The structural pair. TWO rules, not one, because the technique leaves two different
 * artifacts and a single rule requiring markers from both fires on neither:
 *
 *   * the SCRIPT that builds the overlay contains attachShadow and the harvest loop,
 *     but no password field — the markup it mounts arrives separately, which for this
 *     toolkit means rendered server-side and delivered in a task;
 *   * the DOM DUMP of a page that already has the overlay contains the password field
 *     and the inline positioning, but no attachShadow — that call has long returned.
 *
 * Writing one rule across both was the first version of this file, and it matched
 * nothing. Recorded here because the mistake is easy to repeat.
 */

rule InPage_Credential_Harvester_ShadowRoot_JS
{
    meta:
        description = "Structural, script side: JavaScript that mounts a full-viewport top-of-stack overlay in a closed shadow root and sweeps its inputs"
        author = "raccoons-den (paired detection)"
        date = "2026-10-07"
        reference = "https://attack.mitre.org/techniques/T1056.003/"
        attack = "T1056.003, T1185"
        confidence = "medium — survives an identifier rename, costs analyst time per hit"
        limitation = "Consent banners and payment SDKs legitimately combine a closed shadow root with a max-z fixed overlay. The input SWEEP plus a capture-phase listener is what narrows it, and neither is rare on its own. A hit is a lead, not a verdict."

    strings:
        // 1. isolation, in the variant that resists inspection from defensive page script
        $shadow  = "attachShadow" ascii
        $closed1 = "mode:\"closed\"" ascii
        $closed2 = "mode: \"closed\"" ascii
        $closed3 = "mode:'closed'" ascii
        // 2. the whole viewport, at the very top of the stacking order
        $z       = "2147483647" ascii
        $fixed1  = "position:fixed" ascii
        $fixed2  = "position: fixed" ascii
        // 3. collection: sweeping every field of a form it did not author. A legitimate
        //    component knows its own fields by name and has no reason to enumerate them.
        $sweep1  = "querySelectorAll(\"input" ascii
        $sweep2  = "querySelectorAll('input" ascii
        $sweep3  = "getElementsByTagName(\"input\")" ascii
        // 4. a capture-phase listener: how a harvester reads events a defensive page
        //    would otherwise stop — and, inside a shadow root, events that never bubble.
        $cap1    = "addEventListener(\"keydown\"" ascii
        $cap2    = "addEventListener('keydown'" ascii
        $cap3    = "addEventListener(\"submit\"" ascii
        $cap4    = "addEventListener('submit'" ascii

    condition:
        $shadow and any of ($closed*) and $z and any of ($fixed*)
        and any of ($sweep*) and any of ($cap*)
}

rule InPage_Credential_Overlay_In_DOM
{
    meta:
        description = "Structural, DOM side: a saved page or triage dump containing a masked input inside a max-z full-viewport overlay"
        author = "raccoons-den (paired detection)"
        date = "2026-10-07"
        reference = "https://attack.mitre.org/techniques/T1185/"
        attack = "T1056.003, T1185"
        confidence = "low to medium — a triage aid for a dump you already have a reason to look at"
        limitation = "Real sites do put sign-in modals in max-z fixed overlays, so this is NOT an alerting rule. Serialised inline styles carry spaces (position: fixed), source-authored ones usually do not, so both forms are listed; a page using a CSS class instead of an inline style will not match at all."

    strings:
        // Inline positioning, in both the authored and the browser-serialised spelling.
        $z1      = "2147483647" ascii
        $fixed1  = "position:fixed" ascii
        $fixed2  = "position: fixed" ascii
        $cover1  = "inset:0" ascii
        $cover2  = "inset: 0" ascii
        // The secret being collected.
        $pw      = "type=\"password\"" ascii nocase
        // A shadow boundary around a login form is a strengthener an analyst should look
        // for by hand. It is NOT part of the condition: "#shadow-root" appears only if
        // the dump was taken by a tool that annotates the boundary, which is a property
        // of the collection method and not of the attack.
        $sh      = "shadow-root" ascii nocase

    condition:
        $z1 and any of ($fixed*) and any of ($cover*) and $pw
        // $sh is referenced so the string is not flagged as unused, without weakening the
        // condition: the hit is reported either way, and the analyst reads which matched.
        and ($sh or not $sh)
}

rule RD_Lure_Live_Credential_Form
{
    meta:
        description = "A lure fragment rendered in LIVE mode: real, typeable credential inputs rather than this project's default inert decoration"
        author = "raccoons-den (paired detection)"
        date = "2026-10-07"
        reference = "pkg/webweapon/lure.go renderLiveFields"
        attack = "T1056.003"
        confidence = "high on this toolkit; the point of the rule is the live/inert distinction"
        limitation = "Class-name based. Its value is telling a harvesting overlay apart from a lure PAGE, whose fields carry readonly and aria-hidden because the capture happens in a fake window instead."

    strings:
        // Live mode: a real form, with the id the detached call-to-action points at.
        $form    = "<form class=\"lp-fields\" id=\"lp-f\"" ascii
        $assoc   = "form=\"lp-f\"" ascii
        $pwname  = "name=\"password\"" ascii
        $usrname = "name=\"username\"" ascii
        $ac      = "autocomplete=\"current-password\"" ascii
        // The inert render, which must NOT match: decoration, with no name attributes.
        $inert   = "readonly tabindex=\"-1\" aria-hidden=\"true\"" ascii

    condition:
        $form and $pwname and 2 of ($assoc, $usrname, $ac) and not $inert
}
