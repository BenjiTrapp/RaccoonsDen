/*
 * bitb_fake_browser_window.yar — static detection for Browser-in-the-Browser lures
 * built by this project's Initial Access ▸ BITB designer (pkg/webweapon/bitb*.go),
 * and by the two upstreams it ports: waelmas/frameless-bitb and the mrd0x-style
 * iframe form (surya-dev-singh/BITB-framwork and its many descendants).
 *
 * WHY YARA AND NOT ONLY SIGMA. A BITB window is drawn entirely inside the browser.
 * It spawns no process, writes no file and touches no registry key, so there is
 * almost nothing for a host-based rule to see — the paired Sigma rules cover the two
 * places where something IS observable (an IdP login endpoint fetched into an iframe,
 * and the AiTM sign-in that follows). The lure itself is a FILE or an HTTP RESPONSE
 * BODY, which is what YARA is for: mail-gateway attachment scanning, a proxy with
 * content inspection, EDR file scanning of the downloads folder, and retro-hunting
 * saved HTML after an incident.
 *
 * WHAT MAKES THIS DETECTABLE AT ALL. The fake window needs a very specific DOM: a
 * title bar, window-control buttons, and — the part that cannot be omitted without
 * losing the attack — an address bar split into separate elements so the hostname can
 * be styled prominently while the scheme and path are dimmed, exactly as Chrome does.
 * Upstream names those elements pop-window / pop-uri-host / pop-uri-path / pop-ssl-icon,
 * and this project deliberately KEPT those names so its frameless bundle stays
 * compatible with upstream's CSS. That shared vocabulary is the signature.
 *
 * HONEST LIMITS, per rule below. An attacker who renames every id defeats the
 * id-based rules in one sed invocation; the structural rule (an address-bar triple
 * next to window-control elements in a document that is not a browser) survives a
 * rename but is weaker. None of these rules can tell a red-team artifact from a real
 * criminal campaign, and none of them fire on a BITB served from a site you never
 * see the body of. Treat them as hunt anchors, not as alerting rules.
 */

rule bitb_upstream_dom_ids
{
    meta:
        description = "Browser-in-the-Browser lure: the frameless-bitb / Raccoon's Den fake-window DOM (T1036.005, T1056.003)"
        reference   = "pkg/webweapon/bitb_chrome.go, https://github.com/waelmas/frameless-bitb"
        author      = "raccoons-den (paired detection)"
        confidence  = "high"   // this id set has no legitimate reason to exist in a page
        attack      = "T1036.005, T1056.003, T1566.002"
    strings:
        // The window and its chrome.
        $w1 = "pop-window"    ascii nocase
        $w2 = "pop-title-bar" ascii nocase
        $w3 = "pop-uri-bar"   ascii nocase
        // The address-bar triple: this is the attack. The hostname must be its own
        // element to be styled as Chrome styles it.
        $u1 = "pop-uri-host"   ascii nocase
        $u2 = "pop-uri-path"   ascii nocase
        $u3 = "pop-uri-prefix" ascii nocase
        // The padlock dropdown, a detail only a careful implementation bothers with.
        $s1 = "pop-ssl-icon"       ascii nocase
        $s2 = "pop-ssl-head-title" ascii nocase
        // Window-control ids.
        $c1 = "pop-control-esc" ascii nocase
        $c2 = "pop-control-max" ascii nocase
        $c3 = "pop-control-min" ascii nocase
    condition:
        // Deliberately not "any of them": a single "pop-window" could be anything.
        // Two address-bar elements plus the window chrome plus either a window control
        // or the padlock dropdown is a fake browser window and nothing else.
        2 of ($u*) and 2 of ($w*) and (1 of ($c*) or 1 of ($s*))
}

rule bitb_mrd0x_iframe_window
{
    meta:
        description = "Classic iframe BITB lure (mrd0x lineage): fake title/url bar wrapping an <iframe> of the real login page"
        reference   = "https://github.com/surya-dev-singh/BITB-framwork, https://mrd0x.com/browser-in-the-browser-phishing-attack/"
        author      = "raccoons-den (paired detection)"
        confidence  = "medium"   // the ids are generic enough that a benign mock-up could collide
        attack      = "T1036.005, T1056.003"
    strings:
        $t1 = "title-bar"      ascii nocase
        $t2 = "logo-description" ascii nocase
        $u1 = "domain-name"    ascii nocase
        $u2 = "ssl-padlock"    ascii nocase
        $i1 = "<iframe"        ascii nocase
        // The three window buttons as literal glyphs, which is how the mrd0x template
        // and its copies draw them.
        $g1 = "&#8212;" ascii          // em dash = minimize
        $g2 = "\xe2\x96\xa1"           // □ maximize
        $g3 = "\xe2\x9c\x95"           // ✕ close
        // The upstream template fetches favicons from Google, which is both a tell and
        // a reason the page is not self-contained.
        $f1 = "google.com/s2/favicons" ascii nocase
    condition:
        $i1 and (
            ($u1 and 1 of ($t*)) or
            ($f1 and 1 of ($u*)) or
            (2 of ($g*) and 1 of ($t*) and 1 of ($u*))
        )
}

rule bitb_obfuscated_strings
{
    meta:
        description = "frameless-bitb string obfuscation: OBFS<reversed base64>END tokens plus the matching loader"
        reference   = "pkg/webweapon/bitb.go (BITBObfRevB64), frameless-bitb/demo-obfuscator.html"
        author      = "raccoons-den (paired detection)"
        confidence  = "high"   // the wrapper plus the reverse-then-atob decoder is a fingerprint of this family
        attack      = "T1027, T1036.005"
    strings:
        // The wrapper upstream's demo obfuscator emits, kept byte-identical by this
        // project's port so an operator who knows that tool recognises the output.
        $tok = /OBFS[A-Za-z0-9+\/=]{8,512}END/ ascii
        // The decoder. Hiding the spoofed domain means shipping the way to recover it,
        // which is why obfuscation does not help against anything that reads the file.
        $d1 = "reverse().join" ascii
        $d2 = "atob"           ascii
    condition:
        $tok and $d1 and $d2
}

rule bitb_frameless_apache_injection
{
    meta:
        description = "frameless BITB deployment: Apache mod_substitute rules that inject the fake window into a proxied login page"
        reference   = "pkg/webweapon/bitb_frameless.go, frameless-bitb/custom-subs/"
        author      = "raccoons-den (paired detection)"
        confidence  = "high"   // for an incident responder on the PHISHING host, not on the victim
        attack      = "T1036.005, T1557, T1566.002"
    strings:
        $s1 = "SetOutputFilter INFLATE;SUBSTITUTE;DEFLATE" ascii
        $s2 = "Substitute \"s|<body"   ascii
        $s3 = "Substitute \"s|</head>" ascii
        $w1 = "pop-window"   ascii nocase
        $w2 = "pop-uri-host" ascii nocase
        // The giveaway of an Evilginx front-end: Apache proxying to a local high port
        // because Evilginx had to be moved off 443.
        $e1 = "127.0.0.1:8443" ascii
    condition:
        // This rule is for triaging a seized or suspected phishing SERVER: the victim
        // never sees this file. It fires on the configuration, not on the lure.
        ($s1 or $s2 or $s3) and (1 of ($w*) or $e1)
}

rule bitb_structural_fake_address_bar
{
    meta:
        description = "Structural BITB heuristic: a document drawing an address bar with a split hostname and window controls (survives an id rename)"
        reference   = "pkg/webweapon/bitb_chrome.go"
        author      = "raccoons-den (paired detection)"
        confidence  = "low"    // renaming the ids defeats the rules above; this one survives, at the cost of false positives on browser mock-ups, UI kits and documentation
        attack      = "T1036.005"
    strings:
        // Chrome's own site-information panel labels, which a convincing fake copies
        // verbatim — including into other languages, hence the German and French.
        $p1 = "Connection is secure"      ascii nocase
        $p2 = "Cookies and site data"     ascii nocase
        $p3 = "Site settings"             ascii nocase
        $p4 = "Die Verbindung ist sicher" ascii
        $p5 = "Cookies und Websitedaten"  ascii
        $p6 = "La connexion est s"        ascii   // "…écurisée", cut before the accent
        // Window-control affordances drawn in CSS rather than by the OS.
        $c1 = "traffic" ascii nocase
        $c2 = "#ff5f57" ascii nocase   // macOS close-button red
        $c3 = "#febc2e" ascii nocase   // macOS minimise yellow
        $c4 = "#28c840" ascii nocase   // macOS maximise green
        $c5 = "#e81123" ascii nocase   // Windows close-button red
        // It has to be a web document, not a screenshot or a stylesheet in isolation.
        $h1 = "<html"   ascii nocase
        $h2 = "<iframe" ascii nocase
        $h3 = "prefers-color-scheme" ascii nocase
    condition:
        $h1 and 1 of ($h2, $h3) and 1 of ($c*) and
        (3 of ($p*) or (2 of ($p*) and 2 of ($c*)))
}

rule bitb_inlined_cloned_login
{
    meta:
        description = "BITB window whose content is an INLINED cloned login document (iframe srcdoc), not a framed URL — the Login Clone handoff (T1036.005, T1056.003, T1566.002)"
        reference   = "pkg/webweapon/bitb.go windowDocument(), docs/loginclone-bitb-todo.md"
        author      = "raccoons-den (paired detection)"
        confidence  = "high"
        attack      = "T1036.005, T1056.003, T1566.002"
        /*
         * WHY THIS IS A STRONGER ANCHOR THAN THE ID RULES ABOVE, and why it had to be
         * added rather than relying on them.
         *
         * A BITB window in iframe mode loads the real sign-in URL. That is blocked by
         * X-Frame-Options on every major IdP, so a convincing lure has to INLINE a
         * cloned copy of the login page into the window instead — as srcdoc on the
         * window frame, because an iframe cannot be handed a document any other way
         * without a request.
         *
         * The result is a single artifact with no legitimate reason to exist: a
         * complete HTML document, escaped into an attribute, sitting inside a
         * fake-window DOM. An escaped `<!doctype html&gt;` inside an attribute is
         * already unusual on its own; together with the fake address bar it is not
         * ambiguous.
         *
         * HONEST LIMIT. It keys on `srcdoc` next to the window DOM, so it is defeated
         * by writing the document into the frame from JavaScript instead
         * (frame.srcdoc = atob(...)), which costs the attacker one line. The
         * obfuscated-strings rule above is the partner for that case. It also cannot
         * see a clone delivered from a server whose response body is never inspected.
         */
    strings:
        // The window frame carrying its own document rather than a URL. Both attribute
        // orders, because a generator is free to emit either.
        $s1 = "id=\"pop-frame\" srcdoc=" ascii
        $s2 = "srcdoc=" ascii
        $f1 = "pop-frame"    ascii
        $f2 = "pop-uri-host" ascii
        $f3 = "pop-window"   ascii
        // A whole document escaped INTO an attribute: the giveaway that a page was
        // inlined rather than linked.
        $d1 = "&lt;!doctype html" ascii nocase
        $d2 = "&lt;html"          ascii nocase
        $d3 = "&lt;/body&gt;"     ascii nocase
        // The post-capture hook this project's handoff injects, and the credential
        // logger that calls it. Named rather than generic: a page that defines what to
        // do AFTER a harvest has declared its purpose.
        $h1 = "bitbCaptured" ascii
        $h2 = "LOOT_ENDPOINT" ascii
        // The two-step sign-in shape, which is a lure-page artifact rather than a
        // window one — kept here because it travels with the same campaign.
        $t1 = "data-lp-step" ascii
        $t2 = "data-lp-acct" ascii
    condition:
        // AN INLINED DOCUMENT IS REQUIRED BY EVERY BRANCH, which is the rule's
        // whole subject: a complete page escaped into an attribute.
        //
        // Two earlier versions were looser and both fired on this project's OWN
        // OPERATOR CONSOLE — first on the post-capture hook names alone (the
        // console contains them because it is what injects them), then still,
        // because the console also mentions "pop-frame" in a source comment. A
        // rule that flags the builder as the artifact is noise, and the paired
        // test caught it twice. The escaped-document markers are the one thing a
        // generator's source does not contain.
        (
            1 of ($d*) and
            (
                // the window frame demonstrably carries the document,
                $s1 or
                // or a generic srcdoc sits in a page that also draws the window,
                ($s2 and 2 of ($f*)) or
                // or the post-capture hook does, which is this project's own
                // vocabulary and therefore high confidence when delivered.
                ($h1 and $h2 and 1 of ($f*))
            )
        )
        or
        // The two-step sign-in shape beside the fake window: the no-clone variant
        // of the same campaign, where there is no inlined document to find.
        (all of ($t*) and 1 of ($f*))
}
