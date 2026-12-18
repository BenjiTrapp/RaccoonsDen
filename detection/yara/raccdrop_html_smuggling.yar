/*
   RaccDrop / HTML-smuggling detection — the generated LANDING PAGE.

   Paired detection for static/raccdrop.html (T1027.006 HTML Smuggling,
   T1027.003 Steganography, T1204.002 Malicious File, T1105 Ingress Tool
   Transfer, T1608.001 Stage Capabilities: Upload Malware).

   WHAT THESE RULES CAN AND CANNOT SEE — read this before deploying.

   They match the HTML, never the carrier image. The payload inside a PNG carrier
   is deflate-compressed inside the IDAT chunk, so the per-build magic, the length
   field and the payload bytes DO NOT APPEAR as a byte sequence in the file. No
   YARA rule can find them. A carrier PNG is only identifiable statistically:

     * per-channel Shannon entropy at or near 8.0 bits across the pixel area
       (compressed/encrypted bytes), where a photograph or a logo sits far lower
     * no correlation between horizontally or vertically adjacent pixels — real
       images are locally smooth, payload bytes are not
     * a constant alpha channel (the writer pins it to 255 to avoid premultiplied-
       alpha corruption) combined with the two above
     * dimensions that are a tight function of the payload size: the writer uses
       width = min(2048, ceil((12+n)/3)), so a carrier for a 3 MB payload is
       exactly 2048 x 512 with a part-used final row

   Implement those as an image-analysis job on uploads/downloads, not as YARA.

   Also honest: raccdrop randomises every identifier per build and the carrier
   header magic is 4 random bytes, so there is no constant string to anchor on.
   These rules therefore match the STRUCTURE of the decode-and-download chain,
   which is what the technique needs in order to work. An operator who rewrites
   the emitted JavaScript by hand defeats them; the behavioural Sigma rules in
   detection/sigma/raccdrop_html_smuggling.yml are the backstop.
*/

import "math"

rule RaccDrop_HTML_Smuggling_Blob_Download
{
    meta:
        description = "HTML page that reconstructs bytes in JavaScript and saves them via a Blob + anchor download — the core of HTML smuggling, regardless of the encoding layer used"
        author = "raccoons-den (paired detection)"
        date = "2026-10-06"
        reference = "static/raccdrop.html"
        attack = "T1027.006, T1204.002, T1105"
        severity = "high"
        note = "Family-level, not tool-level: matches SmuggleMyPayload, Office-lure smuggling pages and raccdrop alike. Tune with the filesize bound rather than the strings."

    strings:
        // Bytes assembled in script, never transferred as a file.
        $blob   = "URL.createObjectURL" ascii nocase
        $newblob = "new Blob(" ascii nocase
        // A programmatic save, with a filename the page chooses.
        $dl     = ".download" ascii nocase
        $click  = ".click()" ascii nocase
        // Byte-reconstruction idioms. getImageData belongs here: the pixel-carrier
        // variant needs NO base64 at all — its bytes come straight out of the image —
        // so a rule anchored only on atob/charCodeAt misses it. Found by the match
        // test, which assembles a real carrier page instead of a convenient fixture.
        $r1     = "charCodeAt" ascii nocase
        $r2     = "Uint8Array" ascii nocase
        $r3     = "atob(" ascii nocase
        $r4     = "fromCharCode" ascii nocase
        $r5     = "getImageData" ascii nocase

        $html   = "<html" ascii nocase

    condition:
        $html
        and $blob and $newblob and $dl and $click
        and 2 of ($r*)
        // Smuggling pages are large because the payload rides inside them. The lower
        // bound keeps ordinary single-page apps that happen to export a CSV out.
        and filesize > 8KB
}

rule RaccDrop_PNG_Pixel_Carrier_Extractor
{
    meta:
        description = "HTML page that reads an image into a canvas and reconstructs a file from the RGB pixel values — steganographic smuggling (raccdrop `canvas` method)"
        author = "raccoons-den (paired detection)"
        date = "2026-10-06"
        reference = "static/raccdrop.html"
        attack = "T1027.003, T1027.006"
        severity = "high"
        note = "The RGB-triplet stride is the tell: a page that reads pixels to DISPLAY them does not skip every fourth byte to rebuild a byte stream and then download it."

    strings:
        $img    = "getImageData" ascii nocase
        $canvas = "createElement('canvas')" ascii nocase
        $canvas2 = "createElement(\"canvas\")" ascii nocase
        // Reading R,G,B and skipping alpha — the carrier layout.
        $stride1 = "*4]" ascii
        $stride2 = "*4+1]" ascii
        $stride3 = "*4+2]" ascii
        $nat    = "naturalWidth" ascii nocase
        // …and then saving the result rather than drawing it.
        $blob   = "createObjectURL" ascii nocase
        $dl     = ".download" ascii nocase

    condition:
        $img and ($canvas or $canvas2)
        and all of ($stride*)
        and $nat and $blob and $dl
}

rule RaccDrop_Remote_PNG_Carrier
{
    meta:
        description = "HTML page that pulls a HIDDEN cross-origin image and reads its pixels into a canvas — payload staged on a third-party host and fetched drive-by on page load (raccdrop remote carrier)"
        author = "raccoons-den (paired detection)"
        date = "2026-10-06"
        reference = "static/raccdrop.html"
        attack = "T1027.003, T1608.001, T1105"
        severity = "critical"
        note = "The combination is what matters: crossorigin=anonymous is needed to read the pixels, and off-screen 1x1 styling means the image is not there to be seen. A page that legitimately reads a cross-origin image into a canvas displays it."

    strings:
        $xo1    = "crossorigin=\"anonymous\"" ascii nocase
        $xo2    = "crossOrigin='anonymous'" ascii nocase
        $xo3    = "crossOrigin = 'anonymous'" ascii nocase
        // Hidden off-screen, 1x1 — raccdrop's exact styling, and the generic idiom.
        $hide1  = "left:-9999px" ascii nocase
        $hide2  = "position:absolute;left:-9999px" ascii nocase
        $hide3  = "width:1px;height:1px" ascii nocase
        $read   = "getImageData" ascii nocase
        $blob   = "createObjectURL" ascii nocase

    condition:
        1 of ($xo*) and 1 of ($hide*) and $read and $blob
}

rule RaccDrop_Self_Identifying_Manifest
{
    meta:
        description = "A RaccDrop build generated with the optional manifest enabled — names the tool, the encoding method and the original filename"
        author = "raccoons-den (paired detection)"
        date = "2026-10-06"
        reference = "static/raccdrop.html"
        attack = "T1027.006"
        severity = "high"
        note = "Only fires on builds where the operator opted into the manifest; the tool warns that it adds a static fingerprint. Absence proves nothing — use the structural rules above."

    strings:
        $m1 = "raccdrop-method" ascii nocase
        $m2 = "raccdrop-filename" ascii nocase
        $m3 = "raccdrop-generated" ascii nocase
        $m4 = "RaccDrop Manifest" ascii nocase

    condition:
        2 of them
}

rule RaccDrop_Suspicious_High_Entropy_PNG_Carrier
{
    meta:
        description = "PNG whose pixel payload is indistinguishable from compressed/encrypted data — a possible steganographic carrier. HEURISTIC, read the note."
        author = "raccoons-den (paired detection)"
        date = "2026-10-06"
        reference = "static/raccdrop.html"
        attack = "T1027.003"
        severity = "low"
        note = "DELIBERATELY WEAK AND LABELLED AS SUCH. A PNG's IDAT is already deflate-compressed, so EVERY non-trivial PNG has high entropy and this rule cannot separate a carrier from a photograph on entropy alone. It is scoped to a narrow size band and is intended as a TRIAGE filter feeding the pixel-domain statistics described in this file's header (adjacent-pixel correlation, constant alpha), not as an alert. Do not deploy it estate-wide."

    strings:
        $png = { 89 50 4E 47 0D 0A 1A 0A }
        // Non-interlaced 8-bit RGBA, which is what a canvas carrier writes.
        $ihdr = { 49 48 44 52 }

    condition:
        $png at 0 and $ihdr
        and filesize > 64KB and filesize < 8MB
        and math.entropy(0, filesize) > 7.98
}
