#!/usr/bin/env python3
"""Regenerate the self-contained offline wiki (raccoons-den-wiki.html).

The single-file HTML is assembled from three parts:

  _tmpl_top.html      <head> + CSS + sidebar nav + <main id="content"> open
  <per-page sections> rendered here from the Markdown source of truth
  _tmpl_bottom.html   </main> close + the inlined Mermaid 10.9.1 bundle + init

Only the per-page bodies are regenerated; the chrome (CSS, sidebar, Mermaid
library) is reused verbatim from the two template files so the offline build
stays byte-stable except where the Markdown actually changed. To restyle the
wiki or bump Mermaid, edit the template files, not this script.

Requires: pandoc (GitHub-flavoured Markdown -> HTML5).

Usage:  python3 build-wiki.py           # writes raccoons-den-wiki.html
        python3 build-wiki.py --check   # render only, print section count, no write

The page order MUST match the sidebar nav in _tmpl_top.html.
"""
import base64, mimetypes, os, re, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))

# Page order — identical to the sidebar nav in _tmpl_top.html and to the
# <section> order of the shipped HTML. Each entry is a "<name>.md" in this dir.
PAGES = [
    "Home", "Getting-Started", "Recommendations", "Installation-and-Build",
    "Architecture", "Rascal-Agent", "Controller", "Command-Reference",
    "Web-UI", "Multi-Operator", "Deployment-Modes", "Staging-and-Crypto",
    "Living-off-Trusted-Sites", "Transport-and-Networking",
    "Discovery-and-Bootstrap", "Stealth-Modules", "BOFs", "Persistence",
    "Evasion-and-Kit-Generation", "Evasion-Architecture-Diagrams",
    "Kubernetes-Attack-Paths",
    "Web-Traffic-Analysis",
    "Detection-Engineering", "Persistence-OpSec-Measurement", "Feature-Tour", "OpSec-and-Honesty-Contract",
    "Verification-Status", "Playbooks",
]
KNOWN = set(PAGES)

MERMAID_RE = re.compile(r'<pre class="mermaid"><code>(.*?)</code></pre>', re.S)
IMG_RE = re.compile(r'<img src="([^"]+)"')
HREF_RE = re.compile(r'href="([^"]*)"')


def rewrite_href(href, current):
    """Collapse intra-wiki links to single-page anchors (#PageName).

    Wiki page links (`Page.md`, `Page.md#frag`) become `#Page`; a same-page
    `.md#frag` or a bare `#frag` becomes `#<current page>`. Links that leave the
    wiki directory (e.g. ../../README.md, ../../examples/*.yaml) and absolute
    URLs are left untouched — they resolve correctly when the HTML is opened
    from docs/wiki/. This mirrors the anchor scheme of the hand-built HTML.
    """
    if href.startswith("#"):
        return f"#{current}"
    path, _, _frag = href.partition("#")
    if path.endswith(".md"):
        base = os.path.basename(path)[:-3]
        if base == "":            # ".md#frag" -> same page
            return f"#{current}"
        if base in KNOWN and "/" not in path:  # sibling wiki page
            return f"#{base}"
    return href


def inline_image(src):
    """Inline a local image as a data URI.

    The offline wiki is deliberately ONE self-contained file — it is meant to be copied to a
    machine with no network and opened from disk. A relative <img src> would be a broken
    image there, and a broken image in a page whose whole purpose is evidence is worse than
    no image: it reads as something that was removed. Remote and already-inlined sources are
    left alone.
    """
    if src.startswith(("http://", "https://", "data:")):
        return src
    path = os.path.join(HERE, src)
    if not os.path.exists(path):
        print(f"  !! missing image: {src}", file=sys.stderr)
        return src
    mime = mimetypes.guess_type(path)[0] or "application/octet-stream"
    with open(path, "rb") as fh:
        return f"data:{mime};base64," + base64.b64encode(fh.read()).decode("ascii")


def render_page(name):
    md = os.path.join(HERE, name + ".md")
    body = subprocess.run(
        ["pandoc", "-f", "gfm", "-t", "html5", "--no-highlight", "--wrap=none", md],
        check=True, capture_output=True, text=True,
    ).stdout
    # Mermaid fences: strip pandoc's <code> wrapper to match the .mermaid selector.
    body = MERMAID_RE.sub(lambda m: '<pre class="mermaid">' + m.group(1) + "</pre>", body)
    # Collapse intra-wiki links to single-page anchors.
    body = HREF_RE.sub(lambda m: 'href="' + rewrite_href(m.group(1), name) + '"', body)
    # Inline local images so the single-file build stays self-contained.
    body = IMG_RE.sub(lambda m: '<img loading="lazy" src="' + inline_image(m.group(1)) + '"', body)
    return f'<section id="{name}">\n{body.strip()}\n</section>'


def main():
    check = "--check" in sys.argv
    top = open(os.path.join(HERE, "_tmpl_top.html"), encoding="utf-8").read()
    bottom = open(os.path.join(HERE, "_tmpl_bottom.html"), encoding="utf-8").read()
    sections = []
    for name in PAGES:
        if not os.path.exists(os.path.join(HERE, name + ".md")):
            sys.exit(f"missing page source: {name}.md")
        sections.append(render_page(name))
    html = top + "\n".join(sections) + "\n" + bottom
    print(f"rendered {len(sections)} sections")
    if check:
        return
    out = os.path.join(HERE, "raccoons-den-wiki.html")
    open(out, "w", encoding="utf-8").write(html)
    print(f"wrote {out} ({len(html)} bytes)")


if __name__ == "__main__":
    main()
