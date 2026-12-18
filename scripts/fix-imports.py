#!/usr/bin/env python3
"""
scripts/fix-imports.py — regroup Go import blocks into this repository's
convention: stdlib / external / internal, each group blank-line separated and
sorted.

WHY THIS EXISTS, and why it is not just `gofmt -w`.

64 files were not gofmt-clean. Measured, the cause splits in two:

  * ~1156 of 1602 changed lines are IMPORT ORDER. Those files put
    `internal/sync-mesh/...` before `golang.org/x/...` inside ONE group, and
    gofmt sorts a group alphabetically, where `golang.org` < `internal`.
  * the rest is const-block ALIGNMENT, which plain gofmt fixes.

Running `gofmt -w` alone would "fix" the first class by merging external and
internal into one sorted group. That is the convention of only 6 gofmt-clean
files in the tree, against 37 that give internal imports their OWN group. So
plain gofmt would have made the majority of the repo inconsistent with itself
while technically satisfying the formatter.

gofmt never reorders ACROSS a blank line, so the three-group form is stable:
once split, a file stays clean.

Scope: run it on the files `gofmt -l` reports, not on the tree. 6 gofmt-clean
files DO use the merged form, and rewriting a file that is already clean and
already consistent with the formatter would be a change with no reason behind
it.

Safety: refuses any file containing `import "C"` (cgo preambles carry meaning in
comment position) or a comment inside the import block (a comment's attachment
to a spec is a judgement this script does not make). Both were measured as
absent across the 64 files; the guards exist for the next person.
"""

import re
import sys
import pathlib
from typing import Dict, List, Optional

IMPORT_BLOCK = re.compile(r"^import \(\n(.*?)^\)\n", re.S | re.M)
INTERNAL_PREFIX = "internal/sync-mesh"


def classify(spec: str) -> int:
    """0 = stdlib, 1 = external, 2 = internal."""
    m = re.search(r'"([^"]+)"', spec)
    if not m:
        return 1
    path = m.group(1)
    if path.startswith(INTERNAL_PREFIX):
        return 2
    first = path.split("/")[0]
    return 1 if "." in first else 0


def sort_key(spec: str) -> str:
    m = re.search(r'"([^"]+)"', spec)
    return m.group(1) if m else spec


def regroup(body):
    # type: (str) -> Optional[str]
    lines = [l for l in body.split("\n") if l.strip() != ""]
    if not lines:
        return None
    if any(l.strip().startswith("//") for l in lines):
        return None  # comment attachment is a judgement, not a transform

    groups = {0: [], 1: [], 2: []}  # type: Dict[int, List[str]]
    for l in lines:
        groups[classify(l)].append(l.rstrip())

    out = []
    for g in (0, 1, 2):
        if not groups[g]:
            continue
        if out:
            out.append("")
        out.extend(sorted(groups[g], key=sort_key))
    return "\n".join(out) + "\n"


def process(path: pathlib.Path) -> bool:
    src = path.read_text()
    if 'import "C"' in src:
        return False

    changed = False

    def repl(m):
        nonlocal changed
        new_body = regroup(m.group(1))
        if new_body is None or new_body == m.group(1):
            return m.group(0)
        changed = True
        return "import (\n" + new_body + ")\n"

    new = IMPORT_BLOCK.sub(repl, src, count=1)
    if changed:
        path.write_text(new)
    return changed


def main(argv):
    if len(argv) < 2:
        print(f"usage: {argv[0]} <file.go> [file.go …]", file=sys.stderr)
        return 2
    n = 0
    for a in argv[1:]:
        p = pathlib.Path(a)
        if p.suffix != ".go":
            continue
        if process(p):
            n += 1
            print(f"regrouped {p}")
    print(f"{n} file(s) regrouped")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
