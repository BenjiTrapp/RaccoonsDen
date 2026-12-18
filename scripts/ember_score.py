#!/usr/bin/env python3
"""Score binaries with a published EMBER2024 model, before and after a mutation.

WHY A THIRD TOOL. ``pkg/mutate``'s ml-hygiene goal changes the header features a
static classifier reads. ``pkg/conform`` measures distance from the population of
ordinary binaries and consults no model. ``cmd/aiscore`` asks a commercial engine,
which gives a product statement — but that engine cannot ship here and cannot be
named, so nobody can reproduce its numbers from this repository.

This one can be reproduced by anyone. EMBER2024 (``thrember``) is Apache-2.0, its
feature extractor is published, and its LightGBM models are downloadable:

    https://github.com/FutureComputing4AI/EMBER2024

So the measurement is checkable rather than merely asserted — and it has an ELF
model, which means the ELF half of the mutation can be scored at all. Neither of
the other two tools could do that: ``conform`` has no model and the commercial
engine takes PE input.

WHAT IT IS AND IS NOT. It is one published research model's opinion, trained on a
2024 corpus. It is not a product: no vendor ships this model, no agent acts on its
output, and a score is not a detection. It is also not the same question
``conform`` asks — a model can dislike a file every system binary agrees with.

PE ONLY, AND THAT IS ENFORCED. The release ships an ``EMBER2024_ELF.model``, but
``thrember`` has no ELF feature extractor: ``predict_sample`` is documented
"Predict a PE file" and hardwires ``PEFeatureExtractor``. Feeding it an ELF
produces a vector whose every PE-structural group is empty — measured, not
assumed: an ELF mutation that removes the entire section-header table moved
**0** of the 1,872 structural features and only shifted byte histograms. The
resulting number looks like a score and means nothing, so non-PE input is refused
here rather than scored. (This file's first version did not refuse it, and the
author walked straight into it.)

    ember_score.py --model <path/EMBER2024_Win64.model> file [file ...]
    ember_score.py --model <path> --json file [file ...]
    ember_score.py --model <path> --vs baseline.exe mutated.exe

``--vs`` is what turns a score difference into an attributable one: it reports how
many features moved in each group, so "the score rose" becomes "exactly one of 74
hashed header features moved". Without it a score change cannot be told apart
from byte-histogram noise.

Higher means more malware-like; EMBER models output a probability in [0, 1].
"""

import argparse
import hashlib
import json
import os
import sys


def container(raw):
    """Name the container, so a PE-only extractor is not handed something else."""
    if raw[:2] == b"MZ":
        return "pe"
    if raw[:4] == b"\x7fELF":
        return "elf"
    if raw[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        return "macho"
    if raw[:4] == b"%PDF":
        return "pdf"
    return "unknown"


def load(model_path):
    """Load a LightGBM booster, reporting the two ways this usually fails."""
    try:
        import lightgbm as lgb
    except ImportError:
        sys.exit(
            "ember_score: lightgbm is not installed. These models are LightGBM "
            "boosters; install thrember (which pulls it in) or lightgbm itself."
        )
    if not os.path.exists(model_path):
        sys.exit(
            f"ember_score: no model at {model_path}. Models are downloaded, not "
            "bundled: thrember.download_models(), or fetch them from the "
            "EMBER2024 release."
        )
    return lgb.Booster(model_file=model_path)


def main():
    ap = argparse.ArgumentParser(
        description="Score binaries with a published EMBER2024 model."
    )
    ap.add_argument(
        "--model",
        required=True,
        help="path to an EMBER2024 .model file (per filetype: PE, Win64, ELF, ...)",
    )
    ap.add_argument("--json", action="store_true", help="emit JSON instead of a table")
    ap.add_argument(
        "--vs",
        metavar="BASELINE",
        help="also report which feature GROUPS moved relative to this file",
    )
    ap.add_argument(
        "--allow-non-pe",
        action="store_true",
        help="score non-PE input anyway. The extractor is PE-only, so the number "
        "will be driven by byte statistics alone; see the module docstring.",
    )
    ap.add_argument("files", nargs="+")
    args = ap.parse_args()

    booster = load(args.model)
    try:
        import numpy as np
        import thrember
        from thrember.features import PEFeatureExtractor
    except ImportError:
        sys.exit(
            "ember_score: thrember is not installed. The feature extractor is the "
            "half that matters — scoring with a different extractor than the model "
            "was trained on produces a number that means nothing."
        )

    extractor = PEFeatureExtractor()

    def vector(raw):
        return np.array(extractor.feature_vector(raw), dtype=np.float32)

    base_vec = None
    if args.vs:
        with open(args.vs, "rb") as fh:
            base_vec = vector(fh.read())

    rows = []
    for path in args.files:
        row = {"file": path}
        try:
            with open(path, "rb") as fh:
                raw = fh.read()
        except OSError as exc:
            row["error"] = str(exc)
            rows.append(row)
            continue
        row["bytes"] = len(raw)
        row["sha256"] = hashlib.sha256(raw).hexdigest()
        row["container"] = container(raw)
        if row["container"] != "pe" and not args.allow_non_pe:
            # Refused, not scored. The extractor cannot read this container's
            # structure, so the number would be byte statistics wearing the
            # costume of a classifier score.
            row["error"] = (
                f"{row['container']} refused: the extractor is PE-only, so every "
                "structural feature would be empty. --allow-non-pe to override."
            )
            rows.append(row)
            continue
        try:
            # predict_sample runs the published extractor, so the vector matches
            # what the model was trained on. Re-implementing the extraction is how
            # a reproducible number stops being reproducible.
            row["score"] = float(thrember.predict_sample(booster, raw))
            if base_vec is not None:
                vec = vector(raw)
                moved = vec != base_vec
                row["movedTotal"] = int(moved.sum())
                groups, off = {}, 0
                for feat in extractor.features:
                    groups[feat.name] = int(moved[off:off + feat.dim].sum())
                    off += feat.dim
                row["movedByGroup"] = groups
        except Exception as exc:  # the extractor raises on malformed input
            # Reported, never defaulted to 0.0: a file the extractor refused is
            # not a benign file, and a score of zero would say it was.
            row["error"] = f"{type(exc).__name__}: {exc}"
        rows.append(row)

    out = {
        "model": args.model,
        "modelSha256": hashlib.sha256(open(args.model, "rb").read()).hexdigest(),
        "numFeatures": booster.num_feature(),
        "numTrees": booster.num_trees(),
        "results": rows,
        "note": (
            "One published research model, trained on a 2024 corpus. Not a product: "
            "no vendor ships this model and no agent acts on its output. A score is "
            "not a detection."
        ),
    }

    if args.json:
        json.dump(out, sys.stdout, indent=2)
        sys.stdout.write("\n")
        return

    print(f"model:  {os.path.basename(args.model)}")
    print(f"        sha256={out['modelSha256'][:16]} "
          f"features={out['numFeatures']} trees={out['numTrees']}")
    print()
    print(f"  {'file':<34} {'bytes':>10} {'score':>9}  sha256")
    for r in rows:
        name = r["file"]
        if len(name) > 34:
            name = "\u2026" + name[-33:]
        if "error" in r:
            print(f"  {name:<34} {r.get('bytes', 0):>10} {'-':>9}  ERROR {r['error']}")
            continue
        print(f"  {name:<34} {r['bytes']:>10} {r['score']:>9.6f}  {r['sha256'][:16]}")
        if "movedByGroup" in r:
            moved = {k: v for k, v in r["movedByGroup"].items() if v}
            print(f"  {'':<34} {r['movedTotal']:>10} features moved vs "
                  f"{os.path.basename(args.vs)}: "
                  + (", ".join(f"{k}={v}" for k, v in moved.items()) or "none"))
    print()
    print(out["note"])


if __name__ == "__main__":
    main()
