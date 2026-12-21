"""Check the repository's detection rules without scanning any host files."""
from pathlib import Path

import yaml
import yara

ROOT = Path(__file__).resolve().parents[1] / "detection"


def check_sigma(path):
    documents = list(yaml.safe_load_all(path.read_text(encoding="utf-8")))
    if not documents:
        raise ValueError("empty file")
    for number, rule in enumerate(documents, 1):
        if not isinstance(rule, dict) or not rule.get("title"):
            raise ValueError(f"document {number} lacks a title")
        if not any(isinstance(rule.get(key), dict) for key in ("detection", "correlation")):
            raise ValueError(f"document {number} lacks a detection or correlation mapping")


def check_files(directory, extensions, check):
    files = sorted(p for p in (ROOT / directory).rglob("*") if p.suffix in extensions)
    passed = 0
    for path in files:
        try:
            check(path)
        except (OSError, ValueError, yaml.YAMLError, yara.Error) as error:
            print(f"FAIL {path.relative_to(ROOT)}: {error}")
        else:
            passed += 1
    print(f"{directory}: {passed}/{len(files)} files passed")
    return bool(files) and passed == len(files)


if __name__ == "__main__":
    sigma = check_files("sigma", {".yml", ".yaml"}, check_sigma)
    compiled = check_files("yara", {".yar", ".yara"}, lambda p: yara.compile(filepath=str(p)))
    raise SystemExit(0 if sigma and compiled else 1)
