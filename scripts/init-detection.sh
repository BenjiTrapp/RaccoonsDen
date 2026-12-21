#!/usr/bin/env bash
# Bootstrap the detection rule checks in an isolated environment.
set -euo pipefail
cd "$(dirname "$0")/.."
envdir=detection/.venv
case "$(uname -s)" in
  Linux|Darwin) python="$envdir/bin/python" ;;
  MINGW*|MSYS*|CYGWIN*) python="$envdir/Scripts/python.exe" ;;
  *) echo "Unsupported platform: $(uname -s)" >&2; exit 1 ;;
esac

if [[ ! -x "$python" ]]; then
  if command -v uv >/dev/null; then
    uv venv --python 3.12 "$envdir"
  elif command -v python3 >/dev/null; then
    python3 -m venv "$envdir"
  elif command -v py >/dev/null; then
    py -3 -m venv "$envdir"
  else
    echo "Install uv or Python 3 with venv and run make init again." >&2
    exit 1
  fi
fi

missing=()
"$python" -c 'import yaml' 2>/dev/null || missing+=(PyYAML)
"$python" -c 'import yara; yara.compile(source="rule smoke { condition: true }")' 2>/dev/null || missing+=(yara-python)
if (( ${#missing[@]} )); then
  if command -v uv >/dev/null; then
    uv pip install --python "$python" "${missing[@]}"
  else
    "$python" -m pip install "${missing[@]}"
  fi
fi
"$python" - <<'PY'
import yaml, yara
assert yaml.safe_load('ok: true')['ok']
yara.compile(source='rule smoke { condition: true }')
print(f"Detection dependencies ready (PyYAML {yaml.__version__}, yara-python {yara.__version__})")
PY
