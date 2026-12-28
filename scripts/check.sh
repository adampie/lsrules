#!/usr/bin/env bash
# Runs everything a pull request must pass. Every check runs, even after one fails.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1
export PYTHONDONTWRITEBYTECODE=1

requirements=scripts/requirements.txt
venv="${XDG_CACHE_HOME:-$HOME/.cache}/lsrules/$(cksum <"$requirements" | cut -d' ' -f1)"
failed=()

run() {
  local name=$1
  shift
  echo "== $name"
  "$@" || failed+=("$name")
}

install_linters() {
  [ -e "$venv/.complete" ] && return
  python3 -m venv --clear "$venv" &&
    "$venv/bin/pip" install --quiet --disable-pip-version-check -r "$requirements" &&
    touch "$venv/.complete"
}

run "tests" python3 -m unittest discover -s tests
run "rule files" python3 scripts/check.py
run "install linters" install_linters
run "ruff" "$venv/bin/ruff" check .
run "ruff format" "$venv/bin/ruff" format --check .
run "actionlint" "$venv/bin/actionlint"
run "zizmor" "$venv/bin/zizmor" --offline --quiet .github

if [ ${#failed[@]} -gt 0 ]; then
  echo
  echo "FAILED:"
  printf '  %s\n' "${failed[@]}"
  exit 1
fi
echo "All checks passed."
