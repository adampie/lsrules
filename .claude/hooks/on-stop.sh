#!/usr/bin/env bash
# Stop hook: sends Claude back while scripts/check.sh fails, up to three times.
# Cloud sessions only, because hooks on a Mac run outside the sandbox.
[ "${CLAUDE_CODE_REMOTE:-}" = "true" ] || exit 0

# Any exit code but 2 lets Claude stop, so a broken hook must not exit 1.
blocked() {
  echo "$1" >&2
  echo "Checks failed"
  exit 2
}

session=$(python3 -c 'import json, sys; print(json.load(sys.stdin)["session_id"])' 2>/dev/null)
session=${session//[^A-Za-z0-9_-]/}
tries="${TMPDIR:-/tmp}/lsrules-stop-${session:-unknown}"

cd "${CLAUDE_PROJECT_DIR:-.}" || blocked "Cannot open the project folder."

if output=$(bash scripts/check.sh 2>&1 </dev/null); then
  : >"$tries"
  exit 0
fi

# Claude Code's own limit resets on every tool call, so count here.
echo try >>"$tries"
if [ "$(wc -l <"$tries")" -gt 3 ]; then
  : >"$tries"
  echo '{"systemMessage": "scripts/check.sh still fails after three tries, so Claude was allowed to stop."}'
  exit 0
fi

blocked "scripts/check.sh failed:
$(tail -n 80 <<<"$output" | tail -c 8000)
If a check is wrong or something is out of reach, say so instead of working around it."
