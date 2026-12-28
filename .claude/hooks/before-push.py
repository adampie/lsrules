#!/usr/bin/env python3
"""PreToolUse hook: refuses git push while a check fails.

Pushing to this public repository publishes. Cloud sessions only, like on-stop.sh.
"""

import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
PUSH = re.compile(r"\bgit\b(?!\s+stash\b)[^|;&\n]*\spush\b")


def git(*args):
    return subprocess.run(
        ["git", *args], cwd=ROOT, check=True, capture_output=True, text=True
    ).stdout


def problems():
    result = subprocess.run(
        ["bash", "scripts/check.sh"],
        check=False,
        cwd=ROOT,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    if result.returncode:
        return f"scripts/check.sh failed:\n{result.stdout[-8000:]}"

    sys.dont_write_bytecode = True
    sys.path.insert(0, str(ROOT / "scripts"))
    import check

    # A later commit that removes a private host still publishes the earlier one.
    for commit in git("rev-list", "HEAD", "--not", "--remotes").split():
        names = git("ls-tree", "-rz", "--name-only", commit, "rules", "blocklists")
        for name in filter(None, names.split("\0")):
            text = git("show", f"{commit}:{name}")
            errors = check.check_content(Path(name).suffix, text)
            if errors:
                return (
                    f"unpushed commit {commit[:12]} has a bad {name}:\n"
                    + "\n".join(errors)
                    + "\nFold the fix into that commit, or the push publishes it."
                )
    return None


def main():
    if os.environ.get("CLAUDE_CODE_REMOTE") != "true":
        return 0
    # Only exit code 2 blocks a tool call, so an unexpected error must not exit 1.
    try:
        if not PUSH.search(json.load(sys.stdin)["tool_input"]["command"]):
            return 0
        reason = problems()
    except Exception as error:  # noqa: BLE001
        reason = f"the push check broke: {error!r}"
    if reason:
        print(f"Not pushed: {reason}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
