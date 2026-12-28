Run `scripts/check.sh` before you commit. CI runs the same script on every pull request. nixfmt runs
only in `devenv test`, so say in the pull request if you changed a `.nix` file without it.

Read "Keep private" in [README.md](README.md) before adding a rule. This repository is public, so
pushing any branch publishes it, and deleting the branch does not take it back.

Leave merging to Adam, because every subscribed Mac downloads what reaches `main`, and reverting does
not undo what a Mac already applied.

Add an allow rule only when Adam asks for it, and make it as narrow as the app permits, because it
opens other people's firewalls. Read a third-party rule before copying it, because the checks cannot
tell whether a rule is wise.

Add each new rule file to the table in the README and to `docs/index.html`. GitHub Pages publishes
that page, and no check notices a missing entry.

Ask Adam before discarding uncommitted work or changing `.claude/` or `scripts/check.sh`, because
those files decide what passes. Deny rules in `.claude/settings.json` cover the usual ways.
