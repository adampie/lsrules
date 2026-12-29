Run `scripts/check.sh` before you commit. It does not run nixfmt, so say in the pull request if you
changed a `.nix` file without running `devenv test`.

Read "Keep private" in [README.md](README.md) before adding a rule. Pushing any branch publishes it,
and deleting the branch does not take it back.

Leave merging to Adam, because every subscribed Mac downloads what reaches `main`, and reverting does
not undo what a Mac already applied.

Add an allow rule only when Adam asks for it, and make it as narrow as the app permits, because it
opens other people's firewalls. Read a third-party rule before copying it, because the checks cannot
tell whether a rule is wise.

Add each new rule file to the table in the README and to `docs/index.html`, where the encoded
subscribe link and the visible address must both point to that file on `main`. No check covers this.

Ask Adam before discarding uncommitted work or changing `.claude/` or `scripts/check.sh`, because
those files decide what passes.
