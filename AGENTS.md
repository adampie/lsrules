Run `devenv test` before committing: it runs every hook and check. Without Nix, run
`python3 -m unittest discover -s tests` and `python3 scripts/check.py`, which is what CI runs.

This repository is public, and Little Snitch applies whatever reaches `main`. Read "Keep private" in
[README.md](README.md) before adding a rule. Leave merging to Adam.

Add an allow rule only when Adam asks for it, and make it as narrow as the app permits. Copy a
third-party rule only after reading it. Add each new file to the table in the README and to
`docs/index.html`, which GitHub Pages publishes.
