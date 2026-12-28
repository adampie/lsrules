# Review instructions

The worst bug here publishes a private host, or ships a rule that opens or cuts off the network on
every subscribed Mac. Either is always Important, and so is a change that lets `scripts/check.py`
accept such a rule.

- Give a file and a line as evidence for every finding.
- When a rule changes, say what it allows or blocks and whether it could be narrower.
- When `docs/index.html` changes, check that the encoded subscribe link and the visible address both
  point to the same file on `main`.
- Skip `devenv.lock` and anything `scripts/check.sh` already checks.
- Style and naming are nits. Report five at most.
