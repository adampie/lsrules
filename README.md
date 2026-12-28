# lsrules

Rules and blocklists for [Little Snitch](https://www.obdev.at/products/littlesnitch/), a macOS
firewall. Little Snitch downloads them from the `main` branch and checks for updates.

[![Add to Little Snitch](docs/subscribe.svg)](https://adampie.github.io/lsrules/)

| File | Contents | URL |
| --- | --- | --- |
| [custom.lsrules](rules/custom.lsrules) | Shared rules, empty for now | `https://raw.githubusercontent.com/adampie/lsrules/main/rules/custom.lsrules` |
| [ioc.lsrules](rules/ioc.lsrules) | Attacker domains from public incident reports | `https://raw.githubusercontent.com/adampie/lsrules/main/rules/ioc.lsrules` |

## Subscribe

The button above opens a page with a link that fills in the address in Little Snitch. GitHub removes
such links from a README, so the page is needed.

To subscribe by hand, open the Rules window. In its sidebar, click the add button next to **Rule Groups**, choose a remote
rule group and enter the URL. For a blocklist, click the add button next to **Blocklists** and choose
**Enter Blocklist URL...**. Little Snitch may ask for an administrator password.

Leave **Disable new allow rules** on, so that each new allow rule waits for review.

## Change a rule

1. Edit a file in `rules/` or `blocklists/`. Little Snitch documents the
   [.lsrules format](https://help.obdev.at/littlesnitch7/admin-lsrules-file-format).
2. Run the checks from the [devenv](https://devenv.sh) shell:

   ```sh
   devenv shell check
   ```

   Entering the shell installs git hooks that run them on each commit. Without Nix, run
   `scripts/check.sh`, which downloads its linters on the first run.

3. Open a pull request. Merging it publishes the change to every subscribed Mac.

A blocklist holds one domain per line and no comments. Each entry also blocks its subdomains.

## Keep private

This repository is public, so its rules show which apps and servers someone uses. Keep internal
hosts, home network addresses, work apps and full Little Snitch backups out of it. The check refuses
private addresses, common private domains, home folder paths and email addresses, including in notes
and descriptions. It cannot recognise a private host on a public domain.
