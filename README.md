# lsrules

Rules and blocklists for [Little Snitch](https://www.obdev.at/products/littlesnitch/), a macOS
firewall. Little Snitch downloads them from the `main` branch and checks for updates.

| File | Contents | URL |
| --- | --- | --- |
| [test.lsrules](rules/test.lsrules) | Stops `curl` reaching `example.com`, to prove the subscription works | `https://raw.githubusercontent.com/adampie/lsrules/main/rules/test.lsrules` |
| [custom.txt](blocklists/custom.txt) | Domains blocked for every app, starting with `example.org` as a test | `https://raw.githubusercontent.com/adampie/lsrules/main/blocklists/custom.txt` |

## Subscribe

Both steps start in the sidebar of the Rules window and may ask for an administrator password.

- **Rules:** click the add button next to **Rule Groups**, choose a remote rule group and enter the
  URL. Leave **Disable new allow rules** on, so that each new allow rule waits for review.
- **Blocklist:** click the add button next to **Blocklists**, choose **Enter Blocklist URL...** and
  enter the URL.

## Change a rule

1. Edit a file in `rules/` or `blocklists/`. Little Snitch documents the
   [.lsrules format](https://help.obdev.at/littlesnitch7/admin-lsrules-file-format).
2. Run the checks from the [devenv](https://devenv.sh) shell:

   ```sh
   devenv shell check
   ```

   Entering the shell installs git hooks that run them on each commit. Without Nix, run
   `python3 -m unittest discover -s tests` and `python3 scripts/check.py`.

3. Open a pull request. Merging it publishes the change to every subscribed Mac.

A blocklist holds one domain per line and no comments. Each entry also blocks its subdomains.

## Keep private

This repository is public, so its rules show which apps and servers someone uses. Keep internal
hosts, home network addresses, work apps and full Little Snitch backups out of it. The check refuses
private addresses, common private domains, home folder paths and email addresses. It cannot
recognise a private host on a public domain.
