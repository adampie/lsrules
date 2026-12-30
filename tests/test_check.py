import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import check

GOOD = {"action": "allow", "process": "/usr/bin/curl", "remote-hosts": "example.com"}

DENY_ALL = {"action": "deny", "process": "any", "remote-hosts": None, "remote": "any"}


def group(**changes):
    rule = {
        key: value for key, value in {**GOOD, **changes}.items() if value is not None
    }
    return json.dumps({"name": "n", "description": "d", "rules": [rule]})


class RuleTests(unittest.TestCase):
    def test_accepts(self):
        cases = [
            {},
            {"ports": "20-30, 80, 443", "protocol": "tcp"},
            {"process": "identifier.MLZF7K7B5R/at.obdev.littlesnitch"},
            {"remote-hosts": ["example.com", "example.org"]},
            {"remote-hosts": None, "remote": "local-net", "process": "any"},
            {"remote-hosts": None, "remote-addresses": "1.1.1.1, 8.8.8.0/24"},
            {"remote-hosts": None, "remote-addresses": "8.8.8.0-8.8.8.9"},
            {**DENY_ALL, "ports": "23"},
            {**DENY_ALL, "direction": "incoming"},
            {"remote-hosts": None, "remote-addresses": "2606:4700::/32"},
            {"notes": "Resolver 1.1.1.1, added at 12:30:45. Local use, version 2.0"},
        ]
        for changes in cases:
            with self.subTest(changes):
                self.assertEqual(check.check_lsrules(group(**changes)), [])

    def test_refuses(self):
        cases = [
            {"action": "alow"},
            {"action": None},
            {"actoin": "deny"},
            {"process": None},
            {"process": "curl"},
            {"remote-hosts": None},
            {"remote": "any"},
            {"remote-hosts": "https://example.com"},
            {"remote-hosts": "nas.local"},
            {"remote-hosts": "host.tail0000.ts.net"},
            {"remote-hosts": None, "remote-addresses": "192.168.0.10"},
            {"remote-hosts": None, "remote-addresses": "100.64.0.1"},
            {"remote-hosts": None, "remote-addresses": "8.8.8.9-8.8.8.0"},
            {"remote-hosts": None, "remote": "any", "process": "any"},
            DENY_ALL,
            {"remote-hosts": None, "remote-addresses": "0.0.0.0/0"},
            {"remote-hosts": None, "remote-addresses": "::/0"},
            {"remote-hosts": None, "remote-addresses": "2000::/3"},
            {"remote-hosts": None, "remote-addresses": "192.0.0.0/8"},
            {"remote-hosts": None, "remote-addresses": "1.0.0.0-223.255.255.255"},
            {"notes": "My NAS is 192.168.1.5."},
            {"notes": "Uses 10.0.0.0/8"},
            {"notes": "Router at fd00::1"},
            {"notes": "Talks to nas.local"},
            {"remote-hosts": ["example.com", "example.com"]},
            {"ports": "70000"},
            {"ports": 443},
            {"disabled": "true"},
        ]
        for changes in cases:
            with self.subTest(changes):
                self.assertNotEqual(check.check_lsrules(group(**changes)), [])

    def test_refuses_broken_groups(self):
        for text in (
            "{",
            "[]",
            '{"name": "n", "description": "d"}',
            '{"a": 1, "a": 2}',
        ):
            with self.subTest(text):
                self.assertNotEqual(check.check_lsrules(text), [])

    def test_refuses_private_descriptions(self):
        text = json.dumps({"name": "n", "description": "For nas.local", "rules": []})
        self.assertNotEqual(check.check_lsrules(text), [])

    def test_private_text(self):
        for text in ("/Users/someone/bin/x", "someone@example.com"):
            with self.subTest(text):
                self.assertTrue(check.PRIVATE_TEXT.search(text))


def deny(domains, **changes):
    return {
        "action": "deny",
        "process": "any",
        "remote-domains": domains,
        **changes,
    }


def rules(*items, **changes):
    return json.dumps(
        {"name": "n", "description": "d", "rules": list(items), **changes}
    )


class OverlapTests(unittest.TestCase):
    def test_accepts(self):
        hosts = {"action": "deny", "process": "any", "remote-hosts": "example.com"}
        cases = [
            rules(deny("a.example.com"), deny("b.example.com")),
            rules(deny("example.com"), deny("notexample.com")),
            rules(deny("example.com"), deny("a.example.com", action="allow")),
            rules(deny("example.com", ports="23"), deny("a.example.com")),
            rules(deny("example.com", disabled=True), deny("a.example.com")),
            rules(hosts, deny("a.example.com")),
            rules(deny("bad.workers.dev"), deny("worse.workers.dev")),
            rules(deny("github.io", process="/usr/bin/curl")),
            rules(deny("github.io", action="allow", process="/usr/bin/curl")),
        ]
        for text in cases:
            with self.subTest(text):
                self.assertEqual(check.check_lsrules(text), [])

    def test_refuses(self):
        hosts = {"action": "deny", "process": "any", "remote-hosts": "a.example.com"}
        covered = "'a.example.com' is already covered by 'example.com' in"
        cases = [
            (
                rules(deny("example.com"), deny(["example.com", "example.org"])),
                "rule 2: 'example.com' is already in rule 1",
            ),
            (
                rules(deny("example.com"), deny("a.example.com")),
                f"rule 2: {covered} rule 1",
            ),
            (
                rules(deny("a.example.com"), deny("example.com")),
                f"rule 1: {covered} rule 2",
            ),
            (
                rules(deny(["a.example.com", "example.com"])),
                f"rule 1: {covered} rule 1",
            ),
            (
                rules(deny("example.com", via="any"), deny("a.example.com")),
                f"rule 2: {covered} rule 1",
            ),
            (rules(hosts, deny("example.com")), f"rule 1: {covered} rule 2"),
            (
                rules(
                    deny("a.example.com"), **{"denied-remote-domains": ["example.com"]}
                ),
                f"rule 1: {covered} denied-remote-domains",
            ),
            (
                rules(deny("workers.dev")),
                "rule 1: 'workers.dev' is a shared platform, so list the exact host",
            ),
        ]
        for text, error in cases:
            with self.subTest(text):
                self.assertEqual(check.check_lsrules(text), [error])

    def test_survives_malformed_rules(self):
        for text in (rules("x"), rules(deny([1, None])), rules(deny({"a": 1}))):
            with self.subTest(text):
                self.assertNotEqual(check.check_lsrules(text), [])


class BlocklistTests(unittest.TestCase):
    def test_accepts(self):
        self.assertEqual(check.check_blocklist("example.com\nads.example.org\n"), [])

    def test_refuses(self):
        for text in (
            "",
            "# comment",
            "example.com\nexample.com",
            "nas.local",
            "Example.com",
            "example.com\nads.example.com",
            "workers.dev",
        ):
            with self.subTest(text):
                self.assertNotEqual(check.check_blocklist(text), [])


if __name__ == "__main__":
    unittest.main()
