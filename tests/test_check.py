import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import check

GOOD = {"action": "allow", "process": "/usr/bin/curl", "remote-hosts": "example.com"}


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
            {"process": "any", "remote-hosts": None, "remote": "any", "action": "deny"},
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

    def test_private_text(self):
        for text in ("/Users/someone/bin/x", "someone@example.com"):
            with self.subTest(text):
                self.assertTrue(check.PRIVATE_TEXT.search(text))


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
        ):
            with self.subTest(text):
                self.assertNotEqual(check.check_blocklist(text), [])


if __name__ == "__main__":
    unittest.main()
