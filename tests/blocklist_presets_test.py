#!/usr/bin/env python3
"""Blocklist presets: recommended ids exist and feed URLs are usable."""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "modules" / "08_alias_ipsets.php").read_text(encoding="utf-8")


def php_list(name):
    match = re.search(r"const " + name + r" = \[(.*?)\];", SOURCE, re.S)
    if not match:
        raise AssertionError(name + " not found")
    return match.group(1)


PRESET_ROWS = re.findall(
    r"'([a-z0-9_]+)' => \['([^']*)', '([^']+)'\]", php_list("BL_PRESETS")
)
PRESETS = {key: (label, url) for key, label, url in PRESET_ROWS}
RECOMMENDED = re.findall(r"'([a-z0-9_]+)'", php_list("BL_RECOMMENDED"))


class BlocklistPresetsTest(unittest.TestCase):
    def test_presets_are_well_formed(self):
        self.assertGreaterEqual(len(PRESETS), 12)
        self.assertEqual(len(PRESET_ROWS), len(PRESETS), "duplicate preset id")
        for key, (label, url) in PRESETS.items():
            self.assertRegex(key, r"^[a-z0-9_]{1,16}$")
            self.assertTrue(label.strip(), key)
            self.assertTrue(url.startswith("https://"), key)
        urls = [url for _, url in PRESETS.values()]
        self.assertEqual(len(urls), len(set(urls)), "duplicate feed URL")

    def test_recommended_is_a_subset(self):
        self.assertTrue(RECOMMENDED)
        self.assertEqual(len(RECOMMENDED), len(set(RECOMMENDED)))
        self.assertLessEqual(set(RECOMMENDED), set(PRESETS))
        # EDROP is retired; Tor exits would block legitimate Tor users.
        self.assertNotIn("spamhaus_edrop", RECOMMENDED)
        self.assertNotIn("tor", RECOMMENDED)


if __name__ == "__main__":
    unittest.main()
