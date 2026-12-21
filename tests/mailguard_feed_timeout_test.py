#!/usr/bin/env python3
"""Feed/update deadline: the feed path must fail closed instead of hanging."""
import importlib.util
import os
import sys
import time
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / 'mailguard/4.4.18/full_update.py'


def load_module():
    # fcntl/pwd/grp are POSIX-only; stub them so the pure helpers can be
    # exercised on Windows checkouts too. CI Linux uses the real modules.
    for name in ('fcntl', 'pwd', 'grp'):
        try:
            __import__(name)
        except ImportError:
            mod = types.ModuleType(name)

            def __getattr__(attr):
                return 0

            mod.__getattr__ = __getattr__
            sys.modules[name] = mod
    spec = importlib.util.spec_from_file_location('mailguard_feed_timeout', MODULE)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class FeedTimeoutTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_module()

    def test_default_is_bounded(self):
        self.assertEqual(self.mod.FEED_UPDATE_TIMEOUT, 900)

    def test_remaining_no_deadline(self):
        self.assertIsNone(self.mod._remaining(None))

    def test_remaining_counts_down(self):
        deadline = time.monotonic() + 5
        value = self.mod._remaining(deadline)
        self.assertGreaterEqual(value, 1)
        self.assertLessEqual(value, 5)

    def test_no_deadline_never_raises(self):
        self.assertIsNone(self.mod._check_feed_deadline(None, 'test'))

    def test_past_feed_deadline_raises(self):
        with self.assertRaises(TimeoutError) as ctx:
            self.mod._check_feed_deadline(time.monotonic() - 1, 'test')
        self.assertIn('feed', str(ctx.exception).lower())


if __name__ == '__main__':
    unittest.main(verbosity=2)