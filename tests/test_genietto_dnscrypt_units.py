#!/usr/bin/env python3
"""Read-only unit-name and socket activation regression; all commands mocked."""
import pathlib
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / 'extensions'))
import compat6_readiness as readiness


class DNSCryptUnits(unittest.TestCase):
    def test_batch(self):
        units = ['dnscrypt-proxy', 'dnscrypt-proxy.socket', 'unbound']
        with patch.object(readiness, 'cmd', return_value=(3, 'inactive\nactive\nunknown\n')) as cmd:
            self.assertEqual(readiness.services_status(units), dict(zip(units, [False, True, None])))
        cmd.assert_called_once_with(['/usr/bin/systemctl', 'is-active', 'dnscrypt-proxy.service', 'dnscrypt-proxy.socket', 'unbound.service'], 2.0)

    def test_fallback(self):
        units = ['dnscrypt-proxy', 'dnscrypt-proxy.socket']
        with patch.object(readiness, 'cmd', side_effect=[(1, ''), (3, 'inactive'), (0, 'active')]) as cmd:
            self.assertEqual(readiness.services_status(units), dict(zip(units, [False, True])))
        self.assertEqual([x.args[0][-1] for x in cmd.call_args_list], ['dnscrypt-proxy.socket', 'dnscrypt-proxy.service', 'dnscrypt-proxy.socket'])

    def test_inventory(self):
        names = [name for name, _ in readiness.SERVICES]
        self.assertIn('dnscrypt-proxy', names)
        self.assertIn('dnscrypt-proxy.socket', names)
        self.assertEqual(len(names), len(set(names)))


if __name__ == '__main__':
    unittest.main()
