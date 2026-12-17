#!/usr/bin/env python3
"""Exercise the actual local report producer with controlled probes only."""
import pathlib
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / 'extensions'))
import compat6_readiness as readiness


class EvidenceTests(unittest.TestCase):
    def run_report(self, boots):
        statuses = dict.fromkeys([k for k, _ in readiness.SERVICES] + ['iptm-guard'], None)
        statuses.update({'pihole-FTL': True, 'unbound': False, 'crowdsec': True, 'suricata': True})
        resources = dict(available_kib=None,total_kib=None,swap_used_kib=None,cpu_psi=None,memory_psi=None,io_psi=None,warnings=[])
        def command(argv, seconds=1.5):
            if argv[0].endswith('iptables-save'):
                return 0, '-A INPUT -j crowdsec\n-A FORWARD -j NFQUEUE\n'
            if argv[0].endswith('cscli'):
                return 0, '[{"name":"fixture-secret-identifier"}]'
            return 0, ''
        with patch.object(readiness, 'services_status', return_value=statuses) as units, \
             patch.object(readiness, 'host_resource_report', return_value=resources), \
             patch.object(readiness.shutil, 'which', side_effect=lambda n:'/fixture/'+n), \
             patch.object(readiness, 'cmd', side_effect=command), \
             patch.object(readiness, 'ipv6_disabled', return_value=None), \
             patch.object(readiness, 'udp_dns', return_value=False) as dns, \
             patch.object(readiness, 'transactions', return_value=['fixture-journal']), \
             patch.object(readiness, 'boot_identity', side_effect=boots), \
             patch.object(readiness.time, 'time', side_effect=[1000, 1002]):
            result=readiness.report()
        units.assert_called_once()
        dns.assert_called_once_with(53)
        return result

    def test_typed_same_probe_evidence(self):
        r=self.run_report(['same','same']); e=r['evidence']
        self.assertEqual(e['schema'],1)
        self.assertEqual((e['boot_id'],e['started'],e['completed']),('same',1000,1002))
        self.assertEqual(e['dns_loopback'],{'pihole-FTL':False})
        self.assertIs(e['services']['unbound'],False)
        self.assertIsNone(e['services']['iptm-mailguard'])
        self.assertEqual((e['crowdsec_refs'],e['bouncer_count'],e['nfqueue'],e['pending_count']),(1,1,True,1))
        self.assertNotIn('fixture-secret-identifier',repr(e))
        self.assertNotIn('fixture-journal',repr(e))
        self.assertEqual(r['mode'],'READ_ONLY')

    def test_boot_changed(self):
        self.assertIsNone(self.run_report(['a','b'])['evidence']['boot_id'])


if __name__ == '__main__':
    unittest.main()
