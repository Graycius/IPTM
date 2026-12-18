#!/usr/bin/env python3
"""Focused regression for advisory revision identity; no gateway access."""
import json
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from genietto.domain_plans import domain_snapshot, revalidate
from genietto.iptm_runtime_adapters import ComparisonSession, iptm_comparison

KEY = bytes(range(32))
PACKET = dict(chain='INPUT', src='192.0.2.2', dst='192.0.2.1',
              proto='tcp', port=443, sport=40000, **{'in': 'bond0', 'out': ''})


class SampleRuntime:
    """Deterministic simulator stand-in to isolate comparison bookkeeping."""
    def __init__(self):
        self.calls = 0

    def simulation_packet(self, packet):
        if packet.get('proto') not in ('tcp', 'udp'):
            raise ValueError('unsupported protocol')
        return {k: v for k, v in packet.items() if k != 'confirm'}

    def prepare_simulation(self, rules):
        def simulate(packet, evidence, local_ips, nonether):
            self.calls += 1
            return {'pre': {'verdict': 'unchanged'},
                    'filter': {'verdict': 'drop' if rules == 'candidate' else 'accept'},
                    'post': {'verdict': 'not-applicable'},
                    'translated_dst': packet['dst'], 'translated_port': packet['port']}
        return simulate


class RevisionTests(unittest.TestCase):
    def setUp(self):
        self.runtime = SampleRuntime()
        self.params = dict(key=KEY, gateway_id='test', local_ips=('192.0.2.1',),
                           nonether=(), evidence={'TEST|192.0.2.2': True},
                           scenarios=(('web', 'accept', PACKET),))

    def compare(self, **changes):
        args = dict(self.params, **changes)
        return iptm_comparison(self.runtime, 'baseline', 'candidate', **args)

    def test_context_changes_invalidate_revision(self):
        base = self.compare()
        variants = [dict(evidence={}), dict(evidence={'TEST|192.0.2.2': False}),
                    dict(evidence={'TEST|192.0.2.2': None}),
                    dict(local_ips=('192.0.2.9',)), dict(nonether=('wg0',)),
                    dict(scenarios=(('other', 'accept', PACKET),)),
                    dict(scenarios=(('web', 'drop', PACKET),)),
                    dict(scenarios=(('web', 'accept', dict(PACKET, port=80)),)),
                    dict(scenarios=())]
        for variant in variants:
            with self.subTest(variant=variant):
                fresh = self.compare(**variant)
                self.assertEqual(base['scope'], fresh['scope'])
                self.assertNotEqual(base['revision'], fresh['revision'])
                self.assertEqual(fresh['revision'], fresh['plan']['revision'])
                snap = domain_snapshot('iptm', base['scope'], base['revision'], {})
                self.assertEqual(revalidate(snap, 'iptm', fresh['scope'],
                                            fresh['revision'])['reason'], 'stale_or_wrong_scope')

    def test_identical_context_is_stable(self):
        evidence = {'TEST|192.0.2.2': True, 'OTHER|192.0.2.1': False}
        one = self.compare(evidence=evidence)
        two = self.compare(evidence=dict(reversed(list(evidence.items()))),
                           scenarios=(('web', 'accept', dict(reversed(list(PACKET.items())))),))
        self.assertEqual(one, two)
        self.assertFalse(one['plan']['ready'])
        self.assertFalse(one['plan']['preselected'])
        self.assertNotIn('192.0.2.', json.dumps(one))

    def test_cache_still_reuses_baseline(self):
        session = ComparisonSession()
        one = self.compare(session=session)
        self.assertEqual(self.runtime.calls, 2)
        two = self.compare(session=session)
        self.assertEqual(self.runtime.calls, 3)
        self.assertEqual(one, two)
        fresh = self.compare(session=session, evidence={})
        self.assertEqual(self.runtime.calls, 5)
        self.assertEqual(one['scenarios'], fresh['scenarios'])
        self.assertNotEqual(one['revision'], fresh['revision'])

    def test_invalid_syntax_remains_unknown(self):
        result = self.compare(scenarios=(('web', 'accept', dict(PACKET, proto='sctp')),))
        self.assertEqual(result['scenarios'][0]['state'], 'unknown')
        self.assertFalse(result['plan']['ready'])

    def test_malformed_context_rejected_before_simulation(self):
        variants = [dict(evidence={'bad': [True]}), dict(evidence={1: True}),
                    dict(evidence={'x'*81: True}),
                    dict(scenarios=(('web', [], PACKET),)),
                    dict(scenarios=(('web', 'accept', dict(PACKET, port=[443])),)),
                    dict(scenarios=(('web', 'accept', PACKET), ('web', 'drop', PACKET)))]
        for variant in variants:
            with self.subTest(variant=variant):
                self.runtime.calls = 0
                with self.assertRaises(ValueError):
                    self.compare(**variant)
                self.assertEqual(self.runtime.calls, 0)


if __name__ == '__main__':
    unittest.main()
