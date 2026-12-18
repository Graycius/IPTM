"""Regression for a retired feed left in the on-disk IPSet registry."""
from contextlib import nullcontext
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'extensions'))
import firewall_recovery as fr

OLD = 'bl_spamhaus_edrop'
GOOD = 'bl_good'
AGG = 'iptm_bl_4_src'
RULES = b"""*filter
:INPUT ACCEPT [0:0]
:FORWARD ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
-A INPUT -m set --match-set bl_spamhaus_edrop src -j DROP
COMMIT
"""


class Persistence(unittest.TestCase):
    def setUp(self):
        self.live = {GOOD: b'create bl_good hash:net family inet\nadd bl_good 192.0.2.0/24\n'}
        self.refs = {}
        self.registry = {GOOD, OLD}
        self.published = []
        self.inventory_error = False

    def capture(self, cmd, **kwargs):
        if cmd == ['ipset', 'list', '-name']:
            return SimpleNamespace(returncode=int(self.inventory_error), stdout='\n'.join(self.live))
        self.assertEqual(cmd[:2], ['ipset', 'save'])
        raw = self.live.get(cmd[2])
        return SimpleNamespace(returncode=int(raw is None), stdout=raw or b'')

    def persist(self, **kw):
        with patch.object(fr, 'ipset_publication_lock', return_value=nullcontext(9)), \
             patch.object(fr, 'capture', self.capture), \
             patch.object(fr, 'registry_names', return_value=self.registry.copy()), \
             patch.object(fr, 'boot_reference_families', return_value=self.refs.copy()), \
             patch.object(fr, 'durable_replace', lambda path, data, mode: self.published.append(data)):
            return fr.persist_boot_sets(**kw)

    def test_only_absent_registry_entry_skipped(self):
        self.assertEqual(self.persist(), 1)
        self.assertEqual(self.published, [self.live[GOOD]])

    def test_empty_preserves_previous(self):
        self.live.clear()
        self.assertEqual(self.persist(), 0)
        self.assertFalse(self.published)

    def test_live_legacy_preserved(self):
        self.live[OLD] = b'create bl_spamhaus_edrop hash:net family inet\n'
        self.assertEqual(self.persist(), 2)
        self.assertIn(self.live[OLD], self.published[0])

    def test_policy_requires_missing_set(self):
        for family in ('4', '6'):
            self.refs = {OLD: {family}}
            with self.assertRaisesRegex(fr.RecoveryError, OLD):
                self.persist()
        self.assertFalse(self.published)

    def test_trial_requires_missing_set(self):
        with self.assertRaisesRegex(fr.RecoveryError, OLD):
            self.persist(candidate=(RULES, '4'))
        self.assertFalse(self.published)

    def test_aggregate_requires_member(self):
        self.refs = {AGG: {'4'}}
        self.live[AGG] = b'create iptm_bl_4_src list:set size 8\nadd iptm_bl_4_src bl_spamhaus_edrop\n'
        with self.assertRaisesRegex(fr.RecoveryError, OLD):
            self.persist()
        self.assertFalse(self.published)

    def test_unreliable_inventory_or_capture(self):
        self.inventory_error = True
        with self.assertRaises(fr.RecoveryError):
            self.persist()
        self.inventory_error = False
        for raw in (None, b'', b'create bl_good hash:net\nadd bl_good bad-data\n'):
            self.live[GOOD] = raw
            with self.assertRaises(fr.RecoveryError):
                self.persist()
        self.assertFalse(self.published)

    def test_pending_trial(self):
        with self.assertRaises(fr.RecoveryError):
            self.persist(pending=__file__)
        self.assertFalse(self.published)


if __name__ == '__main__':
    unittest.main()
