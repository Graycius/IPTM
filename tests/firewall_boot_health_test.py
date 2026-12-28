"""Read-only, mocked cold boot and systemd migration regressions."""
from pathlib import Path
from unittest import TestCase, main
from unittest.mock import patch, Mock
from types import SimpleNamespace
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'extensions'))
import firewall_recovery as fr

FILTER = b"""*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
:IPTM-LAN-EGRESS - [0:0]
:IPTM-WGP-FW - [0:0]
-A INPUT -i bond0 -p udp --dport 53 -j ACCEPT
-A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
-A FORWARD -i wg0 -j IPTM-WGP-FW
-A FORWARD -i bond0 -j IPTM-LAN-EGRESS
-A IPTM-WGP-FW -s 198.51.100.2/32 -j RETURN
-A IPTM-LAN-EGRESS -o bond0 -j ACCEPT
COMMIT
"""
NAT = b"""*nat
:PREROUTING ACCEPT [0:0]
:INPUT ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
:POSTROUTING ACCEPT [0:0]
:IPTM-MASQ - [0:0]
-A PREROUTING -i bond0 -s 192.0.2.0/24 ! -d 192.0.2.165 -p udp --dport 53 -j DNAT --to-destination 192.0.2.165:53
-A PREROUTING -i wg0 -s 198.51.100.0/24 ! -d 192.0.2.165 -p udp --dport 53 -j DNAT --to-destination 192.0.2.165:53
-A POSTROUTING -s 192.0.2.0/24 -j IPTM-MASQ
-A POSTROUTING -s 198.51.100.2/32 -j IPTM-MASQ
-A IPTM-MASQ -s 192.0.2.0/24 -o bond0 -j MASQUERADE
-A IPTM-MASQ -s 198.51.100.2/32 -o bond0 -j MASQUERADE
COMMIT
"""
EMPTY_POLICY = b'-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n'
SAVED = FILTER+NAT

def reply(stdout=b'', code=0):
    return SimpleNamespace(returncode=code, stdout=stdout, stderr=b'')


class BootHealth(TestCase):
    def test_equal_and_extra_rules(self):
        self.assertEqual(fr.boot_health(SAVED, SAVED, '4'), [])
        extra = FILTER.replace(b'COMMIT', b'-A INPUT -j DROP\nCOMMIT')+NAT
        self.assertEqual(fr.boot_health(SAVED, extra, '4'), [])

    def test_missing_nat_with_large_filter(self):
        extra = FILTER.replace(b'COMMIT', b'-A INPUT -j DROP\n'*50+b'COMMIT')
        self.assertTrue(any('nat/' in x for x in fr.boot_health(SAVED, extra, '4')))

    def test_missing_forward_hook(self):
        live = SAVED.replace(b'-A FORWARD -i bond0 -j IPTM-LAN-EGRESS\n', b'')
        self.assertTrue(any('IPTM-LAN-EGRESS' in x for x in fr.boot_health(SAVED, live, '4')))

    def test_forward_policy_changed(self):
        live = SAVED.replace(b':FORWARD DROP', b':FORWARD ACCEPT')
        self.assertTrue(any('filter/FORWARD' in x for x in fr.boot_health(SAVED, live, '4')))

    def test_wrong_nat_peer_even_when_count_matches(self):
        live = SAVED.replace(b'-A IPTM-MASQ -s 198.51.100.2/32', b'-A IPTM-MASQ -s 198.51.100.3/32')
        self.assertTrue(any('MASQUERADE' in x for x in fr.boot_health(SAVED, live, '4')))

    def test_wrong_dns_binding_even_when_count_matches(self):
        live = SAVED.replace(b'--to-destination 192.0.2.165:53', b'--to-destination 192.0.2.166:53')
        self.assertTrue(any('DNAT' in x for x in fr.boot_health(SAVED, live, '4')))

    def test_normalization_and_empty_builtin_table(self):
        saved = b'*raw\n:PREROUTING ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n'+SAVED
        live = SAVED.replace(b'-d 192.0.2.165 ',b'-d 192.0.2.165/32 ').replace(
            b'-p udp --dport',b'-p udp -m udp --dport')
        self.assertEqual(fr.boot_health(saved, live, '4'), [])

    def test_comment_cannot_hide_actual_target(self):
        saved = FILTER.replace(b'-i wg0 -j',b'-i wg0 -m comment --comment "-j" -j')
        live = saved.replace(b'-j IPTM-WGP-FW',b'-j ACCEPT')
        self.assertTrue(any('IPTM-WGP-FW' in x for x in fr.boot_health(saved, live, '4')))

    def test_runtime_docker_blocks_repair(self):
        docker = FILTER.replace(b':IPTM-WGP-FW', b':DOCKER-FORWARD - [0:0]\n:IPTM-WGP-FW')
        with self.assertRaisesRegex(fr.RecoveryError, 'Docker runtime'):
            fr.boot_health(SAVED, docker, '4')
        self.assertEqual(fr.boot_health(SAVED, docker+NAT, '4'), [])

    def test_runtime_crowdsec_blocks_repair_only(self):
        live = FILTER.replace(b':IPTM-WGP-FW', b':CROWDSEC_CHAIN - [0:0]\n:IPTM-WGP-FW')
        with self.assertRaisesRegex(fr.RecoveryError, 'CrowdSec'):
            fr.boot_health(SAVED, live, '4')
        self.assertEqual(fr.boot_health(SAVED, live+NAT, '4'), [])

    def test_filter_scope_even_when_count_matches(self):
        for old,new in ((b'198.51.100.2/32', b'198.51.100.3/32'),
                        (b'-i wg0', b'-i wg1'), (b'-o bond0', b'-o eth0')):
            self.assertTrue(fr.boot_health(SAVED, FILTER.replace(old, new)+NAT, '4'))

    def test_existing_sets_exported_only_once(self):
        from contextlib import nullcontext
        records = {'bl_good': [['create','bl_good','hash:net','family','inet']]}
        with patch.object(fr, 'ipset_publication_lock', return_value=nullcontext(9)), \
                patch.object(fr, 'boot_reference_families', return_value={'bl_good': {'4'}}), \
                patch.object(fr, 'inventory', return_value={'bl_good'}), \
                patch.object(fr, 'read_regular', return_value=b''), \
                patch.object(fr, 'capture_records', return_value=records) as export:
            self.assertEqual(fr.boot_restore_sets(), 0)
            export.assert_called_once_with({'bl_good'}, 9)

    def test_incomplete_snapshot_rejected(self):
        with self.assertRaises(fr.RecoveryError):
            fr.boot_health(SAVED, FILTER+NAT.replace(b'COMMIT',b''), '4')

    def test_empty_save_with_verified_filter_probe(self):
        run = Mock(side_effect=[reply(), reply(EMPTY_POLICY)])
        with patch.object(fr, 'read_regular', return_value=SAVED):
            self.assertTrue(fr.inspect_boot_health('4',run=run))
        self.assertEqual(run.call_args_list[1].args[0], ['iptables','-w','5','-t','filter','-S'])

    def test_empty_save_without_verified_filter_probe(self):
        for response in (reply(code=1), reply(b''), reply(EMPTY_POLICY+b'-A INPUT -j DROP\n')):
            run = Mock(side_effect=[reply(), response])
            with patch.object(fr, 'read_regular', return_value=SAVED):
                with self.assertRaises(fr.RecoveryError):
                    fr.inspect_boot_health('4',run=run)

    def test_save_failed_not_treated_as_empty(self):
        run = Mock(return_value=reply(code=1))
        with patch.object(fr, 'read_regular', return_value=SAVED):
            with self.assertRaises(fr.RecoveryError):
                fr.inspect_boot_health('4',run=run)
        self.assertEqual(run.call_count, 1)

    def test_ipv6_same_structural_check(self):
        saved = FILTER.replace(b'198.51.100.2/32', b'fd00::2/128')
        run = Mock(side_effect=[reply(), reply(EMPTY_POLICY)])
        with patch.object(fr, 'read_regular', return_value=saved):
            self.assertTrue(fr.inspect_boot_health('6',run=run))
        self.assertEqual(run.call_args_list[0].args[0], ['ip6tables-save'])


class BootMigration(TestCase):
    def setUp(self):
        self.path = fr.BOOT_GUARD_UNIT
        self.props = ('LoadState=loaded\nFragmentPath='+str(self.path)+
                      '\nDropInPaths=\nNeedDaemonReload=no\nActiveState=inactive\nJob=0\n')
        self.run = Mock(side_effect=[reply(self.props), reply('')])

    def test_existing_guard_serializes_legacy_qos_even_if_handoff_deferred(self):
        previous = fr.BOOT_GUARD_CURRENT.replace(
            b" iptm-qos-policy-restore.service", b""
        )
        with (
            patch.object(fr, "read_regular", return_value=previous),
            patch.object(fr, "durable_replace") as replace,
        ):
            self.assertEqual(fr.reconcile_boot_guard(run=self.run)["state"], "updated")
        unit = replace.call_args.args[1].split(b"[Service]")[0]
        self.assertIn(b"After=netfilter-persistent.service ", unit)
        self.assertIn(b" iptm-qos-policy-restore.service\n", unit)
        self.assertNotIn(b"Wants=", unit)
        self.assertEqual(
            [x.args[0][1] for x in self.run.call_args_list], ["show", "daemon-reload"]
        )

    def test_migrate_existing_without_start_or_enable(self):
        with patch.object(fr,'read_regular', return_value=fr.BOOT_GUARD_LEGACY), \
             patch.object(fr,'durable_replace') as replace:
            self.assertEqual(fr.reconcile_boot_guard(run=self.run)['state'], 'updated')
        self.assertIn(b'Before=docker.service', replace.call_args.args[1])
        unit = replace.call_args.args[1]
        self.assertIn(b'Before=docker.service crowdsec-firewall-bouncer.service', unit)
        self.assertIn(b'systemd-run --no-block', unit)
        self.assertIn(b'After=iptm-guard.service network-online.target pihole-FTL.service', unit)
        self.assertIn(b'TimeoutStartSec=15min', replace.call_args.args[1])
        self.assertEqual([x.args[0][1] for x in self.run.call_args_list], ['show','daemon-reload'])

    def test_no_overwrite_custom_or_dropin(self):
        with patch.object(fr,'read_regular', return_value=b'custom'), patch.object(fr,'durable_replace') as replace:
            self.assertFalse(fr.reconcile_boot_guard(run=self.run)['ok'])
            self.run.assert_not_called()
            replace.assert_not_called()
        self.run = Mock(return_value=reply(self.props.replace('DropInPaths=','DropInPaths=/custom.conf')))
        with patch.object(fr,'read_regular', return_value=fr.BOOT_GUARD_LEGACY), patch.object(fr,'durable_replace') as replace:
            self.assertFalse(fr.reconcile_boot_guard(run=self.run)['ok'])
            replace.assert_not_called()

    def test_no_install_on_upgrade_if_absent(self):
        with patch.object(fr,'read_regular', side_effect=FileNotFoundError), patch.object(fr,'durable_replace') as replace:
            self.assertEqual(fr.reconcile_boot_guard(run=self.run)['state'], 'absent')
            replace.assert_not_called()
            self.run.assert_not_called()

    def test_daemon_reload_failure_restores_old_unit(self):
        self.run = Mock(side_effect=[reply(self.props),reply('',1),reply('')])
        with patch.object(fr,'read_regular',side_effect=[fr.BOOT_GUARD_LEGACY,fr.BOOT_GUARD_LEGACY,fr.BOOT_GUARD_CURRENT]), \
             patch.object(fr,'durable_replace') as replace:
            with self.assertRaises(fr.RecoveryError):
                fr.reconcile_boot_guard(run=self.run)
        self.assertEqual(replace.call_args_list[-1].args[1],fr.BOOT_GUARD_LEGACY)


if __name__ == '__main__':
    main()
