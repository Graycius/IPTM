"""Offline resolver fixtures. No host configuration or network is changed."""
from contextlib import nullcontext
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'extensions'))
import command_transport as transport
import dns_policy as dns
import firewall_recovery as fr


def answer(name='example.com', addr='192.0.2.10', ede=''):
    return f""";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 5
;; flags: qr rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version: 0, flags:; udp: 1232
{ede}
;; QUESTION SECTION:
;{name}. IN A

;; ANSWER SECTION:
{name}. 30 IN A {addr}
"""


def reply(out='', err='', code=0):
    return SimpleNamespace(stdout=out, stderr=err, returncode=code)


class Resolver(unittest.TestCase):
    def test_checkconf_warning_even_on_success(self):
        for result in (reply(err='error: duplicate forward zone . ignored.'),
                       reply('duplicate forward zone . ignored.\nno errors')):
            with patch.object(dns, 'capture', return_value=result):
                self.assertEqual(dns.check_unbound(), 'duplicate-root')
        with patch.object(dns, 'capture', return_value=reply(code=1)):
            self.assertEqual(dns.check_unbound(), 'error')

    def test_gravity_fallback_keeps_resolver_and_transport(self):
        block = answer(ede='; EDE: 15 (Blocked): (gravity)')
        self.assertFalse(dns.validate_dns_response(block, 'example.com'))
        with patch.object(dns, 'capture', side_effect=[reply(block), reply(answer('wikipedia.org'))]) as run:
            self.assertEqual(dns.dns_probe(53, 'udp'), 'ok-after-block')
            for call in run.call_args_list:
                argv = call.args[0]
                self.assertIn('@127.0.0.1', argv)
                self.assertIn('+notcp', argv)
                self.assertIn('+ignore', argv)
                self.assertIn('53', argv)

    def test_sinkhole_is_neither_success_nor_outage(self):
        for addr in ('0.0.0.0', '127.0.0.1'):
            data = answer(addr=addr)
            self.assertFalse(dns.validate_dns_response(data, 'example.com'))
            with patch.object(dns, 'capture', return_value=reply(data)) as run:
                self.assertEqual(dns.dns_probe(53, 'tcp'), 'blocked')
                self.assertEqual(run.call_count, 2)

    def test_separate_transports(self):
        with patch.object(dns, 'capture', side_effect=[reply(answer()), subprocess.TimeoutExpired('dig', 4)]) as run:
            self.assertEqual(dns.dns_pair(5335), {'udp': 'ok', 'tcp': 'timeout'})
            self.assertIn('+tcp', run.call_args.args[0])

    def test_invalid_is_not_retried(self):
        for value in ('', answer('wrong.example'), answer().replace('NOERROR', 'SERVFAIL')):
            with patch.object(dns, 'capture', return_value=reply(value)) as run:
                self.assertEqual(dns.dns_probe(5053, 'tcp'), 'invalid')
                self.assertEqual(run.call_count, 1)

    def test_dnat_target_must_be_local(self):
        rules = b'-A PREROUTING -i eth0 -p udp --dport 53 -j DNAT --to-destination 192.0.2.9:53\n'
        with patch.object(dns, 'read_config', return_value=rules), patch.object(dns, 'command') as cmd:
            cmd.return_value = '[]'
            self.assertEqual(dns.local_redirects(), [None])
            cmd.return_value = '[{"addr_info":[{"local":"192.0.2.9"}]}]'
            self.assertEqual(dns.local_redirects(), ['192.0.2.9'])

    def test_bounded_history(self):
        old = [{'boot': str(i)} for i in range(6)]
        with patch.object(dns, 'protected_directory'), patch.object(transport, 'domain_lock', return_value=nullcontext()), \
                patch.object(dns, 'command', return_value=''), patch.object(dns.shutil, 'which', return_value=None), \
                patch.object(dns, 'read_config', return_value=json.dumps({'boots': old}).encode()), \
                patch.object(fr, 'inspect_boot_health', return_value=[]), patch.object(Path, 'is_file', return_value=False), \
                patch.object(transport, 'durable_json') as save, patch('builtins.print'):
            dns.boot_health()
            history = save.call_args.args[1]['boots']
            self.assertEqual(len(history), 5)
            self.assertEqual(history[1:], old[:4])
            self.assertEqual(history[0]['rules4'], 'ok')


DOT = b'''# provider settings
forward-zone:
 name: "."
 forward-tls-upstream: yes
 #forward-addr: 192.0.2.3@853#unused.example
 forward-addr: 192.0.2.4@853#dns.example
 forward-addr: 192.0.2.5@853#dns.example
#forward-zone:
# name: "."
'''


class Zone(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.dot = root/'dietpi-dot.conf'
        self.parked = root/'dietpi-dot.conf.iptm-disabled'
        main = root/'unbound.conf'
        main.write_text('include-toplevel: "/etc/unbound/unbound.conf.d/*.conf"\n')
        self.dot.write_bytes(DOT)
        def read(path, **kw):
            return transport.read_regular(path, owner=os.getuid(), limit=kw['limit'])
        for ctx in (patch.multiple(dns, MAIN=main, DOT=self.dot, PARKED=self.parked),
                    patch.object(dns, 'read_regular', side_effect=read), patch.object(dns, 'protected_directory')):
            ctx.start()
            self.addCleanup(ctx.stop)

    def test_switch_idempotent_and_reversible(self):
        undo = dns.switch_dot('park')
        self.assertFalse(self.dot.exists())
        self.assertEqual(self.parked.read_bytes(), DOT)
        self.assertEqual(dns.switch_dot('park'), 'none')
        self.assertEqual(dns.switch_dot(undo), 'park')
        self.assertEqual(self.dot.read_bytes(), DOT)
        self.assertFalse(self.parked.exists())

    def test_unknown_content_and_collisions_preserved(self):
        for extra in (b'server:\n', b'forward-zone:\n name: "private."\n', b'include: x\n'):
            self.dot.write_bytes(DOT + extra)
            with self.assertRaises(RuntimeError):
                dns.switch_dot('park')
            self.assertEqual(self.dot.read_bytes(), DOT + extra)
        self.dot.write_bytes(DOT)
        self.parked.write_bytes(b'other backup')
        with self.assertRaises(RuntimeError):
            dns.switch_dot('park')
        self.assertEqual(self.parked.read_bytes(), b'other backup')

    def test_known_bundle_retained_and_custom_forward_refused(self):
        self.dot.write_bytes(('server:\n '+dns.CA_BUNDLE+'\n\n').encode()+DOT)
        target = self.dot.with_name('iptm-dnscrypt-forward.conf')
        undo = dns.switch_dot('park')
        with patch.object(dns, 'FORWARD', target), patch.object(transport, 'durable_replace') as save:
            dns.publish_forward()
            self.assertEqual(save.call_args.args[1], dns.WITH_CA)
            target.write_bytes(dns.MANAGED + b'server:\n')
            with self.assertRaises(RuntimeError):
                dns.publish_forward()
            self.assertEqual(save.call_count, 1)
        dns.switch_dot(undo)
        self.assertIn(dns.CA_BUNDLE.encode(), self.dot.read_bytes())

    def test_refuse_symlink(self):
        self.parked.symlink_to(self.dot)
        with self.assertRaises(OSError):
            dns.switch_dot('park')
        self.assertEqual(self.dot.read_bytes(), DOT)


if __name__ == '__main__':
    unittest.main()
