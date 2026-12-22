"""Offline tests: previous archive layout, fixed APT plans, unit hardening."""
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'extensions'), str(ROOT / 'installer')]
if os.name == 'nt':
    # Import the pure parsers only. Root/descriptor operations run on Linux.
    for mod in ('fcntl', 'pwd'):
        sys.modules[mod] = types.ModuleType(mod)
    os.environ['PATH'] = str(Path(os.environ['ProgramFiles']) / 'Git/usr/bin') + os.pathsep + os.environ['PATH']
import native_update as nu
import security_stack as su
import build_setup_7035 as builder
import observation_units

PROTECTED = os.name == 'nt' or os.geteuid() == 0


class NativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest=(ROOT/'native-manifest.json').read_bytes()
        entries={k:(ROOT/k).read_bytes() for k in json.loads(cls.manifest)['sha256']}
        out=io.BytesIO()
        builder.make_zip(out,{**entries,'native-manifest.json':cls.manifest})
        cls.native=out.getvalue()

    def test_native_inventory(self):
        self.assertLessEqual(len(self.native),nu.WEB_ARCHIVE_LIMIT)
        version, entries = nu.parse_archive(self.native)
        self.assertEqual(version,'7.1.10')
        self.assertEqual(len(entries),129)

    def test_private_listener_and_no_config_injection(self):
        base = dict(bind='192.168.1.10',hostname='host.lan',port=443,web='/var/www/iptables-manager.php')
        for extra in (dict(bind='0.0.0.0'),dict(bind='8.8.8.8'),dict(hostname='bad"\n'),
                      dict(web='/var/www/../iptables-manager.php'),dict(redirect_http=True),
                      dict(mode='existing-cert',cert_path='/etc/ssl/certs/test"\n',key_path='/etc/ssl/private/test')):
            with self.assertRaises((ValueError,nu.UpdateError)):nu.tls_parameters({**base,**extra})
        config = nu.tls_snippet(nu.tls_parameters(base),'/etc/ssl/certs/a','/etc/ssl/private/b',('cgi','/usr/bin/php-cgi'))
        self.assertIn('192.168.1.10:443',config)
        self.assertIn('url.access-deny',config)
        self.assertNotIn('url.redirect',config)
        self.assertIn('server.port = 443',config)
        self.assertNotIn('include ',config)
        self.assertNotIn('ExecReload',nu.tls_unit('/etc/isolated.conf').decode())
        with patch.object(Path,'is_file',return_value=True):
            units=observation_units.notification_units('/opt/iptm','/var/lib/iptm')
            self.assertIn(b'User=iptm-web\nGroup=iptm-web',units['iptm-notification.service'])
            units=observation_units.observation_units('/opt/iptm','/var/lib/iptm')
            self.assertIn(b'User=iptm-web\nGroup=iptm-web',units['iptm-aggregate.service'][1])
            self.assertIn(b'User=root',units['iptm-rule-counter.service'][1])

    def test_suricata_pinned_artifact_and_plan(self):
        actual = (ROOT/'suricata-atom/dist'/su.ATOM_DEB).read_bytes()
        self.assertEqual(hashlib.sha256(actual).hexdigest(),su.ATOM_SHA)
        with self.assertRaises(su.StackError):su.su_custom(actual[:-1])
        step='Inst suricata ('+su.ATOM_VERSION+' local [amd64])'
        self.assertEqual(su.su_package_plan(step,su.ATOM_VERSION),[step])
        for extra in ('Remv foreign-pkg','Inst other [1] (2 stable)','Purg foreign-pkg'):
            with self.assertRaises(su.StackError):su.su_package_plan(step+'\n'+extra,su.ATOM_VERSION)
        with self.assertRaises(su.StackError):su.su_package_plan(step,'8.0.7')


if __name__=='__main__':unittest.main(verbosity=2)
