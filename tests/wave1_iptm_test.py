"""Offline tests: real OpenSSL signatures, previous archive layout, fixed APT plans."""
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
import update_feed as feed
import observation_units

PROTECTED = os.name == 'nt' or os.geteuid() == 0


def openssl(*args):
    return subprocess.run(['openssl', *map(str,args)], capture_output=True, check=True, timeout=15).stdout


class Fixture(unittest.TestCase):
    def setUp(self):
        context = tempfile.TemporaryDirectory()
        self.addCleanup(context.cleanup)
        self.folder = Path(context.name)
        self.client = feed.SignedFeed('iptm','7.1.5',etc=self.folder,state=self.folder/'state')
        self.private = self.folder/'temporary'
        openssl('genpkey','-algorithm','ed25519','-out',self.private)
        openssl('pkey','-in',self.private,'-pubout','-out',self.client.key)
        self.raw = b'PK\x03\x04'+b'a'*150
        self.digest = hashlib.sha256(self.raw).hexdigest()
        self.cfg = dict(enabled=True,channel='stable',feed_url='https://updates.example.org/iptm.json')
        self.doc = {'schema':1,'product':'iptm','issued_at':10000,'expires_at':20000,'channels':{'stable':{
            'version':'7.1.6','package_url':'https://updates.example.org/test.zip',
            'size':len(self.raw),'sha256':self.digest}}}

    def sign(self,raw):
        path = self.folder/'payload'
        path.write_bytes(raw)
        return openssl('pkeyutl','-sign','-rawin','-inkey',self.private,'-in',path).hex()

    def signed(self):
        body = feed.feed_canonical(self.doc)
        return feed.feed_canonical(dict(self.doc,signature=self.sign(body)))


class FeedTests(Fixture):
    def test_strict_urls_and_configuration(self):
        for value in ('http://updates.example.org/a','https://github.com/x','https://updates.example.invalid',
                      'https://127.0.0.1/a','https://u@host.org/','https://host.org:8080/a','https://host.org/\\a'):
            with self.subTest(value=value),self.assertRaises(ValueError):feed.feed_url(value)
        with self.assertRaises(feed.FeedError):self.client.config(dict(self.cfg,allow_unsigned_feed=True))
        with self.assertRaises(feed.FeedError):feed.feed_json(b'{"a":0,"a":1}')
        if PROTECTED:
            self.assertEqual(self.client.status()['state'],'unconfigured')
        else:
            with self.assertRaises(feed.FeedError):self.client.status()
        with patch.object(feed.socket,'getaddrinfo',return_value=[(0,0,0,'',('10.0.0.1',443))]):
            with self.assertRaises(feed.FeedError):feed.feed_fetch(self.cfg['feed_url'],100,1)

    @unittest.skipUnless(PROTECTED,'root-owned test fixture')
    def test_feed_integrity_expiry_and_offline(self):
        c = self.client
        c.write(c.config_path,self.cfg)
        signed = self.signed()
        report = c.refresh(now=10100,fetch=lambda *_:signed)
        self.assertTrue(report['available'] and report['signed'])
        self.assertNotIn('package_url',json.loads(c.public.read_bytes()))
        if os.name=='posix':
            import pwd
            c.reader='www-data'
            c.publish(dict(report,package_url='private',secret='private'))
            self.assertEqual(c.public.stat().st_gid,pwd.getpwnam(c.reader).pw_gid)
            self.assertEqual(c.public.stat().st_mode&0o777,0o640)
            self.assertEqual(c.cache.stat().st_mode&0o777,0o600)
            self.assertNotIn(b'private',c.public.read_bytes())
        self.assertTrue(c.refresh(force=True,now=10101,fetch=lambda *_:self.fail())['rate_limited'])
        def offline(*_):raise TimeoutError()
        self.assertFalse(c.refresh(force=True,now=10401,fetch=offline)['ok'])
        self.assertEqual(c.status(10402)['checked_at'],10100)
        self.assertEqual(c.download('7.1.6',self.digest,now=10410,fetch=lambda *_:self.raw),self.raw)
        for version,digest,data,now in [('7.1.6','a'*64,self.raw,10500),('7.1.6',self.digest,self.raw[:-1],10500),
                ('7.1.6',self.digest,self.raw+b'X',10500),('7.1.6',self.digest,self.raw,13701),
                ('7.1.5',self.digest,self.raw,10500),('7.1.7',self.digest,self.raw,10500)]:
            with self.assertRaises(feed.FeedError):c.download(version,digest,now=now,fetch=lambda *_:data)
        cache = json.loads(c.cache.read_bytes())
        cache['document']['channels']['stable']['size'] += 1
        c.write(c.cache,cache)
        with self.assertRaises(feed.FeedError):c.download('7.1.6',self.digest,now=10500,fetch=lambda *_:self.fail())
        self.assertFalse(c.status(10500)['available'])
        c.write(c.config_path,dict(self.cfg,enabled=False))
        with self.assertRaises(feed.FeedError):c.download('7.1.6',self.digest,now=10500,fetch=lambda *_:self.fail())

    @unittest.skipUnless(PROTECTED,'root-owned test fixture')
    def test_wrong_key_bad_signature_replay_and_channel(self):
        c = self.client
        c.write(c.config_path,self.cfg)
        good = self.signed()
        for doc in (self.doc,dict(self.doc,signature='0'*128),dict(self.doc,signature='01'),
                    dict(json.loads(good),product='mailguard')):
            with self.assertRaises(feed.FeedError):c.verify(doc,self.cfg,15000)
        self.assertTrue(c.refresh(force=True,now=11000,fetch=lambda *_:good)['available'])
        self.doc['issued_at'] -= 1
        self.assertFalse(c.refresh(force=True,now=11500,fetch=lambda *_:self.signed())['ok'])
        self.assertFalse(c.status(20000)['available'])
        c.write(c.config_path,dict(self.cfg,channel='beta'))
        self.assertFalse(c.status(11600)['available'])


class NativeTests(Fixture):
    @classmethod
    def setUpClass(cls):
        cls.manifest=(ROOT/'native-manifest.json').read_bytes()
        entries={k:(ROOT/k).read_bytes() for k in json.loads(cls.manifest)['sha256']}
        out=io.BytesIO()
        builder.make_zip(out,{**entries,'native-manifest.json':cls.manifest})
        cls.native=out.getvalue()

    def commented(self,value):
        b=io.BytesIO(self.native)
        with zipfile.ZipFile(b,'a') as z:z.comment=value
        return b.getvalue()

    def test_unsigned_is_opt_in(self):
        self.assertLessEqual(len(self.native),nu.WEB_ARCHIVE_LIMIT)
        self.assertEqual(len(nu.parse_archive(self.native)[1]),129)
        with self.assertRaises(nu.UpdateError):nu.parse_archive(self.native,True)
        self.assertEqual(nu.parse_archive(self.native,True,allow_unsigned=True)[0],'7.1.7')
        for bad in (b'unrecognized',b'IPTM-ED25519:00',b'IPTM-ED25519:'+b'0'*128):
            with self.assertRaises(nu.UpdateError):
                nu.parse_archive(self.commented(bad),True,allow_unsigned=True,key=self.folder/'absent')

    @unittest.skipUnless(PROTECTED,'root-owned test fixture')
    def test_signature_is_checked_even_with_confirmation(self):
        signed = self.commented(b'IPTM-ED25519:'+self.sign(self.manifest).encode())
        self.assertTrue(nu.verify_publisher_signature(signed,key=self.client.key))
        invalid = self.commented(b'IPTM-ED25519:'+self.sign(b'wrong').encode())
        with self.assertRaises(nu.UpdateError):
            nu.parse_archive(invalid,True,allow_unsigned=True,key=self.client.key)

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

    @unittest.skipUnless(os.name=='posix' and PROTECTED,'root-owned unit directory')
    def test_timer_consent_and_custom_units(self):
        with tempfile.TemporaryDirectory(dir='/root') as base:
            root=Path(base)
            calls=[]
            def systemctl(args,**kwargs):
                self.assertEqual(args[0],'systemctl')
                if args[1]=='show':
                    path=root/args[2]
                    loaded=path.exists()
                    out='LoadState='+('loaded' if loaded else 'not-found')+'\nFragmentPath='+(str(path) if loaded else '')+'\nDropInPaths=\n'
                    return subprocess.CompletedProcess(args,0 if loaded else 4,stdout=out)
                calls.append(args[1:])
                return subprocess.CompletedProcess(args,0)
            with patch.object(nu.subprocess,'run',side_effect=systemctl):
                nu.feed_timer(False,root)
                self.assertFalse(calls)
                nu.feed_timer(True,root)
                self.assertEqual(calls[-1],['enable','--now','iptm-update-feed.timer'])
                self.assertNotIn(b' install ',(root/'iptm-update-feed.service').read_bytes())
                nu.feed_timer(False,root)
                self.assertEqual(calls[-1],['disable','--now','iptm-update-feed.timer'])
                custom=root/'iptm-update-feed.timer'
                custom.write_bytes(b'local policy')
                with self.assertRaises(nu.UpdateError):nu.feed_timer(True,root)
                self.assertEqual(custom.read_bytes(),b'local policy')
                self.assertEqual(len(calls),4)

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
