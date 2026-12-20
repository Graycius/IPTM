"""Verify the MailGuard worker and unprivileged queue without network or a deploy."""
import contextlib
import email.parser
import email.policy
import hashlib
import html
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest.mock import patch
import zipfile

STAGE=Path(__file__).resolve().parents[1]/'mailguard/4.4.16'
sys.path[:0]=[str(STAGE),str(STAGE/'src/mailguard_modules316')]
if os.name=='nt':
    for mod in ('fcntl','pwd'):
        sys.modules[mod]=types.ModuleType(mod)
    os.environ['PATH']=str(Path(os.environ['ProgramFiles'])/'Git/usr/bin')+os.pathsep+os.environ['PATH']
import full_update as full
import u14_security_updates as security

PROTECTED=os.name=='nt' or os.geteuid()==0
VER='4.4.17'


def openssl(*args):
    return subprocess.run(['openssl',*map(str,args)],capture_output=True,check=True,timeout=10).stdout


class MailGuardUpdate(unittest.TestCase):
    def setUp(self):
        context=tempfile.TemporaryDirectory()
        self.addCleanup(context.cleanup)
        self.root=Path(context.name)
        self.client=full.SignedFeed('mailguard','4.4.16',etc=self.root,state=self.root/'cache',public=self.root/'feed-status.json')
        self.ui=types.SimpleNamespace(STATE=self.root,UPDATE_ROOT=self.root,VERSION='4.4.16',
            os=os,re=re,json=json,time=time,stat=stat,email=email,tempfile=tempfile,
            AUTH_LOCK=threading.RLock(),maintenance=lambda:False,field=lambda d,k,n:d[k][0],
            contextlib=contextlib,e=lambda x:html.escape(str(x)),csrf=lambda:'',console_page=lambda a,b,c,d:c)
        security.bind(self.ui)
        self.data=self.archive()

    @staticmethod
    def archive(comment=b''):
        out=io.BytesIO()
        with zipfile.ZipFile(out,'w') as stream:
            stream.writestr(zipfile.ZipInfo('payload'),b'a'*8192)
            stream.comment=comment
        return out.getvalue()

    @unittest.skipUnless(PROTECTED,'root-owned cryptographic fixtures')
    def test_signed_package_offline_and_wrong_version(self):
        private=self.root/'private'
        openssl('genpkey','-algorithm','ed25519','-out',private)
        openssl('pkey','-in',private,'-pubout','-out',self.client.key)
        message=self.root/'message'
        message.write_bytes(('MAILGUARD-FULL-V1\n'+VER+'\n'+hashlib.sha256(self.data).hexdigest()+'\n').encode('ascii'))
        signature=openssl('pkeyutl','-sign','-inkey',private,'-rawin','-in',message)
        signed=self.archive(b'MAILGUARD-ED25519:'+signature.hex().encode())
        with patch.object(self.client,'download',side_effect=AssertionError('unexpected network')):
            self.assertEqual(full.official_archive(VER,signed,client=self.client),signed)
            for ver,raw in [('4.4.18',signed),('4.4.16',signed),(VER,signed.replace(b'aaa',b'aab',1)),
                             (VER,signed+b'X'),(VER,self.archive(b'bad comment')),(VER,self.data)]:
                with self.assertRaises(RuntimeError):full.official_archive(ver,raw,client=self.client)
            self.client.key.unlink()
            with self.assertRaises(RuntimeError):full.official_archive(VER,signed,client=self.client,allow_unsigned=True)

    def test_malformed_signature_and_ambiguous_envelopes(self):
        for raw in (self.archive(b'missing'),self.archive(b'MAILGUARD-ED25519:00'),self.data[:-1],self.data+b'end'):
            with self.assertRaises(RuntimeError):full.official_archive(VER,raw,client=self.client,allow_unsigned=True)
        with self.assertRaises(ValueError):full.admin.decode_request(b'{"action":"file","action":"feed-check"}',True)
        with self.assertRaises(RuntimeError):full.admin.dispatch({'action':'feed-check','url':'https://example.org/'})
        with self.assertRaises(RuntimeError):full.admin.dispatch({'action':'file4414','archive':'web path','version':VER})

    @unittest.skipUnless(PROTECTED,'root-owned timer fixture')
    def test_timer_skips_fresh_cache_and_never_installs(self):
        cfg=dict(enabled=True,channel='stable',feed_url='https://updates.example.org/mailguard/feed.json')
        client=self.client
        client.write(client.config_path,cfg)
        client.prepare()
        now=int(time.time())
        cache=dict(config=cfg,attempt=now-310,checked_at=now-310,document=dict(expires_at=now+800))
        client.write(client.cache,cache)
        client.publish(dict(current=client.current,available=False))
        with patch.object(full,'feed_client',return_value=client),patch.object(full.admin,'current_payload',return_value=(client.current,)), \
                patch.object(client,'refresh',return_value=dict(ok=True)) as refresh,patch.object(full,'schedule') as schedule:
            full.refresh_feed()
            refresh.assert_not_called()
            full.refresh_feed(force=True)
            refresh.assert_called_once_with(force=True)
            client.write(client.config_path,dict(cfg,enabled=False))
            full.refresh_feed()
            self.assertEqual(full.feed_json(client.public.read_bytes())['state'],'unconfigured')
            self.assertEqual(refresh.call_count,1)
            schedule.assert_not_called()

    def test_web_envelopes_and_repeated_consent(self):
        header=email.parser.BytesHeaderParser(policy=email.policy.default).parsebytes(
            b'Content-Type: multipart/form-data; boundary=MGBoundary\r\n\r\n')
        fields=[('csrf',b'token'),('action',b'file4414'),('confirm',b'1'),('package',self.data)]
        for allow in (False,True):
            body=b''
            for key,raw in fields+([('confirm_unsigned',b'1')] if allow else []):
                name='; filename="MailGuard_Rspamd_'+VER+'_AGGIORNAMENTO_COMPLETO.zip"' if key=='package' else ''
                body+=('--MGBoundary\r\nContent-Disposition: form-data; name="'+key+'"'+name+'\r\n\r\n').encode()+raw+b'\r\n'
            form,package=self.ui.multipart(header,body+b'--MGBoundary--\r\n')
            self.assertEqual(package,self.data)
            self.assertEqual(form.get('confirm_unsigned')==['1'],allow)
            if os.name=='posix':
                self.ui.enqueue_update(form,package)
                path=self.root/'update-request.json'
                request=full.admin.decode_request(path.read_bytes(),True)
                self.assertEqual(request['allow_unsigned'],allow)
                self.assertEqual(request['archive'],self.data)
                self.assertEqual(stat.S_IMODE(path.stat().st_mode),0o600)
                with self.assertRaises(ValueError):self.ui.enqueue_update(form,package)
                path.unlink()
            with self.assertRaises(ValueError):self.ui.enqueue_update(dict(form,confirm_unsigned=['0']),package)
        with self.assertRaises(ValueError):self.ui.enqueue_update(dict(action=['feed-check'],confirm=['1'],sha256=['a'*64]))

    @unittest.skipUnless(PROTECTED,'root-owned cache projection')
    def test_local_banner_expiry_and_pinned_digest(self):
        now=int(time.time())
        report=dict(current='4.4.16',signed=True,available=True,version=VER,sha256='d'*64,size=len(self.data),
                    checked_at=now,expires_at=now+120,summary='<invalid>')
        self.client.publish(report)
        if os.name=='nt':self.client.public.chmod(0o400)
        self.assertIn(VER,self.ui.update_notice())
        screen=self.ui.update_page()
        self.assertIn('&lt;invalid&gt;',screen)
        self.assertNotIn('github',screen.lower())
        with self.assertRaises(ValueError):self.ui.enqueue_update(dict(action=['official430'],version=[VER],sha256=['0'*64],confirm=['1']))
        if os.name=='nt':self.client.public.chmod(0o600)
        self.client.publish(dict(report,checked_at=now-300,expires_at=now-1))
        if os.name=='nt':self.client.public.chmod(0o400)
        self.assertEqual(self.ui.update_notice(),'')


if __name__=='__main__':unittest.main(verbosity=2)
