import contextlib,hashlib,io,json,sqlite3,tempfile,time,unittest,zipfile,subprocess
from pathlib import Path
from unittest.mock import patch,Mock
import mailguard as m
import rspamd_password as pw
import repair
HEADER=b'From: sender@example.org\r\nSubject: Test\r\n\r\n'
RAW=HEADER+b'Message body\r\n'
class IMAP:
    def __init__(self,junk='Junk',validity=7,dest=9,move='OK',copy=True):
        self.junk=junk; self.validity=validity; self.dest=dest; self.move=move; self.copy=copy; self.selected=None;self.calls=[]; self.copy_value=None
    def list(self): return 'OK',[b'(\\HasNoChildren \\Junk) "/" "'+self.junk.encode()+b'"',b'(\\HasNoChildren) "/" "INBOX"']
    def select(self,name,readonly=False):
        self.calls.append(('select',name,readonly));self.selected=name.strip('"');return 'OK',[b'1']
    def capability(self):return 'OK',[b'IMAP4rev1 MOVE UIDPLUS']
    def response(self,key):
        if key=='UIDVALIDITY':return key,[str(self.validity if self.selected=='INBOX' else self.dest).encode()]
        if key=='UIDNEXT':return key,[b'12']
        if key=='COPYUID':
            v=self.copy_value;self.copy_value=None;return key,[v]
        raise AssertionError(key)
    def uid(self,cmd,uid,*args):
        self.calls.append((cmd,uid,*args))
        if cmd=='FETCH':
            if 'RFC822.SIZE' in args[0]:return 'OK',[f'1 (UID {uid} RFC822.SIZE {len(RAW)})'.encode()]
            return 'OK',[(f'1 (UID {uid} BODY[] {{32}}'.encode(),HEADER if 'HEADER' in args[0] else RAW),b')']
        if cmd=='MOVE':
            if self.move=='exception':raise OSError('socket lost')
            if self.move=='OK' and self.copy:self.copy_value=f'{self.dest} {uid} 44'.encode()
            return self.move,[b'move reply']
        raise AssertionError(cmd)
class Feature(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup);p=Path(self.t.name)
        for name,value in [('STATE',p),('KEY',p/'key'),('UPDATE_ROOT',p/'update')]:
            pch=patch.object(m,name,value);pch.start();self.addCleanup(pch.stop)
        m.KEY.write_bytes(m.Fernet.generate_key());m.init()
        m.mutate(dict(action=['add'],label=['test'],username=['test@example.org'],auth=['password'],host=['imap.example.org'],secret=['secret'],folder=['Junk'],threshold=['8'],history=['1']))
        with m.db() as c:
            c.execute('UPDATE accounts SET cursor=11,validity=7,active=0,enabled=1')
            c.execute("INSERT INTO scan_progress(account,folder,total,pending,checked) VALUES(1,'INBOX',1,0,1)")
            c.execute("INSERT INTO scan_folders(account,folder,history,cursor) VALUES(1,'Archive',1,100)")
            m.remember_sample(c,1,'INBOX',7,11,10,RAW,'INBOX',dict(base=10,adjustment=0,signals=[],symbols=[],mode='observe',engine='rspamd'))
    def account(self):
        with m.db() as c:return c.execute('SELECT * FROM accounts').fetchone()
    def q(self):
        with m.db() as c:return c.execute("SELECT * FROM quarantine WHERE folder='INBOX'").fetchone()
    def stat(self):
        with m.db() as c:return c.execute('SELECT * FROM move_statistics WHERE account=1').fetchone()
    def action(self,action,**kw):m.mutate(dict(id=['1'],action=[action],revision=[str(self.account()['rev'])],**kw),require_revision=True)
    def test_activation_requires_confirmation_and_old_cursor_retained(self):
        with self.assertRaises(ValueError):self.action('activate_history')
        self.action('activate',confirm=['1']);self.assertEqual(self.account()['cursor'],11);self.assertEqual(self.account()['active'],1)
    def test_explicit_replay_only_inbox_and_keeps_validity(self):
        self.action('activate_history',confirm=['1']);a=self.account();self.assertEqual((a['cursor'],a['validity'],a['active']),(0,7,1))
        with m.db() as c:
            self.assertEqual(c.execute('SELECT cursor FROM scan_folders').fetchone()[0],100)
            self.assertEqual(c.execute('SELECT count(*) FROM scan_progress').fetchone()[0],0)
        self.assertIn(b'Riesamina INBOX e sposta lo spam',m.page())
    def test_special_use_detect_and_wrong_destination(self):
        self.assertEqual(m.special_junk(IMAP('[Gmail]/Spam')),'[Gmail]/Spam')
        with self.assertRaises(m.JunkDestinationError):m.verify_junk(IMAP('Spam'),self.account())
        with patch.object(m,'mailbox',return_value=contextlib.nullcontext(IMAP('Spam'))):
            self.assertIn('Spam',m.discover_account_junk(dict(id=['1'],revision=[str(self.account()['rev'])],confirm=['1'])))
        self.assertEqual(self.account()['folder'],'Spam');self.assertEqual(self.account()['cursor'],11)
    def test_multiple_junk_refused(self):
        client=IMAP();client.list=lambda:('OK',[b'(\\Junk) "/" "Spam"',b'(\\Junk) "/" "Junk"'])
        with self.assertRaises(m.JunkDestinationError):m.special_junk(client)
    def test_manual_move_real_flow_simulation(self):
        im=IMAP();q=self.q()
        with patch.object(m,'mailbox',return_value=contextlib.nullcontext(im)):
            self.assertIn('spostato',m.quarantine_action({'action':['move-spam'],'id':[str(q['id'])],'confirm':['1'],'identity':[m.quarantine_identity(q)],'revision':[str(self.account()['rev'])]},True))
        self.assertEqual(self.stat()['manual'],1);self.assertEqual(self.stat()['automatic'],0)
        self.assertEqual((self.account()['enabled'],self.account()['active'],self.account()['cursor']),(1,0,11))
        self.assertIn(('MOVE','11','"Junk"'),im.calls)
        with m.db() as c:
            self.assertEqual(c.execute('SELECT count(*) FROM move_intent').fetchone()[0],0)
            self.assertEqual(c.execute("SELECT uid,state FROM quarantine WHERE folder='Junk'").fetchone()[:],(44,'Disponibile'))
        with self.assertRaises(ValueError):m.move_selected_spam(q['id'])
    def test_stale_move_form_and_bulk_refused(self):
        q=self.q();session={};m.quarantine_page(query={'kind':['suspect']},session=session)
        self.action('activate',confirm=['1'])
        with patch.object(m,'mailbox') as call:
            with self.assertRaises(ValueError):m.move_selected_spam(q['id'],m.quarantine_identity(q),'0')
            with self.assertRaises(ValueError):m.quarantine_bulk(session,{'action':['move-spam'],'nonce':[session['quarantine_view']['nonce']],'confirm':['1'],'all':['1']})
            call.assert_not_called()
    def test_manual_unknown_copyuid_counted_not_invented(self):
        im=IMAP(copy=False)
        with patch.object(m,'mailbox',return_value=contextlib.nullcontext(im)):self.assertIn('UID',m.move_selected_spam(self.q()['id']))
        self.assertEqual(self.stat()['unknown_uid'],1)
        with m.db() as c:self.assertEqual(c.execute("SELECT count(*) FROM quarantine WHERE folder='Junk'").fetchone()[0],0)
    def test_manual_move_failure_persists_intent_and_pauses(self):
        im=IMAP(move='exception')
        with patch.object(m,'mailbox',return_value=contextlib.nullcontext(im)),self.assertRaises(OSError):m.move_selected_spam(self.q()['id'])
        self.assertIsNone(self.stat());self.assertEqual((self.account()['enabled'],self.account()['active']),(0,0));m.init()
        with m.db() as c:self.assertTrue(m.move_blocked(c,1))
        with self.assertRaises(ValueError):self.action('delete',confirm=['1'])
    def test_manual_wrong_identity_never_move(self):
        im=IMAP(validity=8)
        with patch.object(m,'mailbox',return_value=contextlib.nullcontext(im)),self.assertRaises(ValueError):m.move_selected_spam(self.q()['id'])
        self.assertFalse(any(c[0]=='MOVE' for c in im.calls))
        self.assertIsNone(self.stat())
    def test_protected_nonspam_never_manual_move(self):
        with m.db() as c:c.execute('INSERT INTO restore_exceptions VALUES(1,7,11)')
        with patch.object(m,'mailbox') as call,self.assertRaises(ValueError):m.move_selected_spam(self.q()['id'])
        call.assert_not_called()
    def test_auto_move_after_explicit_replay_and_simulation(self):
        for active in (False,True):
            with self.subTest(active=active):
                if active:self.action('activate_history',confirm=['1'])
                else:
                    with m.db() as c:c.execute('UPDATE accounts SET cursor=0')
                a=self.account();im=IMAP();details=dict(base=10,adjustment=0,signals=[],symbols=[],mode='observe',engine='rspamd')
                with patch.object(m,'authenticated_mailbox',return_value=contextlib.nullcontext(im)),patch.object(m,'scan_search',return_value=([11],11,1)),patch.object(m,'batch_sizes',return_value={11:len(RAW)}),patch.object(m,'message_size',return_value=len(RAW)),patch.object(m,'evaluate_message',return_value=(10,details)):
                    m.scan(a)
                self.assertEqual(self.account()['cursor'],11)
                self.assertEqual(any(c[0]=='MOVE' for c in im.calls),active)
                self.assertEqual(self.stat()['automatic'] if self.stat() else 0,int(active))
    def test_training_report_preflight(self):
        p=dict(account=1,folder='INBOX',validity=7,uid=11,rev=self.account()['rev'],action='report-spam');im=IMAP('Wrong')
        with patch.object(m,'mailbox',return_value=contextlib.nullcontext(im)),patch.object(m,'train_one') as learn,self.assertRaises(m.JunkDestinationError):m.train_and_report(p)
        learn.assert_not_called()
    def test_training_report_full(self):
        p=dict(account=1,folder='INBOX',validity=7,uid=11,rev=self.account()['rev'],action='report-spam');im=IMAP()
        with patch.object(m,'mailbox',side_effect=lambda a:contextlib.nullcontext(im)),patch.object(m,'learn_local',return_value=1) as learn:
            self.assertIn('Addestramento spam',m.train_and_report(p));learn.assert_called_once()
        self.assertEqual(self.stat()['manual'],1)
        with m.db() as c:self.assertEqual(c.execute("SELECT trained FROM quarantine WHERE folder='Junk'").fetchone()[0],'spam')
    def test_native_action_info_and_safe_ui(self):
        a=self.account()
        with patch.object(m,'rspamd_request',return_value=dict(score=1,symbols={},action='reject')):
            score,d=m.evaluate_message(RAW,a)
        self.assertEqual(score,1);self.assertEqual(d['engine_action'],'reject');self.assertIn('reject',m.analysis_details(json.dumps(d)))
        self.assertIn('non disponibili',m.analysis_details('{"symbols":3}'))
    def test_preserve_old_suspect(self):
        with m.db() as c:
            for i in range(12,1015):c.execute("INSERT INTO quarantine(account,folder,validity,uid,score,state) VALUES(1,'INBOX',7,?,0,'INBOX')",(i,))
            m.remember_sample(c,1,'INBOX',7,1015,0,RAW,'INBOX')
            self.assertEqual(c.execute("SELECT count(*) FROM quarantine WHERE account=1 AND score<8").fetchone()[0],1000)
            self.assertEqual(c.execute("SELECT count(*) FROM quarantine WHERE account=1 AND score>=8").fetchone()[0],1)
    def test_migration_idempotence(self):
        with m.db() as c:m.count_move(c,1,False,None)
        m.init();m.init();self.assertEqual(self.stat()['automatic'],1);self.assertEqual(self.account()['cursor'],11)
class Password(unittest.TestCase):
    H='$2$'+'A'*30+'$'+'B'*50
    J='$2$'+'X'*30+'$'+'Y'*50
    def test_rewrite_both_hashes_no_other_edits(self):
        src=('bind_socket = "/run/iptm-rspamd/controller.sock mode=0660 owner=_rspamd group=iptm-rspamd-io";\nbind_socket = "127.0.0.1:11335";\nsecure_ip = "192.0.2.1";\npassword = "'+self.H+'";\nenable_password = "'+self.H+'";\n').encode()
        self.assertEqual(pw.rewrite_controller(src,self.J),src.replace(self.H.encode(),self.J.encode()))
        with self.assertRaises(ValueError):pw.rewrite_controller(src+b'password = "'+self.H.encode()+b'";\n',self.J)
        with self.assertRaises(ValueError):pw.rewrite_controller(b'password="x";',self.J)
    def test_hash_native_prompt_no_secret_argv(self):
        with patch.object(pw.os,'isatty',return_value=True),patch.object(pw.subprocess,'run',return_value=Mock(stdout=(self.H+'\n').encode())) as run,patch.object(pw.getpass,'getpass',return_value='VerySafeTest123!'):
            self.assertEqual(pw.native_hash(),('VerySafeTest123!',self.H));self.assertEqual(run.call_args.args[0],['/usr/bin/rspamadm','pw'])
    def test_password_auth_rejects_old_and_anonymous(self):
        with patch.object(pw,'controller',side_effect=[(401,b''),(403,b''),(200,b'{}'),(200,b'{}')]):pw.verify_new('new','old')
        with patch.object(pw,'controller',return_value=(200,b'{}')),self.assertRaises(RuntimeError):pw.verify_new('new','old')
    def test_rotation_atomic_and_failure_restore(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);cfg=root/'cfg';cfg.mkdir();ctrl=root/'worker-controller.inc';secret=cfg/'rspamd-password';state=root/'state';state.mkdir();up=root/'update';up.mkdir()
            oldconf=('bind_socket = "/run/iptm-rspamd/controller.sock";\nbind_socket = "127.0.0.1:11335";\nsecure_ip = "192.0.2.1";\npassword = "'+self.H+'";\nenable_password = "'+self.H+'";\n').encode()
            for fail in (True,False):
                ctrl.write_bytes(oldconf);ctrl.chmod(0o644);secret.write_bytes(b'OldTestPassword123!\n');secret.chmod(0o640)
                with patch.multiple(pw,CFG=cfg,CONTROL=ctrl,PASSWORD=secret,ROOT=up,STATE=state),patch.object(pw,'secure_dir'),patch.object(pw,'lock',side_effect=lambda p:__import__('os').open('/dev/null',0)),patch.object(pw,'native_hash',return_value=('NewTestPassword456!',self.J)),patch.object(pw,'active',return_value=True),patch.object(pw,'system'),patch.object(pw,'configtest'),patch.object(pw,'ready',side_effect=RuntimeError('test failed') if fail else None):
                    if fail:
                        with self.assertRaises(RuntimeError):pw.rotate()
                        self.assertEqual(ctrl.read_bytes(),oldconf);self.assertEqual(secret.read_bytes(),b'OldTestPassword123!\n')
                    else:
                        pw.rotate();self.assertEqual(secret.read_bytes(),b'NewTestPassword456!\n');self.assertIn(self.J.encode(),ctrl.read_bytes());self.assertNotIn(self.H.encode(),ctrl.read_bytes())
                self.assertEqual(secret.stat().st_mode&0o777,0o640)
    def test_installer_embeds_exact_helper(self):
        self.assertEqual(repair.HELPER_CODE,Path(pw.__file__).read_bytes());self.assertIn(b'rspamd-change-password',repair.NEW_CTL)
if __name__=='__main__':unittest.main()
