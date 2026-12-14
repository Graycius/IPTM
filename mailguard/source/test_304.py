import contextlib, subprocess, tempfile, unittest
from pathlib import Path
from unittest.mock import patch, Mock
import mailguard as m
import upgrade304 as u
from test_284 import IMAP, RAW
import test_284

class Clam304(unittest.TestCase):
 def setUp(self):
  self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup)
  patches=[patch.object(m,'av_mode',return_value='light'),patch.object(m,'STATE',Path(self.t.name)),patch.object(m,'clamscan_installed',return_value=True),patch.object(m,'clamscan_enabled',return_value=True),patch.object(m,'available_kib',return_value=2000*1024),patch.object(m,'clamav_socket',side_effect=FileNotFoundError)]
  for p in patches:p.start();self.addCleanup(p.stop)
 def result(self,code,stdout,stderr=b''):
  return subprocess.CompletedProcess(['clamscan'],code,stdout,stderr)
 def test_cli_fallback_and_heuristics(self):
  with patch.object(m.subprocess,'run',side_effect=[self.result(0,b'stdin: OK\n'),self.result(1,b'stdin: Win.Test FOUND\n'),self.result(1,b'stdin: Heuristics.Limits.Exceeded FOUND\n')]) as run:
   self.assertEqual([m.clamav_local(RAW) for _ in range(3)],['clean','found','heuristic'])
   args,kw=run.call_args;self.assertEqual(args[0][0],'/usr/bin/clamscan');self.assertEqual(kw['input'],RAW);self.assertEqual(kw['timeout'],120);self.assertNotIn('--remove',args[0]);self.assertTrue(m.clamav_present())
 def test_incomplete_and_error_are_not_clean(self):
  with patch.object(m.subprocess,'run',side_effect=[self.result(0,b''),self.result(2,b'stdin: OK'),self.result(1,b'stdin: OK'),self.result(0,b'stdin: OK',b'ERROR')]):
   self.assertEqual([m.clamav_local(RAW) for _ in range(4)],['error']*4)
 def test_no_ram_guard_v305(self):
  with patch.object(m,'available_kib',return_value=1024),patch.object(m.subprocess,'run',return_value=self.result(0,b'stdin: OK\n')) as run:
   self.assertEqual(m.clamav_local(RAW),'clean');run.assert_called_once();self.assertIn('nessuna soglia RAM',m.av_health())
 def test_opt_in_required(self):
  with patch.object(m,'av_mode',return_value='off'),patch.object(m,'clamscan_enabled',return_value=False),patch.object(m.subprocess,'run') as run:
   self.assertEqual(m.clamav_local(RAW),'disabled');self.assertFalse(m.clamav_present());run.assert_not_called();self.assertIn('Disattivato',m.av_health())
 def test_clamd_permission_failure_not_fallback(self):
  with patch.object(m,'av_mode',return_value='daemon'),patch.object(m,'clamav_socket',side_effect=PermissionError),patch.object(m.subprocess,'run') as run:
   self.assertEqual(m.clamav_local(RAW),'error');run.assert_not_called()
 def test_lock_contention(self):
  import fcntl, os
  fd=os.open(m.STATE/'clamscan-v304.lock',os.O_CREAT|os.O_RDWR,0o600)
  try:
   fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
   with patch.object(m.subprocess,'run') as run:
    self.assertEqual(m.clamav_local(RAW),'error');run.assert_not_called()
  finally:os.close(fd)

class Fetch304(unittest.TestCase):
 def test_stale_batch_size_rechecked(self):
  client=IMAP();self.assertEqual(m.fetch_full_message(client,11,len(RAW)+1),RAW)
  self.assertIn(('FETCH','11','(UID RFC822.SIZE)'),client.calls)
 def test_mismatch_refused(self):
  im=IMAP(); orig=im.uid
  def uid(cmd,num,*args):
   if 'RFC822.SIZE' in args[0]:return 'OK',[f'1 (UID {num} RFC822.SIZE {len(RAW)+2})'.encode()]
   return orig(cmd,num,*args)
  im.uid=uid
  with self.assertRaisesRegex(ValueError,'RFC822.SIZE'):m.fetch_full_message(im,11,len(RAW)+1)
 def test_wrong_offset_refused(self):
  im=IMAP();im.uid=lambda *a:('OK',[(b'1 (UID 11 BODY[]<1> {10}',RAW),b')'])
  with self.assertRaisesRegex(ValueError,'Offset'):m.fetch_full_message(im,11,len(RAW))
 def test_error_reason_no_private_data(self):
  self.assertEqual(m.analysis_reason(ValueError('secret token mail body')),'Errore interno ValueError')
  self.assertIn('Rspamd',m.analysis_reason(m.RspamdIncomplete('risposta temporanea o analisi incompleta')))

class Retry304(unittest.TestCase):
 setUp=test_284.Feature.setUp
 account=test_284.Feature.account
 def test_three_failures_leave_message_and_continue(self):
  with m.db() as c:c.execute('UPDATE accounts SET cursor=9,active=1,enabled=1')
  im=IMAP(); details={'base':0,'adjustment':0,'engine':'rspamd','signals':[],'symbols':[],'antivirus':'absent','mode':'observe'}
  calls=[ValueError('Messaggio incompleto')]*3+[(0,details)]
  with patch.object(m,'authenticated_mailbox',side_effect=lambda a:contextlib.nullcontext(im)),patch.object(m,'scan_search',return_value=([10,11],11,2)),patch.object(m,'evaluate_message',side_effect=calls),patch.object(m,'batch_sizes',return_value={10:len(RAW),11:len(RAW)}):
   for attempt in (1,2):
    m.scan(self.account());self.assertIn(f'tentativo {attempt}/3',self.account()['status']);self.assertIn('UID 10',self.account()['status']);self.assertEqual(self.account()['cursor'],9)
   m.scan(self.account())
  self.assertEqual(self.account()['cursor'],11)
  with m.db() as c:
   self.assertEqual(c.execute("SELECT errors FROM scan_progress WHERE account=1 AND folder='INBOX'").fetchone()[0],1)
   self.assertEqual(c.execute('SELECT uid,state FROM failed_messages').fetchone()[:],(10,'Da riesaminare: Messaggio incompleto'))
  self.assertFalse(any(x[0]=='MOVE' for x in im.calls))

class Installer304(unittest.TestCase):
 def test_default_no_package_install(self):
  with patch.object(u,'package_installed',return_value=False),patch.object(u.subprocess,'run') as run,patch.object(u,'sc') as sc:
   u.install_components(u.component_options([]));run.assert_not_called();sc.assert_not_called()
 def test_light_only_missing(self):
  found={'clamav'}
  def install(args,**kw):found.add('clamav-freshclam');self.assertIn('--no-remove',args);self.assertEqual(args[-1],'clamav-freshclam')
  with patch.object(u,'package_installed',side_effect=lambda x:x in found),patch.object(u.subprocess,'run',side_effect=install),patch.object(u,'sc') as sc:
   u.install_components(u.component_options(['--av-light']));sc.assert_not_called()
 def test_daemon_explicit(self):
  with patch.object(u,'package_installed',return_value=True),patch.object(u.subprocess,'run') as run,patch.object(u,'sc') as sc:
   u.install_components(u.component_options(['--av-daemon']));run.assert_not_called();sc.assert_called_once_with('enable','--now','clamav-daemon.service',timeout=300)
