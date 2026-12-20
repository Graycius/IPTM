"""Offline regression: temporary file locks only, no service or mail operations."""
import contextlib, errno, fcntl, io, json, os, pathlib, sys, tempfile, threading, time, unittest, zipfile
from unittest.mock import patch
from pathlib import Path
sys.path.insert(0,sys.argv.pop(1));import backup_admin as admin

class LockTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.p=Path(self.tmp.name)
  self.assertEqual(os.geteuid(),0,'temporary ownership test requires root in an isolated container')
  self.stack=contextlib.ExitStack();self.addCleanup(self.stack.close)
  for n,p in [('LOCK_PATH',self.p/'retention.lock'),('SHARED_LOCK_PATH',self.p/'software.lock'),('INSTALL_DIR',self.p)]:self.stack.enter_context(patch.object(admin,n,p))
 def hold(self,p):
  fd=os.open(p,os.O_CREAT|os.O_RDWR,0o600)
  try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);return fd
  except BaseException:os.close(fd);raise
 def test_worker_preserves_request_until_retry(self):
  request=self.p/'update-request.json'
  original=b'{"action":"fixture"}'
  request.write_bytes(original)
  with patch.object(admin.m,'STATE',self.p),patch.object(sys,'argv',['backup_admin.py','web-worker']),patch.object(admin,'take_request') as take,patch.object(admin,'dispatch') as dispatch:
   for lock in (admin.LOCK_PATH,admin.SHARED_LOCK_PATH):
    with self.subTest(lock=lock.name):
     fd=self.hold(lock)
     try:
      errors=io.StringIO()
      with contextlib.redirect_stderr(errors):admin.main()
      self.assertIn(lock.name,errors.getvalue())
      self.assertIn('rinviata',errors.getvalue())
      self.assertEqual(request.read_bytes(),original)
      self.assertFalse((self.p/'request420.json').exists())
      take.assert_not_called()
      dispatch.assert_not_called()
     finally:os.close(fd)
   with admin.admin_lock():pass
 def test_worker_reports_other_lock_errors(self):
  (self.p/'update-request.json').write_bytes(b'{}')
  with patch.object(admin.m,'STATE',self.p),patch.object(sys,'argv',['backup_admin.py','web-worker']),patch.object(admin.fcntl,'flock',side_effect=OSError(errno.EIO,'fixture')):
   with self.assertRaises(OSError) as exc:admin.main()
   self.assertEqual(exc.exception.errno,errno.EIO)
 def test_immediate_local(self):
  fd=self.hold(admin.LOCK_PATH)
  try:
   with self.assertRaisesRegex(admin.LockBusy,'retention.lock'):
    with admin.admin_lock():self.fail('body entered')
  finally:os.close(fd)
 def test_immediate_shared_releases_local(self):
  fd=self.hold(admin.SHARED_LOCK_PATH)
  try:
   with self.assertRaisesRegex(admin.LockBusy,'software.lock'):
    with admin.admin_lock():self.fail('body entered')
   x=self.hold(admin.LOCK_PATH);os.close(x)
  finally:os.close(fd)
 def test_transient_contention(self):
  fd=self.hold(admin.SHARED_LOCK_PATH)
  t=threading.Timer(.15,os.close,args=(fd,));t.start()
  try:
   with admin.admin_lock(wait_seconds=2):
    with self.assertRaises(BlockingIOError):self.hold(admin.SHARED_LOCK_PATH)
  finally:t.join()
 def test_bounded_contention(self):
  fd=self.hold(admin.LOCK_PATH);start=time.monotonic()
  try:
   with self.assertRaisesRegex(admin.LockBusy,'retention.lock'):
    with admin.admin_lock(wait_seconds=.15):self.fail('body entered')
   self.assertGreaterEqual(time.monotonic()-start,.13);self.assertLess(time.monotonic()-start,1)
  finally:os.close(fd)
 def test_no_retry_body(self):
  calls=0
  with self.assertRaisesRegex(admin.LockBusy,'body error'):
   with admin.admin_lock(wait_seconds=1):
    calls+=1;raise admin.LockBusy('body error')
  self.assertEqual(calls,1)
  with admin.admin_lock():pass
 def test_other_errno_not_contention(self):
  with patch.object(admin.fcntl,'flock',side_effect=OSError(errno.EIO,'fixture')):
   with self.assertRaises(OSError) as exc:admin.acquire_exclusive(0,'fixture')
   self.assertEqual(exc.exception.errno,errno.EIO)
 def test_insecure_lock_rejected(self):
  admin.LOCK_PATH.touch(mode=0o644)
  with self.assertRaisesRegex(RuntimeError,'Lock non sicuro'):
   with admin.admin_lock():self.fail('body entered')
 def test_symlink_rejected(self):
  p=self.p/'other';p.touch(mode=0o600);admin.SHARED_LOCK_PATH.symlink_to(p)
  with self.assertRaises(OSError):
   with admin.admin_lock():self.fail('body entered')
 def test_invalid_budget(self):
  for t in [-1,61,float('nan'),None]:
   with self.assertRaises(ValueError):
    with admin.admin_lock(wait_seconds=t):self.fail('body entered')
 def test_worker_fallback_preserves_exclusion_and_rejects_other_errors(self):
  fd=self.hold(admin.SHARED_LOCK_PATH)
  original=os.open
  fault=errno.EROFS
  def restricted(name,flags,*args,**kwargs):
   if name==admin.SHARED_LOCK_PATH.name and flags & os.O_CREAT:
    raise OSError(fault,'fixture')
   return original(name,flags,*args,**kwargs)
  with patch.object(os,'open',side_effect=restricted),patch.object(os,'fstatvfs') as vf:
   vf.return_value.f_flag=os.ST_RDONLY
   try:
    with self.assertRaises(OSError):
     with admin.admin_lock():self.fail('CLI fallback')
    with self.assertRaises(admin.LockBusy):
     with admin.admin_lock(worker_readonly=True):self.fail('concurrent owner')
   finally:os.close(fd)
   with admin.admin_lock(worker_readonly=True):
    with self.assertRaises(BlockingIOError):
     self.hold(admin.SHARED_LOCK_PATH)
   vf.return_value.f_flag=0
   with self.assertRaisesRegex(RuntimeError,'Mount'):
    with admin.admin_lock(worker_readonly=True):self.fail('writable mount')
   vf.return_value.f_flag=os.ST_RDONLY
   fault=errno.EACCES
   with self.assertRaises(PermissionError):
    with admin.admin_lock(worker_readonly=True):self.fail('permission fallback')
   fault=errno.EROFS
   admin.SHARED_LOCK_PATH.unlink()
   with self.assertRaises(FileNotFoundError):
    with admin.admin_lock(worker_readonly=True):self.fail('missing file')
   self.assertFalse(admin.SHARED_LOCK_PATH.exists())
 def test_registry_six_versions(self):
  package=Path(admin.__file__).parent/'MailGuard_Rspamd_4.4.16_UPDATE_SSH.zip'
  with zipfile.ZipFile(package) as z:payload={n:z.read(n) for n in ('mailguard.py','mailguard_modules316.zip')}
  with patch.dict(admin.KNOWN,clear=False):
   admin.register_4416(payload);admin.persist_registry();p=self.p/'known4411.json';self.assertGreater(p.stat().st_size,512);self.assertLessEqual(p.stat().st_size,1024);admin.load_registry()
   data=json.loads(p.read_bytes());self.assertEqual(set(data),{'4.4.11','4.4.12','4.4.13','4.4.14','4.4.15','4.4.16'});data['4.4.13'][0]='0'*64;p.write_text(json.dumps(data))
   with self.assertRaisesRegex(RuntimeError,'storico'):admin.load_registry()
 def test_previous_registry(self):
  for versions in [('4.4.11',),('4.4.11','4.4.12'),('4.4.11','4.4.12','4.4.13'),('4.4.11','4.4.12','4.4.13','4.4.14'),('4.4.11','4.4.12','4.4.13','4.4.14','4.4.15')]:
   p=self.p/'known4411.json';p.write_text(json.dumps({v:list(admin.KNOWN[v]) for v in versions}));p.chmod(0o600);admin.load_registry()
if __name__=='__main__':unittest.main(verbosity=2)
