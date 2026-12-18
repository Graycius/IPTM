#!/usr/bin/env python3
import contextlib,errno,fcntl,os,pathlib,sys,tempfile,time,unittest
from types import SimpleNamespace
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'extensions'))
import operator_insights as a

class Broker(unittest.TestCase):
    def req(self,start=False):
        data={k:0 for k in a.MAILGUARD_NUMBERS};data.update({k:False for k in a.MAILGUARD_FLAGS});data['worker_healthy']=True
        return dict(created=int(time.time()),start=start,data=data)
    def test_contract(self):
        r=self.req();self.assertEqual(a.mailguard_request(r),r['data'])
        for bad in (dict(r,url='http://bad'),dict(r,data=dict(r['data'],prompt='x')),dict(r,created=0),dict(r,start=1)):
            with self.assertRaises(ValueError):a.mailguard_request(bad)
    def test_native_priority(self):
        with patch.object(a,'aactive',side_effect=lambda u:u=='iptm-advisor'),patch.object(a,'local_start') as start:
            self.assertEqual(a.mailguard_diagnose(self.req(True))['state'],'busy');start.assert_not_called()
    def test_periodic_never_starts(self):
        with patch.object(a,'aactive',return_value=False),patch.object(a,'metrics',return_value={'available_mb':900}),patch.object(a,'require_no_browser_upload'),patch.object(a,'aload',return_value={'model':'remembered'}),patch.object(a,'local_start') as start:
            self.assertEqual(a.mailguard_diagnose(self.req())['state'],'native');start.assert_not_called()
    def test_shared_runtime_already_active(self):
        with patch.object(a,'aactive',side_effect=lambda u:u==a.LOCAL_UNIT),patch.object(a,'metrics',return_value={'available_mb':900}),patch.object(a,'require_no_browser_upload'),patch.object(a,'aload',return_value={'model':'test','owner':'iptm'}),patch.object(a,'managed_key',return_value='b'*64),patch.object(a,'ahttp',return_value={'choices':[{'message':{'content':'ok '+('b'*64)}}]}) as request,patch.object(a,'local_start') as start,patch.object(a,'release_shared_runtime') as stop:
            result=a.mailguard_diagnose(self.req(True));self.assertEqual(result['state'],'ready');self.assertNotIn('b'*64,result['answer']);start.assert_not_called();stop.assert_not_called();self.assertEqual(request.call_args.args[0],'http://127.0.0.1:8080/v1/chat/completions')
    def test_never_stop_user_runtime(self):
        with patch.object(a,'aload',return_value={'owner':'iptm'}),patch.object(a,'aactive') as active,patch.object(a,'asave') as save:
            a.release_shared_runtime();active.assert_not_called();save.assert_not_called()

    def test_readonly_invocation_holds_both_locks_and_never_replays(self):
        for flags in ((True, False), (False, True), (True, True)):
            with self.subTest(flags=flags), patch.object(a,'advisor_dir'), \
                    patch.object(a,'_mailguard_lock',side_effect=flags) as lock, \
                    patch.object(a,'arequest',return_value=self.req()) as request, \
                    patch.object(a,'mailguard_diagnose',side_effect=OSError(errno.EROFS,'body')) as body:
                with self.assertRaises(OSError):
                    a.advisor_main('mailguard-diagnose')
                self.assertEqual([x.args[1] for x in lock.call_args_list],
                                 [pathlib.Path('/run/iptm-software-update.lock'),a.ADIR/'control.lock'])
                request.assert_called_once()
                body.assert_called_once_with(request.return_value,existing_only=True)

    def test_readonly_only_reuses_an_active_model(self):
        with contextlib.ExitStack() as stack:
            def replace(name, **kwargs):
                return stack.enter_context(patch.object(a,name,**kwargs))
            replace('metrics',return_value={'available_mb':900})
            replace('require_no_browser_upload')
            replace('managed_key',return_value='b'*64)
            active=replace('aactive',return_value=False)
            state=replace('aload',return_value={'model':'test-local'})
            start=replace('local_start')
            stop=replace('release_shared_runtime')
            save=replace('asave')
            http=replace('ahttp',return_value={'choices':[{'message':{'content':'ok'}}]})
            self.assertEqual(a.mailguard_diagnose(self.req(True),existing_only=True)['state'],'native')
            active.side_effect=lambda unit:unit==a.LOCAL_UNIT
            self.assertEqual(a.mailguard_diagnose(self.req(),existing_only=True)['state'],'ready')
            state.return_value={'owner':'mailguard'}
            self.assertEqual(a.mailguard_diagnose(self.req(),existing_only=True)['state'],'busy')
            start.assert_not_called()
            stop.assert_not_called()
            save.assert_not_called()
            http.assert_called_once()


class ReadOnlyLocks(unittest.TestCase):
    def setUp(self):
        self.stack=contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.dir=pathlib.Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.path=self.dir/'control.lock'
        self.path.touch(mode=0o600)
        # CI may be unprivileged. Simulate only the mount flag, root ownership
        # and EROFS on open for writing. The two competing flocks are real.
        original=os.fstat
        def metadata(fd):
            st=original(fd)
            return SimpleNamespace(st_mode=st.st_mode,st_uid=0,st_nlink=st.st_nlink,
                                   st_dev=st.st_dev,st_ino=st.st_ino)
        self.stack.enter_context(patch.object(os,'fstat',side_effect=metadata))
        self.mount=self.stack.enter_context(patch.object(os,'fstatvfs',
                                return_value=SimpleNamespace(f_flag=os.ST_RDONLY)))
        self.regular=self.stack.enter_context(patch.object(a,'domain_lock',
                                side_effect=OSError(errno.EROFS,'readonly')))

    def acquire(self):
        with contextlib.ExitStack() as locks:
            a._mailguard_lock(locks,self.path)

    def test_exclusion_both_directions(self):
        with self.path.open('r+b') as writable:
            with contextlib.ExitStack() as locks:
                self.assertTrue(a._mailguard_lock(locks,self.path))
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(writable,fcntl.LOCK_EX|fcntl.LOCK_NB)
            fcntl.flock(writable,fcntl.LOCK_EX|fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):
                self.acquire()

    def test_only_erofs_allows_fallback(self):
        for number in (errno.EACCES,errno.EAGAIN,errno.EIO):
            self.regular.side_effect=OSError(number,'unavailable')
            with self.assertRaises(OSError) as exc:self.acquire()
            self.assertEqual(exc.exception.errno,number)
        self.mount.assert_not_called()

    def test_reject_writable_mount_or_unsafe_inode(self):
        self.mount.return_value.f_flag=0
        with self.assertRaises(ValueError):self.acquire()
        self.mount.return_value.f_flag=os.ST_RDONLY
        self.path.chmod(0o644)
        with self.assertRaises(ValueError):self.acquire()
        self.path.chmod(0o600)
        os.link(self.path,self.dir/'alias')
        with self.assertRaises(ValueError):self.acquire()

    def test_missing_and_indirect_file(self):
        self.path.unlink()
        with self.assertRaises(FileNotFoundError):self.acquire()
        self.assertFalse(self.path.exists())
        self.path.symlink_to(self.dir/'other')
        with self.assertRaises(OSError):self.acquire()

if __name__=='__main__':unittest.main(verbosity=2)
