"""Exercise the actual installer, backup and rollback in an ephemeral QA runner.

The deployment service manager and health responses are simulated. A
separate disposable recovery test uses real transient units when available.
No live mail, system configuration changes, or pre-existing database.
"""
from contextlib import ExitStack, closing
import io
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[1]
CANDIDATE = Path(sys.argv.pop(1)).resolve()
sys.path.insert(0, str(CANDIDATE))
import install_4416 as installer

admin = installer.admin
m = installer.m
OLD = '4.4.12'
NEW = '4.4.16'
ARCHIVE = 'MailGuard_Rspamd_{}_UPDATE_SSH.zip'
PACKAGE = CANDIDATE / ARCHIVE.format(NEW)
HISTORICAL = ROOT / 'mailguard' / OLD / ARCHIVE.format(OLD)


def payload(path):
    with zipfile.ZipFile(path) as z:
        return {n: z.read(n) for n in ('mailguard.py', 'mailguard_modules316.zip')}


class Deployment(unittest.TestCase):
    def setUp(self):
        self.assertEqual(os.geteuid(), 0, 'Use an isolated QA runner for ownership checks')
        stack = ExitStack()
        self.addCleanup(stack.close)
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='mg4416-txn-')))
        app = root / 'app'
        state = root / 'state'
        for folder in (app, state, root / 'update', root / 'backups', root / 'tools'):
            folder.mkdir(mode=0o700)
        stack.enter_context(patch.multiple(
            m, APP=app / 'mailguard.py', MOD=app / 'mailguard_modules316.zip',
            STATE=state, UPDATE=root / 'update', DB=state / 'mailguard.sqlite3',
            WEB=root / 'web.json', BACKUP_GUARD=root / 'guard', BACKUP_ROOT=root / 'backups'))
        stack.enter_context(patch.multiple(
            admin, LOCK_PATH=root / 'retention.lock', SHARED_LOCK_PATH=root / 'shared.lock',
            INSTALL_DIR=root / 'tools', LAUNCHER=root / 'mailguard-backup'))
        stack.enter_context(patch.dict(admin.KNOWN))
        self.versions = {OLD: payload(HISTORICAL), NEW: payload(PACKAGE)}
        self.new = self.versions[NEW]
        admin.register_4416(self.new)
        for name, data in self.versions[OLD].items():
            (app / name).write_bytes(data)
        self.worker = app / 'update_worker.py'
        self.worker.write_bytes((HISTORICAL.parent / self.worker.name).read_bytes())
        m.WEB.write_text('{}')
        self.registry = admin.INSTALL_DIR / 'known4411.json'
        self.initial = json.dumps({v: admin.KNOWN[v] for v in ('4.4.11', OLD)}).encode()
        m.save_private(self.registry, self.initial)
        for name in ('backup_admin.py', 'full_update.py', 'install_401.py'):
            m.save_private(admin.INSTALL_DIR / name, (HISTORICAL.parent / name).read_bytes())
        m.save_private(admin.INSTALL_DIR / 'staged.zip', HISTORICAL.read_bytes())
        with closing(sqlite3.connect(m.DB)) as db:
            db.executescript("""
                CREATE TABLE accounts(id INTEGER PRIMARY KEY, rev INTEGER, enabled INTEGER, active INTEGER);
                INSERT INTO accounts VALUES(1,10,0,0);
                CREATE TABLE manual_tasks(id INTEGER, state TEXT);
                CREATE TABLE move_intent(account INTEGER PRIMARY KEY);
                CREATE TABLE learn_intent(account INTEGER, fingerprint TEXT);
                CREATE TABLE professional_learn_uncertain(account INTEGER, fingerprint TEXT, acknowledged INTEGER);
                CREATE TABLE restore_batch_v318(account INTEGER);
                CREATE TABLE retained(value TEXT);
                INSERT INTO retained VALUES('before');
            """)
        self.running = {m.CORE, m.PROXY, m.WATCHDOG_TIMER, installer.TIMER}
        self.failed = set()
        self.checks = []
        stack.enter_context(patch.multiple(
            m, active=self.running.__contains__, cmd=self.command, wait_health=self.health,
            stop_both=lambda: self.running.difference_update((m.CORE, m.PROXY)),
            start_both=lambda: self.running.update((m.CORE, m.PROXY))))
        stack.enter_context(patch.object(m.subprocess, 'run', side_effect=AssertionError('unexpected command')))
        self.assertEqual(admin.current_payload()[0], OLD)

    def command(self, *args, **kwargs):
        self.assertEqual(args[0], 'systemctl')
        if args[1] == 'show':
            return {'LoadState': 'loaded', 'MainPID': str(os.getpid()),
                    'ExecStart': 'python3 /opt/iptm-mailguard/update_worker.py'}[args[4]]
        self.assertIn(args[2], (m.WATCHDOG_TIMER, installer.TIMER))
        if args[1] == 'start':
            self.running.add(args[2])
        elif args[1] == 'stop':
            self.running.remove(args[2])
        else:
            self.fail('unexpected systemd operation')
        return ''

    def health(self, version):
        self.checks.append(version)
        self.assertTrue({m.CORE, m.PROXY} <= self.running)
        for name, expected in self.versions[version].items():
            self.assertEqual((m.APP.parent / name).read_bytes(), expected)
        return version not in self.failed

    def assert_finished(self, source, target, phase, running):
        journal = json.loads(admin.operation_file().read_bytes())
        self.assertEqual((journal['source'], journal['target'], journal['phase']),
                         (source, target, phase))
        self.assertEqual(admin.current_payload()[0], running)
        self.assertEqual(self.running, {m.CORE, m.PROXY, m.WATCHDOG_TIMER, installer.TIMER})
        for path in (m.UPDATE / 'maintenance', m.STATE / 'maintenance-v317',
                     admin.INSTALL_DIR / 'admin-txn420'):
            self.assertFalse(os.path.lexists(path))
        with admin.admin_lock():
            admin.check_journal()

    def queue(self, action='official430'):
        request = m.STATE / 'update-request.json'
        data = {'action': action}
        if action == 'official430':
            data.update(version=NEW,sha256='a'*64,allow_unsigned=False)
        m.save_private(request, json.dumps(data).encode())
        return request

    def worker_once(self):
        # The disposable directory belongs to this QA process.
        with patch.object(admin.pwd, 'getpwnam') as user:
            user.return_value.pw_uid = os.geteuid()
            admin.worker()

    def legacy_job(self):
        d = dict(phase='installing', version=NEW, source=OLD, token='b'*64, time=10)
        m.save_private(admin.INSTALL_DIR / 'full-job430.json', json.dumps(d).encode())
        return d

    def test_worker_schedule_separates_private_state_and_installs_once(self):
        full = installer.full_update
        request = self.queue()
        before = {p: p.read_bytes() for p in admin.INSTALL_DIR.iterdir()}
        with patch.object(m, 'cmd') as command:
            self.worker_once()
            self.assertFalse(request.exists())
            command.assert_called_once()
            args = command.call_args.args
            self.assertEqual(args[:2], ('systemd-run', '--unit=' + full.JOB_UNIT))
            self.assertEqual(args[-4:], ('/usr/bin/python3', '-I', str(full.HERE/'full_update.py'), '--apply'))
            job = full.read_job()
            self.assertEqual(job['phase'], 'scheduled')
            self.assertEqual(job['feed_sha256'],'a'*64)
            self.assertNotIn('allow_unsigned',job)
            self.assertNotIn(job['token'], (m.UPDATE/'full-status430.json').read_text())
            self.assertNotIn(job['token'], args)
            self.assertEqual({p: p.read_bytes() for p in admin.INSTALL_DIR.iterdir()}, before)
            parent = full.job_path().parent
            self.assertEqual(parent.parent, m.UPDATE)
            self.assertEqual(parent.stat().st_mode & 0o777, 0o700)
            for path in (full.job_path(), parent / 'request420.json'):
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            again = self.queue()
            self.worker_once()
            command.assert_called_once()
            self.assertTrue(again.exists())
            again.unlink()
        with self.assertRaises(RuntimeError):
            installer.apply(self.new, PACKAGE)
        job = full.save(job, 'downloading', 'test')
        job = full.save(job, 'installing', 'test')
        with patch.dict(os.environ, MAILGUARD_FULL_JOB_TOKEN=job['token']):
            installer.apply(self.new, PACKAGE)
        self.assert_finished(OLD, NEW, 'complete', NEW)
        full.save(job, 'complete', 'test')
        self.assertFalse(full.pending())
        with self.assertRaises(RuntimeError):
            full.save(job, 'installing', 'test')

    def test_status_failure_does_not_prevent_scheduling_or_completion(self):
        full=installer.full_update
        request=self.queue()
        archive=b'PK\x03\x04'+b'a'*100
        request.write_bytes(b'MG-ZIP-1 4.4.16\n'+archive)
        with patch.object(m,'cmd') as command, patch.object(full,'status',side_effect=OSError('synthetic disk error')):
            self.worker_once()
            command.assert_called_once()
            job=full.read_job()
            self.assertEqual(job['phase'],'scheduled')
            self.assertEqual(full.upload_path().read_bytes(),archive)
            job=full.save(job,'downloading','test')
            job=full.save(job,'installing','test')
            full.clear_upload()
            full.save(job,'complete','test')
        self.assertFalse(full.pending())
        self.worker_once()
        data=json.loads((m.UPDATE/'full-status430.json').read_bytes())
        self.assertEqual(data['phase'],'complete')
        self.assertNotIn('token',data)

    def test_expired_scheduled_job_is_never_replayed(self):
        full=installer.full_update
        with patch.object(m,'cmd'):
            full.schedule(NEW,upload=b'PK\x03\x04payload')
        job=dict(full.read_job(),time=1)
        admin.atomic_private(full.job_path(),json.dumps(job).encode())
        def unit_state(*args,**kwargs):
            self.assertEqual(args[:2],('systemctl','show'))
            if args[2].endswith('.service'):
                return 'LoadState=loaded\nActiveState=activating\nMainPID=42'
            return 'LoadState=loaded\nActiveState=inactive'
        with patch.object(m,'cmd',side_effect=unit_state):
            self.worker_once()
            self.assertTrue(full.pending())
        with patch.object(m,'cmd',return_value='LoadState=not-found\nActiveState=inactive') as command:
            self.worker_once()
            self.assertFalse(full.pending())
            self.assertEqual(command.call_count,2)
            self.assertTrue(all(call.args[:2]==('systemctl','show') for call in command.call_args_list))
        self.assertEqual(full.read_job()['phase'],'failed')
        self.assertFalse(full.upload_path().exists())
        self.assertEqual(admin.current_payload()[0],OLD)

    def test_transient_timer_start_failure_does_not_replay_install(self):
        calls=[]
        def command(*args,**kwargs):
            if args[:3]==('systemctl','start',installer.TIMER):
                calls.append(args)
                if len(calls)==1:raise RuntimeError('temporary systemd failure')
            return self.command(*args,**kwargs)
        with patch.object(m,'cmd',side_effect=command), patch.object(installer.time,'sleep'):
            installer.apply(self.new,PACKAGE)
        self.assertEqual(len(calls),2)
        self.assert_finished(OLD,NEW,'complete',NEW)

    def test_old_job_owns_upgrade_and_token(self):
        full = installer.full_update
        d = self.legacy_job()
        with patch.dict(os.environ, MAILGUARD_FULL_JOB_TOKEN='a'*64):
            with self.assertRaises(RuntimeError):
                installer.apply(self.new, PACKAGE)
        with patch.dict(os.environ, MAILGUARD_FULL_JOB_TOKEN=d['token']):
            installer.apply(self.new, PACKAGE)
        self.assert_finished(OLD, NEW, 'complete', NEW)
        full.save(d, 'complete', 'test')
        self.assertFalse(full.job_path().exists())
        self.assertEqual(full.read_job()['phase'], 'complete')

    def test_conflicting_pending_jobs_block_both_paths(self):
        full = installer.full_update
        d = self.legacy_job()
        m.save_private(full.job_path(create=True), json.dumps(dict(d, token='c'*64)).encode())
        with self.assertRaisesRegex(RuntimeError, 'Due aggiornamenti'):
            installer.apply(self.new, PACKAGE)
        self.assertEqual(admin.current_payload()[0], OLD)

    def test_interrupted_request_blocks_installer_and_worker_in_either_location(self):
        for path in (admin.INSTALL_DIR/'request420.json', admin.worker_journal('request420.json', create=True)):
            with self.subTest(path=path):
                m.save_private(path, b'{"phase":"claimed"}')
                with self.assertRaisesRegex(RuntimeError, 'Richiesta precedente'):
                    installer.apply(self.new, PACKAGE)
                request = self.queue()
                with self.assertRaisesRegex(RuntimeError, 'Richiesta precedente'):
                    self.worker_once()
                self.assertTrue(request.exists())
                self.assertEqual(admin.current_payload()[0], OLD)
                request.unlink()
                path.unlink()

    def test_worker_rejects_unsafe_journals_before_claiming(self):
        request = self.queue()
        folder = installer.full_update.job_path().parent
        folder.symlink_to(m.STATE, target_is_directory=True)
        with self.assertRaises(RuntimeError):
            self.worker_once()
        folder.unlink()
        folder.mkdir(mode=0o700)
        folder.chmod(0o750)
        with self.assertRaises(RuntimeError):
            self.worker_once()
        folder.chmod(0o700)
        installer.full_update.job_path().symlink_to(m.WEB)
        with self.assertRaises(RuntimeError):
            self.worker_once()
        self.assertTrue(request.exists())
        self.assertEqual(m.WEB.read_bytes(), b'{}')

    def test_restricted_worker_does_not_begin_in_process_maintenance(self):
        for action in ('prune410', 'install410', 'rollback410'):
            with self.subTest(action=action):
                self.queue(action)
                with patch.object(os, 'statvfs') as fs, patch.object(admin, 'dispatch') as dispatch:
                    fs.return_value.f_flag = os.ST_RDONLY
                    with self.assertRaisesRegex(RuntimeError, 'SSH'):
                        self.worker_once()
                    dispatch.assert_not_called()
                marker = admin.worker_journal('request420.json')
                self.assertEqual(json.loads(marker.read_bytes())['phase'], 'failed')
                self.assertFalse((m.UPDATE/'maintenance').exists())
                self.assertFalse(admin.operation_file().exists())

    def test_invalid_request_never_leaves_a_claim(self):
        request = self.queue()
        request.write_bytes(b'null')
        with self.assertRaises(RuntimeError):
            self.worker_once()
        self.assertFalse(request.exists())
        admin.check_requests()
        self.assertFalse(installer.full_update.pending())

    def test_unsigned_upload_needs_consent_and_an_independent_trust_anchor(self):
        full = installer.full_update
        out=io.BytesIO()
        with zipfile.ZipFile(out,'w') as stream:stream.writestr('fixture',b'fixture'*64000)
        data=out.getvalue()
        name = 'MailGuard_Rspamd_' + NEW + '_AGGIORNAMENTO_COMPLETO.zip'
        client=full.feed_client(OLD)
        with patch.object(client,'download',return_value=data) as get:
            with self.assertRaises(RuntimeError):full.official_archive(NEW,client=client,digest='d'*64)
            self.assertEqual(full.official_archive(NEW,client=client,digest='d'*64,allow_unsigned=True),data)
            get.assert_called_with(NEW,'d'*64)
        with patch.object(client,'status',return_value=dict(available=False)):
            with self.assertRaises(RuntimeError):
                full.official_archive(NEW,data,client=client,allow_unsigned=True)
        offline = admin.INSTALL_DIR/name
        m.save_private(offline, data)
        with patch.object(client,'download',side_effect=AssertionError('unexpected network')):
            with self.assertRaises(RuntimeError):full.official_archive(NEW,data,client=client)
            self.assertEqual(full.official_archive(NEW,data,client=client,allow_unsigned=True),data)
            with self.assertRaises(RuntimeError):
                full.official_archive(NEW,data.replace(b'fixture',b'invalid',1),client=client,allow_unsigned=True)
            offline.chmod(0o644)
            with self.assertRaises(RuntimeError):
                full.official_archive(NEW,data,client=client,allow_unsigned=True)

    def test_binary_request_is_single_use_and_rechecked_by_installer(self):
        full = installer.full_update
        request = self.queue()
        archive = b'PK\x03\x04' + b'x'*430000
        request.write_bytes(b'MG-ZIP-1 4.4.16\n'+archive)
        with patch.object(m,'cmd') as command:
            self.worker_once()
            command.assert_called_once()
        job = full.read_job()
        self.assertEqual(job['upload_bytes'],len(archive))
        self.assertEqual(full.upload_path().read_bytes(),archive)
        self.assertEqual(full.upload_path().stat().st_mode & 0o777, 0o600)
        self.assertNotIn('upload_bytes', (m.UPDATE/'full-status430.json').read_text())
        self.assertFalse(request.exists())
        full.upload_path().write_bytes(archive[:-1]+b'y')
        with patch.object(full.SignedFeed,'download',side_effect=AssertionError('unexpected network')), patch.object(full,'extract_verified') as extract:
            with self.assertRaisesRegex(RuntimeError,'cambiato'):
                full.apply()
            extract.assert_not_called()
        self.assertEqual(full.read_job()['phase'],'failed')
        self.assertFalse(full.upload_path().exists())
        self.assertEqual(admin.current_payload()[0], OLD)

    def test_disallow_untrusted_zip_metadata_and_json_upload(self):
        for raw in (b'MG-ZIP-1 ../../path\nPK\x03\x04test', b'MG-ZIP-1 4.4.16\ntext',
                    b'MG-ZIP-2 4.4.16 --allow\nPK\x03\x04test', b'{"action":"official430","version":"4.4.16"}',
                    b'{"action":"feed-check","feed_url":"https://untrusted.example"}',
                    b'{"action":"official430","action":"feed-check"}',
                    b'x'*1025, b'{"action":"file4414","version":"4.4.16","archive":"fake"}'):
            self.queue().write_bytes(raw)
            with self.assertRaises(RuntimeError):
                self.worker_once()
            self.assertFalse(installer.full_update.pending())
            self.assertFalse(installer.full_update.upload_path().exists())
            self.assertEqual(admin.current_payload()[0], OLD)

    def test_refused_schedule_does_not_repeat(self):
        request = self.queue()
        with patch.object(m, 'cmd', side_effect=RuntimeError('test')) as run:
            with self.assertRaises(RuntimeError):
                self.worker_once()
            self.assertFalse(request.exists())
            self.assertEqual(installer.full_update.read_job()['phase'], 'failed')
            self.worker_once()
            run.assert_called_once()

    def test_failed_health_restores_runtime_and_admin(self):
        self.failed.add(NEW)
        before = {p: p.read_bytes() for p in admin.INSTALL_DIR.iterdir()}
        with self.assertRaisesRegex(RuntimeError, 'Health check'):
            installer.apply(self.new, PACKAGE)
        self.assert_finished(OLD, NEW, 'reverted', OLD)
        self.assertEqual(self.checks, [NEW, OLD])
        for path, data in before.items():
            self.assertEqual(path.read_bytes(), data)
        self.assertEqual(self.worker.read_bytes(), (HISTORICAL.parent / self.worker.name).read_bytes())
        self.assertFalse(admin.LAUNCHER.exists())
        self.assertFalse((admin.INSTALL_DIR / 'previous-update-worker.py').exists())

    def test_upgrade_and_application_rollback_preserve_newer_rows(self):
        installer.apply(self.new, PACKAGE)
        self.assert_finished(OLD, NEW, 'complete', NEW)
        self.assertEqual(set(json.loads(self.registry.read_bytes())), {'4.4.11', OLD, '4.4.13','4.4.14','4.4.15', NEW})
        admin.load_registry()
        self.assertEqual(admin.staged_payload()[0], NEW)
        valid, ignored = admin.inventory()
        self.assertEqual(ignored, [])
        self.assertEqual([(v, ok) for _, _, v, ok in valid], [(OLD, True)])
        backup = valid[0][1]
        admin.verify_db(backup)
        with closing(sqlite3.connect(m.DB)) as db:
            db.execute("INSERT INTO retained VALUES('after')")
            db.commit()
        with admin.admin_lock():
            admin.rollback(1, True, copy_id=backup.name)
        self.assert_finished(NEW, OLD, 'complete', OLD)
        with closing(sqlite3.connect(m.DB)) as db:
            self.assertEqual(db.execute('PRAGMA quick_check').fetchall(), [('ok',)])
            self.assertEqual(db.execute('SELECT value FROM retained ORDER BY rowid').fetchall(),
                             [('before',), ('after',)])

    def test_pending_action_blocks_update(self):
        with closing(sqlite3.connect(m.DB)) as db:
            db.execute('INSERT INTO move_intent VALUES (1)')
            db.commit()
        with self.assertRaisesRegex(RuntimeError, 'Intenti ancora presenti'):
            installer.apply(self.new, PACKAGE)
        self.assert_finished(OLD, NEW, 'reverted', OLD)
        self.assertEqual(self.registry.read_bytes(), self.initial)
        self.assertEqual(m.snapshot(), ([], 1, 0))

    def test_interrupted_journal_blocks_before_replacement(self):
        admin.operation_status('replacing', OLD, NEW)
        with self.assertRaisesRegex(RuntimeError, 'precedente interrotto'):
            installer.apply(self.new, PACKAGE)
        self.assertEqual(admin.current_payload()[0], OLD)
        self.assertEqual(self.registry.read_bytes(), self.initial)
        self.assertTrue(m.active(installer.TIMER))
        self.assertEqual(self.checks, [])


@unittest.skipUnless(Path('/run/systemd/system').is_dir() and os.geteuid()==0,
                     'requires systemd in the isolated QA runner')
class RecoverySandbox(unittest.TestCase):
    def test_isolated_backup_reader_on_synthetic_sqlite(self):
        import runpy
        check = runpy.run_path(str(ROOT/'tools/recupero_dietpi.py'))
        out = {}
        try:
            profile = check['probe'](out)
        finally:
            print('QA isolated probe', out, flush=True)
        with tempfile.TemporaryDirectory() as folder:
            snapshot = Path(folder)/'sample.sqlite3'
            with closing(sqlite3.connect(snapshot)) as db:
                db.executescript("""
                    CREATE TABLE manual_tasks(state);
                    CREATE TABLE move_intent(id);
                    CREATE TABLE learn_intent(account, fingerprint);
                    CREATE TABLE professional_learn_uncertain(account, fingerprint, acknowledged);
                    INSERT INTO move_intent VALUES (1);
                """)
            original = snapshot.read_bytes()
            with snapshot.open('rb', buffering=0) as src:
                result = check['exercise']('sqlite', src, len(original), profile)
            self.assertEqual(result, {'attivita_in_corso':False,'spostamenti_pendenti':True,
                                      'apprendimenti_incerti':False})
            self.assertEqual(snapshot.read_bytes(), original)
            # A synthetically invalid RDB must never succeed or leak diagnostics.
            with snapshot.open('rb', buffering=0) as src:
                result = check['exercise']('redis', src, len(original), profile)
            self.assertIn(result, ('strumento Redis assente','verifica RDB fallita'))
            print('QA RDB negative control:', result, flush=True)


if __name__ == '__main__':
    os.umask(0o077)
    unittest.main(verbosity=2)
