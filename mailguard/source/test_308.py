"""Recovery tests with local SQLite and simulated connection faults, no provider access."""
import contextlib, imaplib, socket, ssl, time, unittest, urllib.error
from unittest.mock import patch
import mailguard as m
import upgrade308 as u
import test_284
from test_284 import IMAP, RAW

class Recovery(unittest.TestCase):
    setUp=test_284.Feature.setUp
    account=test_284.Feature.account
    action=test_284.Feature.action
    stat=test_284.Feature.stat
    def retry(self):
        with m.db() as c: return c.execute('SELECT failures,next_try FROM account_retry WHERE account=1').fetchone()
    def test_dns_recovery_preserves_state_and_resumes(self):
        with m.db() as c: c.execute('UPDATE accounts SET active=1,cursor=10')
        a=self.account()
        for delay in (10,20,40,80,120,120):
            with patch.object(m,'authenticated_mailbox',side_effect=socket.gaierror(socket.EAI_AGAIN,'private response')):
                m.scan(a)
            self.assertIn('Errore DNS temporaneamente indisponibile',self.account()['status'])
            self.assertNotIn('private response',self.account()['status'])
            self.assertEqual(self.account()['cursor'],10)
            self.assertEqual(self.account()['active'],1)
            self.assertTrue(0<self.retry()[1]-int(time.time())<=delay)
        with m.db() as c:
            self.assertEqual(c.execute("SELECT checked,pending FROM scan_progress WHERE folder='INBOX'").fetchone()[:],(1,0))
            c.execute('UPDATE account_retry SET next_try=0')
        im=IMAP(); details=dict(base=10,adjustment=0,signals=[],symbols=[],mode='observe',engine='rspamd')
        with patch.object(m,'authenticated_mailbox',return_value=contextlib.nullcontext(im)),patch.object(m,'scan_search',return_value=([11],11,1)),patch.object(m,'batch_sizes',return_value={11:len(RAW)}),patch.object(m,'evaluate_message',return_value=(10,details)):
            m.scan(self.account())
        self.assertEqual(self.account()['cursor'],11);self.assertEqual(self.stat()['automatic'],1);self.assertIsNone(self.retry())
    def test_dns_wrapped_and_tls_auth_distinct(self):
        for exc,prefix in [(urllib.error.URLError(socket.gaierror(socket.EAI_AGAIN,'secret')),'DNS'),(ssl.SSLCertVerificationError('secret'),'TLS: certificato'),(m.IMAPAuthError('secret'),'Autenticazione'),(imaplib.IMAP4.abort('secret'),'Connessione'),(socket.gaierror(socket.EAI_NONAME,'secret'),'DNS: nome')]:
            self.assertTrue(m.recovery_kind(exc)[0].startswith(prefix))
        self.assertIsNone(m.recovery_kind(ValueError('secret')))
    def test_sync_and_extra_not_dispatched_during_backoff(self):
        a=self.account();m.recovery_backoff(a,socket.gaierror(socket.EAI_AGAIN,'x'))
        with patch.object(m,'scan') as scan,patch.object(m,'scan_extra') as extra,patch.object(m,'junk_sync_step') as sync:
            m.account_round(self.account(),True)
            scan.assert_not_called();extra.assert_not_called();sync.assert_not_called()
        self.assertGreater(m.account_delay(1),0)
    def test_manual_recovery_retains_revision_and_mode(self):
        a=self.account();m.recovery_backoff(a,socket.gaierror(socket.EAI_AGAIN,'x'));self.assertFalse(m.retry_allowed(a))
        self.assertIn(b'Riprova connessione ora',m.page());self.assertIn(b'prossimo tentativo',m.diagnostics_page())
        with patch.object(m,'request_scan') as wake:
            self.action('recover');wake.assert_called_once_with(1)
        self.assertTrue(m.retry_allowed(a));self.assertEqual(self.retry()[0],1)
        self.assertEqual((self.account()['rev'],self.account()['cursor'],self.account()['active']),(a['rev'],a['cursor'],a['active']))
        with self.assertRaises(ValueError):self.action('recover')
    def test_no_recovery_of_uncertain_move(self):
        a=self.account();m.recovery_backoff(a,TimeoutError())
        with m.db() as c: m.begin_move(c,1,'INBOX',7,11,'scan')
        before=self.retry()[:]
        with self.assertRaises(ValueError):self.action('recover')
        m.recovery_backoff(a,TimeoutError());self.assertEqual(self.retry()[:],before)
    def test_legacy_dns_migration_once(self):
        a=self.account();m.backoff(a)
        with m.db() as c:
            c.execute("DELETE FROM engine_settings WHERE key='recovery_v308'")
            c.execute("UPDATE accounts SET status='Errore: gaierror · verificare connessione'")
        m.init();self.assertIsNone(self.retry());self.assertEqual(self.account()['cursor'],a['cursor'])
        m.recovery_backoff(a,socket.gaierror(socket.EAI_AGAIN,'x'));before=self.retry()[:];m.init();self.assertEqual(self.retry()[:],before)
    def test_extra_connection_failure_recovery(self):
        with patch.object(m,'mailbox',side_effect=socket.gaierror(socket.EAI_AGAIN,'x')):m.scan_extra(self.account())
        self.assertIsNotNone(self.retry());self.assertIn('DNS',self.account()['status'])
        with m.db() as c:self.assertEqual(c.execute('SELECT cursor FROM scan_folders').fetchone()[0],100)
    def test_installer_accepts_prior_and_av_off(self):
        self.assertIn('3.0.7',u.BASES.values());self.assertEqual(u.selected_av_mode(u.component_options([])),'off')
