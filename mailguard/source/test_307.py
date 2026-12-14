"""Local adaptive scoring regression tests, no network and no real messages."""
import contextlib, unittest, json, hashlib
from pathlib import Path
from unittest.mock import patch
import mailguard as m
import upgrade307 as u
from test_284 import IMAP, RAW
import test_300

class Adaptive(unittest.TestCase):
 def test_no_single_or_weak_signal(self):
  for signals in (['SENDER_PRIOR_SPAM'],['CAMPAIGN_MATCH'],['REPLY_DIFF','LINK_IDN'],['ATTACH_EXEC'],['ATTACH_MACRO','ARCHIVE_ENCRYPTED']):
   self.assertEqual(m.adaptive_bonus(6,signals,[]),(0.0,[]))
  self.assertEqual(m.adaptive_bonus(0,['HTML_PASSWORD','ATTACH_DOUBLE'],[]),(0.0,[]))
 def test_corroboration(self):
  self.assertEqual(m.adaptive_bonus(6,['CAMPAIGN_MATCH','SENDER_PRIOR_SPAM'],['BAYES_SPAM'])[0],2.0)
  self.assertEqual(m.adaptive_bonus(6,['HTML_PASSWORD','ATTACH_DOUBLE'],[])[0],4.0)
  self.assertEqual(m.adaptive_bonus(6,['ATTACH_EXEC'],['BAYES_SPAM'])[0],1.5)
 def test_no_double_count(self):
  self.assertEqual(m.adaptive_bonus(6,['ATTACH_DOUBLE','ATTACH_EXEC','ARCHIVE_EXEC','ARCHIVE_RISK'],['BAYES_SPAM'])[0],2.0)
  self.assertEqual(m.adaptive_bonus(6,['HTML_PASSWORD','ATTACH_DOUBLE','CAMPAIGN_MATCH','SENDER_PRIOR_SPAM'],['BAYES_SPAM'])[0],4.0)
 def test_protect_ham_trust_incomplete(self):
  for s in ('INCOMPLETE','EXPLICIT_TRUST','SENDER_PRIOR_HAM'):
   self.assertEqual(m.adaptive_bonus(6,['HTML_PASSWORD','ATTACH_DOUBLE',s],['BAYES_SPAM'])[0],0.0)
  for s in ('BAYES_HAM','FUZZY_WHITE'):
   self.assertEqual(m.adaptive_bonus(6,['HTML_PASSWORD','ATTACH_DOUBLE'],['BAYES_SPAM',s])[0],0.0)
 def test_no_smtp_only_auth(self):
  self.assertEqual(m.adaptive_bonus(6,['HTML_PASSWORD'],['R_SPF_FAIL','DMARC_POLICY_REJECT','R_DKIM_REJECT'])[0],0.0)
 def test_priority_danger_symbols(self):
  symbols={f'AAA_{i:03d}':{} for i in range(60)};symbols.update({'BAYES_SPAM':{},'PHISHING':{},'VIRUS_TEST':{},'R_DKIM_REJECT':{}})
  with patch.object(m,'rspamd_request',return_value={'score':6,'symbols':symbols}):m.score_message(RAW)
  self.assertTrue({'BAYES_SPAM','PHISHING','VIRUS_TEST','R_DKIM_REJECT'}<=set(m.SCORE_SYMBOLS.get()))
 def test_installer_matches_306(self):
  self.assertIn('3.0.6',u.BASES.values());self.assertEqual(u.selected_av_mode(u.component_options([])),'off')

class Pipeline(unittest.TestCase):
 setUp=test_300.Professional.setUp
 account=test_300.Professional.account
 cfg=test_300.Professional.cfg
 action=test_300.Professional.action
 def test_profile_new_and_existing(self):
  with m.db() as c:
   self.assertEqual(m.local_policy(c,1)['mode'],'adaptive')
   c.execute('DELETE FROM filter_policy WHERE account=1')
   c.execute("UPDATE filter_policy SET mode='observe' WHERE account=2")
  m.init();m.init()
  with m.db() as c:
   self.assertEqual(m.local_policy(c,1)['mode'],'observe');self.assertEqual(m.local_policy(c,2)['mode'],'observe')
  self.assertEqual(self.account()['active'],1);self.assertEqual(self.account()['cursor'],11)
 def test_policy_controls_and_explanation(self):
  with patch.object(m,'rspamd_request',return_value={'score':6,'symbols':{'BAYES_SPAM':{}}}),patch.object(m,'campaign_match',return_value=True),patch.object(m,'sender_feedback_signals',return_value=['SENDER_PRIOR_SPAM']),patch.object(m,'av_mode',return_value='off'):
   score,d=m.evaluate_message(RAW,self.account())
  self.assertEqual(score,8);self.assertEqual(d['base'],6);self.assertIn('Campagna spam segnalata',d['adaptive_evidence'])
  self.assertEqual(m.policy_decision(self.account(),score,d,self.cfg()),(True,'Soglia superata con riscontri adattivi'))
  self.assertFalse(m.policy_decision(self.account(),score,d,self.cfg(),True)[0]);self.assertFalse(m.policy_decision(self.account(),score,d,dict(self.cfg(),require_av=1))[0])
  self.assertIn('Campagna spam segnalata',m.analysis_details(json.dumps(d)))
 def test_observe_does_not_change_score(self):
  with m.db() as c:c.execute("UPDATE filter_policy SET mode='observe' WHERE account=1")
  with patch.object(m,'rspamd_request',return_value={'score':6,'symbols':{'BAYES_SPAM':{}}}),patch.object(m,'campaign_match',return_value=True),patch.object(m,'sender_feedback_signals',return_value=['SENDER_PRIOR_SPAM']),patch.object(m,'av_mode',return_value='off'):
   score,d=m.evaluate_message(RAW,self.account())
  self.assertEqual(score,6);self.assertFalse(m.policy_decision(self.account(),score,d,self.cfg())[0])
 def test_move_only_when_active(self):
  for active in (False,True):
   with self.subTest(active=active):
    with m.db() as c:c.execute('UPDATE accounts SET cursor=0,active=?,rev=rev+1 WHERE id=1',(int(active),))
    im=IMAP()
    with patch.object(m,'authenticated_mailbox',return_value=contextlib.nullcontext(im)),patch.object(m,'scan_search',return_value=([11],11,1)),patch.object(m,'batch_sizes',return_value={11:len(RAW)}),patch.object(m,'message_size',return_value=len(RAW)),patch.object(m,'rspamd_request',return_value={'score':6,'symbols':{'BAYES_SPAM':{}}}),patch.object(m,'campaign_match',return_value=True),patch.object(m,'sender_feedback_signals',return_value=['SENDER_PRIOR_SPAM']),patch.object(m,'av_mode',return_value='off'):
     m.scan(self.account())
    self.assertEqual(any(c[0]=='MOVE' for c in im.calls),active)
    with m.db() as c:
     row=c.execute('SELECT automatic FROM move_statistics WHERE account=1').fetchone();self.assertEqual(row[0] if row else 0,int(active))
 def test_av_off_block_explained(self):
  self.action('save-policy',confirm=['1'],require_av=['1'])
  with patch.object(m,'av_mode',return_value='off'):
   self.assertIn(b'Spostamenti automatici bloccati',m.policies_page())
 def test_adaptive_selection_requires_explicit_confirmation(self):
  a=self.account(); args=dict(id=['1'],revision=[str(a['rev'])],mode=['adaptive'])
  with self.assertRaises(ValueError):m.advanced_save(args,True)
  m.advanced_save(dict(args,confirm=['1']),True)
  self.assertEqual(self.account()['active'],0)
  self.assertIn(b'Adattiva (consigliata',m.optimization_page())
