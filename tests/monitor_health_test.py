import importlib.util,json,pathlib,tempfile,time,unittest
from unittest.mock import patch
p=pathlib.Path(__file__).resolve().parents[1]/'extensions'/'notification_worker.py'
spec=importlib.util.spec_from_file_location('notify',p)
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class MonitorTest(unittest.TestCase):
    def test_hysteresis(self):
        state={'status':'healthy','candidate':'healthy','since':100}
        state,event=m.monitor_step(state,False,200)
        self.assertIsNone(event)
        state,event=m.monitor_step(state,False,499)
        self.assertIsNone(event)
        state,event=m.monitor_step(state,False,500)
        self.assertEqual(event,'unavailable')
        state,event=m.monitor_step(state,False,800)
        self.assertIsNone(event)
        state,event=m.monitor_step(state,True,900)
        self.assertIsNone(event)
        state,event=m.monitor_step(state,True,1200)
        self.assertEqual(event,'restored')
    def test_observation(self):
        now=10000
        with tempfile.TemporaryDirectory() as d:
            data=pathlib.Path(d);p=data/'aggregate-observations.json'
            self.assertFalse(m.monitor_observation(data,now))
            with patch.object(m,'safe_boot',return_value='boot'):
                for offset,boot,ct,wanted in [(0,'boot',1,True),(-901,'boot',1,False),(0,'old',1,False),(0,'boot',None,False),(61,'boot',1,False)]:
                    p.write_text(json.dumps([{'at':now+offset,'boot':boot,'ct':ct,'max':100}]));p.chmod(0o600)
                    self.assertEqual(m.monitor_observation(data,now),wanted)
    def test_queue_and_optout(self):
        now=int(time.time())
        with tempfile.TemporaryDirectory() as d:
            data=pathlib.Path(d);c={'tg_token':'','tg_chat':'','webhook':'https://example.com/notify'}
            p=data/'notify.env';p.write_text("TG_TOKEN=''\nTG_CHAT=''\nWEBHOOK='https://example.com/notify'\n");p.chmod(0o600)
            p=data/'settings.json';p.write_text(json.dumps({'notify':dict(c,ev=['monitor_health'])}));p.chmod(0o600)
            q=m.queue_dir(data)
            with patch.object(m,'monitor_observation',return_value=False):
                m.monitor_prepare(data,q,c,now-300)
                m.monitor_prepare(data,q,c,now)
                m.monitor_prepare(data,q,c,now)
            self.assertEqual(len(list(q.glob('*.json'))),1)
            p.write_text(json.dumps({'notify':dict(c,ev=[])}))
            self.assertEqual(m.drain(data,delivery=lambda *_:self.fail('must not send')),0)
            self.assertFalse((q/m.MONITOR_STATE).exists())
if __name__=='__main__':unittest.main()
