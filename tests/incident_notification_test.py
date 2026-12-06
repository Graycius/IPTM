import importlib.util,json,pathlib,tempfile,time,unittest
from unittest.mock import patch
p=pathlib.Path(__file__).resolve().parents[1]/'extensions'/'notification_worker.py'
spec=importlib.util.spec_from_file_location('notify',p)
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

def sample(at,ct,cap=100,boot='a'):
    return {'at':at,'ct':ct,'max':cap,'boot':boot}

class IncidentTest(unittest.TestCase):
    def test_transitions(self):
        h=[sample(100,86),sample(400,85),sample(700,80),sample(1000,70),sample(1300,69)]
        self.assertEqual([(t,e) for t,e,r in m.incident_events(h,1300)],[(400,'pressure'),(1300,'normal')])
        self.assertEqual(m.incident_events(h,2300),[])
        self.assertEqual(m.incident_events(h[:2]+[sample(700,None)],700)[-1],(700,'interrupted',None))
        self.assertEqual(m.incident_events([sample(100,90),sample(400,90,200)],400),[])
    def test_queue_and_optout(self):
        now=int(time.time())
        with tempfile.TemporaryDirectory() as d:
            data=pathlib.Path(d)
            c={'tg_token':'','tg_chat':'','webhook':'https://example.com/notify'}
            def write(name,obj):
                p=data/name;p.write_text(json.dumps(obj));p.chmod(0o600)
            p=data/'notify.env';p.write_text("TG_TOKEN=''\nTG_CHAT=''\nWEBHOOK='https://example.com/notify'\n");p.chmod(0o600)
            write('settings.json',{'notify':dict(c,ev=['ct_incident'])})
            q=m.queue_dir(data)
            m.incident_prepare(data,q,c,now-300)
            write('aggregate-observations.json',[sample(now-240,86),sample(now,86)])
            m.incident_prepare(data,q,c,now)
            self.assertEqual(len(list(q.glob('*.json'))),1)
            m.incident_prepare(data,q,c,now)
            self.assertEqual(len(list(q.glob('*.json'))),1)
            write('settings.json',{'notify':dict(c,ev=[])})
            self.assertEqual(m.drain(data,delivery=lambda *_:self.fail('must not send')),0)
            self.assertEqual(list(q.glob('*.json')),[])
            self.assertFalse((q/m.INCIDENT_STATE).exists())
    def test_mismatch(self):
        with tempfile.TemporaryDirectory() as d:
            data=pathlib.Path(d)
            p=data/'settings.json';p.write_text(json.dumps({'notify':{'ev':['ct_incident'],'webhook':'https://other.example/notify'}}));p.chmod(0o600)
            self.assertFalse(m.incident_enabled(data,{'webhook':'https://example.com/notify'}))
if __name__=='__main__':unittest.main()
