import json,pathlib,sys,types,unittest
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'extensions'))
import observer_recovery as m

UNIT='iptm-ipfix.service'
def conf():return m.config(json.dumps({'schema':1,'services':[UNIT],'cooldown_seconds':300}))
def result(rc=0,s=''):return types.SimpleNamespace(returncode=rc,stdout=s,stderr='')
class Tests(unittest.TestCase):
    def test_refuse_mutation_names(self):
        for name in ('iptables.service','sshd.service','iptm-ipfix.service; reboot','suricata.service'):
            with self.assertRaises(ValueError):m.config(json.dumps({'schema':1,'services':[name],'cooldown_seconds':300}))
    def test_durable_intent_and_limit(self):
        journal={'schema':1,'events':[]};written=[];calls=[]
        def run(*a):
            calls.append(a)
            if a[0]=='is-enabled':return result(s='enabled\n')
            if a[0]=='show':return result(s='loaded\nfailed\n')
            if a[0]=='restart':
                self.assertEqual(written[-1]['events'][-1]['result'],'intent')
                return result()
            raise AssertionError(a)
        def save(v):written.append(json.loads(json.dumps(v)))
        for now in (1000,1300,1600):self.assertEqual(m.cycle(conf(),journal,now,run,save)[0][1],'restarted')
        self.assertEqual(m.cycle(conf(),journal,1700,run,save)[0][1],'cooldown')
        self.assertEqual(m.cycle(conf(),journal,1900,run,save)[0][1],'limit')
        self.assertEqual(sum(a[0]=='restart' for a in calls),3)
    def test_disabled_never_restarted(self):
        def run(*a):
            self.assertEqual(a[0],'is-enabled');return result(1,'disabled\n')
        self.assertEqual(m.cycle(conf(),None,1000,run,lambda v:self.fail('write')),[(UNIT,'disabled')])
    def test_malformed_systemd_and_journal_fail_closed(self):
        def run(*a):
            return result(s='enabled\n' if a[0]=='is-enabled' else 'loaded\nloaded\n')
        self.assertEqual(m.probe(UNIT,run),'unknown')
        for field,value in [('service',[]),('result',{}),('at',0)]:
            row={'at':100,'service':UNIT,'result':'intent'};row[field]=value
            with self.assertRaises(ValueError):m.validate_state({'schema':1,'events':[row]})
    def test_persistence_failure_prevents_restart(self):
        def run(*a):
            self.assertNotEqual(a[0],'restart')
            return result(s='enabled\n' if a[0]=='is-enabled' else 'loaded\nfailed\n')
        def save(v):raise OSError('disk')
        with self.assertRaises(OSError):m.cycle(conf(),None,1000,run,save)
if __name__=='__main__':unittest.main()
