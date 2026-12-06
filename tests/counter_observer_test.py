import sys
from pathlib import Path
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'extensions'))
import counter_observer as c

BOOT='12345678-1234-1234-1234-123456789abc'

def snapshot(p=1,b=100,policy='DROP'):
    return '*filter\n:INPUT '+policy+' [0:0]\n['+str(p)+':'+str(b)+'] -A INPUT -j DROP\nCOMMIT\n'

def sample(at,p,b,policy='DROP',boot=BOOT):
    return dict(c.parse_save(snapshot(p,b,policy)),at=at,boot=boot)

class CounterObserverTest(unittest.TestCase):
    def test_exact(self):
        a,b=sample(100,2**63,10),sample(200,2**64-1,20)
        result=c.summary(c.validate({'samples':[a,b]}),200)
        self.assertEqual(result['rows'][0][1:], [str(2**63-1),'10'])
    def test_policy_change_reset(self):
        a=sample(100,10,100)
        self.assertEqual(c.summary([a,sample(200,20,200,'ACCEPT')],200)['status'],'changed')
        self.assertEqual(c.summary([a,sample(200,5,50)],200)['reset'],1)
        self.assertEqual(c.summary([a],100000)['available'],False)
    def test_invalid(self):
        for raw in [snapshot()[:-7],snapshot(2**64),snapshot().replace('-A INPUT','-A UNKNOWN')]:
            with self.assertRaises(ValueError):
                c.parse_save(raw)
    def test_duplicates(self):
        raw=snapshot().replace('COMMIT','[2:200] -A INPUT -j DROP\nCOMMIT')
        r=c.parse_save(raw)['rules']
        self.assertNotEqual(r[0][0],r[1][0])
        self.assertTrue(r[1][0].endswith(':2'))
if __name__=='__main__':
    unittest.main()
