import unittest
from card_detection import recommend
class DriverChoice(unittest.TestCase):
    def row(self,module,reader,fp='a'):
        return {'module':module,'reader':reader,'cert':{'fingerprint':fp}}
    def test_exact_reader(self):
        rows=[self.row('opensc-pkcs11.dll','Reader A'),self.row('vendor.dll','Reader B')]
        r=recommend(rows,{'readers':[{'reader':'Reader B','present':True,'atr':'3B00'}]})
        self.assertEqual(len(r),2)
        self.assertEqual(r[0]['module'],'vendor.dll')
        self.assertEqual(r[0]['atr'],'3B00')
        self.assertEqual(r[0]['alternatives'],2)
    def test_no_guess(self):
        r=recommend([self.row('vendor.dll','Unknown')],{'readers':[{'reader':'Different','present':True,'atr':'3B00'}]})
        self.assertEqual(r[0]['matched_reader'],'')
        self.assertEqual(r[0]['atr'],'')
    def test_distinct_certs(self):
        r=recommend([self.row('a.dll','A'),self.row('b.dll','B','b')],{'readers':[]})
        self.assertEqual([x['alternatives'] for x in r],[1,1])
if __name__=='__main__': unittest.main()
