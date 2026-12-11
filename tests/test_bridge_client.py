import unittest,base64
from unittest.mock import patch
import bridge_client as b
class Bridge(unittest.TestCase):
    def test_routing(self):
        with patch.object(b.os,'name','nt'),patch.object(b,'pe_bits',return_value=32): self.assertTrue(b.uses_bridge('driver.dll'))
        with patch.object(b.os,'name','nt'),patch.object(b,'pe_bits',return_value=64): self.assertFalse(b.uses_bridge('driver.dll'))
    def test_scan_filters_fingerprint(self):
        row={'certs':[{'der':base64.b64encode(b'test').decode(),'id':'01','label':'Test','fingerprint':'wrong'}]}
        with patch.object(b,'request',return_value=[row]),patch.object(b,'cert_info',return_value={'fingerprint':'correct','eligible':True}):
            self.assertEqual(b.scan('driver.dll')[0]['certs'],[])
if __name__=='__main__': unittest.main()
