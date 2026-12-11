import tempfile,unittest,struct
from pathlib import Path
from unittest.mock import patch
import middleware as mw
import driver_manager as dm
class DriverImport(unittest.TestCase):
    def test_batch_and_modified(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); p=root/'opensc-pkcs11.dll'; p.write_bytes(b'original')
            row={'path':str(p.resolve()),'bits':struct.calcsize('P')*8,'sha256':mw.sha256(p),'name':'OpenSC','status':'Valid','signer':'TEST SIGNER','eligible':True,'registered':False}
            sig={row['path']:{'status':'Valid','signer':'TEST SIGNER'}}
            with patch.object(mw,'BASE',root),patch.object(mw,'CONFIG',root/'providers.json'),patch.object(mw,'pe_bits',return_value=row['bits']),patch.object(dm,'signature_inventory',return_value=sig):
                added,skipped=dm.import_batch([row]); self.assertEqual(len(added),1); self.assertEqual(skipped,[])
                p.write_bytes(b'changed')
                added,skipped=dm.import_batch([row]); self.assertEqual(added,[]); self.assertEqual(len(skipped),1)
                self.assertEqual(mw.approved()[0]['sha256'],row['sha256'])
    def test_reject_signature(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); p=root/'opensc-pkcs11.dll'; p.write_bytes(b'a')
            row={'path':str(p.resolve()),'sha256':mw.sha256(p),'eligible':True,'registered':False,'signer':'TEST'}
            with patch.object(mw,'BASE',root),patch.object(mw,'CONFIG',root/'providers.json'),patch.object(mw,'pe_bits',return_value=struct.calcsize('P')*8),patch.object(dm,'signature_inventory',return_value={}):
                added,skipped=dm.import_batch([row]); self.assertFalse(added); self.assertTrue(skipped); self.assertFalse(mw.approved())
    def test_skip_ineligible(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            with patch.object(mw,'BASE',root),patch.object(mw,'CONFIG',root/'providers.json'),patch.object(dm,'signature_inventory',return_value={}):
                self.assertEqual(dm.import_batch([{'eligible':False}]),([],[]))
if __name__=='__main__': unittest.main()
