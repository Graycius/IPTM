"""End-to-end tests, only with disposable CI software token and test key."""
import hashlib,os,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from reportlab.pdfgen import canvas
import middleware as mw, bridge_client as bridge, pdf_engine as pdf
class Integration(unittest.TestCase):
    def test_two_signatures_native_and_bridge(self):
        module=os.environ['TEST_PKCS11_MODULE']; pin=os.environ['TEST_TOKEN_PIN']
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); config=root/'providers.json'
            with patch.object(mw,'BASE',root),patch.object(mw,'CONFIG',config):
                mw.approve(module)
                src=root/'original.pdf'; signed=root/'native.pdf'; both=root/'both.pdf'
                c=canvas.Canvas(str(src)); c.drawString(72,720,'CI TEST DOCUMENT'); c.save()
                # Bridge is subprocess: set its config via explicit temporary user data path.
                with patch.dict(os.environ,{'LOCALAPPDATA':str(root/'profile')}):
                    target=Path(os.environ['LOCALAPPDATA'])/'UniversalPDFSign'; target.mkdir(parents=True)
                    (target/'providers.json').write_bytes(config.read_bytes())
                    for use_bridge,source,dest in [(False,src,signed),(True,signed,both)]:
                        rows=(bridge.scan if use_bridge else mw.scan)(module)
                        candidates=[(r['token'],c) for r in rows for c in r['certs'] if c['eligible']]
                        self.assertEqual(len(candidates),1)
                        token,cert=candidates[0]
                        req=dict(module=module,token=token,cert=cert,source=str(source),dest=str(dest),sha256=mw.sha256(source),profile='B-B',pin=pin,position=None,roots=[],online=False)
                        with patch.object(bridge,'uses_bridge',return_value=use_bridge):
                            result=pdf.sign_pdf(req)
                        self.assertEqual(Path(result['path']).read_bytes()[:source.stat().st_size],source.read_bytes())
                        self.assertNotIn('pin',req)
                    result=pdf.verify(both)
                    self.assertEqual(len(result),2,result)
                    self.assertTrue(all(r.get('intact') and r.get('valid') for r in result),result)
if __name__=='__main__': unittest.main(verbosity=2)
