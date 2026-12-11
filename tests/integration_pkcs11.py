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
                c=canvas.Canvas(str(src),pagesize=(300,400))
                for i in range(3):
                    c.drawString(20,300,'CI TEST PAGE '+str(i+1)); c.showPage()
                c.save()
                # Bridge is subprocess: set its config via explicit temporary user data path.
                with patch.dict(os.environ,{'LOCALAPPDATA':str(root/'profile')}):
                    target=Path(os.environ['LOCALAPPDATA'])/'UniversalPDFSign'; target.mkdir(parents=True)
                    (target/'providers.json').write_bytes(config.read_bytes())
                    for use_bridge,source,dest in [(False,src,signed),(True,signed,both)]:
                        rows=(bridge.scan if use_bridge else mw.scan)(module)
                        candidates=[(r['token'],c) for r in rows for c in r['certs'] if c['eligible']]
                        self.assertEqual(len(candidates),1)
                        token,cert=candidates[0]
                        # Derive the actual placement from the rendered middle/final page.
                        import pypdfium2 as p
                        from preview import position_from_pixels
                        page_no=2 if use_bridge else 1
                        doc=p.PdfDocument(str(source)); pg=doc[page_no]; bm=pg.render(scale=1)
                        try: pos=position_from_pixels(bm.get_posconv(pg),page_no,(30,260,250,350),bm.width,bm.height)
                        finally: bm.close(); pg.close(); doc.close()
                        req=dict(module=module,token=token,cert=cert,source=str(source),dest=str(dest),sha256=mw.sha256(source),profile='B-B',pin=pin,position=pos,roots=[],online=False)
                        with patch.object(bridge,'uses_bridge',return_value=use_bridge):
                            self.assertIn('pin_warning',pdf.preflight(req))
                            result=pdf.sign_pdf(req)
                        self.assertEqual(Path(result['path']).read_bytes()[:source.stat().st_size],source.read_bytes())
                        self.assertNotIn('pin',req)
                    # Inspect actual widget rectangles and the page owning them.
                    from pyhanko.pdf_utils.reader import PdfFileReader
                    with both.open('rb') as stream:
                        reader=PdfFileReader(stream)
                        for i,expected in enumerate((0,1,1)):
                            page_ref,_=reader.find_page_for_modification(i)
                            page=page_ref.get_object()
                            widgets=[a.get_object() for a in page.get('/Annots',[]) if a.get_object().get('/Subtype')=='/Widget']
                            self.assertEqual(len(widgets),expected)
                            if widgets: self.assertEqual([int(v) for v in widgets[0]['/Rect']],[30,50,250,140])
                    result=pdf.verify(both)
                    self.assertEqual(len(result),2,result)
                    self.assertTrue(all(r.get('intact') and r.get('valid') for r in result),result)
if __name__=='__main__': unittest.main(verbosity=2)
