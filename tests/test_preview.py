import unittest
from preview import position_from_pixels,page_index
class Mapping(unittest.TestCase):
    def test_flip_and_reverse(self):
        class Conv:
            def to_page(self,x,y): return (x/2,300-y/2)
        self.assertEqual(position_from_pixels(Conv(),2,(300,400,100,200),400,600),[2,50,100,150,200])
    def test_clamp(self):
        class Conv:
            def to_page(self,x,y): return (x,200-y)
        self.assertEqual(position_from_pixels(Conv(),0,(-30,20,250,180),200,200),[0,0,20,200,180])
    def test_small(self):
        with self.assertRaises(ValueError): position_from_pixels(None,0,(1,1,2,2),100,100)
    def test_page_navigation(self):
        self.assertEqual(page_index(' 1 ',120),0)
        self.assertEqual(page_index('57',120),56)
        self.assertEqual(page_index('120',120),119)
        for value in ('0','121','-1','abc','2.5',''):
            with self.assertRaises(ValueError): page_index(value,120)
    def test_multipage_real_render(self):
        import io
        from reportlab.pdfgen import canvas
        import pypdfium2 as p
        data=io.BytesIO(); c=canvas.Canvas(data,pagesize=(300,400))
        for i,size in enumerate(((300,400),(500,300),(200,600))):
            c.setPageSize(size); c.drawString(20,100,f'Page {i+1}'); c.showPage()
        c.save(); d=p.PdfDocument(data.getvalue())
        try:
            self.assertEqual(len(d),3)
            for i,(w,h) in enumerate(((300,400),(500,300),(200,600))):
                pg=d[i]; bm=pg.render(scale=1)
                try:
                    box=position_from_pixels(bm.get_posconv(pg),i,(20,30,120,100),bm.width,bm.height)
                    self.assertEqual(box,[i,20,h-100,120,h-30])
                finally: bm.close(); pg.close()
        finally: d.close()
    def test_real_render(self):
        import io
        from reportlab.pdfgen import canvas
        import pypdfium2 as p
        data=io.BytesIO(); c=canvas.Canvas(data,pagesize=(300,400)); c.drawString(20,300,'Test'); c.save()
        d=p.PdfDocument(data.getvalue()); page=d[0]; b=page.render(scale=2)
        try:
            box=position_from_pixels(b.get_posconv(page),0,(100,400,500,700),b.width,b.height)
            self.assertEqual(box,[0,50,50,250,200])
        finally: b.close(); page.close(); d.close()
if __name__=='__main__': unittest.main()
