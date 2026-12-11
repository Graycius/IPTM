import unittest
from preview import position_from_pixels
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
