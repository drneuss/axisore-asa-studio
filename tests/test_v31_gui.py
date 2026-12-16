import tkinter as tk,unittest,time,os,tempfile,io
from pathlib import Path
from unittest.mock import patch
from application import asa_v31 as v
from application.asa3_gui import Explorer
class GUI31(unittest.TestCase):
    def wait(self,g):
        deadline=time.monotonic()+12
        while g.busy and time.monotonic()<deadline:g.root.update();time.sleep(.02)
        self.assertFalse(g.busy)
    def test_shifted_catalogue_and_recovery_depth(self):
        p=Path(tempfile.mkdtemp(prefix='asa31-gui-',dir=Path(__file__).parent));key=os.urandom(32);a=v.create(p/'a.asa',key=key)
        with a.writer() as w:r=w.stream(io.BytesIO(b'data'),'alpha',{'centre':'DemoA'});w.stream(io.BytesIO(b'other'),'beta',{'centre':'DemoB'})
        raw=a.path.read_bytes();off=a.offset(1)+v.MARK+10;shift=p/'shift.asa';shift.write_bytes(raw[:off]+b'x'+raw[off:]);x=v.Archive(shift,key=key)
        root=tk.Tk();g=Explorer(root);g.loaded(x);self.wait(g);self.assertEqual(len(g.table.get_children()),2);self.assertIn('3.1',root.title());g.query.set('DemoA');root.update();self.assertEqual(g.table.get_children(),(r,));g.query.set('');root.update()
        with patch('application.asa3_gui.simpledialog.askinteger',return_value=128):g.resync_depth();self.wait(g)
        self.assertEqual(x.lookahead,128);self.assertEqual(len(g.table.get_children()),2);g.close()
if __name__=='__main__':unittest.main()
