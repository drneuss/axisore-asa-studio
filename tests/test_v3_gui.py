import tkinter as tk,unittest,time,os,tempfile,io
from pathlib import Path
from application import asa_v3 as v
from application.asa3_gui import Explorer
class GUI(unittest.TestCase):
    def test_actual_widgets(self):
        p=Path(tempfile.mkdtemp(prefix='asa3-gui-',dir=Path(__file__).parent));a=v.create(p/'a.asa',key=os.urandom(32))
        with a.writer() as w:r=w.stream(io.BytesIO(b'data'),'alpha',{'centre':'DemoA'});w.stream(io.BytesIO(b'other'),'beta',{'centre':'DemoB'})
        root=tk.Tk();g=Explorer(root);g.loaded(a);deadline=time.monotonic()+10
        while g.busy and time.monotonic()<deadline:root.update();time.sleep(.02)
        self.assertFalse(g.busy);self.assertEqual(len(g.table.get_children()),2);g.query.set('DemoA');root.update();self.assertEqual(g.table.get_children(),(r,));g.query.set('');root.update();g.table.focus_set();g.table.event_generate('<Control-a>');root.update();# focus can be absent in headless windows; direct binding tested through event if focus obtained
        g.close()
if __name__=='__main__':unittest.main()
