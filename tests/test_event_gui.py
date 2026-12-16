import unittest,uuid,sys,time,tkinter as tk
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
from application import asa_v2 as v2,asa_events as e,asa_event_gui as g
class GUI(unittest.TestCase):
    def test_read_filter_detail_copy(self):
        d=ROOT/'tests'/'runs'/('gui-event-'+uuid.uuid4().hex);d.mkdir(parents=True);p=d/'test.asa';v2.create(p,key=b'q'*32);a=v2.Archive(p,key=b'q'*32)
        with e.Logger(a,'Example',mode='batch') as log:log.log('alpha',outcome='success');log.log('beta',severity='error',outcome='failure')
        root=tk.Tk();self.addCleanup(root.destroy);x=g.EventExplorer(root,a);end=time.monotonic()+10
        while x.busy and time.monotonic()<end:root.update();time.sleep(.02)
        self.assertFalse(x.busy);self.assertEqual(len(x.table.get_children()),2);x.filters['severity'].set('error');root.update();self.assertEqual(len(x.table.get_children()),1);x.table.selection_set('0');x.selected();self.assertIn('beta',x.detail.get('1.0','end'));x.copy();self.assertIn('beta',root.clipboard_get());x.filters['severity'].set('');root.update();self.assertEqual(len(x.table.get_children()),2)
if __name__=='__main__':unittest.main(verbosity=2)
