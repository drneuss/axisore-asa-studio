import unittest,sys,os,uuid,time,json,tkinter as tk
from pathlib import Path
from unittest.mock import patch
BASE=Path(__file__).resolve().parents[1];sys.path.insert(0,str(BASE))
from application import asa,asa_v2 as v2
from application.asa2_gui import Explorer,export_events,rebuild_db
class GUI(unittest.TestCase):
    def setUp(self):
        self.work=BASE/'tests'/'runs'/uuid.uuid4().hex;self.work.mkdir(parents=True);self.key=os.urandom(32);self.p=self.work/'gui.asa';v2.create(self.p,key=self.key);self.a=v2.Archive(self.p,key=self.key);self.f=self.work/'scan.bin';asa.exclusive(self.f,b'original scan');self.root=tk.Tk();self.g=Explorer(self.root,self.a);self.wait()
    def wait(self):
        limit=time.monotonic()+20
        while self.g.busy and time.monotonic()<limit:self.root.update();time.sleep(.02)
        self.root.update();self.assertFalse(self.g.busy)
    def tearDown(self):self.root.destroy()
    def test_real_gui_workflow(self):
        with patch.object(self.g,'metadata',return_value={'centre':'DemoA','collection_date':'2026-12-12','tags':['invoice']}):self.g.append([(self.f,'scan.bin')]);self.wait()
        ids=list(self.g.table.get_children());self.assertEqual(len(ids),1);self.assertEqual(self.g.table.set(ids[0],'state'),'Not verified');self.g.query.set('wrong');self.root.update();self.assertFalse(self.g.table.get_children());self.g.query.set('DemoA invoice');self.root.update();self.assertEqual(len(self.g.table.get_children()),1)
        self.g.refresh();self.wait();self.assertEqual(self.g.table.set(ids[0],'state'),'Complete');self.g.table.selection_set(ids);self.g.details();self.root.update()
        with patch('application.asa2_gui.filedialog.askdirectory',return_value=str(self.work/'out')),patch('application.asa2_gui.messagebox.askyesno',return_value=False):self.g.extract();self.wait()
        self.assertEqual(next((self.work/'out').rglob('scan.bin')).read_bytes(),b'original scan')
        self.g.write_index();self.wait();self.assertGreaterEqual(self.a.fast_catalog()['indexes'],1)
        for w,h in [(760,500),(1000,650),(1300,850)]:
            self.root.geometry(f'{w}x{h}');self.root.update();self.assertTrue(all(b.winfo_rootx()+b.winfo_width()<=self.root.winfo_rootx()+self.root.winfo_width()+1 for b in self.g.buttons))
    def test_configurable_index_and_forward_browse(self):
        self.g.index_interval.set('1')
        with patch.object(self.g,'metadata',return_value={'centre':'Test','record_type':'scan'}):self.g.append([(self.f,'scan.bin')]);self.wait()
        self.assertEqual(self.a.fast_catalog()['indexes'],1)
        self.g.browse_forward();self.wait();self.assertEqual(len(self.g.rows),1);self.assertIn('metadata only',self.g.info.get())
    def test_legacy_open_and_search(self):
        p=self.work/'legacy.asa';asa.create(p,key=self.key);a=asa.Archive(p,key=self.key)
        with a.writer() as w:w.file(self.f,{'centre':'Legacy Centre'})
        self.g.loaded(v2.open_archive(p,key=self.key));self.wait();self.assertEqual(len(self.g.rows),1);self.g.query.set('Legacy');self.root.update();self.assertEqual(len(self.g.table.get_children()),1)
if __name__=='__main__':unittest.main(verbosity=2)
