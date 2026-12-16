import unittest, tempfile, os, time, json, sqlite3, tkinter as tk
from pathlib import Path
from application import studio_core as c, asa, asa_v31
from application.studio_gui import Studio
from unittest.mock import patch

class StudioTests(unittest.TestCase):
    def setUp(self):
        self.p=Path(tempfile.mkdtemp(prefix='studio-test-',dir=Path(__file__).parent));self.key=os.urandom(32)
    def test_all_formats(self):
        src=self.p/'source.bin';src.write_bytes(os.urandom(120000)+b'abc'*20000)
        for fmt in c.FORMATS:
            with self.subTest(fmt=fmt):
                a=c.new(self.p/(fmt+'.asa'),fmt,key=self.key,interval=1);old=a.path.read_bytes()
                r=c.append_files(a,[(src,'nested/source.bin')],{'centre':'DemoA','tags':['alpha']},interval=1)
                self.assertEqual(len(r['completed']),1);self.assertTrue(a.path.read_bytes().startswith(old))
                a=c.open_archive(a.path,key=self.key);self.assertEqual(c.version(a),fmt)
                rows,findings,full=c.catalogue(a,'verify');self.assertTrue(full);rid=r['completed'][0];self.assertEqual(rows[rid]['status'],'Complete')
                self.assertTrue(all(findings['external_checkpoints'].values()))
                self.assertIn(rid,c.catalogue(a)[0]);dest=self.p/('extract-'+fmt);out=c.extract(a,[rid],dest)[0];self.assertEqual(Path(out['path']).read_bytes(),src.read_bytes())
                with self.assertRaises((FileExistsError,ValueError)):c.new(a.path,fmt,key=self.key)
                with self.assertRaises(Exception):c.open_archive(a.path,key=os.urandom(32))
                rec=self.p/(fmt+'.recovery');c.recovery(a,rec,'testing-password');b=c.open_archive(a.path,key=asa.unwrap_key(rec,'testing-password')) if fmt in ('1','2') else c.open_archive(a.path,recovery=rec,password='testing-password');self.assertIn(rid,c.catalogue(b)[0])
                if fmt!='1':
                    c.index(a,interval=1);self.assertIn(rid,c.catalogue(a)[0]);c.append_events(a,[{'application':'StudioTest','action':'capture','message':'test'}]);es,ws=c.events(a);self.assertEqual(es[0]['event']['action'],'capture')
                else:
                    row={'seq':1,'event_id':'test1','ts':'2026-01-01T00:00:00+00:00','kind':'capture','entity':'1','session':'','collection':'','payload':'{}'};c.native_events(a,[row]);c.export_events(a,self.p/'native.jsonl');c.rebuild_db(a,self.p/'native.sqlite3');db=sqlite3.connect(self.p/'native.sqlite3');self.assertEqual(db.execute('select event_id from events').fetchone()[0],'test1');db.close()
                c.damage(a,self.p/('damage-'+fmt));self.assertTrue((self.p/('damage-'+fmt)).is_dir())
    def test_shifted_recovery(self):
        a=c.new(self.p/'shift.asa','3.1',key=self.key);src=self.p/'src';src.write_bytes(os.urandom(60000));rid=c.append_files(a,[(src,src.name)],{})['completed'][0];raw=a.path.read_bytes();offset=a.offset(1)+asa_v31.MARK+15;p=self.p/'shifted.asa';p.write_bytes(raw[:offset]+b'x'+raw[offset:]);b=c.open_archive(p,key=self.key);out=c.extract(b,[rid],self.p/'recover',partial=True)[0];self.assertEqual(Path(out['path']).read_bytes(),src.read_bytes());self.assertEqual(p.read_bytes(),raw[:offset]+b'x'+raw[offset:])
    def test_gui_all_formats(self):
        root=tk.Tk();g=Studio(root)
        def wait():
            deadline=time.monotonic()+25
            while g.busy and time.monotonic()<deadline:root.update();time.sleep(.02)
            self.assertFalse(g.busy)
        try:
            for fmt in c.FORMATS:
                src=self.p/(fmt+'.txt');src.write_text('test content');archive=self.p/('gui-'+fmt+'.asa')
                with patch.object(g,'ask_choice',return_value=fmt),patch('application.studio_gui.fd.asksaveasfilename',return_value=str(archive)),patch.object(g,'credentials',return_value={'key':self.key}):g.new();wait()
                self.assertEqual(c.version(g.a),fmt)
                with patch('application.studio_gui.fd.askopenfilenames',return_value=(str(src),)),patch.object(g,'metadata',return_value={'centre':'DemoA'}):g.add();wait()
                self.assertEqual(len(g.table.get_children()),1);g.search.set('absent');root.update();self.assertEqual(len(g.table.get_children()),0);g.search.set('DemoA');root.update();self.assertEqual(len(g.table.get_children()),1)
                g.browse('verify');wait();rid=g.table.get_children()[0];self.assertEqual(g.table.set(rid,'status'),'Complete');g.table.selection_set(rid)
                with patch('application.studio_gui.fd.askdirectory',return_value=str(self.p)):g.extract();wait()
                g.close_archive();self.assertEqual(len(g.table.get_children()),0)
                with patch.object(g,'ask_choice',return_value='Auto'),patch('application.studio_gui.fd.askopenfilename',return_value=str(archive)),patch.object(g,'credentials',return_value={'key':self.key}):g.open();wait()
                self.assertEqual(len(g.table.get_children()),1)
                if fmt!='1':g.submit_events([{'application':'GUI','action':'test'}],1);wait();self.assertEqual(len(g.etable.get_children()),1)
                g.close_archive()
        finally:g.close()
if __name__=='__main__':unittest.main()
