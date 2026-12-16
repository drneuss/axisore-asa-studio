import unittest,sys,os,uuid,json
from pathlib import Path
BASE=Path(__file__).resolve().parents[1];sys.path.insert(0,str(BASE))
from application import asa_v2 as a,asa
class Audit(unittest.TestCase):
 def setUp(self):
  self.work=BASE/'tests'/'runs'/uuid.uuid4().hex;self.work.mkdir(parents=True);self.key=os.urandom(32);self.p=self.work/'test.asa';a.create(self.p,key=self.key);self.x=a.Archive(self.p,key=self.key);self.f=self.work/'sample';asa.exclusive(self.f,b'abc'*20)
 def test_logical_links_and_restart(self):
  with self.x.writer(index_interval=32) as w:
   r=w.file(self.f,{'centre':'DemoA','record_type':'platen_image','collection_date':'2026-12-12'})[0]
   first=w.last_logical;done=w.last_file_completion
   with self.assertRaises(InterruptedError):w.file(self.f,cancel=lambda:True)
   unfinished=w.last_logical
  with self.x.writer() as w:r2=w.file(self.f)[0]
  s=self.x.scan();m=s['files'][r2]['meta'];self.assertEqual(m['previous_record_offset'],unfinished);self.assertEqual(m['previous_completed_file_offset'],done);self.assertEqual(m['previous_completed_record_offset'],done);self.assertEqual(s['files'][r]['meta']['record_type'],'platen_image');self.assertEqual(s['files'][r]['meta']['previous_record_offset'],0);self.assertNotEqual(first,unfinished)
  with self.x.writer() as w:w.events([{'event_id':'example'}])
  events=[];self.x.scan(lambda o,seq:events.append(o) if o['kind']=='events' else None);self.assertIn('id',events[0]);self.assertIn('time',events[0]);self.assertIn('previous_record_offset',events[0])
 def test_reverse_disconnection_forward_recovery(self):
  with self.x.writer(index_interval=32) as w:ids=[w.file(self.f)[0] for _ in range(9)]
  s=self.x.scan();data=bytearray(self.p.read_bytes());
  with self.p.open('rb') as f:
   for rid in ids[2:8]:
    d=self.x.at(f,s['files'][rid]['end']);data[d['start']]=0;data[d['foot']]=0
  p=self.work/'damage.asa';asa.exclusive(p,data);x=a.Archive(p,key=self.key);seen=[];original=x.payload
  def instrument(f,d):
   o,bad=original(f,d);seen.append(o['kind']);return o,bad
  x.payload=instrument;q=x.fast_catalog();self.assertEqual(set(q['files']),{ids[0],ids[1],ids[-1]});self.assertTrue(any('fallback used' in i for i in q['issues']));self.assertNotIn('file.chunk',seen);self.assertEqual(set(x.forward_catalog()['files']),set(q['files']))
 def test_index_manual_and_interval(self):
  with self.x.writer(index_interval=1) as w:r=w.file(self.f)[0]
  before=self.p.read_bytes();self.assertEqual(self.x.fast_catalog()['indexes'],1)
  with self.x.writer() as w:w.write_index()
  self.assertTrue(self.p.read_bytes().startswith(before));self.assertEqual(self.x.fast_catalog()['indexes'],2);self.assertIn(r,self.x.fast_catalog()['files'])
 def test_raw_damaged_shard_export(self):
  with self.x.writer() as w:r=w.file(self.f)[0]
  s=self.x.scan();data=bytearray(self.p.read_bytes())
  with self.p.open('rb') as f:d=self.x.at(f,s['files'][r]['offsets'][0][1])
  lo=d['start']+a.WRAP;hi=lo+d['size'];data[lo]^=255
  p=self.work/'damaged-shard.asa';asa.exclusive(p,data);x=a.Archive(p,key=self.key);out=x.export_gaps(self.work/'raw');rows=json.loads((out/'gaps.json').read_text())['ranges'];self.assertTrue(any((q['start'],q['end'])==(lo,hi) and (out/q['filename']).read_bytes()==data[lo:hi] for q in rows));self.assertTrue(x.scan()['files'][r]['complete'])
 def test_unsupported_codec(self):
  with self.assertRaises(ValueError):a.chunk_bytes({'encoding':'unknown','data':'YWJj'})
 def test_previous_reference_unchanged(self):
  r=BASE/'tests'/'reference';x=a.Archive(r/'sample_v2.asa',key=(r/'PUBLIC_TEST_ONLY.key').read_bytes());self.assertTrue(x.verify_checkpoint(r/'sample_v2.checkpoint'));self.assertTrue(all(z['complete'] for z in x.scan()['files'].values()))
if __name__=='__main__':unittest.main(verbosity=2)
