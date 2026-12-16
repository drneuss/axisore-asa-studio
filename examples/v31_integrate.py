"""New v3.1 archive; choose unique destination and keep key separately."""
import os,io,uuid
from pathlib import Path
try:
    from axisore_asa import asa_v31 as v, asa_v3_events as ev, asa
except ImportError:
    from application import asa_v31 as v, asa_v3_events as ev, asa
root=Path(__file__).resolve().parent/('example-'+uuid.uuid4().hex);root.mkdir()
key=os.urandom(32);asa.exclusive(root/'example.key',key)
a=v.create(root/'example.asa',key=key)
with a.writer() as w:r=w.stream(io.BytesIO(b'example'), 'example.txt',{'logical_date':'2026-12-12'})
with ev.Logger(a,'Example') as log:log.log('archive.created',outcome='success')
print(a.extract(r,root/'restored.txt'));print(a.verify()['verification'])
