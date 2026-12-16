"""Run in a fresh folder, using an explicitly chosen new archive path."""
from pathlib import Path
import io,sys,os
from application import asa_v3,asa_v3_events,asa
p=Path(sys.argv[1]);key=os.urandom(32);asa.exclusive(str(p)+'.key',key)
a=asa_v3.create(p,key=key)
with a.writer() as w:rid=w.stream(io.BytesIO(b'example'), 'example.txt', {'logical_date':'2026-12-12','centre':'Example'})
with asa_v3_events.Logger(a,'Example') as logger:logger.log('archive.created',outcome='success')
a.checkpoint(str(p)+'.checkpoint');print(a.fast_catalog());print(asa_v3_events.read_events(a))
