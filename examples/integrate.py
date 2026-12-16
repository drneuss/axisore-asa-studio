"""Example: run from distribution; creates a new password-protected demonstration archive."""
import sys,uuid,getpass
from pathlib import Path
root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root))
from application import asa_deps
asa_deps.activate(root)
from application import asa_v2,asa_events
p=root/'data'/('demo-'+uuid.uuid4().hex+'.asa');pw=getpass.getpass('New demo archive password: ');asa_v2.create(p,password=pw);archive=asa_v2.Archive(p,password=pw)
with asa_events.Logger(archive,'Demo application',mode='immediate') as log:
    op=uuid.uuid4().hex
    log.log('demo.update',operation_id=op,outcome='attempt',before={'amount':'100.00'},after={'amount':'120.00'})
    # Perform the real operation here; then record its actual outcome.
    log.log('demo.update',operation_id=op,outcome='success',after={'amount':'120.00'})
print(p)
