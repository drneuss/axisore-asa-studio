"""CLI and GUI entry point. No password on command line."""
import argparse,getpass,json,sys,uuid,traceback
from pathlib import Path
from application import asa_deps
ROOT=Path(__file__).resolve().parent

def main():
    p=argparse.ArgumentParser(description='ASA Event Logging 1.0');p.add_argument('--archive');p.add_argument('--key');p.add_argument('--new',action='store_true');p.add_argument('--append',help='JSON event object(s) from a file; - for stdin');p.add_argument('--application',default='CLI');p.add_argument('--list',action='store_true');p.add_argument('--recover',action='store_true');p.add_argument('--verify',action='store_true');p.add_argument('--output');p.add_argument('--query',default='');p.add_argument('--severity',default='');p.add_argument('--outcome',default='');p.add_argument('--start',default='');p.add_argument('--end',default='');p.add_argument('--parity',type=int,choices=(0,1,2,4),default=2);p.add_argument('--index-interval',type=int,choices=range(1,33),default=32);p.add_argument('--batch-size',type=int,default=64);a=p.parse_args()
    asa_deps.activate(ROOT)
    from application import asa,asa_v2,asa_events as e
    if not a.archive:
        if a.new or a.append or a.list or a.verify:p.error('--archive required')
        import tkinter as tk
        from application.asa_event_gui import EventExplorer
        r=tk.Tk();EventExplorer(r);r.mainloop();return 0
    key=None;pw=None
    if a.key:
        k=Path(a.key);key=asa.unwrap_key(k,getpass.getpass('Recovery key password: ')) if k.read_bytes()[:5]==b'ASAK1' else asa.key_bytes(k)
    else:
        pw=getpass.getpass('Archive password: ')
    if a.new:
        if pw is not None and pw!=getpass.getpass('Repeat password: '):raise ValueError('Passwords differ')
        if Path(str(a.archive)+'.checkpoints').exists():raise ValueError('Checkpoint history exists; choose a new name')
        asa_v2.create(a.archive,key=key,password=pw)
    ar=asa_v2.open_archive(a.archive,key=key,password=pw)
    if a.append:
        raw=sys.stdin.read() if a.append=='-' else Path(a.append).read_text(encoding='utf-8-sig');obj=json.loads(raw);items=obj if isinstance(obj,list) else [obj]
        with e.Logger(ar,a.application,mode='batch',batch_size=a.batch_size,parity=a.parity,index_interval=a.index_interval) as logger:
            for item in items:
                if 'schema' in item:logger.submit(item)
                else:logger.log(**item)
        print('Appended',len(items),'events')
    if a.list or a.verify or a.output:
        rows,warnings=e.read_events(ar,recover=a.recover);rows=e.filter_events(rows,query=a.query,severity=a.severity,outcome=a.outcome,start=a.start,end=a.end)
        if a.verify:
            for cp in Path(str(ar.path)+'.checkpoints').glob('*.checkpoint'):
                if not ar.verify_checkpoint(cp):warnings.append('Checkpoint mismatch: '+str(cp))
        for w in warnings:print('WARNING:',w,file=sys.stderr)
        if a.output:e.export(rows,a.output)
        elif a.list:
            for row in rows:print(e.encode(row).decode())
        if a.verify:print('Event occurrences:',len(rows),'findings:',len(warnings),file=sys.stderr)
        return 2 if warnings else 0
    if a.new or a.append:return 0
    import tkinter as tk
    from application.asa_event_gui import EventExplorer
    r=tk.Tk();EventExplorer(r,ar);r.mainloop();return 0
if __name__=='__main__':
    try:sys.exit(main())
    except Exception:
        path=ROOT/'logs';path.mkdir(exist_ok=True);(path/('event-error-'+uuid.uuid4().hex+'.txt')).write_text(traceback.format_exc(),encoding='utf-8');traceback.print_exc();sys.exit(1)
