"""ASA v3 entry point; prior v1/v2 entry points remain unchanged."""
from pathlib import Path
import argparse,getpass,json,sys,uuid,traceback
from application import asa_deps
ROOT=Path(__file__).resolve().parent

def main():
    p=argparse.ArgumentParser(description='Axisore Sealed Archive 3.1.0');p.add_argument('--archive');p.add_argument('--resync-lookahead',type=int,default=64,help='Maximum logical slot gap to search (1..4096)');p.add_argument('--key');p.add_argument('--recovery');p.add_argument('--new',action='store_true');p.add_argument('--append',nargs='+');p.add_argument('--metadata',default='{}');p.add_argument('--catalog',action='store_true');p.add_argument('--verify',action='store_true');p.add_argument('--extract');p.add_argument('--output');p.add_argument('--partial',action='store_true');p.add_argument('--allow-damaged',action='store_true');p.add_argument('--parity',type=int,choices=(0,1,2,4),default=2);p.add_argument('--index-interval',type=int,choices=range(1,33),default=32);p.add_argument('--index',action='store_true');p.add_argument('--checkpoint');p.add_argument('--verify-checkpoint');p.add_argument('--export-damage');p.add_argument('--export-recovery');p.add_argument('--events',action='store_true');p.add_argument('--log-event');args=p.parse_args()
    asa_deps.activate(ROOT)
    from application import asa_v31 as v,asa,asa_v3_events as ev
    if not args.archive:
        import tkinter as tk
        from application.asa3_gui import Explorer
        root=tk.Tk();Explorer(root);root.mainloop();return 0
    key=asa.key_bytes(args.key) if args.key else None;pw=None if key else getpass.getpass('Archive or recovery-kit password: ')
    if args.new:
        if not key and pw!=getpass.getpass('Repeat password: '):raise ValueError('Passwords differ')
        a=v.create(args.archive,key=key,password=pw,parity=args.parity,index_interval=args.index_interval)
    else:a=v.Archive(args.archive,key=key,password=pw,recovery=args.recovery,lookahead=args.resync_lookahead)
    if args.append or args.index:
        with a.writer(allow_damaged=args.allow_damaged,index_interval=args.index_interval) as w:
            for src in args.append or []:print(w.file(src,json.loads(args.metadata)))
            if args.index:w.write_index()
    if args.catalog:print(json.dumps(a.fast_catalog(),indent=2,ensure_ascii=False))
    if args.extract:
        if not args.output:p.error('--output required')
        print(a.extract(args.extract,args.output,allow_partial=args.partial))
    if args.checkpoint:print(a.checkpoint(args.checkpoint))
    if args.verify_checkpoint:
        ok=a.verify_checkpoint(args.verify_checkpoint);print('PASS' if ok else 'FAIL');return 0 if ok else 2
    if args.export_damage:print(a.export_raw_damage(args.export_damage))
    if args.export_recovery:
        pw=getpass.getpass('Recovery-kit password: ')
        if pw!=getpass.getpass('Repeat recovery password: '):raise ValueError('Passwords differ')
        print(a.export_recovery(args.export_recovery,pw))
    if args.log_event:
        obj=json.loads(Path(args.log_event).read_text(encoding='utf-8'));app=obj.pop('application');action=obj.pop('action')
        with ev.Logger(a,app) as logger:print(logger.log(action,**obj))
    if args.events:print(json.dumps(ev.read_events(a),indent=2,ensure_ascii=False))
    if args.verify:
        s=a.verify();print(json.dumps({k:x for k,x in s.items() if k not in ('blocks','files')},indent=2));return 2 if s['issues'] or s['damage'] or any(not x['complete'] for x in s['verification'].values()) else 0
    return 0
if __name__=='__main__':
    try:sys.exit(main())
    except Exception:
        logs=ROOT/'logs';logs.mkdir(exist_ok=True);(logs/('v3-error-'+uuid.uuid4().hex+'.txt')).write_text(traceback.format_exc(),encoding='utf-8');traceback.print_exc();sys.exit(1)
