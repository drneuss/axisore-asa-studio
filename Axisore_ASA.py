from pathlib import Path
import sys,os,argparse,getpass,traceback,uuid,json
ROOT=Path(__file__).resolve().parent
os.chdir(ROOT);sys.dont_write_bytecode=True
from application import asa_deps

def main():
    parser=argparse.ArgumentParser(description='Axisore Sealed Archive 2.0.1 — append-only encrypted container');parser.add_argument('--install',action='store_true');parser.add_argument('--archive');parser.add_argument('--key');parser.add_argument('--verify',action='store_true');parser.add_argument('--extract');parser.add_argument('--output');parser.add_argument('--checkpoint');parser.add_argument('--verify-checkpoint');parser.add_argument('--export-events');parser.add_argument('--rebuild-db');parser.add_argument('--catalog',action='store_true');parser.add_argument('--catalog-forward',action='store_true');parser.add_argument('--index-interval',type=int,choices=range(1,33),default=32);parser.add_argument('--allow-partial',action='store_true');parser.add_argument('--allow-broken-chain',action='store_true');parser.add_argument('--new',action='store_true');parser.add_argument('--append',nargs='+');parser.add_argument('--metadata',default='{}');parser.add_argument('--parity',type=int,choices=[0,1,2,4],default=2);parser.add_argument('--index',action='store_true');parser.add_argument('--export-gaps');args=parser.parse_args()
    if args.install:
        p=asa_deps.activate(ROOT)
        if p:
            try:
                from cryptography.hazmat.primitives.ciphers.aead import AESGCM
                a=AESGCM(bytes(32));assert a.decrypt(bytes(12),a.encrypt(bytes(12),b'ASA',b'test'),b'test')==b'ASA';print('Existing private encryption support verified:',p);return
            except Exception:pass
        asa_deps.install(ROOT);return
    asa_deps.activate(ROOT)
    from application import asa,asa_v2 as v2
    a=None
    if args.new:
        if not args.archive:parser.error('--new requires --archive')
        if args.key:key=asa.key_bytes(args.key);v2.create(args.archive,key=key)
        else:
            pw=getpass.getpass('New archive password: ')
            if not pw or pw!=getpass.getpass('Repeat password: '):raise ValueError('Passwords differ or empty')
            v2.create(args.archive,password=pw)
        print('Created',args.archive);return
    if args.archive:
        if args.key:
            k=Path(args.key);key=asa.unwrap_key(k,getpass.getpass('Recovery-key password: ')) if k.read_bytes()[:5]==b'ASAK1' else asa.key_bytes(k);a=v2.open_archive(args.archive,key=key)
        else:a=v2.open_archive(args.archive,password=getpass.getpass('Archive password: '))
    if any([args.verify,args.extract,args.checkpoint,args.verify_checkpoint,args.export_events,args.rebuild_db,args.catalog,args.catalog_forward,args.append,args.index,args.export_gaps]):
        if not a:parser.error('--archive is required')
        if args.export_gaps:
            if getattr(a,'version',1)!=2:parser.error('--export-gaps requires v2')
            print(a.export_gaps(args.export_gaps));return
        if args.catalog or args.catalog_forward:
            if getattr(a,'version',1)!=2:parser.error('--catalog is available for v2; use --verify for v1')
            print(json.dumps(a.forward_catalog() if args.catalog_forward else a.fast_catalog(),indent=2,ensure_ascii=False));return
        if args.append or args.index:
            meta=json.loads(args.metadata)
            if not isinstance(meta,dict):raise ValueError('Metadata must be a JSON object')
            cpdir=Path(str(a.path)+'.checkpoints')
            with (a.writer(parity=args.parity,index_interval=args.index_interval,checkpoints=tuple(cpdir.glob('*.checkpoint'))) if getattr(a,'version',1)==2 else a.writer()) as w:
                if getattr(a,'version',1)==1:
                    for cp in cpdir.glob('*.checkpoint'):
                        if not a.verify_checkpoint(cp,w.state):raise ValueError('Checkpoint mismatch: '+str(cp))
                    w.record_gaps()
                for p in args.append or []:print(w.file(p,meta))
                if args.index:
                    if getattr(a,'version',1)!=2:raise ValueError('Index requires v2')
                    w.write_index()
            a.checkpoint(cpdir/(uuid.uuid4().hex+'.checkpoint'));return
        if args.verify:
            s=a.scan();s.pop('hashes');s['event_ids']=sorted(s['event_ids']);print(json.dumps(s,indent=2,ensure_ascii=False));return 2 if s['gaps'] or s['chain_errors'] or s.get('damage') or s.get('header_damage') or any(not f['complete'] for f in s['files'].values()) else 0
        if args.extract:
            if not args.output:parser.error('--output is required')
            print(a.extract(args.extract,args.output,allow_partial=args.allow_partial,allow_broken_chain=args.allow_broken_chain));return
        if args.checkpoint:print(a.checkpoint(args.checkpoint));return
        if args.verify_checkpoint:
            ok=a.verify_checkpoint(args.verify_checkpoint);print('PASS' if ok else 'FAIL');return 0 if ok else 2
        from application.asa2_gui import export_events,rebuild_db
        if args.export_events:print(export_events(a,args.export_events));return
        if args.rebuild_db:print(rebuild_db(a,args.rebuild_db));return
    import tkinter as tk
    from application.asa2_gui import Explorer
    root=tk.Tk();Explorer(root,a);root.mainloop()
if __name__=='__main__':
    try:sys.exit(main())
    except Exception:
        p=ROOT/'logs';p.mkdir(exist_ok=True);(p/('error-'+uuid.uuid4().hex+'.txt')).write_text(traceback.format_exc(),encoding='utf-8');traceback.print_exc();sys.exit(1)
