"""Local optional dependency installation; never use py.exe or modify global Python."""
from pathlib import Path
import sys,os,subprocess,uuid,hashlib,json,datetime

def activate(root):
    root=Path(root)
    for p in sorted((root/'dependencies'/'asa').glob('packages-*'),reverse=True):
        if (p/'READY').is_file():sys.path.insert(0,str(p));return p
    return None

def install(root,emit=print):
    root=Path(root);base=root/'dependencies'/'asa';download= root/'downloads'/'asa';base.mkdir(parents=True,exist_ok=True);download.mkdir(parents=True,exist_ok=True)
    tag=datetime.datetime.now().strftime('%Y%m%d_%H%M%S')+'_'+uuid.uuid4().hex
    wheel=download/('wheels-'+tag);wheel.mkdir();target=base/('packages-'+tag);target.mkdir();cache=download/'cache';cache.mkdir(exist_ok=True)
    temp=download/('temp-'+tag);temp.mkdir();env=dict(os.environ,TMP=str(temp),TEMP=str(temp),TMPDIR=str(temp),PYTHONDONTWRITEBYTECODE='1')
    args=[sys.executable,'-I','-B','-m','pip','--disable-pip-version-check','--cache-dir',str(cache)]
    links=[]
    for p in download.glob('wheels-*'):links+=['--find-links',str(p)]
    req=['cryptography==46.0.4']
    log=download/('install-'+tag+'.log')
    with log.open('x',encoding='utf-8') as out:
        def run(cmd):
            emit(' '.join(map(str,cmd)));out.write(repr(cmd)+'\n');out.flush()
            with subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,errors='replace',env=env) as proc:
                for line in proc.stdout:out.write(line);out.flush();emit(line.rstrip())
                return proc.wait()
        cmd=args+['download','--only-binary=:all:','--dest',str(wheel)]+links+req
        if run(cmd+['--no-index']):
            online=download/('wheels-online-'+tag);online.mkdir();links+=['--find-links',str(wheel)]
            if run(args+['download','--only-binary=:all:','--dest',str(online)]+links+req+['--index-url','https://pypi.org/simple']):raise RuntimeError('ASA dependency download failed; see '+str(log))
            wheel=online
        if run(args+['install','--no-index','--no-compile','--target',str(target),'--find-links',str(wheel)]+links+req):raise RuntimeError('ASA dependency install failed; see '+str(log))
        if run([sys.executable,'-I','-B','-c',"import sys;sys.path.insert(0,sys.argv[1]);from cryptography.hazmat.primitives.ciphers.aead import AESGCM;a=AESGCM(bytes(32));assert a.decrypt(bytes(12),a.encrypt(bytes(12),b'ASA',b'test'),b'test')==b'ASA';import cryptography;print(cryptography.__version__)",str(target)]):raise RuntimeError('ASA cryptographic self-test failed')
    manifest=[]
    for p in wheel.glob('*.whl'):
        with p.open('rb') as f:manifest.append({'file':p.name,'sha256':hashlib.file_digest(f,'sha256').hexdigest(),'source_index':'https://pypi.org/simple'})
    with (wheel/'manifest.json').open('x',encoding='utf-8') as f:json.dump(manifest,f,indent=2)
    with (target/'READY').open('x') as f:f.write('AES-GCM self-test passed\n')
    sys.path.insert(0,str(target));return target
